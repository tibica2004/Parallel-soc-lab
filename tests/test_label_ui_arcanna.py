"""Faza 27 (apropierea de Arcanna) in label_ui: lista si ansamblul pipeline-urilor, istoricul
modelelor cu revenire, antrenarea la cerere, vederile paginii de feedback, explicatia deciziei,
decizia asteptata (doar administratori) si API-ul cu caile Arcanna."""
import hashlib
import re
from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient

from elasticlab.apps import label_ui
from elasticlab.contracts.learning import (LabeledBucket, ModelRecord, ModelState, Thresholds,
                                           ValidationMetrics)
from elasticlab.core import classifier, pipelines
from elasticlab.store import models as M

PW = "parola-de-test-lunga"
TOKEN = "token-de-test-foarte-lung-1234567890"
T0 = datetime(2026, 11, 20, tzinfo=timezone.utc)
B1, B2, B3, B4 = ("b" + c * 24 for c in "1234")
XSS = "<script>alert(1)</script>"
CFG = pipelines.load()
P = pipelines.by_id(CFG, "executie_web")


def vals(user_class):
    return {d: ("r0" if d == "rule" else user_class if d == "user_class" else "none")
            for d in P.decision_points}


def bdoc(bid, user_class, consensus="none", votes=(), **k):
    d = {"bucket_id": bid, "pipeline": "executie_web", "dp_version": 1, "values": vals(user_class),
         "count": 10, "first_seen": "2026-11-20T00:00:00+00:00", "last_seen": "2026-11-27T00:00:00+00:00",
         "votes": list(votes), "consensus": consensus, "votes_attack": 0, "votes_benign": 0,
         "cascade_closed": 0, "examples": [],
         "system": {"step": "model", "decision": "benign", "confidence": 97, "p_attack": 0.03,
                    "outlier": False, "mode": "shadow", "model_hash": "SISTEM-SECRET-HASH"}}
    d.update(k)
    return d


def vote(user, label):
    return {"user": user, "label": label, "at": "2026-11-28T10:00:00+00:00", "label_source": "human", "notes": ""}


class FakeES:
    def __init__(self):
        self.docs = {
            B1: bdoc(B1, "root", "benign", [vote("ana", "benign"), vote("dan", "benign")], cascade_closed=4),
            B2: bdoc(B2, "www", "attack", [vote("ana", "attack"), vote("dan", "benign"), vote("operator", "attack")]),
            B3: bdoc(B3, "svc"),
            B4: bdoc(B4, XSS[:8], pipeline="webroot"),
        }
        self.seq = {b: 1 for b in self.docs}
        self.metrics = {"@timestamp": "2026-12-02T10:00:00+00:00", "type": "cascade_metrics",
                        "pipeline": "executie_web", "cases": 20, "steps": {"model": 12, "fast_path": 8},
                        "blockers": ["etichete 1 attack / 1 benign (minim 50 din fiecare)"],
                        "cascade": {"matrix": {"tp": 4, "fp": 1, "fn": 0, "tn": 5}, "n": 10,
                                    "attack": {"precision": 0.8, "recall": 1.0, "f1": 0.8889, "support": 4},
                                    "benign": {"precision": 1.0, "recall": 0.8333, "f1": 0.9091, "support": 6}}}

    def get(self, index, id):
        from elasticsearch import NotFoundError
        if index != "soc-buckets" or id not in self.docs:
            raise NotFoundError("nf", meta=type("M", (), {"status": 404})(), body={})
        return {"_id": id, "_source": dict(self.docs[id]), "_seq_no": self.seq[id], "_primary_term": 1}

    def index(self, index, id, document, if_seq_no=None, if_primary_term=None, op_type=None, refresh=None):
        assert index == "soc-buckets" and if_seq_no == self.seq.get(id)
        self.docs[id] = document
        self.seq[id] += 1

    def search(self, index, query, size=10, sort=None, **k):
        filt = query["bool"]["filter"]
        if index == "soc-metrics":
            assert {"term": {"type.keyword": "cascade_metrics"}} in filt
            pid = next(f["term"]["pipeline"] for f in filt if "pipeline" in f.get("term", {}))
            return {"hits": {"hits": [{"_source": self.metrics}] if pid == "executie_web" else []}}
        assert index == "soc-buckets"
        rows = list(self.docs.values())
        for f in filt:   # doar term/terms (principiul 3)
            (kind, body), = f.items()
            assert kind in ("term", "terms")
            (field, val), = body.items()
            rows = [d for d in rows if (d.get(field) in val if kind == "terms" else d.get(field) == val)]
        return {"hits": {"hits": [{"_source": dict(d)} for d in rows]}}


def make_models(root):
    """Doua modele reale in registru: unul activ (antrenat pe B1 si B2) si unul vechi, fost activ."""
    def lb(bid, uc, label):
        return LabeledBucket(bucket_id=bid, values=vals(uc), label=label, first_seen=T0, last_seen=T0)
    man = M.empty_manifest()
    hashes = []
    for i, samples in enumerate(([lb(B1, "root", "benign"), lb(B2, "www", "attack")],
                                 [lb(B1, "root", "benign"), lb("b" + "9" * 24, "www", "attack")])):
        art = classifier.train("executie_web", 1, P.decision_points, samples, Thresholds())
        h = M.save_artifact(root, art)
        M.upsert(man, ModelRecord(pipeline="executie_web", model_hash=h, algorithm=classifier.ALGORITHM,
                                  dp_version=1, trained_at=T0.replace(day=21 + i), n_train=2, n_validation=0,
                                  labels_attack=1, labels_benign=1, validation=ValidationMetrics(),
                                  state=ModelState.ACTIVE if i == 0 else ModelState.RETIRED,
                                  state_since=T0.replace(day=22), ever_active=True))
        hashes.append(h)
    M.save_manifest(root, man)
    return hashes


@pytest.fixture
def es():
    return FakeES()


@pytest.fixture
def calls():
    return {"train": [], "rollback": [], "demote": []}


def make(es, calls, tmp_path, users=None, admins=None):
    hashes = make_models(tmp_path)
    app = label_ui.create_app(
        password=PW, es=es, learning_es=es, session_secret="s" * 32, users=users, admins=admins,
        api_tokens={hashlib.sha256(TOKEN.encode()).hexdigest(): "robot"},
        on_attack_label=lambda p, d, l: calls["demote"].append((p, d.get("bucket_id"))),
        train=lambda pid: calls["train"].append(pid) or [{"pipeline": pid}],
        rollback=lambda pid, h: calls["rollback"].append((pid, h)),
        pipelines_cfg=CFG, models_root=tmp_path, minutes_per_case=10)
    return TestClient(app, follow_redirects=False), hashes


def login(c, user=None, pw=PW):
    r = c.post("/login", data={"password": pw} | ({"username": user} if user else {}))
    assert r.status_code == 303, r.text
    return re.search(r'name="csrf" value="([^"]+)"', c.get("/buckets").text).group(1)


def test_lista_si_ansamblul_pipeline_ului(es, calls, tmp_path):
    c, hashes = make(es, calls, tmp_path)
    assert c.get("/pipelines").status_code == 303            # fara login
    login(c)
    page = c.get("/pipelines").text
    assert "executie_web" in page and "webroot" in page and "40 min" in page and "90%" in page
    page = c.get("/p/executie_web").text
    assert "40 min" in page and "4 cazuri inchise" in page                 # timp economisit
    assert "90%" in page                                                   # acuratete din matrice
    assert "minim 50 din fiecare" in page                                  # ce lipseste pentru activare
    assert hashes[0][:12] in page and hashes[1][:12] in page               # istoricul modelelor
    assert "ana" in page and "dan" in page and "Statisticile echipei" in page
    assert page.count("Revino la acesta") == 1                             # doar pe cel care nu e activ acum
    assert c.get("/p/nu_exista").status_code == 404 and c.get("/p/..%2Fx").status_code == 404


def test_ansamblul_merge_si_fara_metrici_si_fara_modele(es, calls, tmp_path):
    c, _ = make(es, calls, tmp_path)
    login(c)
    page = c.get("/p/webroot").text
    assert "Niciun model antrenat" in page and "nu a scris inca cifre" in page
    assert XSS[:8] not in page                                              # nimic neescapat


def test_antrenarea_si_revenirea_cer_administrator_si_csrf(es, calls, tmp_path):
    users = {"ana": label_ui.hash_password("parola-ana-lunga1"), "sef": label_ui.hash_password("parola-sef-lunga1")}
    c, hashes = make(es, calls, tmp_path, users=users, admins={"sef"})
    csrf = login(c, "ana", "parola-ana-lunga1")
    assert "Revino la acesta" not in c.get("/p/executie_web").text
    assert c.post("/p/executie_web/train", data={"csrf": csrf}).status_code == 403
    assert c.post("/p/executie_web/rollback", data={"csrf": csrf, "model_hash": hashes[1]}).status_code == 403
    assert c.post(f"/b/{B3}/override", data={"csrf": csrf, "label": "attack"}).status_code == 403
    assert calls == {"train": [], "rollback": [], "demote": []} and "override" not in es.docs[B3]

    s, _ = make(es, calls, tmp_path, users=users, admins={"sef"})
    csrf = login(s, "sef", "parola-sef-lunga1")
    assert s.post("/p/executie_web/train", data={"csrf": "rau"}).status_code == 403
    assert s.post("/p/executie_web/train", data={"csrf": csrf}).headers["location"] == "/p/executie_web?msg=antrenat"
    assert s.post("/p/executie_web/rollback", data={"csrf": csrf, "model_hash": "x"}).status_code == 400
    assert s.post("/p/nu_exista/rollback", data={"csrf": csrf, "model_hash": hashes[1]}).status_code == 404
    # fara bifa de confirmare (nu exista "esti sigur?" fara scripturi) nu se schimba nimic
    r = s.post("/p/executie_web/rollback", data={"csrf": csrf, "model_hash": hashes[1]})
    assert r.headers["location"] == "/p/executie_web?msg=neconfirmat" and calls["rollback"] == []
    assert "NU s-a facut" in s.get("/p/executie_web?msg=neconfirmat").text
    r = s.post("/p/executie_web/rollback", data={"csrf": csrf, "model_hash": hashes[1], "confirm": "da"})
    assert r.headers["location"] == "/p/executie_web?msg=revenit"
    assert calls["train"] == ["executie_web"] and calls["rollback"] == [("executie_web", hashes[1])]


def test_revenirea_reala_schimba_modelul_activ_in_registru(es, tmp_path):
    hashes = make_models(tmp_path)

    def rollback(pid, h):
        m = M.load_manifest(tmp_path)
        M.rollback(tmp_path, m, pid, h, datetime.now(timezone.utc))
        M.save_manifest(tmp_path, m)
    app = label_ui.create_app(password=PW, es=es, learning_es=es, session_secret="s" * 32, api_tokens={},
                              pipelines_cfg=CFG, models_root=tmp_path, rollback=rollback)
    c = TestClient(app, follow_redirects=False)
    csrf = login(c)
    c.post("/p/executie_web/rollback", data={"csrf": csrf, "model_hash": hashes[1], "confirm": "da"})
    man = M.load_manifest(tmp_path)
    assert M.in_state(man, "executie_web", ModelState.ACTIVE).model_hash == hashes[1]
    assert M.in_state(man, "executie_web", ModelState.SHADOW).model_hash == hashes[0]
    assert "actor" in c.get("/p/executie_web").text or "human" in c.get("/p/executie_web").text


def test_vederile_de_feedback_stari_si_sistem_ascuns_pana_la_vot(es, calls, tmp_path):
    c, _ = make(es, calls, tmp_path)
    login(c)
    q = c.get("/buckets").text                                   # coada: doar fara decizie
    assert B3[:9] in q and B1[:9] not in q and "SISTEM-SECRET" not in q
    assert XSS[:8] not in q and "&lt;script" in q
    d = c.get("/buckets?view=decided&pipeline=executie_web").text
    assert B1[:9] in d and B2[:9] in d and B3[:9] not in d and B4[:9] not in d
    assert "in baza de cunostinte" in d                           # B1 si B2 sunt in modelul activ
    assert "acord 67%" in d                                       # B2: 2 din 3
    # operatorul a votat doar B2: decizia sistemului apare doar acolo
    row1, row2 = (d.split(f'href="/b/{b}"')[1].split("</tr>")[0] for b in (B1, B2))
    assert "ascuns" in row1 and "97" not in row1 and "97" in row2
    assert c.get("/buckets?view=altceva").status_code == 200


def test_explicatia_deciziei_apare_doar_dupa_vot(es, calls, tmp_path):
    c, _ = make(es, calls, tmp_path)
    csrf = login(c)
    page = c.get(f"/b/{B3}").text
    assert "Explicatia deciziei" not in page and "Greutate" not in page
    c.post(f"/b/{B3}/label", data={"label": "benign", "csrf": csrf})
    page = c.get(f"/b/{B3}").text
    assert "Explicatia deciziei" in page and "user_class" in page and "Greutate" in page
    assert B1[:9] in page or B2[:9] in page                       # vecinii din baza de cunostinte
    assert "analizat" in page                                     # starea: are decizie, nu e in model


def test_decizia_asteptata_de_la_administrator(es, calls, tmp_path):
    c, _ = make(es, calls, tmp_path)           # parola unica: operatorul e administrator
    csrf = login(c)
    assert c.post(f"/b/{B1}/override", data={"label": "attack"}).status_code == 403          # fara CSRF
    assert c.post(f"/b/{B1}/override", data={"label": "malicious", "csrf": csrf}).status_code == 400
    assert c.post("/b/nu-e-grup/override", data={"label": "attack", "csrf": csrf}).status_code == 400
    assert c.post("/b/b" + "9" * 24 + "/override", data={"label": "attack", "csrf": csrf}).status_code == 404
    r = c.post(f"/b/{B1}/override", data={"label": "attack", "csrf": csrf, "notes": XSS})
    assert r.status_code == 303
    d = es.docs[B1]
    # faza 29: in document se scrie decizia; formularele vechi (attack/benign) sunt acceptate
    assert d["consensus"] == "escalate" and d["consensus_votes"] == "drop" and len(d["votes"]) == 2
    assert d["override"]["user"] == "operator" and d["override"]["label_source"] == "human"
    assert "ground_truth" not in d and calls["demote"] == [("executie_web", B1)]
    c.post(f"/b/{B1}/label", data={"label": "benign", "csrf": csrf})   # dupa vot se vede pagina completa
    page = c.get(f"/b/{B1}").text
    assert "decizie asteptata" in page and "votul majoritar: drop" in page and XSS not in page
    c.post(f"/b/{B1}/override", data={"label": "clear", "csrf": csrf})
    assert es.docs[B1]["consensus"] == "drop" and "override" not in es.docs[B1]


def test_api_cu_caile_arcanna(es, calls, tmp_path):
    c, hashes = make(es, calls, tmp_path, admins={"robot"})     # antrenarea prin API cere administrator
    assert c.get("/api/v1/jobs").status_code == 401
    assert c.get("/api/v1/jobs", headers={"x-arcanna-api-key": "gresit"}).status_code == 401
    h = {"x-arcanna-api-key": TOKEN}
    jobs = c.get("/api/v1/jobs", headers=h).json()
    assert [j["job_id"] for j in jobs] == [p.id for p in CFG.pipelines]
    j = c.get("/api/v1/jobs/executie_web", headers={"Authorization": f"Bearer {TOKEN}"}).json()
    # faza 29: etichetele pipeline-ului sunt cele trei decizii
    assert j["status"] == "activ" and j["active_model_id"] == hashes[0] and j["labels"] == ["escalate", "drop", "investigate"]
    assert c.get("/api/v1/jobs/nu_exista", headers=h).status_code == 404
    assert c.get("/api/v1/jobs/executie_web/labels", headers=h).json() == ["escalate", "drop", "investigate"]
    assert c.post("/api/v1/jobs/executie_web/train", headers=h).status_code == 200
    assert c.post("/api/v1/jobs/nu_exista/train", headers=h).status_code == 404 and calls["train"] == ["executie_web"]

    b = c.get(f"/api/v1/buckets/executie_web/{B1}", headers=h).json()
    # faza 29: rezultatul si consensul se dau ca decizii (benign -> drop), si pentru documentele vechi
    assert b["result"] == "drop" and b["confidence_score"] == 97 and b["bucket_state"] == "in_kb"
    assert b["consensus"] == "drop" and b["agreement_score"] == 1.0 and b["outlier"] is False
    assert c.get(f"/api/v1/buckets/webroot/{B1}", headers=h).status_code == 404          # alt pipeline
    # feedback: omul e cel al tokenului, nu un camp din cerere
    r = c.put(f"/api/v1/buckets/executie_web/{B3}/feedback", headers=h,
              json={"feedback": "attack", "cortex_user": "altcineva"})
    assert r.status_code == 200 and es.docs[B3]["votes"][-1]["user"] == "robot"
    # faza 29: "Drop" (ca in Arcanna) e acum o decizie valida; o eticheta necunoscuta ramane 400
    assert c.put(f"/api/v1/buckets/executie_web/{B3}/feedback", headers=h, json={"feedback": "Exploit"}).status_code == 400
    assert c.put(f"/api/v1/buckets/executie_web/{B3}/feedback", headers=h, json={"feedback": "Drop"}).status_code == 200
    assert es.docs[B3]["votes"][-1]["label"] == "drop"
    assert c.put(f"/api/v1/buckets/webroot/{B3}/feedback", headers=h, json={"feedback": "attack"}).status_code == 404

    m = c.post("/api/v2/metrics/job", headers=h, json={"job_id": "executie_web"}).json()
    assert m["overall_accuracy"] == 0.9 and m["time_saved_minutes"] == 40
    assert m["confusion_matrix"] == {"tp": 4, "fp": 1, "fn": 0, "tn": 5}
    assert m["active_model_id"] == hashes[0] and set(m["all_model_ids"]) == set(hashes)
    assert m["total_buckets_in_knowledge_base"] == 2 and m["total_buckets_with_consensus"] == 3
    assert c.post("/api/v2/metrics/job", headers=h, json={"job_id": "../x"}).status_code == 404
    assert c.post("/api/v2/metrics/job", json={"job_id": "executie_web"}).status_code == 401


def test_administratorii_din_mediu():
    assert label_ui.parse_admins("sef, ana,RAU,") == {"sef", "ana"}
    assert label_ui._minutes_per_case({"SOC_MINUTES_PER_CASE": "7.5"}) == 7.5
    assert label_ui._minutes_per_case({"SOC_MINUTES_PER_CASE": "abc"}) == 10.0
    assert label_ui._minutes_per_case({"SOC_MINUTES_PER_CASE": "-3"}) == 10.0

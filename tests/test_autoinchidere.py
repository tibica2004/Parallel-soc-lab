"""Faza 29 (autoinchidere): inchiderea automata in Kibana.

- `KibanaCloser` pe un client HTTP fals cu stare (alerte cu workflow_status si etichete): forma
  cererilor, idempotenta, refuzul fara cheie, esecurile fara secrete, rollback-ul;
- carligul orchestratorului pe ciclul ADEVARAT (`run_positioned`, Elasticsearch fals din
  tests/test_capat_la_capat.py): umbra vs on, esantionul de control, clasa critica, esecul inchiderii,
  fisierul de oprire, contoarele din type=cycle;
- rollback: eticheta umana de atac (grup / verdict) si retrogradarea modelului redeschid alertele;
- label_ui: votul de atac si eticheta pe verdict cheama rollback-ul; timpul economisit."""
from __future__ import annotations

import json
import types
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from elasticlab.apps import orchestrator
from elasticlab.contracts.autonomy import AutonomyEvent, EarnedEvidence, RollbackTrigger
from elasticlab.ops import kibana_close as KC
from elasticlab.store import models as M
from test_capat_la_capat import CRITICAL_ENTITY, World

GOOD = EarnedEvidence(labels=80, correct=80, source="test")
FEW = EarnedEvidence(labels=10, correct=10, source="test")
KEY = "Y2hlaWUtc2VjcmV0YS1kZS10ZXN0"


class FakeKibana:
    """Kibana fals: alerte id -> {status, tags}; aplica filtrele cererii de stare ca update_by_query."""

    def __init__(self, ids=()):
        self.alerts = {i: {"status": "open", "tags": set()} for i in ids}
        self.calls: list[tuple[str, dict, dict, float]] = []
        self.fail = lambda url, body: None

    def status_calls(self):
        return [c for c in self.calls if c[0].endswith("/signals/status")]

    def __call__(self, url, body, headers, timeout):
        self.calls.append((url, body, headers, timeout))
        r = self.fail(url, body)
        if isinstance(r, Exception):
            raise r
        if r is not None:
            return r
        if url.endswith("/signals/tags"):
            n = 0
            for i in body["ids"]:
                a = self.alerts.get(i)
                if a is not None:
                    a["tags"] |= set(body["tags"]["tags_to_add"])
                    a["tags"] -= set(body["tags"]["tags_to_remove"])
                    n += 1
            return 200, {"updated": n}
        assert url.endswith("/signals/status")
        filt = body["query"]["bool"]["filter"]
        ids = filt[0]["ids"]["values"]
        n = 0
        for i in ids:
            a = self.alerts.get(i)
            if a is None:
                continue
            ok = True
            for f in filt[1:]:
                (field, val), = f["term"].items()
                ok &= (a["status"] == val) if field == "kibana.alert.workflow_status" else (val in a["tags"])
            if ok:
                a["status"] = body["status"]
                n += 1
        return 200, {"updated": n, "total": n, "failures": []}


def closer(fk, **kw):
    return KC.KibanaCloser(url="http://kb:5601", api_key=KEY, space="default", post=fk, **kw)


# ---------------------------------------------------------------------------------------------
# KibanaCloser
# ---------------------------------------------------------------------------------------------

def test_inchidere_forma_cererilor_si_idempotenta():
    ids = [f"a{i:03d}" for i in range(120)]
    fk = FakeKibana(ids)
    c = closer(fk)
    r = c.close(ids + ["a000", "rau id", 'x"'])          # duplicat si id-uri invalide: scoase
    assert r.ok and r.updated == 120 and r.attempted == 120 and r.error is None
    assert all(a["status"] == "closed" and KC.CLOSE_TAG in a["tags"] for a in fk.alerts.values())
    # 3 bucati de cel mult 50, fiecare: eticheta INAINTE de stare
    kinds = [u.rsplit("/", 1)[1] for u, *_ in fk.calls]
    assert kinds == ["tags", "status"] * 3
    for url, body, headers, timeout in fk.calls:
        assert url.startswith("http://kb:5601/api/detection_engine/signals/")
        assert headers["Authorization"] == f"ApiKey {KEY}" and headers["kbn-xsrf"] and timeout == 10.0
    st = fk.status_calls()[0][1]
    assert st["status"] == "closed" and st["conflicts"] == "proceed" and st["reason"] == "automated_closure"
    assert st["query"] == {"bool": {"filter": [{"ids": {"values": ids[:50]}},
                                               {"term": {"kibana.alert.workflow_status": "open"}}]}}
    # a doua oara: nimic nu se mai schimba (doar alertele inca open se inchid)
    r2 = c.close(ids)
    assert r2.ok and r2.updated == 0


def test_alerta_luata_de_om_nu_se_inchide():
    fk = FakeKibana(["a1", "a2"])
    fk.alerts["a2"]["status"] = "acknowledged"
    r = closer(fk).close(["a1", "a2"])
    assert r.ok and r.updated == 1 and fk.alerts["a2"]["status"] == "acknowledged"


def test_fara_cheie_refuz_fara_nicio_cerere(monkeypatch):
    monkeypatch.delenv("KIBANA_ALERT_CLOSE_API_KEY", raising=False)
    fk = FakeKibana(["a1"])
    for key in (None, "", "CHANGE_ME"):
        c = KC.KibanaCloser(api_key=key, post=fk)
        r = c.close(["a1"])
        assert not c.configured and r.ok is False and "KIBANA_ALERT_CLOSE_API_KEY" in r.error
    assert KC.KibanaCloser(post=fk).configured is False      # din mediu: lipsa
    assert fk.calls == [] and fk.alerts["a1"]["status"] == "open"


def test_fara_id_uri_nicio_cerere():
    fk = FakeKibana()
    assert closer(fk).close([]).ok is False and closer(fk).close(["a b", ""]).ok is False
    assert fk.calls == []
    with pytest.raises(ValueError):
        KC.status_body([], "closed")
    with pytest.raises(ValueError):
        KC.status_body(["a"], "acknowledged")


@pytest.mark.parametrize("fail,err", [
    (lambda u, b: (500, {"message": f"cheia {KEY} refuzata"}), "HTTP 500"),
    (lambda u, b: (403, None), "HTTP 403"),
    (lambda u, b: ConnectionError(f"Authorization: ApiKey {KEY}"), "ConnectionError"),
    (lambda u, b: (200, {"updated": 0, "failures": [{"x": 1}]}), "esecuri partiale"),
])
def test_esecul_nu_scapa_secrete(fail, err):
    fk = FakeKibana(["a1"])
    fk.fail = lambda u, b: fail(u, b) if u.endswith("/status") else None
    r = closer(fk).close(["a1"])
    assert r.ok is False and err in r.error and KEY not in r.error
    # inchiderea a esuat: eticheta nu mai spune "auto-closed"
    assert KC.CLOSE_TAG not in fk.alerts["a1"]["tags"]


def test_eticheta_esuata_nu_inchide():
    fk = FakeKibana(["a1"])
    fk.fail = lambda u, b: (500, None) if u.endswith("/tags") else None
    r = closer(fk).close(["a1"])
    assert r.ok is False and fk.status_calls() == [] and fk.alerts["a1"]["status"] == "open"


def test_spatiu_si_motiv():
    fk = FakeKibana(["a1"])
    assert closer(fk, ).close(["a1"]).ok
    c = KC.KibanaCloser(url="http://kb", api_key=KEY, space="soc", post=fk, reason="")
    c.reopen(["a1"])
    assert fk.calls[-2][0] == "http://kb/s/soc/api/detection_engine/signals/status"
    assert "reason" not in fk.calls[-2][1]
    bad = KC.KibanaCloser(url="http://kb", api_key=KEY, space="../x", post=fk)
    assert bad.close(["a1"]).error.endswith("spatiu Kibana invalid")


def test_redeschiderea_atinge_doar_ce_am_inchis_noi():
    fk = FakeKibana(["a1", "a2", "a3"])
    c = closer(fk)
    c.close(["a1", "a2"])
    fk.alerts["a3"]["status"] = "closed"                 # inchisa de om, fara eticheta noastra
    r = c.reopen(["a1", "a2", "a3"])
    assert r.ok and r.updated == 2
    assert [fk.alerts[i]["status"] for i in ("a1", "a2", "a3")] == ["open", "open", "closed"]
    assert fk.alerts["a1"]["tags"] == {KC.REOPEN_TAG}
    body = fk.status_calls()[-1][1]
    assert body["status"] == "open" and "reason" not in body
    assert {"term": {"kibana.alert.workflow_tags": KC.CLOSE_TAG}} in body["query"]["bool"]["filter"]


def test_clientul_implicit_nu_urmeaza_redirectari(monkeypatch):
    seen = {}

    class R:
        status_code = 302

        def json(self):
            raise ValueError

    def post(url, json=None, headers=None, timeout=None, allow_redirects=True):
        seen.update(allow_redirects=allow_redirects, timeout=timeout)
        return R()
    import requests
    monkeypatch.setattr(requests, "post", post)
    r = KC.KibanaCloser(url="http://kb", api_key=KEY).close(["a1"])
    assert r.ok is False and r.error == "eticheta: HTTP 302" and seen == {"allow_redirects": False, "timeout": 10.0}


# ---------------------------------------------------------------------------------------------
# carligul orchestratorului, pe ciclul adevarat
# ---------------------------------------------------------------------------------------------

def _audit_search(es):
    """search pe soc-audit cu filtrele term/range ale ops/kibana_close (restul: ca inainte)."""
    orig = es.search

    def get(doc, path):
        cur = doc
        for p in path.split("."):
            cur = cur.get(p) if isinstance(cur, dict) else None
        return cur

    def search(*, index, size=10, query=None, sort=None, aggs=None, **kw):
        if index != "soc-audit":
            return orig(index=index, size=size, query=query, sort=sort, aggs=aggs, **kw)
        rows = []
        for d in es.docs("soc-audit"):
            ok = True
            for f in query["bool"]["filter"]:
                if "term" in f:
                    (field, val), = f["term"].items()
                    got = get(d, field.removesuffix(".keyword"))
                    ok &= (val in got) if isinstance(got, list) else (got == val)
                elif "range" in f:
                    ok &= d["@timestamp"] >= f["range"]["@timestamp"]["gte"]
            if ok:
                rows.append({"_source": d})
        return {"hits": {"hits": rows[:size]}}
    es.search = search


class AutoWorld(World):
    def __init__(self, monkeypatch, tmp_path, *, autoclose="shadow", shadow="true", evidence=GOOD,
                 cascade="on", **kw):
        super().__init__(monkeypatch, tmp_path, cascade=cascade, **kw)
        monkeypatch.setenv("AUTONOMY_AUTO_CLOSE", autoclose)
        monkeypatch.setenv("SHADOW_MODE", shadow)
        monkeypatch.setenv("AUTONOMY_AUTO_CLOSE_KILL_FILE", str(tmp_path / "autonomy-off"))
        self.kibana = FakeKibana(self.alert_ids)
        self.closer = closer(self.kibana)
        self.ac = KC.AutoCloser(audit_es=self.es, learning_es=self.es, closer=self.closer,
                                evidence_fn=lambda p, now: evidence, root=tmp_path, models_root=self.root)
        monkeypatch.setattr(orchestrator, "_AUTOCLOSER", self.ac)
        _audit_search(self.es)

    def auto(self, event=None) -> list[dict]:
        out = [d["autonomy"] for d in self.audits() if d.get("record_type") == "autonomy"]
        return [a for a in out if event is None or a["event"] == event]

    def check(self, **kw):
        """Invariantele vechi, pe auditul VERDICTELOR (inregistrarile autonomiei sunt separate)."""
        saved = dict(self.es.idx.get("soc-audit", {}))
        self.es.idx["soc-audit"] = {k: v for k, v in saved.items() if not v["_source"].get("record_type")}
        try:
            super().check(**kw)
        finally:
            self.es.idx["soc-audit"] = saved

    def by_entity(self) -> dict[str, dict]:
        return {v["evidence_refs"][0]["doc_id"]: v for v in self.verdicts()}


@pytest.mark.parametrize("pipe", ["legacy", "intake"])
@pytest.mark.parametrize("cascade", ["shadow", "on"])
def test_umbra_doar_audit_would_close_nicio_cerere(monkeypatch, tmp_path, pipe, cascade):
    w = AutoWorld(monkeypatch, tmp_path, pipeline=pipe, cascade=cascade, autoclose="shadow", shadow="true")
    assert w.run() == 0
    w.check()
    wc = w.auto()
    assert wc and all(a["event"] == "would_close" for a in wc)
    assert all(a["decision"]["outcome"] == "shadow" and a["decision"]["reason"] == "global_shadow" for a in wc)
    assert all(a["decision"]["earned"] is True for a in wc)          # AR fi fost permisa
    assert w.kibana.calls == [] and all(a["status"] == "open" for a in w.kibana.alerts.values())
    # clasa critica nu e niciodata candidat
    crit = [v for v in w.verdicts() if v["cascade"]["step"] == "critical"][0]
    assert not {r["doc_id"] for r in crit["evidence_refs"]} & {i for a in wc for i in a["alert_ids"]}
    # esantionul de control nu e candidat
    ctl = [v["chain_id"] for v in w.verdicts() if v["cascade"]["control_sample"]]
    assert not set(ctl) & {a["chain_id"] for a in wc}
    cyc = w.cycles()[0]["autoclose"]
    assert cyc["mode"] == "shadow" and cyc["would_close"] == len(wc) == cyc["eligible"]
    assert cyc["closed"] == 0 and cyc["failed"] == 0 and cyc["audit_errors"] == 0


def test_on_cu_shadow_mode_global_ramane_umbra(monkeypatch, tmp_path):
    w = AutoWorld(monkeypatch, tmp_path, autoclose="on", shadow="true")
    assert w.run() == 0
    w.check()
    assert w.auto() and w.auto("closed") == [] and w.kibana.calls == []
    assert {a["decision"]["reason"] for a in w.auto()} == {"global_shadow"}


@pytest.mark.parametrize("pipe", ["legacy", "intake"])
def test_on_castigat_inchide_doar_benignul_clar(monkeypatch, tmp_path, pipe):
    w = AutoWorld(monkeypatch, tmp_path, pipeline=pipe, autoclose="on", shadow="false")
    assert w.run() == 0
    vs = w.verdicts()
    assert len(vs) == 8 and w.verdicts_per_alert() == {a: 1 for a in w.alert_ids}
    closed = w.auto("closed")
    assert closed and w.auto("would_close") == [] and w.auto("close_failed") == []
    shut = {i for a in closed for i in a["alert_ids"]}
    assert shut == {i for i, a in w.kibana.alerts.items() if a["status"] == "closed"}
    # ce s-a inchis: verdict benign, neescaladat, nu critic, nu esantion de control
    by_chain = {v["chain_id"]: v for v in vs}
    for a in closed:
        v = by_chain[a["chain_id"]]
        assert v["classification"] == "benign" and v["cascade"]["step"] != "critical"
        assert not v["cascade"]["control_sample"]
        assert a["decision"]["outcome"] == "allowed" and a["decision"]["wilson_lower"] >= 0.95
        assert a["path"] == ("cascade" if v["cascade"]["applied"] else "tier1")
    crit = [v for v in vs if v["cascade"]["step"] == "critical"][0]
    assert crit["evidence_refs"][0]["doc_id"] not in shut
    assert {a["path"] for a in closed} == {"cascade"}             # Graph-ul fals: restul e esantion/critic
    # cazul grupat (doua alerte) se inchide intreg
    assert any(len(a["alert_ids"]) == 2 for a in closed)
    cyc = w.cycles()[0]["autoclose"]
    assert cyc["closed"] == len(closed) and cyc["alerts_closed"] == len(shut)
    # alertele inchise nu se mai citesc (fereastra urmatoare le sare); nimic nu se rejudeca
    for i in shut:
        w.es.idx[".alerts-security.alerts-default"][i]["_source"]["kibana.alert.workflow_status"] = "closed"
    assert w.run() == 0 and len(w.verdicts()) == 8


def test_on_calea_tier1_cu_cascada_in_umbra(monkeypatch, tmp_path):
    w = AutoWorld(monkeypatch, tmp_path, cascade="shadow", autoclose="on", shadow="false")
    assert w.run() == 0
    closed = w.auto("closed")
    assert closed and {a["path"] for a in closed} == {"tier1"}
    assert all(a["model_hash"] is None and a["pipeline"] for a in closed)
    assert CRITICAL_ENTITY not in {a["chain_id"] for a in closed}


def test_on_necastigat_ramane_would_close(monkeypatch, tmp_path):
    w = AutoWorld(monkeypatch, tmp_path, autoclose="on", shadow="false", evidence=FEW)
    assert w.run() == 0
    assert w.kibana.calls == [] and w.auto("closed") == []
    wc = w.auto("would_close")
    assert wc and {a["decision"]["reason"] for a in wc} == {"not_enough_labels"}
    assert w.cycles()[0]["autoclose"]["refused"] == {"not_enough_labels": len(wc)}


def test_on_fara_cifre_refuzat(monkeypatch, tmp_path):
    w = AutoWorld(monkeypatch, tmp_path, autoclose="on", shadow="false", evidence=None)
    assert w.run() == 0
    assert w.kibana.calls == [] and {a["decision"]["reason"] for a in w.auto()} == {"evidence_unavailable"}


def test_inchiderea_esuata_nu_strica_ciclul(monkeypatch, tmp_path):
    w = AutoWorld(monkeypatch, tmp_path, autoclose="on", shadow="false")
    w.kibana.fail = lambda u, b: (503, None) if u.endswith("/status") else None
    assert w.run() == 0
    assert len(w.verdicts()) == 8 and w.verdicts_per_alert() == {a: 1 for a in w.alert_ids}
    failed = w.auto("close_failed")
    assert failed and w.auto("closed") == [] and all(a["error"] == "stare: HTTP 503" for a in failed)
    cyc = w.cycles()[0]
    assert cyc["autoclose"]["failed"] == len(failed) and cyc["error"] is None
    assert all(a["status"] == "open" for a in w.kibana.alerts.values())


def test_exceptie_in_carlig_numarata_ciclul_merge(monkeypatch, tmp_path):
    w = AutoWorld(monkeypatch, tmp_path, autoclose="on", shadow="false")
    monkeypatch.setattr(orchestrator, "_AUTOCLOSER", types.SimpleNamespace(
        check_demotions=lambda **k: [], handle=lambda **k: (_ for _ in ()).throw(RuntimeError("bum"))))
    assert w.run() == 0
    assert len(w.verdicts()) == 8 and w.cycles()[0]["side_errors"]["autoclose"] == 8


def test_scrierea_auditului_esuata_numarata(monkeypatch, tmp_path):
    w = AutoWorld(monkeypatch, tmp_path, autoclose="shadow")
    w.es.fail = lambda op, index, kw: (RuntimeError("403") if index == "soc-audit"
                                       and (kw.get("document") or {}).get("record_type") else None)
    assert w.run() == 0
    w.check()
    cyc = w.cycles()[0]["autoclose"]
    assert cyc["audit_errors"] == cyc["would_close"] > 0 and w.auto() == []


def test_fisierul_de_oprire_opreste_tot(monkeypatch, tmp_path):
    w = AutoWorld(monkeypatch, tmp_path, autoclose="on", shadow="false")
    (tmp_path / "autonomy-off").write_text("")
    assert w.run() == 0
    assert w.kibana.calls == [] and w.auto() == []
    cyc = w.cycles()[0]["autoclose"]
    assert cyc["refused"]["kill_switch"] == cyc["eligible"] > 0


def test_off_nicio_urma(monkeypatch, tmp_path):
    w = AutoWorld(monkeypatch, tmp_path, autoclose="off", shadow="false")
    assert w.run() == 0
    assert w.auto() == [] and w.kibana.calls == [] and "autoclose" not in w.cycles()[0]


# ---------------------------------------------------------------------------------------------
# rollback
# ---------------------------------------------------------------------------------------------

def test_eticheta_umana_de_atac_pe_grup_redeschide(monkeypatch, tmp_path):
    w = AutoWorld(monkeypatch, tmp_path, autoclose="on", shadow="false")
    assert w.run() == 0
    closed = w.auto("closed")
    bid = closed[0]["bucket_id"]
    ids = {i for a in closed if a["bucket_id"] == bid for i in a["alert_ids"]}
    monkeypatch.setenv("KIBANA_ALERT_CLOSE_API_KEY", KEY)
    # eticheta benign/Drop: nimic
    assert KC.reopen_after_human_label(w.es, label="benign", actor="ana", bucket_id=bid, closer=w.closer) is None
    assert KC.reopen_after_human_label(w.es, label="drop", actor="ana", bucket_id=bid, closer=w.closer) is None
    rec = KC.reopen_after_human_label(w.es, label="Escalate", actor="ana", bucket_id=bid, closer=w.closer)
    assert rec is not None and rec.event is AutonomyEvent.REOPENED and rec.actor == "ana"
    assert rec.trigger is RollbackTrigger.HUMAN_LABEL_BUCKET and set(rec.alert_ids) == ids
    assert all(w.kibana.alerts[i]["status"] == "open" for i in ids)
    reo = w.auto("reopened")
    assert len(reo) == 1 and reo[0]["bucket_id"] == bid
    # a doua oara: idempotent (nimic de redeschis in Kibana, inregistrat)
    again = KC.reopen_after_human_label(w.es, label="attack", actor="ana", bucket_id=bid, closer=w.closer)
    assert again.alerts_updated == 0


def test_eticheta_umana_pe_verdict_redeschide_dupa_lant(monkeypatch, tmp_path):
    w = AutoWorld(monkeypatch, tmp_path, cascade="shadow", autoclose="on", shadow="false")
    assert w.run() == 0
    a = w.auto("closed")[0]
    rec = KC.reopen_after_human_label(w.es, label="investigate", actor="ana", chain_id=a["chain_id"],
                                      closer=w.closer)
    assert rec.trigger is RollbackTrigger.HUMAN_LABEL_VERDICT and rec.alert_ids == a["alert_ids"]
    assert all(w.kibana.alerts[i]["status"] == "open" for i in a["alert_ids"])


def test_rollback_fara_cheie_sau_fara_audit_nu_face_nimic(monkeypatch, tmp_path):
    w = AutoWorld(monkeypatch, tmp_path, autoclose="on", shadow="false")
    assert w.run() == 0
    bid = w.auto("closed")[0]["bucket_id"]
    n = len(w.kibana.calls)
    assert KC.rollback(w.es, KC.KibanaCloser(api_key=None, post=w.kibana),
                       trigger=RollbackTrigger.MANUAL, bucket_id=bid) is None
    assert KC.rollback(None, w.closer, trigger=RollbackTrigger.MANUAL, bucket_id=bid) is None
    assert len(w.kibana.calls) == n
    with pytest.raises(ValueError):
        KC.find_closed(w.es)


def test_retrogradarea_modelului_redeschide_inchiderile_lui(monkeypatch, tmp_path):
    w = AutoWorld(monkeypatch, tmp_path, autoclose="on", shadow="false")
    assert w.run() == 0
    closed = w.auto("closed")
    h = closed[0]["model_hash"]
    assert h and all(a["model_hash"] == h for a in closed)
    man = M.load_manifest(w.root)
    man["transitions"].append({"pipeline": closed[0]["pipeline"], "model_hash": h, "from_state": "active",
                               "to_state": "shadow", "reason": "test",
                               "at": datetime.now(timezone.utc).isoformat(), "actor": "controller"})
    M.save_manifest(w.root, man)
    st: dict = {}
    recs = w.ac.check_demotions(stats=st, force=True)
    assert len(recs) == 1 and recs[0].trigger is RollbackTrigger.MODEL_DEMOTED
    assert all(a["status"] == "open" for a in w.kibana.alerts.values())
    assert st["autoclose"]["rollbacks"] == 1 and st["autoclose"]["reopened_alerts"] > 0
    done = json.loads((tmp_path / "data" / "autonomy-rollbacks.json").read_text())["done"]
    assert len(done) == 1
    # aceeasi tranzitie nu se trateaza de doua ori; fara fortare, verificarea e rara
    assert w.ac.check_demotions(force=True) == [] and w.ac.check_demotions() == []


def test_retrogradare_veche_sau_promovare_ignorate(tmp_path):
    root = tmp_path / "models"
    root.mkdir()
    man = M.empty_manifest()
    old = (datetime.now(timezone.utc) - timedelta(days=60)).isoformat()
    man["transitions"] = [{"pipeline": "p", "model_hash": "a" * 64, "from_state": "active", "to_state": "shadow", "at": old},
                          {"pipeline": "p", "model_hash": "b" * 64, "from_state": "shadow", "to_state": "active",
                           "at": datetime.now(timezone.utc).isoformat()}]
    M.save_manifest(root, man)
    fk = FakeKibana()
    ac = KC.AutoCloser(audit_es=object(), closer=closer(fk), root=tmp_path, models_root=root)
    assert ac.check_demotions(force=True) == [] and fk.calls == []


# ---------------------------------------------------------------------------------------------
# label_ui: cheama rollback-ul; timpul economisit
# ---------------------------------------------------------------------------------------------

def test_label_ui_vot_de_atac_pe_grup_cheama_rollback(monkeypatch):
    import test_label_ui_grupuri as G
    calls = []
    monkeypatch.setattr(KC, "reopen_after_human_label", lambda es, **k: calls.append(k))
    es, demotions = G.FakeES(), []
    c = TestClient(G.app(es, demotions), follow_redirects=False)
    csrf = G.login(c)
    c.post(f"/b/{G.B1}/label", data={"label": "benign", "csrf": csrf})
    assert calls == []
    c.post(f"/b/{G.B1}/label", data={"label": "attack", "csrf": csrf})
    assert demotions == [("executie_web", G.B1, "escalate")]          # retrogradarea ramane (faza 29: eticheta normalizata)
    assert calls == [{"label": "escalate", "actor": "operator", "bucket_id": G.B1}]


def test_label_ui_eticheta_de_atac_pe_verdict_cheama_rollback(monkeypatch):
    import test_label_ui as U
    calls = []
    monkeypatch.setattr(KC, "reopen_after_human_label", lambda es, **k: calls.append(k))
    es = U.FakeES()
    es.docs["doc1"]["chain_id"] = "12345678-1234-1234-1234-123456789abc"
    from elasticlab.apps import label_ui
    c = TestClient(label_ui.create_app(password=U.PW, es=es, session_secret="s" * 32), follow_redirects=False)
    csrf = U._login(c)
    assert c.post("/v/doc1/label", data={"ground_truth": "attack", "csrf": csrf}).status_code == 303
    assert calls == [{"label": "attack", "actor": "operator", "chain_id": "12345678-1234-1234-1234-123456789abc"}]


def test_timpul_economisit_numara_inchiderile_reale():
    class ES:
        def search(self, index, size, query, aggs):
            assert index == "soc-audit" and size == 0
            assert {"term": {"autonomy.pipeline.keyword": "p"}} in query["bool"]["filter"]
            return {"aggregations": {"e": {"buckets": {"tier1_closed": {"doc_count": 3},
                                                       "cascade_closed": {"doc_count": 2},
                                                       "reopened": {"doc_count": 1}}}}}
    assert KC.autoclose_counts(ES(), "p") == {"tier1_closed": 3, "cascade_closed": 2, "reopened": 1}
    assert KC.autoclose_counts(None, "p") == {"tier1_closed": 0, "cascade_closed": 0, "reopened": 0}
    assert KC.autoclose_counts(object(), "p")["tier1_closed"] == 0      # fara search: zerouri


def test_metricile_ignora_inregistrarile_autonomiei():
    from elasticlab.ops import metrics
    now = datetime.now(timezone.utc)

    class ES:
        def search(self, index, size, source, sort, query):
            ts = (now - timedelta(hours=1)).isoformat()
            if index == "soc-audit":
                return {"hits": {"hits": [{"_source": {"@timestamp": ts, "escalate": True}},
                                          {"_source": {"@timestamp": ts, "record_type": "autonomy"}}]}}
            return {"hits": {"hits": []}}
    docs = metrics.collect(ES(), now, 1)
    assert [d["cases"] for d in docs if d["tier"] == "all"] == [1]


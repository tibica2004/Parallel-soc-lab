"""label_ui pregatit de productie: fiecare pagina randata cu date realiste SI cu date degenerate
(documente rare, indici lipsa, ES cazut, registru de modele stricat), sesiuni, limitatorul de
incercari, CSRF pe toate rutele care scriu, cereri de pe alt site, limita corpului, /healthz,
tinerea cifrelor de ansamblu (corecta dupa vot), paginarea si regula anti-ancorare."""
import hashlib
import logging
import re
import threading
from html.parser import HTMLParser
from pathlib import Path

import pytest
from elasticsearch import ApiError, ConflictError, NotFoundError, TransportError
from fastapi.testclient import TestClient
from pydantic import ValidationError

from elasticlab.apps import label_ui
from elasticlab.core import pipelines
from elasticlab.eval import labeling
from elasticlab.store import buckets as BK
from elasticlab.store import models as M
from test_label_ui_arcanna import B1, B2, B3, B4, bdoc, make_models, vote

ROOT = Path(__file__).resolve().parent.parent
PW = "parola-de-test-lunga"
TOKEN = "token-de-test-foarte-lung-1234567890"
SECRET = "s" * 32
XSS = '"><script>alert(1)</script>'
CFG = pipelines.load()
CASE1, CASE2 = "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"
HIDDEN = "SISTEM-SECRET-HASH"      # model_hash-ul din decizia sistemului (bdoc): nu apare inainte de vot


def _meta(status):
    return type("M", (), {"status": status})()


def _nf():
    return NotFoundError("index_not_found_exception", meta=_meta(404), body={})


def case_doc(cid, state="escalated", **k):
    d = {"case_id": cid, "host": "web-prod", "entity_type": "host", "entity": "", "state": state,
         "origin": "alert", "opened_at": "2026-12-01T10:00:00+00:00", "updated_at": "2026-12-01T11:00:00+00:00",
         "current_tier": 2, "rule_names": ["RCE: Web server spawns shell", XSS], "alert_ids": ["a1"],
         "escalation_reasons": ["low_confidence"], "severity": "high", "close_notes": "",
         "verdicts": [{"tier": 1, "investigation_id": "inv1", "classification": "suspicious", "confidence": 60,
                       "proposed_action": "escalate_human", "at": "2026-12-01T10:30:00+00:00"}]}
    d.update(k)
    return d


class ES:
    """Toti indicii folositi de interfata, cu moduri de avarie: indici cazuti (eroare de transport),
    indici lipsa (404) si cautare ramasa in urma scrierilor (ES e aproape-in-timp-real)."""

    def __init__(self):
        self.verdicts = {
            "doc1": {"@timestamp": "2026-12-01T10:00:00Z", "source_path": "fast", "rule_name": XSS,
                     "entity_type": "host", "entity_id": "web-prod", "classification": "benign",
                     "confidence": 95, "proposed_action": "none", "investigation_id": "inv1",
                     "model_id": "m", "rarity_score": 0.0, "mitre_techniques": ["T1059"]},
            "doc2": {"@timestamp": "2026-12-01T09:00:00Z", "source_path": "hunt", "rule_name": "R2",
                     "entity_type": "host", "entity_id": "web-prod", "classification": "malicious",
                     "confidence": 90, "proposed_action": "escalate_human", "investigation_id": "inv2",
                     "model_id": "m", "rarity_score": 1.0},
            "doc3": {"@timestamp": "2026-12-01T08:00:00Z", "source_path": "fast", "rule_name": "R3",
                     "entity_type": "host", "entity_id": "web-prod", "classification": "suspicious",
                     "confidence": 55, "proposed_action": "escalate_human", "investigation_id": "inv3",
                     "model_id": "m", "rarity_score": 0.4},
        }
        self.audit = {"inv1": {"narrative": XSS, "escalate": True, "escalation_reasons": ["low_confidence"],
                               "policy_decision": "none: ok", "hypotheses_considered": ["h1", "h2"],
                               "queries_run": ["tool_a"]}}
        self.traces = {"inv1": {"totals": {"llm_calls": 1, "tokens": 50, "tool_calls": 1, "tool_errors": 0,
                                           "doc_refs": 1, "duration_ms": 1500},
                                "events": [{"type": "tool", "name": "tool_eql", "args": XSS, "rows": 1,
                                            "duration_ms": 30, "error": None,
                                            "doc_refs": [{"index": "idx", "id": "DOCX"}]},
                                           {"type": "llm", "role": "fast.verdict", "tokens": 50,
                                            "duration_ms": 900, "tool_calls": ["tool_eql"]}]}}
        self.cases = {CASE1: case_doc(CASE1), CASE2: case_doc(CASE2, "closed", close_reason="duplicate",
                                                              closed_at="2026-12-01T12:00:00+00:00",
                                                              closed_by="human")}
        self.buckets = {
            B1: bdoc(B1, "root", "benign", [vote("ana", "benign"), vote("dan", "benign")], cascade_closed=4,
                     examples=[{"index": ".alerts-x", "id": "al1", "chain_id": CASE1, "at": "2026-11-27T00:00:00+00:00",
                                "final_classification": "malicious"}],
                     tier2_summary={"text": XSS, "chain_id": CASE1, "at": "2026-11-27T00:00:00+00:00"}),
            B2: bdoc(B2, "www", "attack", [vote("ana", "attack"), vote("dan", "benign"), vote("operator", "attack")]),
            B3: bdoc(B3, "svc"),
            B4: bdoc(B4, XSS[:9], pipeline="webroot"),
        }
        self.metrics = {"@timestamp": "2026-12-02T10:00:00+00:00", "type": "cascade_metrics",
                        "pipeline": "executie_web", "cases": 20, "steps": {"model": 12, "fast_path": 8},
                        "blockers": ["etichete 1 attack / 1 benign (minim 50 din fiecare)"],
                        "cascade": {"matrix": {"tp": 4, "fp": 1, "fn": 0, "tn": 5}, "n": 10,
                                    "attack": {"precision": 0.8, "recall": 1.0, "f1": 0.8889, "support": 4},
                                    "benign": {"precision": 1.0, "recall": 0.8333, "f1": 0.9091, "support": 6}}}
        self.seq = {}
        self.down, self.missing = set(), set()
        self.case_conflicts = 0
        self.stale = None            # daca e setat: cautarea pe soc-buckets vede aceasta stare veche
        self.searches, self.writes, self.updates, self.sources, self.refreshes = [], [], [], [], []
        self.info_calls, self.info_exc, self.opts = 0, None, None

    # --- avarii ---
    def _check(self, index):
        if index in self.down or "*" in self.down:
            raise TransportError("conexiune refuzata")
        if index in self.missing:
            raise _nf()

    def options(self, **k):
        self.opts = k
        return self

    def info(self):
        self.info_calls += 1
        if self.info_exc is not None:
            raise self.info_exc
        return {"version": {"number": "9.5.1"}}

    # --- documente ---
    def _store(self, index):
        return {"verdicts-history": self.verdicts, "soc-cases": self.cases, "soc-buckets": self.buckets}[index]

    def get(self, index, id):
        self._check(index)
        st = self._store(index)
        if id not in st:
            raise _nf()
        return {"_id": id, "_source": dict(st[id]), "_seq_no": self.seq.get(id, 1), "_primary_term": 1}

    def index(self, index, id, document, if_seq_no=None, if_primary_term=None, op_type=None, refresh=None):
        self._check(index)
        if index in ("soc-buckets", "soc-cases"):      # nicio scriere oarba: mereu conditionata
            assert if_seq_no == self.seq.get(id, 1)
        if self.case_conflicts and index == "soc-cases":
            self.case_conflicts -= 1
            raise ConflictError("version_conflict_engine_exception", meta=_meta(409), body={})
        self._store(index)[id] = document
        self.seq[id] = self.seq.get(id, 1) + 1
        self.writes.append((index, id))
        self.refreshes.append((index, id, refresh))

    def update(self, index, id, doc, if_seq_no, if_primary_term):
        self._check(index)
        self.verdicts[id].update(doc)
        self.updates.append((id, doc))

    def search(self, index, query=None, size=10, sort=None, from_=0, aggs=None, track_total_hits=None,
               source=None):
        self._check(index)
        self.searches.append(index)
        self.sources.append((index, source))
        b = (query or {}).get("bool", {})
        filt, must_not = b.get("filter", []), b.get("must_not", [])
        if index in ("soc-audit", "soc-traces"):
            inv = filt[0]["term"]["investigation_id.keyword"]
            st = self.audit if index == "soc-audit" else self.traces
            return {"hits": {"hits": [{"_source": st[inv]}] if inv in st else []}}
        if index == "soc-metrics":
            pid = next(f["term"]["pipeline"] for f in filt if "pipeline" in f.get("term", {}))
            return {"hits": {"hits": [{"_source": self.metrics}] if pid == "executie_web" and self.metrics else []}}
        if index == "soc-cases":
            rows = [d for d in self.cases.values()
                    if "match_all" in query or d.get("state") == query["term"]["state"]]
            return {"hits": {"total": {"value": len(rows)},
                             "hits": [{"_id": d.get("case_id", "x"), "_source": dict(d)} for d in rows][from_:from_ + size]}}
        if index == "verdicts-history":
            rows = list(self.verdicts.items())
            for f in filt:
                if "exists" in f:
                    rows = [(k, d) for k, d in rows if d.get("ground_truth")]
                else:
                    rows = [(k, d) for k, d in rows if d.get("source_path") == f["term"]["source_path.keyword"]]
            for f in must_not:
                if "exists" in f:
                    rows = [(k, d) for k, d in rows if not d.get("ground_truth")]
                else:
                    rows = [(k, d) for k, d in rows if k not in f["ids"]["values"]]
            rows.sort(key=lambda kd: str(kd[1].get("@timestamp") or ""), reverse=True)
            return {"hits": {"total": {"value": len(rows)},
                             "hits": [{"_id": k, "_source": dict(d)} for k, d in rows][from_:from_ + size]},
                    "aggregations": {"g": {"labeled": {"doc_count": 0, "out": {"buckets": []}}}}}
        assert index == "soc-buckets"
        rows = list((self.stale if self.stale is not None else self.buckets).values())
        for f in filt:   # doar term/terms (principiul 3)
            (kind, body), = f.items()
            assert kind in ("term", "terms")
            (field, val), = body.items()
            rows = [d for d in rows if isinstance(d, dict)
                    and (d.get(field) in val if kind == "terms" else d.get(field) == val)]
        key = "count" if sort and "count" in sort[0] else "last_seen"
        rows.sort(key=lambda d: (str(d.get(key) or "") if key == "last_seen" else -int(d.get("count") or 0),
                                 str(d.get("bucket_id") or "")), reverse=(key == "last_seen"))
        return {"hits": {"hits": [{"_source": dict(d)} for d in rows[:size]]}}


@pytest.fixture
def es():
    return ES()


def make(es, tmp_path, users=None, admins=None, with_models=True, **k):
    if with_models:
        make_models(tmp_path)
    k.setdefault("train", lambda pid: [{"pipeline": pid}])
    k.setdefault("rollback", lambda pid, h: None)
    k.setdefault("on_attack_label", lambda p, d, l: None)
    app = label_ui.create_app(
        password=PW, es=es, learning_es=es, cases_es=es, session_secret=SECRET, users=users, admins=admins,
        api_tokens={hashlib.sha256(TOKEN.encode()).hexdigest(): "robot"},
        pipelines_cfg=CFG, models_root=tmp_path, minutes_per_case=10, **k)
    return TestClient(app, follow_redirects=False)


def login(c, user=None, pw=PW):
    r = c.post("/login", data={"password": pw} | ({"username": user} if user else {}))
    assert r.status_code == 303, r.text
    return re.search(r'name="csrf" value="([^"]+)"', c.get("/cases").text).group(1)


# ------------------------------------------------------------------------------------------------
# Verificarea structurii HTML: coloane egale pe fiecare rand de tabel, etichete pe campuri, etichete
# inchise corect. Inlocuieste privitul in browser, pe care testele unitare nu il pot face.
# ------------------------------------------------------------------------------------------------

STRICT = {"table", "tr", "td", "th", "form", "div", "ul", "ol", "dl", "dt", "dd", "label", "details",
          "summary", "select", "a", "span", "b", "pre", "header", "nav", "main", "h1", "h2", "button",
          "textarea", "p", "li", "code", "option"}


class Checker(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.stack, self.problems, self.tables, self.scripts = [], [], [], 0

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "script":
            self.scripts += 1
        if tag == "table":
            self.tables.append([])
        if tag == "tr" and self.tables:
            self.tables[-1].append(0)
        if tag in ("td", "th") and self.tables and self.tables[-1]:
            self.tables[-1][-1] += int(a.get("colspan") or 1)
        if tag in ("input", "select", "textarea") and a.get("type") not in ("hidden", "submit"):
            if "label" not in self.stack and not a.get("aria-label"):
                self.problems.append(f"camp fara eticheta: <{tag} name={a.get('name')}>")
        for k, v in attrs:
            if k.startswith("on") or (k in ("href", "action") and not str(v).startswith("/")):
                self.problems.append(f"atribut periculos: {tag} {k}={v!r}")
        if tag in STRICT:
            self.stack.append(tag)

    def handle_endtag(self, tag):
        if tag not in STRICT:
            return
        if not self.stack or self.stack[-1] != tag:
            self.problems.append(f"</{tag}> nu inchide ce e deschis ({self.stack[-3:]})")
            if tag in self.stack:
                while self.stack and self.stack.pop() != tag:
                    pass
        else:
            self.stack.pop()


def check_html(r, ok=(200,)):
    assert r.status_code in ok, (r.status_code, r.text[:300])
    assert "text/html" in r.headers["content-type"]
    assert "script-src 'none'" in r.headers["content-security-policy"] and r.headers["cache-control"] == "no-store"
    assert "Traceback" not in r.text and "<script" not in r.text
    assert 'name="viewport"' in r.text
    ch = Checker()
    ch.feed(r.text)
    ch.close()
    assert ch.problems == [] and ch.stack == [], (ch.problems, ch.stack)
    for rows in ch.tables:
        assert len(set(rows)) == 1, f"randuri cu numar diferit de coloane: {rows}"
    return r.text


PAGES = ["/", "/?status=all&source=fast", "/?status=labeled&page=3", "/v/doc1", "/v/doc2?source=hunt",
         "/cases", "/cases?state=all", "/cases?state=closed&page=1", "/buckets", "/buckets?view=decided",
         "/buckets?view=all&pipeline=executie_web", "/buckets?view=all&page=2", f"/b/{B1}", f"/b/{B2}",
         f"/b/{B3}", f"/b/{B4}", "/pipelines", "/p/executie_web", "/p/webroot", "/p/executie_web?msg=antrenat",
         "/p/executie_web?msg=esuat"]


# ------------------------------------------------------------------------------------------------
# Fiecare pagina, cu date realiste si cu date degenerate
# ------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("users,admins", [(None, None), ("multi", {"ana"}), ("multi", set())])
def test_toate_paginile_cu_date_realiste(es, tmp_path, users, admins):
    if users:
        users = {"ana": label_ui.hash_password("parola-ana-lunga1")}
    c = make(es, tmp_path, users=users, admins=admins)
    check_html(c.get("/login"))
    csrf = login(c, "ana" if users else None, "parola-ana-lunga1" if users else PW)
    for b in (B1, B3):      # si paginile de dupa vot (decizia sistemului, explicatia, decizia asteptata)
        assert c.post(f"/b/{b}/label", data={"label": "benign", "csrf": csrf}).status_code == 303
    for path in PAGES + [f"/b/{B3}?prev={B1}", "/buckets?done=3&missing=1&failed=2", "/buckets?err=nimic",
                         "/cases?msg=inchis", "/p/executie_web?msg=neconfirmat"]:
        page = check_html(c.get(path))
        assert XSS not in page, path
    check_html(c.get("/v/nu-exista"), ok=(404,))
    check_html(c.get("/b/b" + "9" * 24), ok=(404,))
    check_html(c.get("/p/nu_exista"), ok=(404,))
    check_html(c.post(f"/b/{B1}/label", data={"label": "benign", "csrf": "gresit"}), ok=(403,))
    check_html(c.post(f"/b/{B1}/label", data={"label": "poate", "csrf": csrf}), ok=(400,))


def test_tabelul_modelelor_are_aceleasi_coloane_si_fara_administrator(es, tmp_path):
    """Randul "niciun model" avea colspan=9 si pentru cine nu vede coloana "Revenire" (8 coloane)."""
    users = {"ana": label_ui.hash_password("parola-ana-lunga1")}
    c = make(es, tmp_path, users=users, admins=set(), with_models=False)
    login(c, "ana", "parola-ana-lunga1")
    page = check_html(c.get("/p/executie_web"))
    assert "Niciun model antrenat" in page and "Revenire" not in page and "Antreneaza acum" not in page


SPARSE_BUCKETS = [
    {},                                                                       # nimic
    {"bucket_id": "b" + "a" * 24},                                            # doar identificatorul
    {"bucket_id": "b" + "b" * 24, "pipeline": "executie_web", "dp_version": 1, "values": None, "count": None,
     "votes": None, "examples": None, "system": None, "consensus": None},     # campuri nule
    {"bucket_id": "b" + "c" * 24, "pipeline": "executie_web", "dp_version": 1, "values": "text", "count": "multe",
     "votes": ["x", 7, {"user": "ana"}, {"user": "operator", "label": "attack"}], "examples": [None, "e", {"at": 5}],
     "system": {"confidence": "mare", "decision": 3, "mode": ["x"]}, "consensus": "poate",
     "tier2_summary": "text", "override": "da", "first_seen": 20261120, "last_seen": None,
     "cascade_closed": "des"},                                                # tipuri gresite
    {"bucket_id": "b" + "d" * 24, "pipeline": "Pipeline Necunoscut!", "dp_version": "x",
     "values": {XSS: XSS}, "count": 1, "votes": [{"user": "operator", "label": "benign", "at": None}],
     "consensus": "benign", "system": {}, "override": {}, "tier2_summary": {}},
]


def test_documente_de_grup_rare_sau_stricate_nu_darama_nicio_pagina(es, tmp_path):
    for d in SPARSE_BUCKETS:
        es.buckets[d.get("bucket_id") or "fara-id"] = d
    c = make(es, tmp_path)
    login(c)
    for path in ("/buckets", "/buckets?view=all", "/buckets?view=decided", "/pipelines", "/p/executie_web",
                 "/p/webroot"):
        assert XSS not in check_html(c.get(path)), path
    for d in SPARSE_BUCKETS[1:]:
        assert XSS not in check_html(c.get(f"/b/{d['bucket_id']}"))
    # documentul fara identificator nu apare in liste (n-ar putea fi nici deschis, nici votat)
    assert 'href="/b/"' not in c.get("/buckets?view=all").text
    h = {"Authorization": f"Bearer {TOKEN}"}
    for d in SPARSE_BUCKETS[1:]:
        assert c.get(f"/api/decision/{d['bucket_id']}", headers=h).status_code == 200
    assert c.get("/api/v1/buckets/executie_web/b" + "c" * 24, headers=h).status_code == 200
    assert c.post("/api/v2/metrics/job", headers=h, json={"job_id": "executie_web"}).status_code == 200
    assert c.get("/api/v1/jobs", headers=h).status_code == 200


def test_verdicte_cazuri_urme_si_metrici_rare(es, tmp_path):
    es.verdicts["gol"] = {}
    es.verdicts["ciudat"] = {"@timestamp": 17, "confidence": None, "mitre_techniques": "T1", "investigation_id": "invx",
                             "rule_name": None, "ground_truth": "attack", "label_history": None}
    es.audit["invx"] = {"escalation_reasons": "x", "hypotheses_considered": None, "queries_run": 3}
    es.traces["invx"] = {"totals": "x", "events": [None, "x", {"type": "tool", "doc_refs": 7, "args": None},
                                                   {"type": "llm", "tool_calls": "x"}]}
    es.traces["inv2"] = {"totals": {"duration_ms": "lung"}, "events": None}
    es.cases["c3"] = {"case_id": "33333333-3333-4333-8333-333333333333"}          # doar identificatorul
    es.cases["c4"] = {"state": "escalated"}                                        # fara identificator
    es.cases["c5"] = case_doc("55555555-5555-4555-8555-555555555555", rule_names=None, verdicts="x",
                              escalation_reasons=None, updated_at=None,
                              playbook={"action": "block_ip_ttl", "target": XSS, "steps": [{"argv": ["nft", XSS]}, "text"],
                                        "rollback": None})
    es.metrics = {"cascade": {"matrix": {"tp": "x"}, "attack": "rau"}, "steps": [1], "blockers": "x"}
    c = make(es, tmp_path)
    login(c)
    for path in ("/?status=all", "/v/gol", "/v/ciudat", "/v/doc2", "/cases?state=all", "/p/executie_web", "/pipelines"):
        assert XSS not in check_html(c.get(path)), path
    es.metrics = {"@timestamp": None, "cascade": {"matrix": {"tp": 1}}}             # matrice partiala
    c = make(es, tmp_path)
    login(c)
    assert "100%" in check_html(c.get("/p/executie_web"))


# ------------------------------------------------------------------------------------------------
# Avarii: ES cazut, indici lipsa, registru stricat, exceptii neprevazute
# ------------------------------------------------------------------------------------------------

def test_elasticsearch_cazut_da_pagini_curate_nu_500_cu_stiva(es, tmp_path):
    c = make(es, tmp_path)
    csrf = login(c)
    es.down = {"*"}
    for path in PAGES:
        r = c.get(path)
        page = check_html(r, ok=(200, 503))
        assert r.status_code == 503 or "nu pot fi citite" in page or "Niciun" in page, path
    assert "Verdictele nu pot fi citite" in c.get("/").text
    assert "Cazurile nu pot fi citite" in c.get("/cases").text
    assert "Grupurile nu pot fi citite" in c.get("/buckets").text
    assert "Grupurile nu pot fi citite" in c.get("/p/executie_web").text
    # scrierile: raspuns clar ca NU s-a scris, niciodata o redirectionare care arata a reusita
    r = c.post(f"/b/{B3}/label", data={"label": "attack", "csrf": csrf})
    assert "NU a fost scris" in check_html(r, ok=(503,))
    r = c.post(f"/b/{B3}/override", data={"label": "attack", "csrf": csrf})
    assert "NU a fost scrisa" in check_html(r, ok=(503,))
    check_html(c.post("/v/doc1/label", data={"ground_truth": "attack", "csrf": csrf}), ok=(503,))
    r = c.post("/buckets/label", data={"bucket_ids": [B1, B3], "label": "benign", "csrf": csrf})
    assert r.status_code == 303 and "failed=2" in r.headers["location"]
    assert "NESCRISE (reincearca): 2" in c.get(r.headers["location"]).text
    assert es.writes == [] and es.updates == []
    h = {"Authorization": f"Bearer {TOKEN}"}
    r = c.post("/api/feedback", headers=h, json={"bucket_ids": [B3], "label": "attack"})
    assert r.status_code == 503 and r.json()["failed"] == [B3] and r.json()["voted"] == []
    r = c.get(f"/api/decision/{B1}", headers=h)
    assert r.status_code == 503 and "error" in r.json() and "Traceback" not in r.text


def test_indicii_fazei_24_lipsa(es, tmp_path):
    """Faza 24 neaplicata: soc-buckets si soc-metrics nu exista inca (404 index_not_found)."""
    es.missing = {"soc-buckets", "soc-metrics", "soc-cases", "soc-traces", "soc-audit"}
    c = make(es, tmp_path, with_models=False)
    login(c)
    assert "Grupurile nu pot fi citite" in check_html(c.get("/buckets"))
    page = check_html(c.get("/p/executie_web"))
    assert "Grupurile nu pot fi citite" in page and "nu a scris inca cifre" in page and "Niciun model antrenat" in page
    assert "Grupurile nu pot fi citite" in check_html(c.get("/pipelines"))
    assert "Cazurile nu pot fi citite" in check_html(c.get("/cases"))
    check_html(c.get(f"/b/{B1}"), ok=(404,))
    assert "Nicio urma" in check_html(c.get("/v/doc1"))              # verdictul se poate eticheta si fara audit/urma


@pytest.mark.parametrize("content", [
    "{ nu e json", "[]", '{"models": [{"pipeline": "executie_web"}]}', '{"models": "x"}',
    '{"models": [], "transitions": ["x", 3]}'])
def test_registrul_modelelor_stricat_nu_darama_paginile(es, tmp_path, content, caplog):
    (tmp_path / "MANIFEST.json").write_text(content, encoding="utf-8")
    c = make(es, tmp_path, with_models=False)
    csrf = login(c)
    c.post(f"/b/{B3}/label", data={"label": "benign", "csrf": csrf})
    with caplog.at_level(logging.CRITICAL):
        for path in ("/buckets", "/buckets?view=all", f"/b/{B3}", "/pipelines", "/p/executie_web"):
            assert "Registrul modelelor" in check_html(c.get(path)), path
        h = {"Authorization": f"Bearer {TOKEN}"}
        assert c.get(f"/api/v1/buckets/executie_web/{B1}", headers=h).status_code == 200
        assert c.get("/api/v1/jobs", headers=h).json()[0]["status"] == "neantrenat"


def test_exceptie_neprevazuta_pagina_curata_cu_antete(es, tmp_path, monkeypatch, caplog):
    c = make(es, tmp_path)
    login(c)
    monkeypatch.setattr(BK, "user_voted", lambda *a: 1 / 0)
    with caplog.at_level(logging.CRITICAL):
        r = c.get(f"/b/{B1}")
        assert "Eroare interna" in check_html(r, ok=(500,)) and "ZeroDivision" not in r.text
        assert r.headers["x-frame-options"] == "DENY" and "Iesire" not in r.text
        monkeypatch.setattr(BK, "load", lambda *a: 1 / 0)
        r = c.get(f"/api/decision/{B1}", headers={"Authorization": f"Bearer {TOKEN}"})
        assert r.status_code == 500 and r.json() == {"error": "Eroare interna. Detaliile sunt in jurnalul serviciului."}
        assert r.headers["x-content-type-options"] == "nosniff"


# ------------------------------------------------------------------------------------------------
# /healthz
# ------------------------------------------------------------------------------------------------

def test_healthz_fara_autentificare_fara_date_cu_timeout_scurt(es, tmp_path):
    c = make(es, tmp_path)
    r = c.get("/healthz")
    assert r.status_code == 200 and r.json() == {"status": "ok", "es": True}
    assert "set-cookie" not in r.headers and r.headers["cache-control"] == "no-store"
    assert es.opts == {"request_timeout": label_ui.HEALTH_TIMEOUT_S, "max_retries": 0}
    for _ in range(20):       # neautentificat: nu are voie sa devina un amplificator de cereri spre ES
        c.get("/healthz")
    assert es.info_calls == 1


@pytest.mark.parametrize("exc,expected", [
    (TransportError("refuzat"), False), (TimeoutError("timeout"), False),
    (ApiError("forbidden", meta=_meta(403), body={}), True)])     # a raspuns: cheia nu are cluster:monitor
def test_healthz_spune_daca_es_e_accesibil(es, tmp_path, exc, expected):
    es.info_exc = exc
    r = make(es, tmp_path).get("/healthz")
    assert r.status_code == 200 and r.json() == {"status": "ok", "es": expected}


def test_healthz_merge_si_cu_client_fara_options(tmp_path):
    class Vechi:
        pass
    c = TestClient(label_ui.create_app(password=PW, es=Vechi(), learning_es=Vechi(), session_secret=SECRET))
    assert c.get("/healthz").json() == {"status": "ok", "es": False}


# ------------------------------------------------------------------------------------------------
# Sesiuni
# ------------------------------------------------------------------------------------------------

def test_cookie_ul_sesiunii_si_schimbarea_lui_la_autentificare(es, tmp_path):
    c = make(es, tmp_path)
    assert "set-cookie" not in c.get("/login").headers           # nicio sesiune inainte de autentificare
    r = c.post("/login", data={"password": PW})
    ck = r.headers["set-cookie"].lower()
    assert "httponly" in ck and "samesite=strict" in ck and "path=/" in ck and "secure" not in ck
    first, csrf1 = c.cookies.get("soc_label"), login(c)
    assert c.cookies.get("soc_label") != first                   # sesiune noua la fiecare autentificare
    assert login(c) != csrf1                                     # ...cu alt token CSRF


def test_https_cookie_secure_si_hsts(es, tmp_path, monkeypatch):
    c = TestClient(label_ui.create_app(password=PW, es=es, session_secret=SECRET, https_only=True),
                   base_url="https://soc.exemplu", follow_redirects=False)
    r = c.post("/login", data={"password": PW})
    assert "secure" in r.headers["set-cookie"].lower() and "max-age" in r.headers["strict-transport-security"]
    monkeypatch.setenv("LABEL_UI_HTTPS", "1")
    c = TestClient(label_ui.create_app(password=PW, es=es, session_secret=SECRET), base_url="https://soc.exemplu",
                   follow_redirects=False)
    assert "secure" in c.post("/login", data={"password": PW}).headers["set-cookie"].lower()


def test_iesirea_revoca_sesiunea_pe_server(es, tmp_path):
    """Cookie-ul e semnat, nu tinut pe server: o copie a lui ramanea valida 8 ore dupa "Iesire"."""
    c = make(es, tmp_path)
    csrf = login(c)
    stolen = c.cookies.get("soc_label")
    assert c.post("/logout", data={"csrf": "gresit"}).status_code == 403      # nu mai pare ca a iesit
    assert c.get("/").status_code == 200
    assert c.post("/logout", data={"csrf": csrf}).headers["location"] == "/login"
    assert c.get("/").status_code == 303
    c.cookies.clear()
    c.cookies.set("soc_label", stolen)
    assert c.get("/").status_code == 303 and c.get("/buckets").status_code == 303
    assert c.post(f"/b/{B3}/label", data={"label": "attack", "csrf": csrf}).status_code == 303 and es.writes == []


def test_sesiunea_unui_utilizator_scos_nu_mai_e_valida(es, tmp_path):
    """Cu LABEL_UI_SECRET pastrat intre reporniri, cookie-ul vechi ramanea bun pentru un om scos din
    LABEL_UI_USERS si pentru "operator" dupa trecerea la mai multi utilizatori."""
    users = {"ana": label_ui.hash_password("parola-ana-lunga1"), "dan": label_ui.hash_password("parola-dan-lunga1")}
    a = make(es, tmp_path, users=users, admins={"dan"})
    login(a, "dan", "parola-dan-lunga1")
    cookie = a.cookies.get("soc_label")
    b = make(es, tmp_path, users={"ana": users["ana"]}, admins={"dan"})       # repornit fara dan
    b.cookies.set("soc_label", cookie)
    assert b.get("/").status_code == 303
    o = make(es, tmp_path)                                                   # parola unica: "operator"
    login(o)
    b.cookies.clear()
    b.cookies.set("soc_label", o.cookies.get("soc_label"))
    assert b.get("/").status_code == 303


def test_durata_maxima_absoluta_a_sesiunii(es, tmp_path, monkeypatch):
    c = make(es, tmp_path)
    login(c)
    real = label_ui.time.time
    # Limita e a noastra (iat), nu doar varsta cookie-ului semnat: aici cookie-ul inca e valid 8 ore.
    monkeypatch.setattr(label_ui, "SESSION_ABS_MAX_S", 3600)
    monkeypatch.setattr(label_ui.time, "time", lambda: real() + label_ui.SESSION_ABS_MAX_S - 60)
    assert c.get("/cases").status_code == 200
    monkeypatch.setattr(label_ui.time, "time", lambda: real() + label_ui.SESSION_ABS_MAX_S + 60)
    assert c.get("/cases").status_code == 303


def test_cheia_sesiunii_scurta_refuza_pornirea(es):
    for bad in ("CHANGE_ME", "x" * 31):
        with pytest.raises(RuntimeError, match="LABEL_UI_SECRET"):
            label_ui.create_app(password=PW, es=es, session_secret=bad)


# ------------------------------------------------------------------------------------------------
# Limitatorul de incercari
# ------------------------------------------------------------------------------------------------

def test_limitatorul_are_memorie_marginita_si_fereastra_glisanta():
    now = [0.0]
    t = label_ui.Throttle(window_s=10, max_keys=100, clock=lambda: now[0])
    for i in range(5000):
        assert not t.blocked(f"k{i}", 5)          # verificarea nu creeaza intrari
    assert len(t) == 0
    for i in range(5000):
        t.fail(f"k{i}")
        now[0] += 0.001
    assert len(t) <= 100
    for _ in range(50):
        t.fail("x")
    assert t.blocked("x", 5) and len(t._q["x"]) <= max(label_ui.LOGIN_MAX_FAILS, label_ui.LOGIN_MAX_FAILS_IP)
    now[0] += 11
    assert not t.blocked("x", 5) and "x" not in t._q          # expirat = sters
    t.fail("y")
    t.reset("y")
    assert not t.blocked("y", 1)


def test_autentificarea_unui_om_nu_reseteaza_limita_altuia(es, tmp_path):
    """Inainte: orice autentificare reusita stergea contorul IP-ului, deci un cont valid putea
    ghici la nesfarsit parola altcuiva (4 incercari, o autentificare proprie, iar 4...)."""
    users = {"ana": label_ui.hash_password("parola-ana-lunga1"), "dan": label_ui.hash_password("parola-dan-lunga1")}
    c = make(es, tmp_path, users=users)
    for i in range(label_ui.LOGIN_MAX_FAILS):
        assert c.post("/login", data={"username": "dan", "password": f"ghicit-{i}-lung"}).status_code == 401
        if i == 2:
            assert c.post("/login", data={"username": "ana", "password": "parola-ana-lunga1"}).status_code == 303
    assert c.post("/login", data={"username": "dan", "password": "parola-dan-lunga1"}).status_code == 429
    assert c.post("/login", data={"username": "ana", "password": "parola-ana-lunga1"}).status_code == 303
    # numele inexistente impart un singur contor si nu umplu memoria; IP-ul are si el un plafon
    for i in range(label_ui.LOGIN_MAX_FAILS_IP):
        c.post("/login", data={"username": f"nimeni{i}", "password": "x" * 12})
    assert len(c.app.state.throttle) <= label_ui.LOGIN_MAX_FAILS_IP + 3
    assert c.post("/login", data={"username": "ana", "password": "parola-ana-lunga1"}).status_code == 429


def test_utilizator_inexistent_costa_cat_unul_real(es, tmp_path, monkeypatch):
    seen = []
    real = label_ui.check_password
    monkeypatch.setattr(label_ui, "check_password", lambda pw, entry, **k: seen.append(entry) or real(pw, entry, **k))
    c = make(es, tmp_path, users={"ana": label_ui.hash_password("parola-ana-lunga1")})
    assert c.post("/login", data={"username": "nimeni", "password": "parola-oarecare"}).status_code == 401
    assert seen == [label_ui._dummy_entry()]                      # acelasi pbkdf2, deci acelasi timp
    assert c.post("/login", data={"username": "ana", "password": "x" * 5000}).status_code == 401
    assert len(seen) == 1                                        # parola uriasa: fara calcul


def test_tokenuri_gresite_nu_blocheaza_oamenii_si_primesc_429(es, tmp_path):
    c = make(es, tmp_path)
    for _ in range(label_ui.LOGIN_MAX_FAILS):
        assert c.get("/api/v1/jobs", headers={"Authorization": "Bearer gresit"}).status_code == 401
    r = c.get("/api/v1/jobs", headers={"Authorization": f"Bearer {TOKEN}"})
    assert r.status_code == 429 and r.json() == {"error": "prea multe incercari"}
    assert c.post("/login", data={"password": PW}).status_code == 303
    assert c.get("/api/v1/jobs").status_code == 401             # fara token: neautentificat, nu numarat


# ------------------------------------------------------------------------------------------------
# CSRF, cereri de pe alt site, corpul cererii
# ------------------------------------------------------------------------------------------------

def test_fiecare_ruta_care_scrie_cere_csrf_si_autentificare(es, tmp_path):
    """Lista rutelor se ia din aplicatie: o ruta noua care scrie fara CSRF pica testul."""
    c = make(es, tmp_path)
    paths = sorted({r.path for r in c.app.routes if getattr(r, "methods", None)
                    and r.methods & {"POST", "PUT", "PATCH", "DELETE"} and not r.path.startswith("/api/")})
    # faza 29: rutele de aprobare a feedback-ului si /waf intra in aceeasi verificare
    assert paths == ["/approvals/{bucket_id}/{vote_id}", "/b/{bucket_id}/label", "/b/{bucket_id}/override",
                     "/buckets/label", "/cases/{case_id}/close",
                     "/login", "/logout", "/p/{pid}/rollback", "/p/{pid}/train", "/v/{doc_id}/label",
                     "/waf/r/{proposal_id}/{act}"]
    fill = {"bucket_id": B3, "case_id": CASE1, "pid": "executie_web", "doc_id": "doc1", "vote_id": "v" + "0" * 16,
            "proposal_id": "w" + "a" * 24, "act": "approve"}
    data = {"label": "attack", "ground_truth": "attack", "reason": "duplicate", "model_hash": "a" * 64,
            "confirm": "da", "bucket_ids": [B3], "decision": "approve"}
    urls = [p.format(**fill) for p in paths if p != "/login"]
    for u in urls:                                           # fara sesiune: spre /login
        r = c.post(u, data=data)
        assert r.status_code == 303 and r.headers["location"] == "/login", u
    csrf = login(c)
    for u in urls:
        for bad in ({}, {"csrf": ""}, {"csrf": csrf[:-1] + ("A" if csrf[-1] != "A" else "B")}, {"csrf": "é"}):
            assert c.post(u, data=data | bad).status_code == 403, u
    assert es.writes == [] and es.updates == [] and es.cases[CASE1]["state"] == "escalated"
    # API-ul nu accepta sesiunea in loc de token, pe nicio ruta
    api = [(m, r.path) for r in c.app.routes if getattr(r, "methods", None) and r.path.startswith("/api/")
           for m in r.methods if m != "HEAD"]
    assert len(api) >= 11
    for m, p in api:
        u = p.format(bucket_id=B3, job_id="executie_web")
        assert c.request(m, u, json={"job_id": "executie_web"}).status_code == 401, (m, u)
    # rollback-ul NU e expus prin API
    assert not any("rollback" in p or "override" in p for _m, p in api)


@pytest.mark.parametrize("headers,status", [
    ({"Sec-Fetch-Site": "cross-site"}, 403), ({"Sec-Fetch-Site": "same-site"}, 403),
    ({"Sec-Fetch-Site": "same-origin"}, 303), ({"Sec-Fetch-Site": "none"}, 303),
    ({"Origin": "https://rau.exemplu"}, 403), ({"Origin": "http://testserver"}, 303),
    ({"Origin": "null"}, 303), ({"Origin": "https://soc.exemplu"}, 303),            # din LABEL_UI_ORIGINS
    ({"Sec-Fetch-Site": "same-origin", "Origin": "https://proxy-care-rescrie-host"}, 303), ({}, 303)])
def test_formularele_trimise_de_pe_alt_site_sunt_refuzate(es, tmp_path, headers, status):
    c = make(es, tmp_path, origins={"https://soc.exemplu"})
    r = c.post("/login", data={"password": PW}, headers=headers)
    assert r.status_code == status
    if status == 403:
        assert "alt site" in check_html(r, ok=(403,)) and "set-cookie" not in r.headers
    # API-ul (token, fara cookie) nu e atins de regula
    r = c.post("/api/feedback", headers=headers | {"Authorization": f"Bearer {TOKEN}"},
               json={"bucket_ids": [B3], "label": "benign"})
    assert r.status_code == 200


def test_originile_din_mediu():
    assert label_ui.parse_origins("https://Soc.Exemplu/, http://10.0.0.1:8088 ,ftp://x,prostii,") == {
        "https://soc.exemplu", "http://10.0.0.1:8088"}


def test_corpul_cererii_e_limitat(es, tmp_path):
    c = make(es, tmp_path)
    big = "x" * (label_ui.MAX_BODY_BYTES + 1)
    r = c.post("/login", data={"password": big})
    assert r.status_code == 413 and "prea mare" in check_html(r, ok=(413,))
    h = {"Authorization": f"Bearer {TOKEN}"}
    r = c.post("/api/feedback", headers=h, content=big, )
    assert r.status_code == 413 and r.json() == {"error": "Cerere prea mare."}
    r = c.post("/api/feedback", headers=h, content=iter([b'{"bucket_ids": ["', B3.encode(), b'"], "label": "attack"}']))
    assert r.status_code == 411 and es.writes == []             # fara Content-Length (chunked)
    # cel mai mare formular legitim incape: 200 de grupuri si o nota de 500 de caractere
    csrf = login(c)
    ids = ["b" + f"{i:024x}" for i in range(labeling.MAX_BULK)]
    r = c.post("/buckets/label", data={"bucket_ids": ids, "label": "benign", "csrf": csrf, "notes": "ș" * 500})
    assert r.status_code == 303 and "missing=200" in r.headers["location"]


# ------------------------------------------------------------------------------------------------
# Validarea intrarilor
# ------------------------------------------------------------------------------------------------

def test_identificatorii_cu_rand_nou_la_sfarsit_sunt_respinsi():
    """`$` accepta si "\\n" inaintea sfarsitului: "b111...\\n" trecea drept identificator valid."""
    assert not labeling.DOC_ID_RE.match("abc\n") and labeling.DOC_ID_RE.match("abc")
    assert not labeling.USER_RE.match("ana\n") and labeling.USER_RE.match("ana")
    assert not labeling.BUCKET_RE.match(B1 + "\n") and labeling.BUCKET_RE.match(B1)
    with pytest.raises(ValidationError):
        labeling.BucketLabelInput(bucket_ids=[B1 + "\n"], label="attack")
    with pytest.raises(ValidationError):
        labeling.LabelInput(doc_id="abc\n", ground_truth="attack")
    with pytest.raises(ValueError):
        labeling.build_bucket_vote("ana\n", "attack", "", label_ui.datetime.now(label_ui.timezone.utc))
    assert label_ui.parse_admins("ana\n,dan") == {"ana", "dan"}          # spatiile din jur se taie inainte


def test_nota_pe_mai_multe_randuri_din_browser_e_acceptata(es, tmp_path):
    """Un <textarea> trimite "\\r\\n"; "\\r" era respins ca un caracter de control, deci orice nota pe
    doua randuri dadea "Eticheta invalida" in browser (testele vechi foloseau doar "\\n")."""
    assert labeling.LabelInput(doc_id="a", ground_truth="benign", notes="unu\r\ndoi\rtrei").notes == "unu\ndoi\ntrei"
    assert labeling.BucketLabelInput(bucket_ids=[B1], label="benign", notes="a\r\n" * 250).notes == ("a\n" * 250).strip()
    with pytest.raises(ValidationError):
        labeling.LabelInput(doc_id="a", ground_truth="benign", notes="a\x1bb")
    c = make(es, tmp_path)
    csrf = login(c)
    assert c.post("/v/doc1/label", data={"ground_truth": "attack", "notes": "rand 1\r\nrand 2", "csrf": csrf}).status_code == 303
    assert es.verdicts["doc1"]["notes"] == "rand 1\nrand 2" and es.verdicts["doc1"]["label_source"] == "human"
    assert c.post(f"/b/{B3}/label", data={"label": "benign", "notes": "a\r\nb", "csrf": csrf}).status_code == 303
    assert es.buckets[B3]["votes"][-1]["notes"] == "a\nb"
    assert c.post(f"/b/{B3}/override", data={"label": "attack", "notes": "x\r\ny", "csrf": csrf}).status_code == 303
    assert es.buckets[B3]["override"]["notes"] == "x\ny"
    assert c.post(f"/b/{B3}/label", data={"label": "benign", "notes": "a\x00b", "csrf": csrf}).status_code == 400


@pytest.mark.parametrize("path", [
    "/?page=abc", "/?page=-5", "/?page=99999999999999999999", "/?status=x&source=y", "/cases?page=x&state=zz",
    "/buckets?page=x&view=zz&pipeline=../etc", "/buckets?page=9999", "/buckets?done=x&missing=-1&failed=1e9",
    "/buckets?pipeline=%3Cscript%3E", f"/b/{B1}?prev=javascript:alert(1)", f"/b/{B1}?prev=//rau.exemplu",
    "/v/doc1?error=%3Cscript%3E&source=%22%3E", "/p/executie_web?msg=%3Cscript%3E"])
def test_parametri_de_interogare_stricati_nu_dau_422_sau_500(es, tmp_path, path):
    c = make(es, tmp_path)
    login(c)
    page = check_html(c.get(path))
    assert "rau.exemplu" not in page and "javascript:" not in page


@pytest.mark.parametrize("path", ["/v/abc%0A", "/v/a%2Fb", "/v/" + "a" * 65, f"/b/{B1}%0A", "/b/B" + "1" * 24,
                                  "/p/executie_web%0A", "/p/Executie", "/p/" + "a" * 41])
def test_identificatori_invalizi_in_cale_dau_404_fara_sa_atinga_es(es, tmp_path, path):
    c = make(es, tmp_path)
    login(c)
    n = len(es.searches)
    check_html(c.get(path), ok=(404,))
    assert len(es.searches) == n


# ------------------------------------------------------------------------------------------------
# Autorizare
# ------------------------------------------------------------------------------------------------

def test_doar_administratorii_antreneaza_revin_si_fixeaza_decizia(es, tmp_path):
    users = {"ana": label_ui.hash_password("parola-ana-lunga1")}
    called = []
    c = make(es, tmp_path, users=users, admins={"sef"}, train=lambda p: called.append(p),
             rollback=lambda p, h: called.append((p, h)))
    csrf = login(c, "ana", "parola-ana-lunga1")
    for url, data in (("/p/executie_web/train", {}), ("/p/executie_web/rollback", {"model_hash": "a" * 64, "confirm": "da"}),
                      (f"/b/{B3}/override", {"label": "attack"})):
        assert "administratorii" in check_html(c.post(url, data=data | {"csrf": csrf}), ok=(403,))
    h = {"Authorization": f"Bearer {TOKEN}"}
    assert c.post("/api/train", headers=h, json={}).status_code == 403
    assert c.post("/api/v1/jobs/executie_web/train", headers=h).status_code == 403
    assert called == [] and "override" not in es.buckets[B3]
    assert c.post("/cases/" + CASE1 + "/close", data={"reason": "duplicate", "csrf": csrf}).status_code == 303   # orice analist


def test_antrenarea_cu_raport_de_eroare_nu_se_anunta_ca_reusita(es, tmp_path, caplog):
    """learning.run nu ridica exceptii pe un pipeline cazut: intoarce {"error": ...} in raport."""
    c = make(es, tmp_path, train=lambda pid: [{"pipeline": pid, "error": "RuntimeError: ES"}])
    csrf = login(c)
    r = c.post("/p/executie_web/train", data={"csrf": csrf})
    assert r.headers["location"] == "/p/executie_web?msg=esuat"
    assert "Operatia a esuat" in check_html(c.get(r.headers["location"]))


def test_doua_operatii_pe_modele_nu_ruleaza_in_acelasi_timp(es, tmp_path, monkeypatch, caplog):
    monkeypatch.setattr(label_ui, "TRAIN_LOCK_WAIT_S", 0.05)
    started, release, calls = threading.Event(), threading.Event(), []

    def train(pid):
        calls.append(pid)
        started.set()
        assert release.wait(5)
        return [{"pipeline": pid}]
    c = make(es, tmp_path, train=train, rollback=lambda p, h: calls.append("rollback"))
    csrf = login(c)
    out = []
    t = threading.Thread(target=lambda: out.append(c.post("/p/executie_web/train", data={"csrf": csrf})))
    t.start()
    assert started.wait(5)
    with caplog.at_level(logging.CRITICAL):
        r = c.post("/p/executie_web/rollback", data={"csrf": csrf, "model_hash": "a" * 64, "confirm": "da"})
    assert r.headers["location"] == "/p/executie_web?msg=esuat"
    release.set()
    t.join(5)
    assert out[0].headers["location"] == "/p/executie_web?msg=antrenat" and calls == ["executie_web"]


# ------------------------------------------------------------------------------------------------
# Anti-ancorare: decizia sistemului ramane ascunsa pana la votul omului curent
# ------------------------------------------------------------------------------------------------

def test_nimic_din_decizia_sistemului_inainte_de_votul_omului_curent(es, tmp_path):
    es.buckets[B3].update(
        system={"step": "model", "decision": "attack", "confidence": 73, "p_attack": 0.73, "outlier": True,
                "mode": "shadow", "model_hash": HIDDEN, "would_close": True, "applied": True, "model_state": "active"},
        cascade_closed=41, control_samples=37, votes=[vote("ana", "attack")], votes_attack=1, consensus="none",
        examples=[{"index": "i", "id": "x", "chain_id": CASE1, "at": "2026-11-27T00:00:00+00:00",
                   "final_classification": "malicious"}])
    c = make(es, tmp_path)
    csrf = login(c)
    for path in (f"/b/{B3}", f"/b/{B3}?prev={B1}"):
        # tokenul CSRF e aleator (base64): poate contine din intamplare "37" sau "ana", deci se scoate
        page = check_html(c.get(path)).replace(csrf, "")
        for leak in (HIDDEN[:12], "73", "outlier", "malicious", "41", "37", "ana", "Explicatia deciziei",
                     "Decizia asteptata", "Ce a decis sistemul", "ar fi inchis", "a inchis"):
            assert leak not in page.split("<h2>Grup")[1], leak
        assert "apare abia dupa votul tau" in page
    for path in ("/buckets", "/buckets?view=all", "/buckets?view=all&pipeline=executie_web"):
        row = c.get(path).text.split(f'href="/b/{B3}"')[1].split("</tr>")[0]
        assert "ascuns" in row and "73" not in row and "outlier" not in row and HIDDEN[:8] not in row
    # dupa votul propriu apare tot
    assert c.post(f"/b/{B3}/label", data={"label": "benign", "csrf": csrf}).status_code == 303
    page = check_html(c.get(f"/b/{B3}"))
    for shown in (HIDDEN[:12], "73", "outlier", "malicious", "41", "37", "ana", "Explicatia deciziei", "a inchis"):
        assert shown in page.split("<h2>Grup")[1], shown
    # ...dar numai pentru cine a votat: alt om vede in continuare pagina ascunsa
    users = {"dan": label_ui.hash_password("parola-dan-lunga1")}
    d = make(es, tmp_path, users=users)
    login(d, "dan", "parola-dan-lunga1")
    page = d.get(f"/b/{B3}").text.split("<h2>Grup")[1]
    assert HIDDEN[:12] not in page and "Ce a decis sistemul" not in page and "operator" not in page


def test_dupa_vot_omul_ajunge_la_urmatorul_grup_cu_legatura_spre_cel_votat(es, tmp_path):
    es.buckets[B4]["consensus"] = "none"
    c = make(es, tmp_path)
    csrf = login(c)
    r = c.post(f"/b/{B3}/label", data={"label": "benign", "csrf": csrf})
    assert r.headers["location"] == f"/b/{B4}?prev={B3}"
    page = check_html(c.get(r.headers["location"]))
    assert f'href="/b/{B3}"' in page and "a fost inregistrat" in page and HIDDEN[:12] not in page
    r = c.post(f"/b/{B4}/label", data={"label": "benign", "csrf": csrf})      # coada s-a golit
    assert r.headers["location"] == "/buckets?view=queue&done=1"
    assert "Voturi inregistrate: 1" in check_html(c.get(r.headers["location"]))


# ------------------------------------------------------------------------------------------------
# Cautarea ramasa in urma scrierii (ES aproape-in-timp-real), tinerea cifrelor, paginarea
# ------------------------------------------------------------------------------------------------

def test_cifrele_de_ansamblu_se_tin_si_raman_corecte_dupa_vot(es, tmp_path, monkeypatch):
    c = make(es, tmp_path)
    csrf = login(c)
    n_p = len(CFG.pipelines)
    for _ in range(5):
        check_html(c.get("/pipelines"))
        check_html(c.get("/p/executie_web"))
    assert es.searches.count("soc-buckets") == n_p and es.searches.count("soc-metrics") == n_p
    h = {"Authorization": f"Bearer {TOKEN}"}
    for _ in range(3):
        assert c.get("/api/v1/jobs", headers=h).status_code == 200
        assert c.post("/api/v2/metrics/job", headers=h, json={"job_id": "executie_web"}).status_code == 200
    assert es.searches.count("soc-buckets") == n_p
    assert "2 / 3" in c.get("/p/executie_web").text                       # grupuri cu decizie finala
    # Votul invalideaza pe loc cifrele pipeline-ului, chiar daca ES inca intoarce documentul vechi.
    es.stale = {k: dict(v) for k, v in es.buckets.items()}
    assert c.post(f"/b/{B3}/label", data={"label": "attack", "csrf": csrf}).status_code == 303
    page = c.get("/p/executie_web").text
    assert "3 / 3" in page and es.searches.count("soc-buckets") > n_p
    assert B3[:9] not in c.get("/buckets").text                            # a iesit din coada, desi cautarea e in urma
    # decizia asteptata la fel
    c.post(f"/b/{B1}/override", data={"label": "attack", "csrf": csrf})
    assert "1 grupuri cu decizia fixata" in c.get("/p/executie_web").text
    # dupa expirare se reciteste (ce scrie orchestratorul apare cu cel mult OVERVIEW_TTL_S intarziere)
    es.stale = None
    before = es.searches.count("soc-buckets")
    c.get("/p/executie_web")
    assert es.searches.count("soc-buckets") == before
    monkeypatch.setattr(label_ui, "OVERVIEW_TTL_S", -1)
    c.get("/p/webroot")
    c.get("/p/webroot")
    assert es.searches.count("soc-buckets") == before + 2


def test_un_vot_sosit_in_timpul_calculului_nu_lasa_cifre_vechi_in_memorie(es, tmp_path, monkeypatch):
    c = make(es, tmp_path)
    csrf = login(c)
    monkeypatch.setattr(label_ui, "RECENT_S", -1)      # fara plasa documentului proaspat: ramane doar garda
    real, once = BK.listing_info, []

    def listing(les, pid, *a, **k):
        rows = real(les, pid, *a, **k)
        if pid == "executie_web" and not once:      # votul cade intre citirea din ES si tinerea rezultatului
            once.append(1)
            assert c.post(f"/b/{B3}/label", data={"label": "attack", "csrf": csrf}).status_code == 303
        return rows
    monkeypatch.setattr(BK, "listing_info", listing)
    c.get("/p/executie_web")
    assert "3 / 3" in c.get("/p/executie_web").text


def test_o_citire_esuata_nu_se_tine_30_de_secunde(es, tmp_path, monkeypatch):
    c = make(es, tmp_path)
    login(c)
    es.down = {"soc-buckets"}
    assert "Grupurile nu pot fi citite" in c.get("/p/executie_web").text
    es.down = set()
    monkeypatch.setattr(label_ui, "OVERVIEW_ERR_TTL_S", -1)
    es.down = {"soc-buckets"}
    c.get("/p/webroot")
    es.down = set()
    assert "Grupurile nu pot fi citite" not in c.get("/p/webroot").text


def test_artefactul_modelului_se_verifica_o_data_nu_la_fiecare_cerere(es, tmp_path, monkeypatch):
    calls = []
    real = M.load_artifact
    monkeypatch.setattr(M, "load_artifact", lambda *a: calls.append(a[1:]) or real(*a))
    c = make(es, tmp_path)
    login(c)
    for _ in range(4):
        c.get("/buckets?view=all")
        c.get(f"/b/{B1}")
    assert len(calls) == 1


def test_paginarea_grupurilor_si_votul_in_bloc_pastreaza_locul(es, tmp_path):
    es.buckets = {}
    for i in range(120):
        bid = "b" + f"{i:024x}"
        es.buckets[bid] = bdoc(bid, "root", "benign" if i % 2 else "none", count=1000 - i,
                               last_seen=f"2026-11-27T00:{i // 60:02d}:{i % 60:02d}+00:00")
    c = make(es, tmp_path)
    csrf = login(c)
    p0 = check_html(c.get("/buckets?view=all"))
    assert p0.count('name="bucket_ids"') == 50 and "view=all&page=1" in p0 and "pagina anterioara" not in p0
    p2 = check_html(c.get("/buckets?view=all&page=2"))
    assert p2.count('name="bucket_ids"') == 20 and "pagina urmatoare" not in p2 and "pagina anterioara" in p2
    ids = [re.findall(r'href="/b/(b[0-9a-f]{24})"', c.get(f"/buckets?view=all&page={p}").text) for p in range(3)]
    assert len(set(sum(ids, []))) == 120                       # fiecare grup o singura data
    q = check_html(c.get("/buckets?pipeline=executie_web"))     # coada: 60 fara decizie
    assert q.count('name="bucket_ids"') == 50 and "pipeline=executie_web&page=1" in q
    assert check_html(c.get("/buckets?page=1")).count('name="bucket_ids"') == 10
    assert "Niciun grup" in check_html(c.get("/buckets?view=all&page=30"))
    # votul in bloc: inapoi in aceeasi vedere/pagina, cu numarul de voturi; nimic bifat = mesaj, nu eroare
    form = {"csrf": csrf, "view": "all", "pipeline": "executie_web", "page": "1", "label": "attack"}
    r = c.post("/buckets/label", data=form | {"bucket_ids": ids[1][:3] + ["b" + "f" * 24]})
    assert r.headers["location"] == "/buckets?view=all&pipeline=executie_web&page=1&done=3&missing=1"
    assert "Voturi inregistrate: 3" in check_html(c.get(r.headers["location"]))
    r = c.post("/buckets/label", data=form)
    assert r.headers["location"] == "/buckets?view=all&pipeline=executie_web&page=1&err=nimic"
    assert "Niciun grup bifat" in check_html(c.get(r.headers["location"]))
    r = c.post("/buckets/label", data=form | {"view": "//rau.exemplu", "pipeline": "x y", "page": "-1", "bucket_ids": ids[0][:1]})
    assert r.headers["location"] == "/buckets?view=queue&done=1"


def test_cazurile_paginare_inchidere_si_dubla_inchidere(es, tmp_path):
    for i in range(60):
        cid = f"{i:08x}-0000-4000-8000-000000000000"
        es.cases[cid] = case_doc(cid, updated_at=f"2026-12-01T10:{i:02d}:00+00:00")
    c = make(es, tmp_path)
    csrf = login(c)
    p0 = check_html(c.get("/cases"))
    assert p0.count("/close") == 50 and "state=escalated&page=1" in p0 and "61 cazuri" in p0
    assert check_html(c.get("/cases?page=1")).count("/close") == 11
    r = c.post(f"/cases/{CASE1}/close", data={"reason": "false_positive", "notes": "verificat\r\nok", "csrf": csrf})
    assert r.headers["location"] == "/cases?msg=inchis"
    d = es.cases[CASE1]
    assert d["state"] == "closed" and d["closed_by"] == "human" and d["close_notes"] == "verificat\nok"
    first = d["closed_at"]
    r = c.post(f"/cases/{CASE1}/close", data={"reason": "true_positive", "csrf": csrf})       # a doua fila
    assert r.headers["location"] == "/cases?msg=deja"
    assert es.cases[CASE1]["close_reason"] == "false_positive" and es.cases[CASE1]["closed_at"] == first
    assert "era deja inchis" in check_html(c.get("/cases?msg=deja"))
    for bad in ({"reason": "altceva"}, {"reason": "duplicate", "notes": "a\x00b"}):
        check_html(c.post(f"/cases/{CASE2[:-1]}3/close", data=bad | {"csrf": csrf}), ok=(400, 404))
    check_html(c.post("/cases/nu-e-caz/close", data={"reason": "duplicate", "csrf": csrf}), ok=(400,))
    check_html(c.post(f"/cases/{CASE1}%0A/close", data={"reason": "duplicate", "csrf": csrf}), ok=(400,))


# ------------------------------------------------------------------------------------------------
# Eticheta pe verdict
# ------------------------------------------------------------------------------------------------

def test_eticheta_pe_verdict_urmatorul_din_aceeasi_cale_si_niciodata_acelasi(es, tmp_path):
    """Formularul nu trimitea calea (deci "urmatorul" ignora filtrul omului), iar cautarea de dupa
    scriere putea intoarce chiar verdictul abia etichetat (ES aproape-in-timp-real)."""
    c = make(es, tmp_path)
    csrf = login(c)
    assert 'href="/v/doc1?source=fast"' in c.get("/?source=fast").text
    assert 'name="source" value="fast"' in c.get("/v/doc1?source=fast").text
    real = es.update
    es.update = lambda **k: es.updates.append((k["id"], k["doc"]))       # scris, dar inca nevazut de cautare
    r = c.post("/v/doc1/label", data={"ground_truth": "attack", "csrf": csrf, "source": "fast"})
    assert r.headers["location"] == "/v/doc3?source=fast"               # nu doc1 (el insusi), nu doc2 (hunt)
    es.update = real
    r = c.post("/v/doc3/label", data={"ground_truth": "benign", "csrf": csrf, "source": "fast"})
    assert r.headers["location"] == "/v/doc1?source=fast"
    c.post("/v/doc1/label", data={"ground_truth": "attack", "csrf": csrf, "source": "fast"})
    r = c.post("/v/doc2/label", data={"ground_truth": "attack", "csrf": csrf, "source": "prostii"})
    assert r.headers["location"] == "/"                                 # nimic ramas
    d = es.verdicts["doc2"]
    assert d["ground_truth"] == "attack" and d["label_source"] == "human" and d["label_outcome"] == "TP"


def test_urmatorul_verdict_cu_identificator_ciudat_nu_devine_redirectionare(es, tmp_path):
    es.verdicts["//rau.exemplu/x"] = dict(es.verdicts["doc2"], **{"@timestamp": "2026-12-02T00:00:00Z"})
    c = make(es, tmp_path)
    csrf = login(c)
    r = c.post("/v/doc1/label", data={"ground_truth": "attack", "csrf": csrf})
    assert r.headers["location"] == "/"
    assert "rau.exemplu" not in c.get("/?status=all").text               # nici in lista
    es.down = {"soc-audit"}                                              # scris, dar cautarea urmatorului cade
    es.search, real = (lambda **k: (_ for _ in ()).throw(TransportError("x"))), es.search
    r = c.post("/v/doc3/label", data={"ground_truth": "benign", "csrf": csrf})
    es.search = real
    assert r.status_code == 303 and r.headers["location"] == "/" and es.verdicts["doc3"]["ground_truth"] == "benign"


# ------------------------------------------------------------------------------------------------
# Pornirea serverului si unitatea systemd
# ------------------------------------------------------------------------------------------------

def test_optiunile_uvicorn():
    o = label_ui.uvicorn_options("192.168.10.121", 8088, env={})
    assert o["proxy_headers"] is False and o["forwarded_allow_ips"] is None     # X-Forwarded-For ignorat
    assert o["server_header"] is False and o["access_log"] is True
    assert o["timeout_graceful_shutdown"] == 20 and o["timeout_keep_alive"] == 5 and o["limit_concurrency"] == 64
    o = label_ui.uvicorn_options(" 127.0.0.1 ", 8088, env={"LABEL_UI_FORWARDED_ALLOW_IPS": "127.0.0.1, 10.0.0.0/8"})
    assert o["host"] == "127.0.0.1" and o["proxy_headers"] is True and o["forwarded_allow_ips"] == "127.0.0.1,10.0.0.0/8"
    with pytest.raises(ValueError):
        label_ui.uvicorn_options("127.0.0.1", 8088, env={"LABEL_UI_FORWARDED_ALLOW_IPS": "*"})
    with pytest.raises(RuntimeError):
        label_ui.uvicorn_options("  ", 8088, env={})      # LABEL_UI_HOST= gol ar fi ascultat pe toate interfetele


def test_optiunile_uvicorn_exista_in_versiunea_instalata():
    uvicorn = pytest.importorskip("uvicorn")
    import inspect
    known = set(inspect.signature(uvicorn.Config.__init__).parameters)
    assert set(label_ui.uvicorn_options("127.0.0.1", 8088, env={})) <= known


def test_sondele_healthz_nu_umplu_jurnalul_de_acces():
    f = label_ui._NoHealthz()

    def rec(*args):
        return logging.LogRecord("uvicorn.access", logging.INFO, "", 0, '%s - "%s %s HTTP/%s" %d', args, None)
    assert not f.filter(rec("10.0.0.1:1", "GET", "/healthz", "1.1", 200))
    assert f.filter(rec("10.0.0.1:1", "GET", "/healthz", "1.1", 500))
    assert f.filter(rec("10.0.0.1:1", "POST", "/login", "1.1", 401))


def test_unitatea_systemd():
    unit = (ROOT / "deploy" / "soc-label-ui.service").read_text(encoding="utf-8")
    lines = [ln.strip() for ln in unit.splitlines() if ln.strip() and not ln.strip().startswith("#")]
    for want in ("User=tiberiu", "WorkingDirectory=/home/tiberiu/lab", "EnvironmentFile=/home/tiberiu/lab/soc.env",
                 "NoNewPrivileges=yes", "ProtectSystem=strict", "PrivateTmp=yes",
                 "ReadWritePaths=/home/tiberiu/lab/data", "Restart=on-failure", "WantedBy=multi-user.target"):
        assert want in lines, want
    start = [ln for ln in lines if ln.startswith("ExecStart=")]
    assert len(start) == 1 and start[0].endswith("/home/tiberiu/lab/venv/bin/python label_ui.py")
    assert "--host" not in start[0]                 # adresa vine din LABEL_UI_HOST (soc.env), validata in cod
    assert not any(ln.startswith(("ReadWritePaths=", "BindPaths=")) and ln != "ReadWritePaths=/home/tiberiu/lab/data"
                   for ln in lines)                 # scrie doar sub data/
    # o instaleaza un singur script: deploy/install.sh, la pasul systemd (rulat de om, cu sudo)
    users = [s.name for s in (ROOT / "deploy").glob("*.sh") if "soc-label-ui" in s.read_text(encoding="utf-8")]
    assert users == ["install.sh"], users


# ------------------------------------------------------------------------------------------------
# Valul 2 (operare): coada cazurilor ordonata de cod, inchidere fara scriere pierduta, scrierile
# omului vizibile imediat, cifrele de ansamblu fara documente intregi, autentificare inchisa la greseala
# ------------------------------------------------------------------------------------------------


def test_coada_la_om_e_ordonata_de_cod_dupa_prioritate_nu_dupa_ultima_atingere(es, tmp_path):
    es.cases.clear()
    crit_old = "aaaaaaaa-0000-4000-8000-000000000001"
    crit_new = "aaaaaaaa-0000-4000-8000-000000000002"
    low_touched = "aaaaaaaa-0000-4000-8000-000000000003"
    es.cases[low_touched] = case_doc(low_touched, severity="low", updated_at="2026-12-02T23:00:00+00:00")
    es.cases[crit_new] = case_doc(crit_new, severity="critical", opened_at="2026-12-02T09:00:00+00:00",
                                  updated_at="2026-12-02T09:00:00+00:00")
    es.cases[crit_old] = case_doc(crit_old, severity="critical", opened_at="2026-11-20T09:00:00+00:00",
                                  updated_at="2026-11-20T09:00:00+00:00", escalation_reasons=["honeytoken"])
    c = make(es, tmp_path)
    login(c)
    html = check_html(c.get("/cases"))
    order = [html.index(f"/cases/{x}/close") for x in (crit_old, crit_new, low_touched)]
    assert order == sorted(order)                       # criticul vechi primul, desi e cel mai demult atins
    assert "termen depasit (30 min)" in html and "ordonate de cod" in html
    assert "critical 30, high 120, medium 480, low 1440" in html
    assert "sort_key" not in html
    # celelalte vederi raman in ordinea ES (ultima atingere), dar arata varsta si termenul
    assert "termen depasit" in check_html(c.get("/cases?state=all"))


def test_coada_trunchiata_se_spune_pe_fata(es, tmp_path, monkeypatch):
    monkeypatch.setattr(label_ui, "CASE_QUEUE_FETCH", 2)
    for i in range(4):
        cid = f"{i:08x}-0000-4000-8000-000000000000"
        es.cases[cid] = case_doc(cid)
    c = make(es, tmp_path)
    login(c)
    html = check_html(c.get("/cases"))
    assert "ordonate doar cele mai recent actualizate 2" in html and html.count("/close") == 2
    assert "page=1" not in html                          # nu se pagineaza dincolo de ce s-a citit


def test_inchiderea_e_conditionata_asteapta_vizibilitatea_si_spune_conflictul(es, tmp_path, monkeypatch):
    from elasticlab.store import cases as C
    monkeypatch.setattr(C, "RMW_BACKOFF_S", 0)
    c = make(es, tmp_path)
    csrf = login(c)
    es.case_conflicts = 2                                # orchestratorul scrie de doua ori intre citire si scriere
    r = c.post(f"/cases/{CASE1}/close", data={"reason": "false_positive", "csrf": csrf})
    assert r.headers["location"] == "/cases?msg=inchis" and es.cases[CASE1]["state"] == "closed"
    assert es.refreshes[-1] == ("soc-cases", CASE1, "wait_for")
    es.cases[CASE1] = case_doc(CASE1)
    es.case_conflicts = 99                               # conflict la fiecare incercare: nimic scris, mesaj clar
    r = c.post(f"/cases/{CASE1}/close", data={"reason": "false_positive", "csrf": csrf})
    assert r.headers["location"] == "/cases?msg=conflict" and es.cases[CASE1]["state"] == "escalated"
    assert "inchiderea NU a fost scrisa" in check_html(c.get("/cases?msg=conflict"))


def test_votul_asteapta_vizibilitatea_o_singura_data_pe_formular(es, tmp_path):
    c = make(es, tmp_path)
    csrf = login(c)
    assert c.post("/buckets/label", data={"bucket_ids": [B1, B3], "label": "benign", "csrf": csrf}).status_code == 303
    assert [x for x in es.refreshes if x[0] == "soc-buckets"] == [("soc-buckets", B1, None), ("soc-buckets", B3, "wait_for")]
    es.refreshes.clear()
    assert c.post(f"/b/{B3}/label", data={"label": "attack", "csrf": csrf}).status_code == 303
    assert es.refreshes == [("soc-buckets", B3, "wait_for")]


def test_cifrele_de_ansamblu_cer_doar_campurile_lor_si_spun_plafonul(es, tmp_path, monkeypatch):
    c = make(es, tmp_path)
    login(c)
    check_html(c.get("/p/executie_web"))
    src = [s for i, s in es.sources if i == "soc-buckets" and s]
    assert src and all("examples" not in s["includes"] and "tier2_summary" not in s["includes"] for s in src)
    assert src[0]["excludes"] == ["votes.notes"]
    es.sources.clear()
    check_html(c.get("/buckets?view=all"))               # lista de grupuri are nevoie de documentul intreg
    assert [s for i, s in es.sources if i == "soc-buckets"] == [None]
    monkeypatch.setattr(BK, "LIST_FETCH", 2)
    c2 = make(es, tmp_path)
    login(c2)
    assert "plafonul de citire" in check_html(c2.get("/p/executie_web"))


def test_utilizatorii_gresiti_opresc_pornirea_in_loc_sa_cada_pe_parola_comuna(es, tmp_path, monkeypatch):
    good = label_ui.hash_password("parola-ana-lunga1")
    legacy_salt = bytes(range(16))
    legacy = legacy_salt.hex() + ":" + hashlib.pbkdf2_hmac("sha256", b"parola-veche-lunga", legacy_salt, 200_000).hex()
    # formatul nou tine numarul de iteratii; cel vechi (sare:hash) ramane valabil, la 200 000
    assert good.split(":")[0] == str(label_ui.PBKDF2_ITER)
    assert label_ui.check_password("parola-veche-lunga", legacy) and not label_ui.check_password("alta", legacy)
    assert label_ui.parse_users(f"ana:{good},dan:{legacy}") == {"ana": good, "dan": legacy}
    for raw in (f"ana:{good},dan:{legacy[:-1]}",          # hash scurtat cu un caracter
                f"ana:{good},dan",                       # doar numele
                f"ana:{good},ana:{legacy}",              # nume repetat
                f"ana:1:{good.split(':', 1)[1]}",        # o iteratie
                f"ana:99999999:{good.split(':', 1)[1]}",  # iteratii absurde (DoS din configurare)
                f"Ana:{good}", ",", "ana"):
        with pytest.raises(label_ui.ConfigError) as e:
            label_ui.parse_users(raw)
        assert good.split(":")[-1] not in str(e.value) and legacy.split(":")[-1] not in str(e.value)
    # prin mediu: o singura intrare gresita opreste aplicatia (inainte: pornea cu parola comuna)
    monkeypatch.setenv("LABEL_UI_USERS", f"ana:{good},dan:stricat")
    monkeypatch.setenv("LABEL_UI_PASSWORD", PW)
    with pytest.raises(label_ui.ConfigError):
        label_ui.create_app(es=es, learning_es=es, cases_es=es, session_secret=SECRET, pipelines_cfg=CFG,
                            models_root=tmp_path)
    monkeypatch.setattr("sys.argv", ["label_ui.py", "--host", "127.0.0.1"])
    assert label_ui.main() == label_ui.CONFIG_EXIT == 2
    with pytest.raises(label_ui.ConfigError):
        make(es, tmp_path, users={"ana": "nu-e-hash"})
    # intrarea veche functioneaza la autentificare
    c = make(es, tmp_path, users={"dan": legacy, "ana": good})
    login(c, "dan", "parola-veche-lunga")


def test_numarul_de_iteratii_din_productie_e_cel_owasp():
    import importlib
    src = Path(label_ui.__file__).read_text()
    assert "PBKDF2_ITER = 600_000" in src and "PBKDF2_LEGACY_ITER = 200_000" in src
    assert importlib.import_module("elasticlab.apps.label_ui") is not None

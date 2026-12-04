"""Faza 29 (llm-fiabil): rezerva locala, intrerupatorul de circuit, poarta spre GPU, ceasul cazului,
coada de amanare, variabilele numerice, soc-state conditionat, verdictul o singura data, poarta
rezervei (nu inchide), sonda rezervei, absenta / readiness pe modul degradat, lacatul marginit din
label_ui si unitatea soc-exposure. Totul cu falsuri: niciun model real, niciun Elasticsearch real."""
import argparse
import json
import os
import re
import subprocess
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest
from elasticsearch import ConflictError, NotFoundError

from elasticlab.apps import orchestrator as O
from elasticlab.contracts.schemas import ActionType, Classification, EscalationReason, Verdict
from elasticlab.core import deferral, degraded, envcfg
from elasticlab.core import llm
from elasticlab.core.escalation import EscalationDecision
from elasticlab.ops import absence_check as A
from elasticlab.ops import llm_probe, readiness
from elasticlab.store import state, writer

REAL_LLM_HEALTHY = degraded.llm_healthy          # inainte de fixture-ul autouse din conftest

ROOT = Path(__file__).resolve().parent.parent


def _meta(status):
    return type("M", (), {"status": status})()


# ---------------------------------------------------------------------------------------------
# Lantul rolului si clientul rezistent
# ---------------------------------------------------------------------------------------------

class Down(ConnectionError):
    pass


class BadRequest(Exception):
    status_code = 400


class FakeClient:
    """Raspunsul unui endpoint: o lista de rezultate (exceptie sau valoare), consumata in ordine."""

    def __init__(self, ep, script, log):
        self.ep, self.script, self.log, self.tools = ep, script, log, None

    def bind_tools(self, tools):
        self.tools = tools
        return self

    def invoke(self, messages, **kw):
        self.log.append(self.ep.model)
        out = self.script[self.ep.model].pop(0) if len(self.script[self.ep.model]) > 1 \
            else self.script[self.ep.model][0]
        if isinstance(out, BaseException):
            raise out
        return out


@pytest.fixture
def lant(monkeypatch):
    monkeypatch.setenv("MODEL_FAST", "qwen3:14b")
    monkeypatch.setenv("MODEL_FAST_FALLBACK", "qwen3:8b")
    monkeypatch.delenv("LLM_BASE_URL_FAST", raising=False)
    monkeypatch.delenv("LLM_BASE_URL_FAST_FALLBACK", raising=False)
    monkeypatch.setattr(llm, "LLM_MAX_RETRIES", 0)
    script, log = {"qwen3:14b": ["ok-14b"], "qwen3:8b": ["ok-8b"]}, []
    clients = []

    def factory(ep):
        c = FakeClient(ep, script, log)
        clients.append(c)
        return c
    return SimpleNamespace(script=script, log=log, clients=clients,
                           llm=llm.ResilientLLM("fast", factory=factory, sleep=lambda s: None))


def test_lantul_rolului_din_mediu():
    env = {"MODEL_HUNT": "qwen3:14b", "LLM_BASE_URL": "http://h:11434/v1"}
    assert [e.label for e in llm.chain("hunt", env)] == ["hunt"]
    env["MODEL_HUNT_FALLBACK"] = "qwen3:8b"
    eps = llm.chain("hunt", env)
    assert [(e.model, e.base, e.fallback) for e in eps] == [
        ("qwen3:14b", "http://h:11434/v1", False), ("qwen3:8b", "http://h:11434/v1", True)]
    env["LLM_BASE_URL_HUNT_FALLBACK"] = "http://h:11435/v1"
    assert llm.chain("hunt", env)[1].base == "http://h:11435/v1" and llm.chain("hunt", env)[1].label == "hunt_fallback"
    # rezerva identica cu principalul nu e rezerva
    assert len(llm.chain("hunt", {"MODEL_HUNT": "m", "MODEL_HUNT_FALLBACK": "m"})) == 1


def test_principalul_raspunde_rezerva_nu_e_atinsa(lant):
    assert lant.llm.invoke("x") == "ok-14b"
    assert lant.log == ["qwen3:14b"]
    assert llm.take_counters() == {"ok_fast": 1}


def test_principalul_cazut_raspunde_rezerva(lant):
    lant.script["qwen3:14b"] = [Down("tunel")]
    assert lant.llm.invoke("x") == "ok-8b"
    assert lant.log == ["qwen3:14b", "qwen3:8b"]
    c = llm.take_counters()
    assert c == {"unavailable_fast": 1, "ok_fast_fallback": 1, "fallback_calls": 1}


def test_raspunsul_gresit_nu_trece_la_rezerva_si_nu_deschide_circuitul(lant):
    lant.script["qwen3:14b"] = [BadRequest("400")]
    for _ in range(5):
        with pytest.raises(BadRequest):
            lant.llm.invoke("x")
    assert "qwen3:8b" not in lant.log
    assert llm.breaker(llm.chain("fast")[0]).state == "closed"


def test_circuitul_se_deschide_dupa_n_esecuri_si_nu_mai_trimite(lant, monkeypatch):
    lant.script["qwen3:14b"] = [Down("x")]
    for _ in range(llm.CB_FAILS):
        assert lant.llm.invoke("x") == "ok-8b"
    prim = llm.chain("fast")[0]
    assert llm.breaker(prim).state == "open"
    lant.log.clear()
    assert lant.llm.invoke("x") == "ok-8b" and lant.log == ["qwen3:8b"]     # principalul sarit
    assert llm.circuit_states(("fast",)) == {"fast": "open", "fast_fallback": "closed"}
    # dupa CB_OPEN_S: o singura proba; reusita inchide
    llm.breaker(prim).opened_at -= llm.CB_OPEN_S + 1
    assert llm.breaker(prim).state == "half_open"
    lant.script["qwen3:14b"] = ["ok-14b"]
    lant.log.clear()
    assert lant.llm.invoke("x") == "ok-14b" and llm.breaker(prim).state == "closed"


def test_totul_cazut_ridica_llm_unavailable_si_rolul_e_indisponibil(lant):
    lant.script["qwen3:14b"] = [Down("x")]
    lant.script["qwen3:8b"] = [TimeoutError("y")]
    for _ in range(llm.CB_FAILS):
        with pytest.raises(llm.LLMUnavailable):
            lant.llm.invoke("x")
    assert llm.available("fast") is False
    n = len(lant.log)
    with pytest.raises(llm.LLMUnavailable, match="0 incercate"):
        lant.llm.invoke("x")                     # fara nicio cerere: circuitele sunt deschise
    assert len(lant.log) == n


def test_reincercarile_le_face_clientul_rezistent(lant, monkeypatch):
    monkeypatch.setattr(llm, "LLM_MAX_RETRIES", 2)
    lant.script["qwen3:14b"] = [Down("1"), Down("2"), "ok-14b"]
    assert lant.llm.invoke("x") == "ok-14b" and lant.log == ["qwen3:14b"] * 3
    # 404 (modelul lipseste de pe server) nu se reincearca: trece direct la rezerva
    lant.log.clear()
    e404 = type("NotFound", (Exception,), {"status_code": 404})("model lipsa")
    lant.script["qwen3:14b"] = [e404]
    assert lant.llm.invoke("x") == "ok-8b" and lant.log == ["qwen3:14b", "qwen3:8b"]


def test_clasificarea_erorilor():
    assert llm.is_unavailable(ConnectionError()) and llm.is_unavailable(TimeoutError())
    assert llm.is_unavailable(type("APITimeoutError", (Exception,), {})())
    for code, exp in ((500, True), (503, True), (429, True), (404, True), (408, True), (400, False), (422, False)):
        assert llm.is_unavailable(type("E", (Exception,), {"status_code": code})()) is exp, code
    assert not llm.is_unavailable(ValueError("json stricat"))


def test_sonda_vede_endpointul_cazut_circuitul_se_deschide_fara_cerere(lant, tmp_path):
    prim, fb = llm.chain("fast")
    st = {"model_tag": "qwen3:14b", "base": "http://localhost:11434", "failures": 3,
          "fallback": {"model_tag": "qwen3:8b", "base": prim.base, "failures": 0}}
    assert llm.probe_down(prim, st) and not llm.probe_down(fb, st)
    assert not llm.probe_down(prim, {**st, "failures": 2})
    assert not llm.probe_down(prim, {**st, "model_tag": "alt"})              # alt model: nu spune nimic
    assert not llm.probe_down(prim, {**st, "base": "http://alta:11434"})
    Path(os.environ["LLM_PROBE_STATE"]).write_text(json.dumps(st))
    llm.reset_state()
    assert lant.llm.invoke("x") == "ok-8b" and lant.log == ["qwen3:8b"]
    assert llm.breaker(prim).state == "open"
    # sonda veche (fisier nemodificat de mult) nu mai conteaza
    old = time.time() - llm.PROBE_FRESH_S - 10
    os.utime(os.environ["LLM_PROBE_STATE"], (old, old))
    assert llm._probe_state(Path(os.environ["LLM_PROBE_STATE"])) is None


def test_cazul_abandonat_nu_mai_trimite_cereri(lant):
    clock = llm.CaseClock()
    clock.abandoned = True
    tok = llm.CASE_CLOCK.set(clock)
    try:
        with pytest.raises(llm.LLMAbandoned):
            lant.llm.invoke("x")
    finally:
        llm.CASE_CLOCK.reset(tok)
    assert lant.log == [] and llm.breaker(llm.chain("fast")[0]).state == "closed"


def test_poarta_ocupata_ridica_llmbusy_fara_sa_deschida_circuitul(lant, monkeypatch):
    monkeypatch.setattr(llm, "LLM_QUEUE_WAIT_S", 0.02)
    g = llm._gate(llm.chain("fast")[0].base)
    assert g.acquire(timeout=1)
    try:
        with pytest.raises(llm.LLMBusy):
            lant.llm.invoke("x")
    finally:
        g.release()
    assert lant.log == [] and llm.breaker(llm.chain("fast")[0]).state == "closed"


def test_poarta_serializeaza_cererile_spre_acelasi_gpu(lant):
    inflight, peak = [0], [0]
    lock = threading.Lock()

    class Slow:
        def invoke(self, m, **kw):
            with lock:
                inflight[0] += 1
                peak[0] = max(peak[0], inflight[0])
            time.sleep(0.02)
            with lock:
                inflight[0] -= 1
            return "ok"
    r = llm.ResilientLLM("fast", factory=lambda ep: Slow())
    ts = [threading.Thread(target=r.invoke, args=("x",)) for _ in range(4)]
    [t.start() for t in ts]
    [t.join(5) for t in ts]
    assert peak[0] == 1


def test_bind_tools_ajunge_la_fiecare_endpoint(lant):
    lant.script["qwen3:14b"] = [Down("x")]
    bound = lant.llm.bind_tools(["unealta"])
    assert bound.invoke("x") == "ok-8b"
    assert all(c.tools == ["unealta"] for c in lant.clients)
    assert bound.model_name == "qwen3:14b"


def test_modelul_care_a_raspuns_ajunge_in_urma_cazului(lant):
    from elasticlab.core import tracing
    lant.script["qwen3:14b"] = [Down("x")]
    with tracing.case() as tr:
        lant.llm.invoke("x")
    assert tr.models == ["qwen3:8b"] and tr.fallback is True and tr.fallback_models == ["qwen3:8b"]
    doc = tr.document()
    assert doc["models_used"] == ["qwen3:8b"] and doc["llm_fallback"] is True


def test_circuitul_pur_cu_ceas_injectat():
    t = [0.0]
    cb = llm.CircuitBreaker(fails=2, open_s=10, clock=lambda: t[0])
    assert cb.allow()
    cb.failure()
    assert cb.state == "closed"
    cb.failure()
    assert cb.state == "open" and not cb.allow() and cb.opens == 1
    t[0] = 11
    assert cb.state == "half_open"
    assert cb.allow() and not cb.allow()             # o singura proba
    cb.failure()                                     # proba esuata: redeschis
    assert cb.state == "open" and cb.opens == 2
    t[0] = 22
    assert cb.allow()
    cb.release_trial()
    assert cb.allow()                                # proba eliberata (cazul abandonat)
    cb.success()
    assert cb.state == "closed" and cb.failures == 0


# ---------------------------------------------------------------------------------------------
# Plafonul cazului: asteptarea la poarta nu se numara; plafonul marcheaza cazul abandonat
# ---------------------------------------------------------------------------------------------

def test_asteptarea_la_poarta_nu_consuma_plafonul_cazului():
    def fn():
        llm.CASE_CLOCK.get().add_wait(0.15)          # a stat la coada spre GPU
        time.sleep(0.15)
        return "gata"
    assert degraded.run_with_timeout(fn, 0.1) == "gata"


def test_plafonul_depasit_marcheaza_cazul_abandonat():
    box = {}

    def fn():
        box["clock"] = llm.CASE_CLOCK.get()
        time.sleep(0.3)
    with pytest.raises(degraded.CaseTimeout):
        degraded.run_with_timeout(fn, 0.05)
    assert box["clock"].abandoned is True


def test_verificarea_de_sanatate_incearca_si_rezerva(monkeypatch):
    monkeypatch.setenv("MODEL_FAST", "qwen3:14b")
    monkeypatch.setenv("MODEL_FAST_FALLBACK", "qwen3:8b")
    asked = []

    def fetch(url, timeout):
        asked.append(url)
        return {"data": [{"id": "qwen3:8b"}]}          # principalul lipseste de pe server
    assert REAL_LLM_HEALTHY("fast", fetch) is True
    assert llm.breaker(llm.chain("fast")[0]).failures == 1
    monkeypatch.delenv("MODEL_FAST_FALLBACK")
    assert REAL_LLM_HEALTHY("fast", fetch) is False


def test_ordinea_severitate_apoi_varsta():
    al = [{"kibana.alert.severity": "low", "@timestamp": "2026-12-02T10:00:00Z", "n": 1},
          {"kibana.alert.severity": "high", "@timestamp": "2026-12-02T12:00:00Z", "n": 2},
          {"kibana.alert.severity": "critical", "@timestamp": "2026-12-02T13:00:00Z", "n": 3},
          {"kibana.alert.severity": "high", "@timestamp": "2026-12-02T11:00:00Z", "n": 4},
          {"n": 5}]
    assert [a["n"] for a in degraded.order_priority(al)] == [3, 4, 2, 1, 5]


# ---------------------------------------------------------------------------------------------
# Variabile numerice din mediu: fara exceptie la import, refuz clar la pornire
# ---------------------------------------------------------------------------------------------

def test_envcfg_invalid_da_implicitul_si_problema():
    assert envcfg.env_int("X_T", 5, 1, 10, env={"X_T": "7"}) == 7
    assert envcfg.env_int("X_T", 5, 1, 10, env={}) == 5
    assert envcfg.env_int("X_T", 5, 1, 10, env={"X_T": "90s"}) == 5
    assert any(p.startswith("X_T=") and "nu e numar" in p for p in envcfg.problems())
    assert envcfg.env_float("X_T", 1.5, 0, 2, env={"X_T": "nan"}) == 1.5
    assert envcfg.env_float("X_T", 1.5, 0, 2, env={"X_T": "3"}) == 1.5
    assert any("in afara intervalului" in p for p in envcfg.problems())
    assert envcfg.env_float("X_T", 1.5, 0, 2, env={"X_T": "0.5"}) == 0.5
    assert not any(p.startswith("X_T=") for p in envcfg.problems())       # corectat: problema dispare
    assert envcfg.env_choice("X_C", "on", ("on", "off"), env={"X_C": "OFF"}) == "off"
    assert envcfg.env_choice("X_C", "on", ("on", "off"), env={"X_C": "poate"}) == "on"
    envcfg.env_choice("X_C", "on", ("on", "off"), env={})
    assert not any(p.startswith("X_C=") for p in envcfg.problems())


def test_valoare_numerica_gresita_nu_mai_opreste_importul_dar_opreste_pornirea():
    """Defectul din pas-28: CASE_TIMEOUT_FAST_S=90s oprea importul (urma de stiva, bucla de
    reporniri). Acum importul trece, iar startup_problems spune clar ce e gresit."""
    env = {**os.environ, "CASE_TIMEOUT_FAST_S": "90s", "LLM_CB_FAILS": "-1", "ES_API_KEY": "x",
           "PYTHONPATH": str(ROOT)}
    code = ("import argparse; from elasticlab.apps import orchestrator as o; "
            "print('\\n'.join(o.startup_problems(argparse.Namespace(), "
            "{'ES_WRITER_API_KEY': 'k', 'ES_URL': 'http://x:9200'})))")
    r = subprocess.run([sys.executable, "-c", code], cwd=ROOT, env=env, capture_output=True, text=True,
                       timeout=120)
    assert r.returncode == 0, r.stderr[-2000:]
    assert "CASE_TIMEOUT_FAST_S='90s' nu e numar" in r.stdout
    assert "LLM_CB_FAILS='-1' in afara intervalului" in r.stdout


def test_startup_problems_respinge_llm_defer_invalid():
    probs = O.startup_problems(argparse.Namespace(), {"ES_WRITER_API_KEY": "k", "LLM_DEFER": "poate"})
    assert any(p.startswith("LLM_DEFER=") for p in probs)
    assert not any(p.startswith("LLM_DEFER=") for p in
                   O.startup_problems(argparse.Namespace(), {"ES_WRITER_API_KEY": "k", "LLM_DEFER": "off"}))


# ---------------------------------------------------------------------------------------------
# Coada de amanare (pura)
# ---------------------------------------------------------------------------------------------

T0 = datetime(2026, 12, 2, 12, 0, tzinfo=timezone.utc)
REF = [{"index": ".internal.alerts-security.alerts-default-000001", "id": "abc"}]


def test_termenul_e_fractiune_din_termenul_severitatii():
    sla = {"critical": 30, "high": 120, "medium": 480, "low": 1440}
    assert deferral.deadline_for(T0, "high", sla, 50) == T0 + timedelta(minutes=60)
    assert deferral.deadline_for(T0, "low", sla, 25) == T0 + timedelta(minutes=360)
    assert deferral.deadline_for(T0, "ciudat", sla, 50) == T0 + timedelta(minutes=60)   # ca high
    assert deferral.deadline_for(T0.replace(tzinfo=None), None, None, 100) == T0 + timedelta(minutes=120)


def test_coada_pune_reinnoieste_ordoneaza_si_expira():
    q = deferral.DeferredQueue()
    e = q.put("k1", refs=REF, severity="low", first_ts=T0, now=T0, why="model_down", pct=50)
    assert e.attempts == 1 and q.dirty and "k1" in q
    e2 = q.put("k1", refs=REF, severity="low", first_ts=T0 + timedelta(hours=1), now=T0 + timedelta(minutes=5),
               why="model_down", pct=50)
    assert e2.attempts == 2 and e2.since == T0 and e2.deadline == e.deadline and e2.first_ts == T0
    q.put("k2", refs=REF, severity="high", first_ts=T0 + timedelta(minutes=1), now=T0, why="cycle_budget", pct=50)
    q.put("k3", refs=REF, severity="high", first_ts=T0, now=T0, why="model_down", pct=50)
    assert [x.key for x in q.ordered()] == ["k3", "k2", "k1"]
    assert [x.key for x in q.due(T0 + timedelta(minutes=61))] == ["k3", "k2"]
    assert [x.key for x in q.overflow(2)] == ["k1"] and q.overflow(5) == []
    assert q.counts() == {"model_down": 2, "cycle_budget": 1}
    assert q.oldest_age_min(T0 + timedelta(minutes=30)) == 30.0
    back = deferral.DeferredQueue.from_docs(q.to_docs() + [{"key": "rau"}, {"key": "x", "refs": [{"index": "a b", "id": "1"}]}])
    assert back.keys() == {"k1", "k2", "k3"} and back.invalid == 2 and not back.dirty
    assert q.remove("k3").key == "k3" and q.remove("k3") is None


def test_coada_respinge_referinte_invalide_si_text_liber():
    q = deferral.DeferredQueue()
    with pytest.raises(ValueError):
        q.put("k", refs=[{"index": "", "id": ""}, "x"], severity="low", first_ts=T0, now=T0, why="model_down")
    with pytest.raises(ValueError):
        q.put("k", refs=[{"index": "idx; drop", "id": "1"}], severity="low", first_ts=T0, now=T0, why="model_down")
    assert len(q) == 0


def test_comutatoarele_amanarii():
    assert deferral.enabled({}) is True and deferral.enabled({"LLM_DEFER": "off"}) is False
    assert deferral.sla_pct({}) == 50 and deferral.sla_pct({"LLM_DEFER_SLA_PCT": "0"}) == 50
    assert deferral.cycle_budget_s({}) == 600.0 and deferral.cycle_budget_s({"CYCLE_BUDGET_S": "0"}) == 0.0


def test_clasele_critice_nu_se_amana():
    base = {"kibana.alert.rule.name": "Regula obisnuita", "host.name": "web-prod", "@timestamp": "2026-12-02T12:00:00Z"}
    assert O.never_defer({**base, "kibana.alert.severity": "critical"}) is True
    assert O.never_defer({**base, "kibana.alert.severity": "medium"}) is False


# ---------------------------------------------------------------------------------------------
# soc-state conditionat (alt orchestrator in paralel)
# ---------------------------------------------------------------------------------------------

class StateES:
    def __init__(self):
        self.docs, self.calls = {}, []

    def get(self, index, id):
        if id not in self.docs:
            raise NotFoundError("lipsa", _meta(404), {})
        sq, src = self.docs[id]
        return {"_source": dict(src), "_seq_no": sq, "_primary_term": 1}

    def index(self, index, id, document, **kw):
        self.calls.append(kw)
        cur = self.docs.get(id)
        if kw.get("op_type") == "create" and cur is not None:
            raise ConflictError("exista", _meta(409), {})
        if "if_seq_no" in kw and (cur is None or cur[0] != kw["if_seq_no"]):
            raise ConflictError("versiune", _meta(409), {})
        sq = cur[0] + 1 if cur else 0
        self.docs[id] = (sq, dict(document))
        return {"_seq_no": sq, "_primary_term": 1}


def test_cursorul_se_scrie_conditionat_si_conflictul_nu_suprascrie(monkeypatch):
    es = StateES()
    monkeypatch.setattr(state, "_writer", lambda: es)
    state.load_cursor()                                   # lipsa -> prima scriere e create
    state.save_cursor(T0)
    assert es.calls[-1] == {"op_type": "create"}
    state.save_cursor(T0 + timedelta(minutes=1))
    assert es.calls[-1] == {"if_seq_no": 0, "if_primary_term": 1}
    sq, doc = es.docs[state.CURSOR_ID]
    es.docs[state.CURSOR_ID] = (sq + 3, {**doc, "last_ts": "alta-instanta"})      # alt orchestrator
    with pytest.raises(state.StateConflict):
        state.save_cursor(T0 + timedelta(minutes=2))
    assert es.docs[state.CURSOR_ID][1]["last_ts"] == "alta-instanta"
    state.save_cursor(T0 + timedelta(minutes=3))          # urmatoarea scriere reciteste versiunea
    assert es.docs[state.CURSOR_ID][1]["last_ts"] == (T0 + timedelta(minutes=3)).isoformat()


def test_coada_de_amanare_in_soc_state(monkeypatch):
    es = StateES()
    monkeypatch.setattr(state, "_writer", lambda: es)
    assert state.load_deferred() == []
    q = deferral.DeferredQueue()
    q.put("k", refs=REF, severity="low", first_ts=T0, now=T0, why="model_down")
    state.save_deferred(q.to_docs())
    assert deferral.DeferredQueue.from_docs(state.load_deferred()).keys() == {"k"}


# ---------------------------------------------------------------------------------------------
# Verdictul si auditul: o singura data (identificator determinist), eticheta omului pastrata
# ---------------------------------------------------------------------------------------------

class OnceES:
    def __init__(self):
        self.docs = {}

    def index(self, index, document, id=None, op_type=None, if_seq_no=None, if_primary_term=None):
        cur = self.docs.get((index, id))
        if op_type == "create" and cur is not None:
            raise ConflictError("exista", _meta(409), {})
        if if_seq_no is not None and cur[0] != if_seq_no:
            raise ConflictError("versiune", _meta(409), {})
        self.docs[(index, id)] = ((cur[0] + 1) if cur else 0, dict(document))

    def get(self, index, id):
        sq, d = self.docs[(index, id)]
        return {"_source": dict(d), "_seq_no": sq, "_primary_term": 1}


def test_verdictul_cu_id_determinist_nu_se_dubleaza_si_eticheta_umana_ramane():
    es = OnceES()
    assert writer.index_verdict(es, {"v": 1}, doc_id="d1") == "created"
    assert writer.index_verdict(es, {"v": 2}, doc_id="d1") == "replaced"
    assert len(es.docs) == 1 and es.docs[(writer.VERDICTS_IDX, "d1")][1] == {"v": 2}
    es.docs[(writer.VERDICTS_IDX, "d1")] = (5, {"v": 2, "ground_truth": "attack", "label_source": "human"})
    assert writer.index_verdict(es, {"v": 3}, doc_id="d1") == "kept"
    assert es.docs[(writer.VERDICTS_IDX, "d1")][1]["ground_truth"] == "attack"
    assert writer.index_audit(es, {"a": 1}, doc_id="d1") == "created"
    assert writer.index_audit(es, {"a": 2}, doc_id="d1") == "replaced"


def test_cheia_documentului_cazului_e_determinista():
    m = [{"_soc_ref": {"index": "i", "id": "b"}}, {"_soc_ref": {"index": "i", "id": "a"}}]
    assert O.case_doc_key("k", m) == O.case_doc_key("k", list(reversed(m))) == "t1|k|i/a"
    assert O.case_doc_key("k", [{"_soc_ref": {"index": "i", "id": "c"}}]) != O.case_doc_key("k", m)


# ---------------------------------------------------------------------------------------------
# Poarta rezervei: rezerva nu inchide (FALLBACK_MAY_CLOSE=off implicit)
# ---------------------------------------------------------------------------------------------

def _verdict(action=ActionType.NONE):
    v = degraded.no_model_verdict("web-prod", "fast")
    return Verdict.model_validate({**v.model_dump(), "classification": Classification.BENIGN,
                                   "confidence": 95, "proposed_action": action, "model_id": "qwen3:14b"})


TR_FB = SimpleNamespace(fallback=True, fallback_models=["qwen3:8b"], models=["qwen3:8b"])


def test_rezerva_tier1_escaladeaza_cu_motiv(monkeypatch):
    monkeypatch.delenv("FALLBACK_MAY_CLOSE", raising=False)
    esc = EscalationDecision(escalate=False, reasons=[])
    v, e, used = O.fallback_gate(_verdict(), esc, TR_FB)
    assert used and v.model_id == "qwen3:8b" and v.classification is Classification.BENIGN
    assert e.escalate is True and e.reasons == [EscalationReason.MODEL_FALLBACK]
    assert O.llm_meta(TR_FB) == {"llm_fallback": True, "models_used": ["qwen3:8b"]}


def test_rezerva_tier2_nu_propune_actiuni(monkeypatch):
    monkeypatch.delenv("FALLBACK_MAY_CLOSE", raising=False)
    v, e, used = O.fallback_gate(_verdict(ActionType.ENRICH_ONLY), None, TR_FB, hunt=True)
    assert used and v.proposed_action is ActionType.ESCALATE_HUMAN and v.action_target is None and e is None


def test_fallback_may_close_on_lasa_verdictul_neatins(monkeypatch):
    monkeypatch.setenv("FALLBACK_MAY_CLOSE", "on")
    esc = EscalationDecision(escalate=False, reasons=[])
    v, e, used = O.fallback_gate(_verdict(), esc, TR_FB)
    assert used and v.model_id == "qwen3:8b" and e == esc


def test_fara_rezerva_poarta_nu_atinge_nimic():
    v0, esc = _verdict(), EscalationDecision(escalate=False, reasons=[])
    for tr in (None, SimpleNamespace(fallback=False, models=["qwen3:14b"])):
        v, e, used = O.fallback_gate(v0, esc, tr)
        assert (v, e, used) == (v0, esc, False)
    assert O.llm_meta(SimpleNamespace(models=[])) == {}


# ---------------------------------------------------------------------------------------------
# Sonda rezervei, absenta, readiness
# ---------------------------------------------------------------------------------------------

class Resp:
    def __init__(self, data=None, err=None):
        self.data, self.err = data, err

    def raise_for_status(self):
        if self.err:
            raise self.err

    def json(self):
        return self.data


def test_sonda_rezervei(monkeypatch):
    monkeypatch.delenv("MODEL_FAST_FALLBACK", raising=False)
    assert llm_probe.probe_fallback(None) == (None, {})
    monkeypatch.setenv("MODEL_FAST_FALLBACK", "qwen3:8b")
    ok = lambda url, timeout: Resp({"models": [{"name": "qwen3:8b", "model": "qwen3:8b"}]})
    st, doc = llm_probe.probe_fallback(None, get=ok)
    assert st["model_tag"] == "qwen3:8b" and st["failures"] == 0 and doc["fallback_ok"] is True
    bad = lambda url, timeout: Resp(err=ConnectionError("x"))
    st, doc = llm_probe.probe_fallback(st, get=bad)
    st, doc = llm_probe.probe_fallback(st, get=bad)
    assert st["failures"] == 2 and doc["fallback_ok"] is False and doc["fallback_consecutive_failures"] == 2
    st, _ = llm_probe.probe_fallback({**st, "model_tag": "alt"}, get=bad)   # alt model: de la zero
    assert st["failures"] == 1


def test_absenta_numara_ciclurile_degradate():
    assert A.cycle_degraded([]) == (0, None, None)
    docs = [{"llm_available": False, "deferred": 7, "deferred_oldest_min": 12.5},
            {"llm_available": False}, {"llm_available": True}, {"llm_available": False}]
    assert A.cycle_degraded(docs) == (2, 7, 12.5)
    assert A.cycle_degraded([{"llm_available": False, "error": "X"}]) == (0, None, None)   # esuat, nu degradat
    assert A.cycle_degraded([{}, {"llm_available": False}]) == (0, None, None)            # orchestrator vechi
    assert A.cycle_degraded([{"llm_available": False, "deferred": True}]) == (1, None, None)


def test_absenta_pagineaza_modul_degradat_ridicat(izolat):
    from test_absence_check import FakeES as IncES, _CycleES, _run
    inc = IncES()
    run = _run(inc)
    A.check_cycle_failures(_CycleES([{"error": None, "consecutive_failures": 0, "llm_available": False,
                                      "deferred": 4, "deferred_oldest_min": 9.0}] * A.DEGRADED_STREAK), run)
    assert run.kinds == ["orchestrator_degraded:llm_degraded"]
    doc = inc.indexed[0][1]
    assert doc["severity"] == "high" and "amanate: 4" in doc["detail"]
    run2 = _run()
    A.check_cycle_failures(_CycleES([{"llm_available": False}] + [{"llm_available": True}] * 3), run2)
    if A.DEGRADED_STREAK > 1:
        assert run2.kinds == []


@pytest.fixture
def izolat(monkeypatch, tmp_path):
    from elasticlab.ops import notify
    monkeypatch.setattr(notify, "_STATE", tmp_path / "dedup.json")
    sent = []
    monkeypatch.setattr(notify, "notify_human", lambda *a, **k: sent.append((a, k)) or True)
    return sent


def test_readiness_c5_disponibilitatea_modelului():
    assert readiness.c5(0, 1000, 5).passed is True                       # 99.5%
    c = readiness.c5(0, 1000, 20, fallback_verdicts=3)
    assert c.passed is False and "98.00%" in c.reason and "3 verdicte date de modelul de rezerva" in c.reason
    assert readiness.c5(0).passed is True                                # cicluri vechi, fara camp
    assert readiness.c5(2, 1000, 0).passed is False
    assert "orchestrator_degraded" in readiness.C5_KINDS


# ---------------------------------------------------------------------------------------------
# label_ui: retrogradarea dupa votul `attack` nu mai asteapta fara limita lacatul de model
# ---------------------------------------------------------------------------------------------

def test_votul_attack_nu_asteapta_fara_limita_antrenarea(tmp_path, monkeypatch, caplog):
    import logging

    from elasticlab.apps import label_ui
    from test_label_ui_arcanna import B3
    from test_label_ui_productie import ES, login, make
    monkeypatch.setattr(label_ui, "TRAIN_LOCK_WAIT_S", 0.05)
    started, release, demoted = threading.Event(), threading.Event(), []

    def train(pid):
        started.set()
        assert release.wait(5)
        return [{"pipeline": pid}]
    c = make(ES(), tmp_path, train=train, on_attack_label=lambda p, d, l: demoted.append(p))
    csrf = login(c)
    out = []
    t = threading.Thread(target=lambda: out.append(c.post("/p/executie_web/train", data={"csrf": csrf})))
    t.start()
    try:
        assert started.wait(5)
        t0 = time.monotonic()
        with caplog.at_level(logging.CRITICAL):
            r = c.post(f"/b/{B3}/label", data={"label": "attack", "csrf": csrf})
        assert r.status_code == 303 and time.monotonic() - t0 < 3     # votul e scris, raspunsul vine
        assert demoted == []                                           # retrogradarea o face soc-learn-guard
    finally:
        release.set()
        t.join(5)
    r = c.post(f"/b/{B3}/label", data={"label": "attack", "csrf": csrf})
    assert r.status_code == 303 and demoted                           # lacatul liber: retrogradare imediata


# ---------------------------------------------------------------------------------------------
# soc-exposure: esecul nu se mai ascunde
# ---------------------------------------------------------------------------------------------

def test_soc_exposure_nu_mai_ascunde_esecul():
    text = (ROOT / "deploy" / "soc-exposure.service").read_text()
    assert not re.search(r"^ExecStart=-", text, re.M) and len(re.findall(r"^ExecStart=", text, re.M)) == 1
    assert "soc-exposure:60" in A.TIMER_UNITS_DEFAULT


def test_cazul_lung_dar_marginit_da_semnal_watchdog(monkeypatch):
    """Cu asteptarea la poarta scutita, un caz Tier 2 poate dura pana la 2 x CASE_TIMEOUT_HUNT_S
    (1200 s), peste WatchdogSec=900: asteptarea lui trimite semnalul de viata."""
    from elasticlab.core import sdnotify
    pings = []
    monkeypatch.setattr(sdnotify, "watchdog", lambda: pings.append(1) or True)
    monkeypatch.setattr(degraded, "WATCHDOG_PING_S", 0.05)
    monkeypatch.setattr(degraded, "_STOP_POLL_S", 0.02)
    assert degraded.run_with_timeout(lambda: time.sleep(0.4) or "gata", 5) == "gata"
    assert len(pings) >= 2

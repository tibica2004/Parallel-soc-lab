"""Valul 2, masurare: rezultatele tipizate ale uneltelor, suportul verificat, garzile Tier 2 in mod
observare, verificarea iesirii brute a modelului, digestul modelului servit si statisticile buclei
invatate. Regula comuna: totul INREGISTREAZA; verdictul ramane identic octet cu octet cu si fara
inregistrare (testele `*_identic_*`). Fara model si fara Elasticsearch."""
from __future__ import annotations

import json
import types
from datetime import datetime, timedelta, timezone

import pytest

from elasticlab.apps import orchestrator
from elasticlab.contracts.learning import ModelState
from elasticlab.core import controller, evidence_check as EC, llm, stats, tracing
from elasticlab.core import learning_metrics as LM
from elasticlab.eval import gate_metrics, regression
from elasticlab.ops import cycle_metrics, llm_probe, metrics
from elasticlab.store import models as M
from elasticlab.tier1 import fast_path
from elasticlab.tier3 import learning as L

import test_controlor as TC
import test_timpul_alertei as TA

NOW = datetime(2026, 12, 2, 12, tzinfo=timezone.utc)
TS = "2026-12-02T10:00:00.000Z"


def _row(i, **kw):
    return {"_id": f"id{i}", "_index": "logs-x", "@timestamp": TS, **kw}


@pytest.fixture(autouse=True)
def _curat():
    tracing.take_observations()
    yield
    tracing.take_observations()


# =============================================================================================
# 1. Rezultatul tipizat al apelurilor de unealta
# =============================================================================================

@pytest.mark.parametrize("result,rows,exp", [
    ({"rows": [{"a": 1}]}, 1, "success"),
    ({"rows": []}, 0, "empty"),
    ({"error": "pattern necunoscut", "allowed": []}, None, "failed"),
    ({"sequences": [{"events": []}], "events": []}, 0, "success"),     # EQL de secventa
    ({"sequences": [], "events": []}, 0, "empty"),
    ({"occurrences_90d": 0, "rarity_score": 1.0}, None, "empty"),
    ({"occurrences_90d": 12, "rarity_score": 0.4}, None, "success"),
    ({"indicator": "1.2.3.4", "listed": True}, None, "success"),
    ({"indicator": "1.2.3.4", "listed": False}, None, "empty"),
    ({"altceva": 1}, None, "unknown"),
    ("text", None, "unknown"),
    ({"rows": [], "count": 0}, 0, "empty"),
])
def test_rezultatul_tipizat(result, rows, exp):
    assert tracing.tool_outcome(result, rows) == exp


def test_urma_are_outcome_marime_si_totaluri():
    ok = tracing.traced_tool("ok", lambda **k: {"rows": [_row(1, v="x")]})
    gol = tracing.traced_tool("gol", lambda **k: {"rows": []})
    refuz = tracing.traced_tool("refuz", lambda **k: {"error": "camp nepermis"})

    def boom(**k):
        raise RuntimeError("ES cazut")
    with tracing.case() as tr:
        clean = ok(host_name="h")
        gol(host_name="h")
        refuz(field="x")
        with pytest.raises(RuntimeError):
            tracing.traced_tool("bad", boom)(host_name="h")
    assert [e["outcome"] for e in tr.events] == ["success", "empty", "failed", "failed"]
    # marimea = exact ce primeste modelul (fara _id/_index), in caractere JSON
    assert tr.events[0]["result_chars"] == len(json.dumps(clean, ensure_ascii=False))
    assert "id1" not in json.dumps(clean) and tr.events[3]["result_chars"] == 0
    t = tr.totals()
    assert (t["tools_success"], t["tools_empty"], t["tools_failed"], t["tools_unknown"]) == (1, 1, 2, 0)
    assert t["tool_errors"] == 1                      # semnificatia veche (doar exceptii) ramane
    assert t["tool_result_chars_max"] == tr.events[0]["result_chars"]
    assert t["tool_result_chars"] == sum(e["result_chars"] for e in tr.events)
    assert "out_of_case" not in tr.events[0] and t["tool_args_out_of_case"] == 0   # fara perimetru
    obs = tracing.take_observations()
    assert (obs["tools_success"], obs["tools_empty"], obs["tools_failed"]) == (1, 1, 2)
    assert obs["tool_result_chars_max"] == t["tool_result_chars_max"]
    assert tracing.take_observations()["tools_success"] == 0          # s-a resetat, cheile raman


def test_documentul_urmei_copiaza_evenimentele():
    with tracing.case() as tr:
        tracing.traced_tool("t", lambda **k: {"rows": []})()
        doc = tr.document(source_path="hunt")
        tracing.traced_tool("t", lambda **k: {"rows": []})()      # fir intarziat, dupa serializare
    assert len(doc["events"]) == 1 and len(tr.events) == 2 and "output_checks" not in doc


# =============================================================================================
# 3. Garzile Tier 2 in mod observare: argumente din afara cazului, marimea rezultatelor
# =============================================================================================

def test_ip_urile_din_text():
    t = 'la 10:00:00 de la "203.0.113.9" spre 2001:db8::1, apoi 10.0.0.5. si 999.1.1.1 dead:beef'
    assert tracing.ips_in_text(t) == {"203.0.113.9", "2001:db8::1", "10.0.0.5"}


def test_argumente_din_afara_cazului():
    f = tracing.out_of_case_args
    assert f({"host_name": "web-prod"}, None, set()) == []                   # perimetru nedeclarat
    assert f({"host_name": "WEB-PROD", "minutes": 5}, {"web-prod"}, set()) == []
    assert f({"host_name": "db-prod"}, {"web-prod"}, set()) == ["host_name"]
    assert f({"source_ip": "203.0.113.9"}, {"web-prod"}, {"203.0.113.9"}) == []
    assert f({"source_ip": "198.51.100.7"}, {"web-prod"}, {"203.0.113.9"}) == ["source_ip"]
    assert f({"source_ip": "nu e adresa"}, {"web-prod"}, {"203.0.113.9"}) == ["source_ip"]


def test_perimetrul_cazului_in_urma_fara_sa_blocheze_nimic():
    web = tracing.traced_tool("tool_apache_requests",
                              lambda **k: {"rows": [_row(1, **{"source.ip": "203.0.113.9"})]})
    ids = tracing.traced_tool("tool_suricata_alerts", lambda **k: {"rows": [_row(2)]})
    tree = tracing.traced_tool("tool_process_tree", lambda **k: {"rows": [_row(3)]})
    tracing.set_case_scope(["web-prod"], "{}")              # fara caz deschis: nu face nimic
    with tracing.case() as tr:
        tracing.set_case_scope(["web-prod"], json.dumps({"entity": "web-prod", "who": "192.0.2.4"}))
        r0 = ids(source_ip="192.0.2.4")                     # din samanta
        ids(source_ip="203.0.113.9")                        # necunoscut INCA
        web(host_name="web-prod")
        ids(source_ip="203.0.113.9")                        # acum vine dintr-un rezultat: pivot legitim
        r4 = tree(host_name="db-prod", entity_id="E1")      # alt host: notat, dar APELUL RULEAZA
    assert [e["out_of_case"] for e in tr.events] == [[], ["source_ip"], [], [], ["host_name"]]
    assert r0 == {"rows": [{"@timestamp": TS}]} and r4 == {"rows": [{"@timestamp": TS}]}
    assert tr.totals()["tool_args_out_of_case"] == 2
    assert tracing.take_observations()["tool_args_out_of_case"] == 2


def test_tier2_isi_declara_perimetrul_iar_samanta_ramane_aceeasi(monkeypatch):
    from elasticlab.tier2 import hunt_path
    ctx = {"host": "web-prod", "execution": {"resolved": True, "ran_as_user": "www-data"},
           "source": "203.0.113.9"}
    monkeypatch.setattr(hunt_path, "prefetch_context", lambda x: dict(ctx))
    state = {"case": TA._case(), "role_note": hunt_path.PRIMARY_NOTE}
    fara = hunt_path._i_seed(state)
    with tracing.case() as tr:
        cu = hunt_path._i_seed(state)
    assert tr.scope_hosts == {"web-prod"} and "203.0.113.9" in tr.scope_ips
    assert [m.content for m in fara["messages"]] == [m.content for m in cu["messages"]]
    monkeypatch.setattr(hunt_path, "set_case_scope", lambda *a, **k: 1 / 0)     # masuratoarea crapa
    assert [m.content for m in hunt_path._i_seed(state)["messages"]] == [m.content for m in cu["messages"]]


# =============================================================================================
# 4. Iesirea bruta a modelului: abateri de format, numarate
# =============================================================================================

BUN_T1 = {"classification": "benign", "confidence": 92, "mitre_techniques": [],
          "proposed_action": "none", "action_target": None, "narrative": "Mentenanta obisnuita."}
BUN_T2 = {"classification": "malicious", "confidence": 80, "mitre_techniques": ["T1505.003"],
          "hypotheses_considered": ["deploy", "webshell"],
          "evidence": {"process_chain": True, "new_egress": False, "file_write": True,
                       "http_precursor": False, "maintenance_window": False},
          "decisive_evidence": "x", "proposed_action": "escalate_human", "action_target": None,
          "narrative": "Trei propozitii."}


@pytest.mark.parametrize("kind,parsed,raw,exp", [
    ("fast_verdict", BUN_T1, None, []),
    ("hunt_draft", BUN_T2, json.dumps(BUN_T2), []),
    ("fast_pattern", {"uniqueness": "RARE", "pattern_notes": "x"}, None, []),
    ("fast_verdict", None, "nu e json", ["unparsable"]),
    ("fast_verdict", ["benign"], None, ["not_object"]),
    ("fast_verdict", {**BUN_T1, "classification": "safe"}, None, ["classification_enum"]),
    ("fast_verdict", {**BUN_T1, "confidence": "mare"}, None, ["confidence_range"]),
    ("fast_verdict", {**BUN_T1, "confidence": 140}, None, ["confidence_range"]),
    ("fast_verdict", {**BUN_T1, "confidence": True}, None, ["confidence_range"]),
    ("fast_verdict", {**BUN_T1, "proposed_action": "format_disk"}, None, ["action_enum"]),
    ("fast_verdict", {**BUN_T1, "narrative": "a" * 2001}, None, ["narrative_too_long"]),
    ("fast_verdict", {**BUN_T1, "ground_truth": "benign"}, None, ["unknown_keys"]),
    ("fast_verdict", {"narrative": "doar text"}, None, ["missing_keys"]),
    ("fast_verdict", {**BUN_T1, "mitre_techniques": "T1059"}, None, ["mitre_shape"]),
    ("hunt_draft", {**BUN_T2, "evidence": {"process_chain": "da"}}, None, ["evidence_shape"]),
    ("hunt_draft", {**BUN_T2, "evidence": {"inventat": True}}, None, ["evidence_shape"]),
    ("hunt_draft", {k: v for k, v in BUN_T2.items() if k != "evidence"}, None, ["missing_keys"]),
    ("fast_pattern", {"uniqueness": "UNIQUE"}, None, ["uniqueness_enum"]),
    ("fast_pattern", {"uniqueness": "RARE", "severity_recommendation": "apocalipsa"}, None, ["severity_enum"]),
    ("fast_pattern", {"uniqueness": "RARE", "pattern_notes": "n" * 1001}, None, ["text_too_long"]),
    ("fast_verdict", BUN_T1, "x" * (llm.MAX_RAW_CHARS + 1), ["too_long"]),
    ("fast_verdict", BUN_T1, "<think>" + "g" * 50000 + "</think>" + json.dumps(BUN_T1), []),
])
def test_abaterile_iesirii(kind, parsed, raw, exp):
    assert llm.output_violations(parsed, kind, raw) == exp


def test_enumerarile_de_verificare_sunt_cele_din_contract():
    from elasticlab.contracts.schemas import ActionType, Classification
    assert llm.OUTPUT_CLASSES == {c.value for c in Classification}
    assert llm.OUTPUT_ACTIONS == {a.value for a in ActionType}


def test_verificarile_se_numara_per_nivel_si_raman_in_urma():
    with tracing.case() as tr:
        llm.observe_output("fast", "fast.verdict", "fast_verdict", BUN_T1)
        llm.observe_output("fast", "fast.verdict", "fast_verdict", {**BUN_T1, "classification": "safe"})
        llm.observe_output("hunt", "conclude", "hunt_draft", None, "gunoi")
        doc = tr.document()
    assert doc["totals"]["output_checked"] == 3 and doc["totals"]["output_invalid"] == 2
    assert doc["output_checks"] == [
        {"tier": "fast", "step": "fast.verdict", "violations": ["classification_enum"]},
        {"tier": "hunt", "step": "conclude", "violations": ["unparsable"]}]
    obs = tracing.take_observations()
    assert obs["output_checked"] == 3 and obs["output_invalid"] == 2
    assert obs["output_checked_fast"] == 2 and obs["output_invalid_fast"] == 1
    assert obs["output_invalid_hunt"] == 1 and obs["output_unparsable_hunt"] == 1
    assert obs["output_classification_enum_fast"] == 1


class _Resp:
    usage_metadata = {"total_tokens": 7}

    def __init__(self, content):
        self.content = content


def _fast_verdict(monkeypatch, raw: str, observe):
    """node_verdict + node_finalize pe un raspuns brut dat; intoarce verdictul fara id si ceas."""
    monkeypatch.setattr(fast_path, "llm_fast", types.SimpleNamespace(invoke=lambda msgs: _Resp(raw)))
    if observe is not None:
        monkeypatch.setattr(fast_path, "observe_output", observe)
    ctx = {"host": "web-prod", "ran_by_web_service_account": False, "sensitive_action": False,
           "in_maintenance_window": False, "ran_by_known_admin": True, "pair_in_baseline": True}
    state = {"alert": {}, "context": ctx, "pattern": {"uniqueness": "COMMON"}}
    state.update(fast_path.node_verdict(state))
    out = fast_path.node_finalize(state)
    return json.dumps({"v": out["verdict"].model_dump(mode="json", exclude={"investigation_id", "created_at"}),
                       "n": out["narrative"], "f": out["floor_applied"]}, sort_keys=True)


@pytest.mark.parametrize("raw", [
    json.dumps(BUN_T1),
    json.dumps({**BUN_T1, "classification": "safe", "confidence": 400, "extra": 1}),
    "modelul a raspuns cu proza, fara JSON",
    json.dumps({**BUN_T1, "narrative": "n" * 5000, "proposed_action": "format_disk"}),
    json.dumps({"classification": "malicious", "confidence": "mare", "action_target": "web-prod; rm -rf /"}),
])
def test_verdictul_tier1_identic_cu_si_fara_verificare(monkeypatch, raw):
    def crapa(*a, **k):
        raise RuntimeError("numaratoarea a cazut")
    fara = _fast_verdict(monkeypatch, raw, lambda *a, **k: None)
    with tracing.case():
        cu = _fast_verdict(monkeypatch, raw, llm.observe_output)
    # numaratoarea insasi cade (in interiorul lui observe_output): verdictul tot acelasi
    monkeypatch.setattr(tracing, "record_output_check", crapa)
    cu_eroare = _fast_verdict(monkeypatch, raw, llm.observe_output)
    assert fara.encode() == cu.encode() == cu_eroare.encode()


def test_parsarea_esuata_escaladeaza_ca_inainte_si_se_numara(monkeypatch):
    with tracing.case() as tr:
        out = json.loads(_fast_verdict(monkeypatch, "fara json", None))
    assert out["v"]["classification"] == "undetermined" and out["v"]["proposed_action"] == "escalate_human"
    assert out["n"] == "parsare esuata"
    assert tr.output_checks == [{"tier": "fast", "step": "fast.verdict", "violations": ["unparsable"]}]


# =============================================================================================
# 2. Suportul verificat (masuratoare langa suportul declarat)
# =============================================================================================

def _tool(name, outcome="success", **args):
    return {"type": "tool", "name": name, "args": json.dumps(args), "outcome": outcome,
            "rows": 1 if outcome == "success" else 0, "error": None}


def _llm(role):
    return {"type": "llm", "role": role, "tokens": 1, "duration_ms": 1, "tool_calls": []}


def test_semnalele_de_atac_sunt_cele_din_support_score():
    from elasticlab.tier2 import elastic_tools, hunt_path
    ev = {k: True for k in EC.ATTACK_SIGNALS}
    assert hunt_path.support_score({"evidence": {**ev, "maintenance_window": True}}) == len(EC.ATTACK_SIGNALS)
    nume = {t.name for t in elastic_tools.HUNT_TOOLS}
    assert EC.EQL_TOOL in nume and all(v <= nume for v in EC._TOOLS_FOR.values())
    assert all(v <= set(elastic_tools.EQL_PATTERNS) for v in EC._EQL_FOR.values())
    assert set(EC.ATTACK_SIGNALS) | {"maintenance_window"} == set(llm.HUNT_EVIDENCE_KEYS)


def test_suportul_verificat_cere_o_unealta_reusita_care_poate_dovedi():
    ev = {"process_chain": True, "new_egress": True, "file_write": True, "http_precursor": True,
          "maintenance_window": True}
    assert EC.verified_support(ev, []) == {"claimed": 4, "verified": 0, "unbacked": list(EC.ATTACK_SIGNALS)}
    events = [_tool("tool_process_tree"), _tool("tool_egress_for_host", "empty"),
              _tool("tool_eql_pattern", pattern_id="webshell_write_then_exec"),
              _tool("tool_apache_requests", "failed"), _tool("tool_suricata_alerts")]
    r = EC.verified_support(ev, events)
    assert r == {"claimed": 4, "verified": 2, "unbacked": ["new_egress", "http_precursor"]}
    # tiparul EQL conteaza: copil web + iesire dovedeste iesirea, nu scrierea de fisier
    r = EC.verified_support(ev, [_tool("tool_eql_pattern", pattern_id="web_child_then_egress")])
    assert r["unbacked"] == ["file_write", "http_precursor"]
    # semnalele nedeclarate nu se "verifica" singure; valorile care nu sunt True nu conteaza
    assert EC.verified_support({"process_chain": "true", "new_egress": 1}, events)["claimed"] == 0
    assert EC.verified_support(None, events) == {"claimed": 0, "verified": 0, "unbacked": []}
    # urmele vechi (fara outcome): randuri > 0 fara eroare
    vechi = {"type": "tool", "name": "tool_process_tree", "args": "{}", "rows": 3, "error": None}
    assert EC.verified_support({"process_chain": True}, [vechi])["verified"] == 1
    assert EC.verified_support({"process_chain": True}, [{**vechi, "rows": 0}])["verified"] == 0


def test_fiecare_investigator_e_judecat_pe_apelurile_lui():
    events = [_llm("investigator_a"), _tool("tool_process_tree"), _llm("investigator_a"), _llm("conclude"),
              _llm("investigator_b"), _tool("tool_egress_for_host"), _tool("tool_apache_requests", "empty")]
    per = EC.split_by_investigator(events)
    assert [e["name"] for e in per["a"]] == ["tool_process_tree"]
    assert [e["name"] for e in per["b"]] == ["tool_egress_for_host", "tool_apache_requests"]
    a = {"evidence": {"process_chain": True, "new_egress": True}}       # iesirea a vazut-o doar B
    b = {"evidence": {"new_egress": True, "http_precursor": True}}
    rec = EC.support_record(a, b, events)
    assert rec["support_a"] == {"claimed": 2, "verified": 1, "unbacked": ["new_egress"]}
    assert rec["support_b"] == {"claimed": 2, "verified": 1, "unbacked": ["http_precursor"]}
    assert (rec["support_claimed"], rec["support_verified"]) == (2, 1)
    assert rec["support_unbacked"] == ["http_precursor", "new_egress"]
    solo = EC.support_record(a, None, events)
    assert "support_b" not in solo and solo["support_claimed"] == 2 and solo["support_verified"] == 1
    assert EC.support_record({}, None, [])["support_claimed"] == 0
    assert EC.support_record(None, "gunoi", None) == {
        "support_claimed": 0, "support_verified": 0, "support_unbacked": [],
        "support_a": {"claimed": 0, "verified": 0, "unbacked": []}}


# =============================================================================================
# Verdictul Tier 2 cap la cap (graful real, model fals, unelte reale pe o lume falsa)
# =============================================================================================

def _hunt_cheie(monkeypatch, *, recording: bool):
    """Verdictul Tier 2 (fara id / ceas) si mesajele vazute de model, cu sau fara inregistrare."""
    from elasticlab.tier2 import hunt_path
    if getattr(__import__("langgraph.prebuilt").prebuilt, "__stub__", False):
        pytest.skip("langgraph lipseste (stub de test)")
    TA._instaleaza(monkeypatch, TA.Lume(TA.IMEDIAT))
    a, b = TA.ModelFals(), TA.ModelFals()
    monkeypatch.setattr(hunt_path, "INVESTIGATOR_A", hunt_path._build_investigator(a))
    monkeypatch.setattr(hunt_path, "INVESTIGATOR_B", hunt_path._build_investigator(b))
    graph = hunt_path.build_hunt_path()
    run = lambda: graph.invoke({"case": TA._case(TA.T), "investigation_id": "inv-1"},  # noqa: E731
                               config={"recursion_limit": 80})
    if recording:
        with tracing.case() as tr:
            out = run()
    else:
        # "fara": niciun caz deschis si punctele de masurare scoase cu totul
        monkeypatch.setattr(hunt_path, "set_case_scope", lambda *a, **k: None)
        monkeypatch.setattr(hunt_path, "observe_output", lambda *a, **k: None)
        tr, out = None, run()
    cheie = json.dumps({"v": out["verdict"].model_dump(mode="json", exclude={"created_at"}),
                        "n": out["narrative"], "s": out["corroboration_status"]}, sort_keys=True)
    return cheie, a.seen + b.seen, tr, out


def test_verdictul_tier2_identic_cu_si_fara_inregistrare(monkeypatch):
    with monkeypatch.context() as m:
        fara, vazut_fara, _, _ = _hunt_cheie(m, recording=False)
    cu, vazut_cu, tr, out = _hunt_cheie(monkeypatch, recording=True)
    assert fara.encode() == cu.encode()
    assert vazut_fara == vazut_cu                     # modelul a primit exact aceleasi mesaje
    tools = [e for e in tr.events if e["type"] == "tool"]
    assert len(tools) == len(TA.CALLS) and all(e["outcome"] in tracing.OUTCOMES for e in tools)
    assert all(isinstance(e["result_chars"], int) for e in tools)
    # IP-ul cerut de model la Suricata nu e nici in samanta, nici intr-un rezultat anterior
    by = {e["name"]: e for e in tools}
    assert by["tool_suricata_alerts"]["out_of_case"] == ["source_ip"]
    assert by["tool_process_tree"]["out_of_case"] == [] and by["tool_process_tree"]["outcome"] == "success"
    t = tr.totals()
    assert t["tool_args_out_of_case"] == 1 and t["output_checked"] >= 1 and t["tool_result_chars"] > 0
    rec = EC.support_record(out["draft_a"], out.get("draft_b"), tr.events)
    assert rec["support_claimed"] == 1 and rec["support_verified"] == 1     # process_chain, arbore adus


class _Graf:
    def __init__(self, out):
        self.out = out

    def invoke(self, inp, config=None):
        tracing.record_llm("investigator_a", 10, 5, ["tool_egress_for_host"])
        tracing.traced_tool("tool_egress_for_host", lambda **k: {"rows": []})(host_name="web-prod")
        return dict(self.out)


def _run_hunt(monkeypatch, out, meta=None):
    vazut, urme = [], []
    monkeypatch.setattr(orchestrator, "show", lambda *a, **k: None)
    monkeypatch.setattr(orchestrator, "persist", lambda v, n, *a, **k: vazut.append((v, n)))
    monkeypatch.setattr(orchestrator, "persist_trace", urme.append)
    if meta is not None:
        monkeypatch.setattr(orchestrator, "_support_meta", meta)
    hr = orchestrator.HuntRunner(model_ok=True)
    hr.graph = _Graf(out)
    assert hr.run({}, "tier2", "web-prod · R", "web-prod", chain_id=TA.CID) is None
    (v, n), = vazut
    return json.dumps({"v": v.model_dump(mode="json"), "n": n}, sort_keys=True), urme[0]


def test_orchestratorul_scrie_suportul_in_urma_iar_verdictul_ramane_identic(monkeypatch):
    from elasticlab.contracts.schemas import Verdict
    v = Verdict(investigation_id="inv-2", source_path="hunt", entity_type="host", entity_id="web-prod",
                classification="benign", confidence=85, rarity_score=1.0, model_id="m",
                created_at=datetime(2026, 12, 2, tzinfo=timezone.utc))
    out = {"verdict": v, "narrative": "nimic", "hypotheses": [], "queries_run": [],
           "draft_a": {"classification": "benign", "evidence": {"new_egress": True, "process_chain": True}}}

    def crapa(out, tr):
        raise RuntimeError("x")
    with monkeypatch.context() as m:
        fara, urma_fara = _run_hunt(m, out, meta=lambda out, tr: {})
    with monkeypatch.context() as m:
        m.setattr(EC, "support_record", crapa)             # masuratoarea cade: nimic de adaugat
        cu_eroare, urma_err = _run_hunt(m, out)
    cu, urma = _run_hunt(monkeypatch, out)
    assert fara.encode() == cu.encode() == cu_eroare.encode()
    assert "support_claimed" not in urma_fara and "support_claimed" not in urma_err
    # in soc-traces: clasificarea, modelul si suportul declarat fata de cel verificat
    assert urma["classification"] == "benign" and urma["model_id"] == "m"
    assert (urma["support_claimed"], urma["support_verified"]) == (2, 0)      # egress gol, arbore necerut
    assert urma["support_unbacked"] == ["process_chain", "new_egress"]
    assert urma["totals"]["tools_empty"] == 1 and urma["totals"]["tools_success"] == 0
    assert urma["events"][1]["outcome"] == "empty"
    assert orchestrator.take_side_errors().get("support_check") == 1


# =============================================================================================
# Metricile: benign inchis fara nicio regasire reusita, suport neacoperit, pe nivel
# =============================================================================================

def _trace(tier, cls, *, success=0, empty=0, failed=0, llm_calls=1, typed=True, h=1, **extra):
    totals = {"tokens": 10, "tool_calls": success + empty + failed, "tool_errors": 0, "llm_calls": llm_calls}
    if typed:
        totals.update(tools_success=success, tools_empty=empty, tools_failed=failed, tools_unknown=0,
                      tool_result_chars=100 * success, tool_result_chars_max=100 if success else 0,
                      tool_args_out_of_case=0, output_checked=1, output_invalid=0)
    d = {"@timestamp": (NOW - timedelta(hours=h)).isoformat(), "source_path": tier, "totals": totals, **extra}
    if typed:
        d["classification"] = cls
    return d


def test_benign_fara_nicio_regasire_reusita_pe_nivel():
    traces = [
        _trace("hunt", "benign", empty=3, support_claimed=0, support_verified=0),       # inchis pe gol
        _trace("hunt", "benign", failed=1),                                             # inchis pe esec
        _trace("hunt", "benign", success=2, empty=1, support_claimed=2, support_verified=1),
        _trace("hunt", "malicious", success=4, support_claimed=3, support_verified=3),
        _trace("hunt", "benign", typed=False),                # urma veche: nu intra in numaratoare
        _trace("hunt", "benign", llm_calls=0),                # inchis de cod / cascada, fara model
        _trace("fast", "benign"),                             # Tier 1 fara unelte
        _trace("fast", "suspicious", success=1),
    ]
    by = {d["tier"]: d for d in metrics.compute([], traces, [], NOW, days=1)}
    h = by["hunt"]
    assert h["traced_cases"] == 6 and h["typed_traces"] == 5
    assert (h["benign_judged"], h["benign_zero_success"]) == (3, 2)
    assert h["benign_zero_success_rate"] == 0.6667 and h["benign_zero_tool_calls"] == 0
    assert h["success_per_case_benign"] == 0.67 and h["success_per_case_flagged"] == 4.0
    assert (h["tools_success"], h["tools_empty"], h["tools_failed"]) == (6, 4, 1)
    assert (h["support_cases"], h["support_claimed_cases"], h["support_unbacked_cases"]) == (3, 2, 1)
    assert h["support_unbacked_rate"] == 0.5
    f = by["fast"]
    assert (f["benign_judged"], f["benign_zero_success"], f["benign_zero_tool_calls"]) == (1, 1, 1)
    assert by["all"]["benign_zero_success"] == 3
    gol = metrics.compute([], [], [], NOW, days=1)[0]
    assert gol["benign_zero_success_rate"] is None and gol["benign_judged"] == 0
    assert all(not isinstance(v, (dict, list)) for d in by.values() for v in d.values())


# =============================================================================================
# 5. Digestul modelului servit: inregistrat, niciodata blocant
# =============================================================================================

TAGS = {"models": [{"name": "alt:7b", "digest": "b" * 64},
                   {"name": "qwen3:14b", "model": "qwen3:14b", "digest": "A" * 64, "size": 1}]}


def test_digestul_modelului_din_api_tags():
    assert llm_probe.model_digest(TAGS, "qwen3:14b") == "a" * 64
    assert llm_probe.model_digest(TAGS, "lipsa:1b") is None
    assert llm_probe.model_digest(None, "qwen3:14b") is None
    assert llm_probe.model_digest({"models": "gunoi"}, "qwen3:14b") is None
    # campul lipseste sau are alta forma (versiune de server necunoscuta): fara digest, fara eroare
    assert llm_probe.model_digest({"models": [{"name": "qwen3:14b"}]}, "qwen3:14b") is None
    assert llm_probe.model_digest({"models": [{"name": "qwen3:14b", "digest": 7}]}, "qwen3:14b") is None
    assert llm_probe.evaluate({"models": [{"name": "qwen3:14b"}]}, "qwen3:14b")[0] is True   # sonda tot ok


def test_schimbarea_de_digest():
    assert llm_probe.digest_change("a", "b") is True
    assert not llm_probe.digest_change(None, "b") and not llm_probe.digest_change("a", None)
    assert not llm_probe.digest_change("a", "a")


class _Http:
    def __init__(self, payload):
        self.payload = payload

    def raise_for_status(self):
        pass

    def json(self):
        return self.payload


def _sonda(monkeypatch, tmp_path, tags):
    from elasticlab.ops import absence_check as A
    docs = []
    monkeypatch.setattr(llm_probe, "STATE", tmp_path / "llm_probe.json")
    monkeypatch.setattr(llm_probe, "GEN_EVERY_MIN", 0)
    monkeypatch.setattr(llm_probe, "model_and_base", lambda: ("qwen3:14b", "http://x"))
    monkeypatch.setattr(llm_probe.requests, "get", lambda url, timeout: _Http(tags))
    monkeypatch.setattr(A, "_client", lambda key, required=False: types.SimpleNamespace(
        index=lambda index, document: docs.append(document)))
    rc = llm_probe.main()
    return rc, docs[-1]


def test_sonda_tine_digestul_si_semnaleaza_schimbarea_fara_sa_pice(monkeypatch, tmp_path):
    rc, d1 = _sonda(monkeypatch, tmp_path, TAGS)
    assert rc == 0 and d1["ok"] and d1["model_digest"] == "a" * 64 and "model_digest_changed" not in d1
    assert cycle_metrics.served_model(tmp_path / "llm_probe.json")["model_digest"] == "a" * 64
    nou = {"models": [{"name": "qwen3:14b", "digest": "c" * 64}]}
    rc, d2 = _sonda(monkeypatch, tmp_path, nou)
    assert rc == 0 and d2["ok"] is True                    # schimbarea NU e esec si nu blocheaza
    assert d2["model_digest_changed"] is True and d2["model_digest_prev"] == "a" * 64
    assert d2["consecutive_failures"] == 0
    # serverul nu mai da digest: sonda merge, ultimul digest cunoscut ramane in stare
    rc, d3 = _sonda(monkeypatch, tmp_path, {"models": [{"name": "qwen3:14b"}]})
    assert rc == 0 and d3["ok"] and "model_digest" not in d3
    sm = cycle_metrics.served_model(tmp_path / "llm_probe.json")
    assert sm["model_digest"] == "c" * 64 and sm["model_digest_tag"] == "qwen3:14b" and "model_digest_at" in sm


def test_digestul_in_ciclu_tolereaza_orice_stare(tmp_path):
    assert cycle_metrics.served_model(tmp_path / "lipsa.json") == {}
    p = tmp_path / "s.json"
    for continut in ("nu e json", "[]", '{"failures": 2}', '{"model_digest": 5}', '{"model_digest": ""}'):
        p.write_text(continut)
        assert cycle_metrics.served_model(p) == {}


# =============================================================================================
# 6. Statistica buclei invatate
# =============================================================================================

def test_wilson_mutat_in_core_acelasi_peste_tot():
    assert regression.wilson is stats.wilson and regression.WILSON_Z == stats.WILSON_Z
    assert stats.wilson(8, 10) == (0.4902, 0.9433) and stats.wilson(0, 0) is None
    assert stats.wilson_upper(0, 5) == 0.4345 and stats.wilson_upper(0, 20) == 0.1611
    assert stats.wilson_lower(10, 10) == 0.7225 and stats.wilson_upper(0, 0) is None
    assert controller.wilson_lower(19, 19) == stats.wilson_lower(19, 19, 1.96)
    with pytest.raises(ValueError):
        stats.wilson(3, 2)


def test_f_beta_cantareste_recall_ul():
    assert stats.fbeta(10, 0, 0) == 1.0 and stats.fbeta(0, 0, 0) is None and stats.fbeta(0, 5, 5) == 0.0
    assert stats.fbeta(8, 2, 2, 1.0) == 0.8                      # beta = 1 este F1
    # acelasi F1 (0.6667), dar un atac ratat costa mai mult decat o alarma falsa
    assert stats.fbeta(5, 5, 0) == 0.9091 > stats.fbeta(5, 0, 5) == 0.5263
    with pytest.raises(ValueError):
        stats.fbeta(1, 1, 1, 0)


def test_f_beta_in_porti_regresie_si_cascada():
    g = gate_metrics.gate_summary("s", {"TP": 5, "FN": 0, "TN": 3, "FP": 5}, [], commit=None, prompt_set=None,
                                  model_tag="m", started=NOW, finished=NOW)
    assert g["f_beta3"] == 0.9091 and g["passed"] is True and g["recall"] == 1.0
    gol = gate_metrics.gate_summary("s", {}, [], commit=None, prompt_set=None, model_tag="m",
                                    started=NOW, finished=NOW)
    assert gol["f_beta3"] is None
    rows = [{"outcome": o} for o in ["TP"] * 5 + ["FN"] * 5 + ["TN"] * 4]
    assert regression.metrics(rows)["f3_attack"] == 0.5263
    c = LM.confusion([("attack", False)] * 5 + [("attack", True)] * 5 + [("benign", True)] * 4)
    assert c["attack"]["f_beta3"] == 0.5263 and c["attack"]["recall"] == 0.5


def test_tabelul_de_fiabilitate():
    pairs = ([(97, True)] * 9 + [(96, False)] + [(100, True)] + [(92, True)] * 2 + [(60, False)] * 6
             + [(50, True)] + [("mare", True), (None, True), (140, True), (True, True)])
    t = {r["bin"]: r for r in stats.reliability_table(pairs)}
    assert list(t) == ["0-50", "50-70", "70-80", "80-90", "90-95", "95-100"]
    top = t["95-100"]
    assert (top["n"], top["correct"], top["observed"]) == (11, 10, 0.9091)
    assert top["conf_mean"] == 97.2 and (top["ci95_low"], top["ci95_high"]) == stats.wilson(10, 11)
    assert t["90-95"]["n"] == 2 and t["90-95"]["observed"] is None       # sub minim: doar numaratori
    assert t["90-95"]["ci95_high"] == 1.0
    assert (t["50-70"]["n"], t["50-70"]["correct"], t["50-70"]["observed"]) == (7, 1, 0.1429)   # 50 intra in 50-70
    assert t["0-50"] == {"bin": "0-50", "n": 0, "correct": 0, "conf_mean": None, "observed": None,
                         "ci95_low": None, "ci95_high": None}
    flat = stats.reliability_flat(stats.reliability_table(pairs))
    assert flat["rel_95_100_n"] == 11 and flat["rel_95_100_observed"] == 0.9091 and len(flat) == 36
    with pytest.raises(ValueError):
        stats.reliability_table([], edges=(0, 50, 50))


def _v(outcome, conf, tier="fast"):
    return {"@timestamp": (NOW - timedelta(hours=1)).isoformat(), "source_path": tier,
            "label_source": "human", "label_outcome": outcome, "confidence": conf}


def test_instantaneul_are_fiabilitate_si_f_beta_doar_pe_etichete_umane():
    v = ([_v("TN", 95)] * 6 + [_v("FN", 96)] + [_v("TP", 80)] * 3 + [_v("FP", 55)]
         + [{**_v("TN", 99), "label_source": "auto"}, {k: x for k, x in _v("TP", 99).items() if k != "confidence"}])
    d = {x["tier"]: x for x in metrics.compute([], [], v, NOW, days=1)}["fast"]
    assert (d["labeled"], d["TP"], d["FN"]) == (12, 4, 1)
    assert d["f_beta3"] == stats.fbeta(4, 1, 1) and d["missed_attack_rate_upper95"] == stats.wilson_upper(1, 5)
    assert (d["rel_95_100_n"], d["rel_95_100_correct"], d["rel_95_100_observed"]) == (7, 6, 0.8571)
    assert d["rel_80_90_n"] == 3 and d["rel_80_90_observed"] is None and d["rel_50_70_n"] == 1
    assert sum(d[f"rel_{b}_n"] for b in ("0_50", "50_70", "70_80", "80_90", "90_95", "95_100")) == 11


# ---- esantionul de control: fara masuratoarea circulara ----

def _ctrl(bid, step, gt=None):
    return {"@timestamp": NOW.isoformat(), "classification": "benign", "ground_truth": gt,
            "cascade": {"control_sample": True, "bucket_id": bid, "step": step, "would_close": True}}


def test_esantionul_de_control_nu_se_judeca_fata_de_consensul_care_l_a_provocat():
    b = {"B1": {"consensus": "benign"}, "B2": {"consensus": "benign"}, "B3": {"consensus": "attack"},
         "B4": {"consensus": "none"}}
    # faza 29: documentele vechi (attack/benign) se citesc; eticheta intoarsa e decizia (escalate/drop)
    assert L.control_label(_ctrl("B1", "human_label"), b) is None            # circular: nejudecat
    assert L.case_label(_ctrl("B1", "human_label"), b) == "drop"             # (vechea masuratoare)
    assert L.control_label(_ctrl("B1", "human_label", gt="benign"), b) == "drop"     # eticheta CAZULUI
    assert L.control_label(_ctrl("B1", "human_label", gt="attack"), b) == "escalate"
    assert L.control_label(_ctrl("B3", "human_label"), b) == "escalate"      # consens schimbat dupa
    assert L.control_label(_ctrl("B2", "model"), b) == "drop"                # pasul 3: independent
    assert L.control_label(_ctrl("B4", "model"), b) is None
    rows = ([_ctrl("B1", "human_label")] * 6 + [_ctrl("B1", "human_label", gt="benign")]
            + [_ctrl("B2", "model")] * 4 + [_ctrl("B4", "model")] * 3
            + [{"@timestamp": NOW.isoformat(), "cascade": {"bucket_id": "B3", "step": "model"}}])
    rep = L.control_report(rows, b)
    assert rep == {"cases": 14, "labeled": 5, "unlabeled": 3, "circular": 6, "disagreements": 0,
                   "disagreement_rate": 0.0, "disagreement_upper95": stats.wilson_upper(0, 5)}
    assert rep["disagreement_upper95"] == 0.4345          # "0 din 5" nu inseamna 0
    assert L.control_report([], b)["disagreement_upper95"] is None


def test_active_stats_numara_doar_cazurile_de_control_judecate():
    b = {"B1": {"consensus": "benign"}, "B2": {"consensus": "benign"}}
    act = TC.rec("a", ModelState.ACTIVE, ever=True)
    rows = [_ctrl("B1", "human_label")] * 30 + [_ctrl("B2", "model")] * 3 + [_ctrl("B2", "model", gt="attack")]
    st = L.active_stats(rows, [], b, act, 0, True)
    # inainte: 34 "etichetate", 1 dezacord = 2.9% (sub prag); acum doar cele 4 care masoara ceva
    assert (st.control_labeled, st.control_disagreements) == (4, 1)
    inp = TC.ready(active=act, shadow=None, active_stats=st)
    assert any("esantionul de control 1/4" in r for r in controller.demotion_reasons(inp))


# ---- validarea de acum a umbrei: fara grupurile pe care s-a antrenat ----

def test_validarea_nevazuta():
    s = TC.samples()
    art = TC.classifier.train(TC.P.id, 1, TC.P.decision_points, s[:10], TC.P.thresholds)
    assert L.unseen_validation(art, s[5:15]) == s[10:15]
    assert L.unseen_validation(art, s[:10]) == []
    assert L.unseen_validation(None, s) == [] and L.unseen_validation({"labeled": "x"}, s) == []
    assert L.unseen_validation({"labeled": [7]}, s) == []


def _pipeline_cu_umbra(tmp_path, monkeypatch, train_on):
    s = TC.samples()
    train, val = TC.classifier.split_by_bucket(s)
    art = TC.classifier.train(TC.P.id, 1, TC.P.decision_points, train_on(s, train, val), TC.P.thresholds)
    h = M.save_artifact(tmp_path, art)
    m = M.empty_manifest()
    M.upsert(m, TC.rec("b", ModelState.SHADOW).model_copy(update={"model_hash": h}))
    vazut = {}
    real = controller.step
    monkeypatch.setattr(L.controller, "step", lambda inp: (vazut.update(inp=inp), real(inp))[1])
    rep = L.run_pipeline(TC.FakeES(TC.bucket_docs(s)), TC.P, now=TC.NOW, root=tmp_path, manifest=m,
                         effects=L.Effects(tmp_path, write=False), train=True)
    return rep, vazut["inp"], art, val


def test_umbra_antrenata_pe_validare_nu_mai_e_masurata_pe_ea(tmp_path, monkeypatch):
    # umbra a vazut TOATE grupurile (si pe cele mai noi): nicio masuratoare "de acum" nu e curata
    rep, inp, _art, val = _pipeline_cu_umbra(tmp_path, monkeypatch, lambda s, train, val: s)
    assert rep["shadow_validation_now"] == {"validation": len(val), "unseen": 0, "excluded_trained": len(val)}
    assert inp.shadow_validation_now is None


def test_umbra_e_masurata_doar_pe_grupurile_nevazute(tmp_path, monkeypatch):
    # umbra a vazut antrenarea + jumatate din validarea de acum
    half = lambda s, train, val: train + val[: len(val) // 2]      # noqa: E731
    rep, inp, art, val = _pipeline_cu_umbra(tmp_path, monkeypatch, half)
    rest = val[len(val) // 2:]
    assert rep["shadow_validation_now"] == {"validation": len(val), "unseen": len(rest),
                                            "excluded_trained": len(val) - len(rest)}
    assert inp.shadow_validation_now == TC.classifier.evaluate(art, rest)
    assert inp.shadow_validation_now.n == len(rest) < len(val)


def test_fiabilitatea_modelului_invatat_in_metricile_pipeline_ului():
    b = {"B1": {"consensus": "benign"}, "B2": {"consensus": "attack"}}
    row = lambda bid, conf, dec="benign", h="m" * 64: {      # noqa: E731
        "cascade": {"bucket_id": bid, "model_hash": h, "decision": dec, "confidence": conf, "step": "model"}}
    rows = [row("B1", 97)] * 5 + [row("B2", 96)] + [row("B1", 70, dec="uncertain")] + [row("B1", 99, h=None)]
    m = L.pipeline_metrics(rows, b)
    top = m["reliability_benign"][-1]
    assert (top["bin"], top["n"], top["correct"], top["observed"]) == ("95-100", 6, 5, 0.8333)
    assert sum(r["n"] for r in m["reliability_benign"]) == 6 and "f_beta3" in m["cascade"]["attack"]


# =============================================================================================
# Documentul type=cycle
# =============================================================================================

def test_observatiile_au_mereu_cheile_de_baza():
    obs = tracing.take_observations()
    assert set(obs) == set(tracing._OBS_BASE) and not any(obs.values())

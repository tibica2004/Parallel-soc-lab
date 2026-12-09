"""Faza 33: maparea verdict SOC + alerta -> waf-decision/1 (ops/wafm_map.py), pura.

Fiecare decizie construita trece si prin schema JSON a Manager-ului (jsonschema), nu doar prin modelul
Pydantic al SOC-ului: doua validari independente.
"""
from __future__ import annotations

from datetime import timedelta

import pytest

from elasticlab.ops import wafm_map as M
from wafm_fakes import (ALERTS_INDEX, NOW, assert_schema_valid, human_label, iso, modsec_alert, process_alert,
                        sqli_alert, verdict)


def _alerts(**docs) -> dict:
    return {k: (ALERTS_INDEX, v) for k, v in docs.items()}


def _one(vdoc, alerts, *, kind="system", vid="vid-1", **kw):
    out = M.build(vdoc, vid, alerts, kind=kind, now=NOW, **kw)
    ok = [b for b in out if b.decision is not None]
    for b in ok:
        assert_schema_valid(b.decision.body())
    return out, ok


# ------------------------------------------------------------------ cele trei decizii

def test_escalate_verdict_malitios_fast():
    out, ok = _one(verdict(), _alerts(**{"a-sqli-1": sqli_alert()}))
    assert len(out) == len(ok) == 1
    body = ok[0].decision.body()
    d, ev = body["decision"], body["event"]
    assert d == {"source": "soc", "job_id": "soc-tier1", "event_id": "vid-1:a-sqli-1", "result": "escalate",
                 "result_label": "Escalate", "confidence_score": 0.93, "bucket_id": "b-web-sqli-srv-web1",
                 "decided_at": "2026-12-09T11:58:00.000Z"}
    assert ev["@timestamp"] == "2026-12-09T11:55:00.000Z"          # original_time, nu @timestamp-ul alertei
    assert ev["host"] == {"name": "srv-web1"}                       # litere mici
    assert ev["rule"] == {"name": "soc-web-sqli-attempt"}           # rule_id-ul SOC, nu numele din Kibana
    assert ev["alert"] == {"id": "a-sqli-1", "index": ALERTS_INDEX}
    assert ev["source"] == {"ip": "203.0.113.7"}
    assert ev["http"] == {"request": {"method": "GET"}, "response": {"status_code": 200}}
    assert ev["attack"] == {"type": "sqli", "arg": "p"}             # argumentul cu tokeni de injectie
    assert ev["threat"] == {"technique": {"id": ["T1190"]}}
    assert "narrative" not in str(body) and "Text liber" not in str(body)   # textul modelului nu pleaca
    assert body["summary"] == "SOC: verdict malicious, cale fast -> escalate"


@pytest.mark.parametrize("cls,action,path,label,job", [
    ("suspicious", "escalate_human", "hunt", "Escalate", "soc-tier2"),
    ("benign", "close", "fast", "Drop", "soc-tier1"),
    ("benign", "escalate_human", "fast", "Investigate", "soc-tier1"),
    ("undetermined", "escalate_human", "correlate", "Investigate", "soc-correlate"),
])
def test_clasificare_si_actiune_dau_eticheta_si_jobul(cls, action, path, label, job):
    _, ok = _one(verdict(classification=cls, action=action, path=path, confidence=71),
                 _alerts(**{"a-sqli-1": sqli_alert()}))
    d = ok[0].decision.body()["decision"]
    assert (d["result_label"], d["job_id"], d["confidence_score"]) == (label, job, 0.71)
    assert d["result"] == label.lower()


def test_cascada_aplicata_e_drop_al_cascadei_cu_outlier():
    v = verdict(classification="benign", action="close", cascade={"applied": True, "outlier": False})
    _, ok = _one(v, _alerts(**{"a-sqli-1": sqli_alert()}))
    d = ok[0].decision.body()["decision"]
    assert (d["job_id"], d["result_label"], d["outlier"]) == ("soc-cascade", "Drop", False)


def test_cascada_doar_in_umbra_nu_e_decizie():
    # would_close in umbra: verdictul scris (malicious) ramane decizia
    v = verdict(cascade={"would_close": True, "applied": False, "mode": "shadow", "outlier": True})
    _, ok = _one(v, _alerts(**{"a-sqli-1": sqli_alert()}))
    d = ok[0].decision.body()["decision"]
    assert (d["job_id"], d["result_label"], d["outlier"]) == ("soc-tier1", "Escalate", True)


def test_motivele_cascadei_conteaza_doar_cand_au_escaladat_efectiv():
    c = {"reasons": ["model_investigate_likely"], "applied_reasons": True}
    _, ok = _one(verdict(classification="malicious", cascade=c), _alerts(**{"a-sqli-1": sqli_alert()}))
    assert ok[0].decision.body()["decision"]["result_label"] == "Investigate"
    c = {"reasons": ["model_investigate_likely"], "applied_reasons": False}
    _, ok = _one(verdict(classification="malicious", cascade=c), _alerts(**{"a-sqli-1": sqli_alert()}))
    assert ok[0].decision.body()["decision"]["result_label"] == "Escalate"


# ------------------------------------------------------------------ eticheta omului

@pytest.mark.parametrize("gt,label", [("attack", "Escalate"), ("benign", "Drop"), ("investigate", "Investigate")])
def test_eticheta_umana_e_decizie_proprie(gt, label):
    at = NOW - timedelta(minutes=1)
    v = human_label(verdict(classification="benign", action="close"), gt, at)
    _, ok = _one(v, _alerts(**{"a-sqli-1": sqli_alert()}), kind="human")
    d = ok[0].decision.body()["decision"]
    assert d["job_id"] == "soc-human" and d["result_label"] == label and d["confidence_score"] == 1.0
    assert d["decided_at"] == "2026-12-09T11:59:00.000Z" and d["result"].startswith("human-")
    # verdictul sistemului ramane separat (alt job, alt decided_at -> alta cheie)
    _, sys_ok = _one(v, _alerts(**{"a-sqli-1": sqli_alert()}))
    assert sys_ok[0].key != ok[0].key and sys_ok[0].decision.body()["decision"]["job_id"] == "soc-tier1"


def test_fara_eticheta_umana_sau_eticheta_automata_nu_e_decizie_umana():
    out, ok = _one(verdict(), _alerts(**{"a-sqli-1": sqli_alert()}), kind="human")
    assert not ok and out[0].reason
    v = {**verdict(), "ground_truth": "attack", "label_source": "model", "labeled_at": iso(NOW)}
    _, ok = _one(v, _alerts(**{"a-sqli-1": sqli_alert()}), kind="human")
    assert not ok


def test_reetichetarea_e_alta_decizie():
    base = verdict()
    a = _one(human_label(base, "attack", NOW - timedelta(minutes=9)), _alerts(**{"a-sqli-1": sqli_alert()}),
             kind="human")[1][0]
    b = _one(human_label(base, "benign", NOW - timedelta(minutes=3)), _alerts(**{"a-sqli-1": sqli_alert()}),
             kind="human")[1][0]
    assert a.key != b.key and a.decision.decision.event_id == b.decision.decision.event_id


# ------------------------------------------------------------------ idempotenta

def test_cheia_si_continutul_sunt_stabile_la_reconstruire():
    al = _alerts(**{"a-sqli-1": sqli_alert()})
    a = _one(verdict(), al)[1][0]
    b = M.build(verdict(), "vid-1", al, kind="system", now=NOW + timedelta(hours=3))[0]
    assert a.key == b.key and a.decision.body() == b.decision.body()
    assert len(a.key) == 64


def test_cheia_depinde_de_job_eveniment_si_moment():
    al = _alerts(**{"a-sqli-1": sqli_alert(), "a-sqli-2": sqli_alert(ip="203.0.113.8")})
    keys = {b.key for b in _one(verdict(alerts=("a-sqli-1", "a-sqli-2")), al)[1]}
    keys |= {b.key for b in _one(verdict(at=NOW - timedelta(minutes=1)), al)[1]}
    keys |= {b.key for b in _one(verdict(path="hunt"), al)[1]}
    assert len(keys) == 4


def test_event_id_pentru_id_uri_automate_es():
    assert M.event_id_for("-AbC_1", "x1") == "v-AbC_1:x1"
    assert M.event_id_for("ok-id", "_alerta") == "ok-id:_alerta"
    long_v = M.event_id_for("a" * 200, "x")
    assert M.event_id_for("a" * 200, "x") == long_v and len(long_v) <= 128
    weird = M.event_id_for("v1", "are spatii/si slash")
    assert weird.startswith("v1:") and M.W.ident_ok(weird)


# ------------------------------------------------------------------ fapte: ModSecurity, prag, omisiuni

def test_modsecurity_xss_blocata_fara_campuri_ecs():
    _, ok = _one(verdict(alerts=("a-ms",)), _alerts(**{"a-ms": modsec_alert(blocked=True)}))
    ev = ok[0].decision.body()["event"]
    assert ev["waf"] == {"engine": "modsecurity2", "rule_ids": [941100, 949110], "blocked": True}
    assert ev["attack"] == {"type": "xss", "arg": "q"}
    assert ev["source"] == {"ip": "198.51.100.23"} and ev["url"] == {"path": "/search.php"}
    assert ev["rule"] == {"name": "soc-modsec-anomaly"}


def test_modsecurity_detectiononly_nu_e_blocata():
    _, ok = _one(verdict(alerts=("a-ms",)), _alerts(**{"a-ms": modsec_alert(blocked=False)}))
    assert ok[0].decision.body()["event"]["waf"]["blocked"] is False


def test_ip_din_pragul_alertei_de_tip_threshold():
    al = {"@timestamp": iso(NOW - timedelta(minutes=3)), "kibana.alert.rule.rule_id": "soc-http-auth-bruteforce",
          "host": {"name": "srv-web1"},
          "kibana.alert.threshold_result.terms": [{"field": "source.ip", "value": "::ffff:198.51.100.9"}]}
    _, ok = _one(verdict(alerts=("a-bf",)), _alerts(**{"a-bf": al}))
    ev = ok[0].decision.body()["event"]
    assert ev["source"] == {"ip": "198.51.100.9"} and ev["attack"] == {"type": "bruteforce"}


def test_campurile_invalide_se_omit_nu_se_repara():
    a = sqli_alert()
    a["user_agent"]["original"] = "rau‮text"                 # bidi
    a["http"]["response"]["status_code"] = 999
    a["url"]["domain"] = "nu e domeniu"
    a["source"]["ip"] = "10.0.0.010"
    _, ok = _one(verdict(), _alerts(**{"a-sqli-1": a}))
    ev = ok[0].decision.body()["event"]
    assert "user_agent" not in ev and "response" not in ev["http"] and "domain" not in ev["url"]
    assert "source" not in ev


def test_argument_ambiguu_nu_se_ghiceste():
    q = "a=1%27%20union%20select%201&b=2%27%20or%201=1"
    _, ok = _one(verdict(), _alerts(**{"a-sqli-1": sqli_alert(query=q)}))
    assert ok[0].decision.body()["event"]["attack"] == {"type": "sqli"}


def test_alertele_ne_web_si_cele_lipsa_nu_dau_decizii():
    al = _alerts(**{"a-p": process_alert(), "a-sqli-1": sqli_alert()})
    out, ok = _one(verdict(alerts=("a-p", "lipsa", "a-sqli-1")), al)
    assert [b.alert_id for b in ok] == ["a-sqli-1"] and len(out) == 1
    assert _one(verdict(alerts=("a-p",)), al)[0] == []


def test_dovezile_din_alti_indici_nu_conteaza():
    v = verdict()
    v["evidence_refs"] = [{"index": "logs-apache.access-default", "doc_id": "a-sqli-1"}]
    assert M.build(v, "vid-1", _alerts(**{"a-sqli-1": sqli_alert()}), kind="system", now=NOW) == []


def test_gazda_lipsa_sau_invalida_refuza_alerta():
    a = sqli_alert(host="srv_web1")
    out, ok = _one(verdict(), _alerts(**{"a-sqli-1": a}))
    assert not ok and out[0].reason == "host.name lipsa sau invalid"


def test_lista_de_gazde_wafm_hosts():
    al = _alerts(**{"a-sqli-1": sqli_alert()})
    out, ok = _one(verdict(), al, hosts=frozenset({"srv-web2"}))
    assert not ok and out[0].reason == "gazda in afara WAFM_HOSTS"
    assert _one(verdict(), al, hosts=frozenset({"srv-web1"}))[1]


def test_plafonul_de_evenimente_per_verdict():
    ids = tuple(f"a{i}" for i in range(15))
    al = _alerts(**{i: sqli_alert() for i in ids})
    assert len(_one(verdict(alerts=ids), al)[1]) == M.MAX_EVENTS_PER_VERDICT
    assert len(_one(verdict(alerts=ids), al, max_events=3)[1]) == 3


# ------------------------------------------------------------------ ferestrele de timp ale Manager-ului

def test_verdict_prea_vechi_sau_din_viitor():
    al = _alerts(**{"a-sqli-1": sqli_alert(at=NOW - timedelta(days=9))})
    out, ok = _one(verdict(at=NOW - timedelta(days=8)), al)
    assert not ok and "max_age" in out[0].reason
    out, ok = _one(verdict(at=NOW + timedelta(minutes=30)), _alerts(**{"a-sqli-1": sqli_alert()}))
    assert not ok and out[0].reason == "decizie in viitor"


def test_decizia_inaintea_evenimentului_e_refuzata():
    al = _alerts(**{"a-sqli-1": sqli_alert(at=NOW - timedelta(minutes=1))})
    out, ok = _one(verdict(at=NOW - timedelta(minutes=20)), al)
    assert not ok and out[0].reason == "decizia e inaintea evenimentului"


def test_verdict_fara_incredere_sau_clasificare():
    al = _alerts(**{"a-sqli-1": sqli_alert()})
    assert _one(verdict(confidence=None), al)[0][0].reason == "verdict fara incredere valida"
    assert _one(verdict(classification="ceva"), al)[0][0].reason == "verdict fara decizie citibila"


def test_identificatorul_grupului_invalid_se_omite():
    _, ok = _one(verdict(bucket="grup cu spatii"), _alerts(**{"a-sqli-1": sqli_alert()}))
    assert "bucket_id" not in ok[0].decision.body()["decision"]


def test_familiile_crs_si_tipul_atacului():
    assert [k.value for k in M.crs_kinds([942100, 941110, 930120, 932160, 913100, 949110])] == \
        ["sqli", "xss", "lfi", "rce", "scanner"]
    assert M.crs_kinds([949110, 980130]) == []

"""Faza 33: contractul waf-decision/1 (contracts/waf_decision.py) fata de schema JSON a WAF Manager-ului.

Copia schemei din pachet trebuie sa fie exact cea de la SCHEMA_SOURCE (sha256), si, cand depozitul
waf-manager exista pe masina (doar pe statia omului), identica cu a lui: o deriva = test picat, nu tacere.
"""
from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path

import pytest
from pydantic import ValidationError

from elasticlab.contracts import waf_decision as WD
from wafm_fakes import assert_schema_valid, schema_validator

MANAGER_REPO = Path(os.environ.get("WAF_MANAGER_REPO", str(Path.home() / "src" / "waf-manager")))
EXAMPLE = {
    "format": "waf-decision/1",
    "decision": {"source": "soc", "job_id": "soc-tier1", "event_id": "v-20261208-0001", "result": "escalate",
                 "result_label": "Escalate", "confidence_score": 0.93, "bucket_id": "b-web-sqli-srv-web1",
                 "decided_at": "2026-12-07T10:15:03Z"},
    "event": {"@timestamp": "2026-12-07T10:14:58Z",
              "alert": {"id": "f3c1a9e07b2d4c55", "index": ".alerts-security.alerts-default"},
              "rule": {"name": "soc-web-sqli-attempt"}, "threat": {"technique": {"id": ["T1190"]}},
              "host": {"name": "srv-web1"}, "source": {"ip": "10.10.0.20"},
              "url": {"domain": "srv1.licenta.dev", "path": "/index.php", "query": "p=1%27%20OR%201=1--"},
              "http": {"request": {"method": "GET"}, "response": {"status_code": 200}},
              "user_agent": {"original": "sqlmap/1.8.11#stable (https://sqlmap.org)"},
              "waf": {"engine": "modsecurity2", "rule_ids": [942100, 949110], "blocked": False},
              "attack": {"type": "sqli", "arg": "p"}},
    "summary": "Injectie SQL pe parametrul p, unealta sqlmap, WAF in DetectionOnly."}


def _minimal(**dec) -> dict:
    d = {"source": "soc", "job_id": "soc-tier1", "event_id": "v1:a1", "result_label": "Drop",
         "confidence_score": 0.5, "decided_at": "2026-12-09T10:00:00.000Z"} | dec
    return {"format": "waf-decision/1", "decision": d,
            "event": {"@timestamp": "2026-12-09T09:59:00.000Z", "host": {"name": "srv-web1"}}}


def test_copia_schemei_are_amprenta_declarata():
    assert hashlib.sha256(WD.SCHEMA_FILE.read_bytes()).hexdigest() == WD.SCHEMA_SHA256
    schema = json.loads(WD.SCHEMA_FILE.read_text(encoding="utf-8"))
    assert schema["properties"]["format"]["const"] == WD.FORMAT
    assert "205d670" in WD.SCHEMA_SOURCE


def test_copia_schemei_identica_cu_depozitul_managerului():
    src = MANAGER_REPO / "schema" / "waf-decision-v1.json"
    if not src.exists():
        pytest.skip("depozitul waf-manager nu e pe aceasta masina (WAF_MANAGER_REPO)")
    assert src.read_bytes() == WD.SCHEMA_FILE.read_bytes(), \
        "schema Manager-ului s-a schimbat: actualizeaza copia, SCHEMA_SOURCE si SCHEMA_SHA256"


def test_exemplul_managerului_trece_si_ramane_identic():
    assert_schema_valid(EXAMPLE)
    assert WD.WafDecision.model_validate(EXAMPLE).body() == EXAMPLE


def test_exemplele_din_depozitul_managerului():
    ex = MANAGER_REPO / "examples"
    if not ex.is_dir():
        pytest.skip("depozitul waf-manager nu e pe aceasta masina")
    soc = [p for p in sorted(ex.glob("*.json")) if json.loads(p.read_text())["decision"]["source"] == "soc"]
    assert soc
    for p in soc:
        doc = json.loads(p.read_text())
        assert WD.WafDecision.model_validate(doc).body() == doc, p.name


@pytest.mark.parametrize("bad", [
    {"decision": {"extra": 1}},                         # camp necunoscut
    {"decision": {"source": "arcanna"}},                # sursa SOC-ului e fixa
    {"decision": {"result_label": "Close"}},
    {"decision": {"confidence_score": 1.5}},
    {"decision": {"job_id": "-incepe-cu-minus"}},
    {"decision": {"event_id": "are spatiu"}},
    {"decision": {"decided_at": "2026-12-09 10:00:00Z"}},
    {"event": {"host": {"name": "srv_web1"}}},
    {"event": {"source": {"ip": "10.0.0.010"}}},        # IP necanonic
    {"event": {"user_agent": {"original": "a‮b"}}},  # caracter de format (bidi)
    {"event": {"url": {"path": "/a\nb"}}},              # caracter de control
    {"event": {"attack": {"type": "rfi"}}},
])
def test_modelul_refuza_ce_refuza_managerul(bad):
    doc = _minimal()
    for part, fields in bad.items():
        for k, v in fields.items():
            doc[part][k] = v
    with pytest.raises(ValidationError):
        WD.WafDecision.model_validate(doc)


def test_schema_refuza_si_ea_campurile_necunoscute_si_null():
    v = schema_validator()
    doc = _minimal()
    assert not list(v.iter_errors(doc))
    assert list(v.iter_errors(doc | {"extra": 1}))
    bad = json.loads(json.dumps(doc))
    bad["decision"]["bucket_id"] = None
    assert list(v.iter_errors(bad))


def test_corpul_omite_campurile_absente_si_foloseste_aliasul():
    body = WD.WafDecision.model_validate(_minimal(bucket_id=None)).body()   # None -> omis, nu null
    assert "@timestamp" in body["event"] and "timestamp" not in body["event"]
    assert "bucket_id" not in body["decision"] and "summary" not in body
    assert_schema_valid(body)


def test_ajutoarele_de_forma():
    assert WD.canonical_ip("::ffff:203.0.113.7") == "203.0.113.7"
    assert WD.canonical_ip("2001:DB8::1") == "2001:db8::1"
    assert WD.canonical_ip("10.0.0.010") is None and WD.canonical_ip("x") is None
    assert WD.format_date(datetime(2026, 12, 9, 10, 0, 0, 123456, tzinfo=timezone.utc)) == "2026-12-09T10:00:00.123Z"
    assert WD.parse_date("2026-12-09T12:00:00+02:00") == datetime(2026, 12, 9, 10, tzinfo=timezone.utc)
    # parse_date citeste ce scrie Elasticsearch (ingaduitor); ce PLEACA trece prin format_date
    assert WD.parse_date("2026-12-09T10:00:00") == datetime(2026, 12, 9, 10, tzinfo=timezone.utc)
    assert WD.parse_date("ieri") is None and WD.parse_date(None) is None
    assert WD.ident_ok("vid-1:a-1") and not WD.ident_ok("a\n") and not WD.ident_ok("x" * 129)
    assert WD.hostname_ok("srv-web1") and not WD.hostname_ok("-srv") and not WD.hostname_ok("srv_web1")
    assert not WD.text_ok("a​b", 10) and WD.text_ok("ăîș", 10)

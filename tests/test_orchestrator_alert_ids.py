"""Regresie (gasit in faza 33): cazul (soc-cases.alert_ids) pierdea legatura cu alertele. Orchestratorul
filtra evidence_refs cu `startswith(".alerts")`, dar `_index`-ul real al alertelor citite e indexul
concret `.internal.alerts-security.alerts-default-NNNNNN`, deci alert_ids ramanea gol si inchiderea
automata (ops/kibana_close.py ia alertele din caz) nu avea ce inchide."""
from __future__ import annotations

import types
import uuid
from datetime import datetime, timezone

from elasticlab.apps import orchestrator
from elasticlab.contracts.schemas import EvidenceRef, Verdict
from elasticlab.ops import kibana_close, wafm_map
from elasticlab.store import cases

T0 = datetime(2026, 12, 10, 12, 0, tzinfo=timezone.utc)
CONCRET = ".internal.alerts-security.alerts-default-000001"


def _ref(index: str, doc_id: str) -> EvidenceRef:
    return EvidenceRef(index=index, doc_id=doc_id, timestamp=T0)


def _verdict(refs: list[EvidenceRef]) -> Verdict:
    return Verdict(investigation_id=str(uuid.uuid4()), source_path="fast", entity_type="host",
                   entity_id="srv-web1", classification="suspicious", confidence=95, rarity_score=0.0,
                   model_id="m", evidence_refs=refs)


def test_indexul_concret_al_alertelor_e_acceptat():
    refs = [_ref(CONCRET, "a-1"), _ref(".alerts-security.alerts-default", "a-2"),
            _ref("logs-endpoint.events.process-default", "p-1"), _ref("verdicts-history", "v-1"),
            _ref(".internal.alerts-observability.logs.alerts-default-000001", "o-1"),
            _ref(".alertsX", "x-1")]
    assert orchestrator.case_alert_ids(refs, cases.MAX_ALERTS) == ["a-1", "a-2"]


def test_limita_alertelor_pe_caz():
    refs = [_ref(CONCRET, f"a-{i}") for i in range(cases.MAX_ALERTS + 5)]
    assert len(orchestrator.case_alert_ids(refs, cases.MAX_ALERTS)) == cases.MAX_ALERTS


def test_prefixele_sunt_aceleasi_ca_la_inchiderea_automata_si_emitator():
    assert set(orchestrator.ALERT_INDEX_PREFIXES) == set(kibana_close.ALERT_INDEX_PREFIXES) \
        == set(wafm_map.ALERTS_PREFIXES)


def test_cazul_primeste_alertele_din_indexul_concret(monkeypatch):
    got = {}
    monkeypatch.setattr(orchestrator, "_CASES_ES", object())
    monkeypatch.setattr(cases, "upsert_from_verdict", lambda es, v, tier, now, **kw: got.update(kw))
    v = _verdict([_ref(CONCRET, "a-1"), _ref("logs-endpoint.events.process-default", "p-1")])
    esc = types.SimpleNamespace(reasons=[], escalate=True)
    orchestrator._upsert_case(v, T0, {"origin": "RAPID", "rule_name": "R"}, esc, None)
    assert got["alert_ids"] == ["a-1"] and got["host"] == "srv-web1"

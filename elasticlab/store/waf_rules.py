"""Faza 29 (waf-generare): citirea regulilor WAF (soc-waf-rules). Scrierile trec prin store/writer.py.

Documentul unei reguli = campurile contractului WafRule (contracts/waf.py) + campuri ale depozitului:
  kind="rule", dedup_key, updated_at, history (tranzitiile), meta (ip-urile si grupurile dovezilor,
  loviturile in enforce, ultimele "ar fi facut"), unknown_hits_shadow.
`to_rule` intoarce DOAR WafRule (ce trece spre livrare); restul ramane al depozitului.

Interogari Query DSL cu term/terms/range (principiul 3); identificatorii sunt validati inainte.
"""
from __future__ import annotations

import re
from datetime import datetime

from elasticlab.contracts.waf import (ACTIVE_STATES, TARGET_RE, WAF_PROPOSAL_ID_RE, WafRule,
                                      WafState)
from elasticlab.store.writer import WAF_RULES_IDX

RULE_FIELDS = frozenset(WafRule.model_fields)
LIST_MAX = 2000
OPEN_STATES = (WafState.PROPOSED, WafState.APPROVED, WafState.SHADOW, WafState.ENFORCE)
_RULE = {"term": {"kind": "rule"}}


def valid_id(proposal_id: str) -> bool:
    return bool(re.match(WAF_PROPOSAL_ID_RE, proposal_id or ""))


def to_rule(doc: dict, context: dict | None = None) -> WafRule:
    """Documentul din index -> WafRule validat (ValidationError pe un document stricat). Faza 30:
    `context` = contextul de validare al contractului (contracts/waf.waf_context / waf_read_context)."""
    return WafRule.model_validate({k: v for k, v in doc.items() if k in RULE_FIELDS}, context=context)


def load(es, proposal_id: str) -> tuple[dict, int, int] | None:
    """(document, seq_no, primary_term) sau None (id invalid sau inexistent)."""
    if es is None or not valid_id(proposal_id):
        return None
    from elasticsearch import NotFoundError
    try:
        got = es.get(index=WAF_RULES_IDX, id=proposal_id)
    except NotFoundError:
        return None
    src = got.get("_source") or {}
    if src.get("kind") != "rule":
        return None
    return src, got["_seq_no"], got["_primary_term"]


def _states(states) -> list[str]:
    return [getattr(s, "value", s) for s in states]


def list_rules(es, states=None, target: str | None = None, size: int = LIST_MAX,
               with_meta: bool = False) -> list:
    """Regulile, in ordinea rule_id. `states` = filtru pe stare; `target` = regulile tintei SI cele
    "all". Cu with_meta: (document, seq_no, primary_term)."""
    filt: list[dict] = [_RULE]
    if states is not None:
        filt.append({"terms": {"state": _states(states)}})
    if target is not None:
        if not re.match(TARGET_RE, target):
            return []
        filt.append({"terms": {"target": sorted({target, "all"})}})
    r = es.search(index=WAF_RULES_IDX, size=min(size, LIST_MAX), sort=[{"rule_id": "asc"}],
                  query={"bool": {"filter": filt}}, seq_no_primary_term=with_meta)
    hits = (r.get("hits") or {}).get("hits") or []
    if with_meta:
        return [(h["_source"], h.get("_seq_no"), h.get("_primary_term")) for h in hits]
    return [h["_source"] for h in hits]


def active_for_target(es, target: str, context: dict | None = None) -> list[WafRule]:
    """Regulile active (shadow + enforce) ale unei tinte, ca WafRule: ce intra in pachetul ei
    (folosit de livrare). Un document stricat e sarit, nu opreste pachetul."""
    out = []
    for d in list_rules(es, states=ACTIVE_STATES, target=target):
        try:
            out.append(to_rule(d, context))
        except Exception:  # noqa: BLE001 — documentul stricat nu intra in pachet
            continue
    return out


def by_dedup(es, keys: list[str], since: datetime | None = None) -> list[dict]:
    """Regulile cu aceeasi cheie de deduplicare (orice stare); cu `since`, doar cele create sau
    schimbate de atunci. Cheile sunt hash-uri hex calculate de cod."""
    keys = [k for k in keys if isinstance(k, str) and re.fullmatch(r"[0-9a-f]{64}", k)]
    if not keys:
        return []
    filt: list[dict] = [_RULE, {"terms": {"dedup_key": sorted(set(keys))}}]
    if since is not None:
        filt.append({"range": {"updated_at": {"gte": since.isoformat()}}})
    r = es.search(index=WAF_RULES_IDX, size=LIST_MAX, query={"bool": {"filter": filt}})
    return [h["_source"] for h in (r.get("hits") or {}).get("hits") or []]


def created_since(es, since: datetime) -> int:
    """Cate propuneri s-au creat de la `since` (plafonul zilnic)."""
    r = es.count(index=WAF_RULES_IDX, query={"bool": {"filter": [
        _RULE, {"range": {"created_at": {"gte": since.isoformat()}}}]}})
    return int(r.get("count") or 0)


def max_rule_id(es) -> int:
    """Cel mai mare rule_id dat vreodata (0 daca indexul e gol): pragul de jos al alocarii."""
    r = es.search(index=WAF_RULES_IDX, size=0, query={"bool": {"filter": [_RULE]}},
                  aggs={"m": {"max": {"field": "rule_id"}}})
    v = ((r.get("aggregations") or {}).get("m") or {}).get("value")
    return int(v) if isinstance(v, (int, float)) else 0

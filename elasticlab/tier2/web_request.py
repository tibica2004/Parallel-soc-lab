"""Faza 34: faptele cererii HTTP corelate pentru Tier 2 (diagrama: Defend <-> request-ul HTTP).

Cand cazul e un proces pornit de serverul web (podeaua web_exec_floor), Tier 2 primeste in context
`web_request`: daca exista o cerere HTTP care l-a produs (unique / ambiguous / none / no_logs), cate
cereri plauzibile si de la cate IP-uri, metoda, codul, daca WAF-ul a blocat-o si semnalele (enumerari).
NIMIC ales de atacator (cale, interogare, User-Agent, IP) nu ajunge in context: principiul 10, iar
proba de prompt injection a fazei 6.1 a aratat ca textul plantat muta verdictul. Faptele sunt calculate
de cod (core/web_correlation.py), din interogari term / range (principiul 3).

Comutator: WEB_CORRELATION_T2=on (implicit off). Atinge intrarea modelului Tier 2, deci poarta de
regresie (harness dev) e DATORATA inainte de `on` in productie (DE_FACUT.md, sectiunea 2).
"""
from __future__ import annotations

import os
import sys
from datetime import datetime
from pathlib import Path

from elasticlab.core import web_correlation as WC
from elasticlab.paths import REPO_ROOT

_CFG: WC.Config | None = None


def enabled(env=None) -> bool:
    env = os.environ if env is None else env
    return (env.get("WEB_CORRELATION_T2") or "off").strip().lower() == "on"


def config() -> WC.Config:
    global _CFG
    if _CFG is None:
        _CFG = WC.load_config(Path(os.environ.get("WEB_CORRELATION_CONFIG")
                                   or REPO_ROOT / "config" / "web-correlation.yml"))
    return _CFG


def web_request_facts(es, alert_like: dict, cfg: WC.Config | None = None) -> dict | None:
    """Faptele corelarii pentru un declansator (dict cu forma unei alerte: host.name, user.name,
    process.parent.name, @timestamp / file.path), sau None daca nu e un declansator web.
    O eroare ES = {"status": "error"} (Tier 2 vede ca nu stim, nu "nicio cerere")."""
    cfg = cfg or config()
    tr = WC.trigger_from_alert(alert_like, cfg)
    if tr is None:
        return None
    try:
        r = es.search(index=cfg.index, size=cfg.max_docs, query=WC.http_query(tr, cfg),
                      sort=[{cfg.fields.timestamp: {"order": "asc"}}])
        hits = r["hits"]["hits"]
    except Exception as e:  # noqa: BLE001 - faptul lipseste, nu cade investigatia
        print(f"[web_request] cautarea cererilor HTTP esuata: {type(e).__name__}", file=sys.stderr)
        return {"status": "error", "kind": tr.kind}
    corr = WC.correlate(tr, [(h.get("_id"), h.get("_source") or {}) for h in hits], cfg,
                        truncated=len(hits) >= cfg.max_docs)
    return corr.facts()


def trigger_doc(host: str, user: str | None, parent: str | None, at: datetime | str | None) -> dict:
    """Forma de alerta ceruta de trigger_from_alert, din faptele de executie ale Tier 2."""
    ts = at.isoformat() if isinstance(at, datetime) else at
    return {"@timestamp": ts, "host": {"name": host}, "user": {"name": user},
            "process": {"parent": {"name": parent}}}

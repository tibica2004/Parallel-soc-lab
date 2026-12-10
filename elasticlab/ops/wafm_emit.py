"""Faza 33: EMITATORUL deciziilor SOC spre WAF Manager, in formatul comun `waf-decision/1`.

Inlocuieste generarea si livrarea regulilor WAF din faza 29 (tier3 --waf, soc-waf-push, soc-waf-apply):
SOC-ul nu mai scrie reguli, spune doar ce a DECIS despre o alerta si ce s-a intamplat in ea; regulile le
face WAF Manager-ul (catalog inchis, deduplicare, id-uri, intotdeauna shadow; enforce = omul, in Manager).

Ruleaza din soc-wafm-emit.timer (la un minut), ca utilizatorul serviciului, pe Srv-AISOC:
  1. citeste verdictele noi din verdicts-history (si etichetele umane noi pe verdicte), cu cursor
     durabil si suprapunere (WAFM_OVERLAP_MIN); alertele din dovezi din .alerts-security.alerts-*
     (cheia ES_READER_API_KEY, doar citire, interogari term / range / ids);
  2. le transforma in decizii (ops/wafm_map.py: pura, validata cu contracts/waf_decision.py);
  3. WAFM_EMIT=on: le pune in coada durabila (ops/wafm_outbox.py) si o goleste spre Manager
     (ops/wafm_client.py: HTTPS + certificat de client + cheie API, reincercari doar pe erorile
     trecatoare); WAFM_EMIT=shadow: doar inregistreaza ce AR trimite (jurnal + soc-audit), o data;
  4. scrie in soc-audit (record_type=wafm) rezultatul fiecarei decizii si in soc-metrics
     (type=wafm_emit) rezumatul rularii.

Comutatoare: WAFM_EMIT=off|shadow|on (implicit off: nu face nimic, nici nu citeste); fisierul de oprire
data/wafm-emit.disabled (WAFM_KILL_FILE): nimic citit, nimic trimis, coada ramane. SHADOW_MODE (fortat
in ExecStart, ca la toate unitatile) NU opreste trimiterea: decizia nu e o actiune pe gazda, iar
Manager-ul face din ea doar reguli `shadow` (pass,log); trecerea in `enforce` o face omul, in Manager.
Ca la livrarea din faza 29 cu SHADOW fortat ("regulile ajung pe tinta doar pass,log").

Ce verdicte pleaca si cu ce (decizia sistemului, etichetele omului, faptele): ops/wafm_map.py.
Coduri de iesire: 0 bine; 1 cel putin un esec (Elasticsearch, Manager indisponibil, autentificare,
decizie refuzata definitiv, audit / metrici) -> OnFailure; 2 configurare invalida.

    python -m elasticlab.ops.wafm_emit                 # o rulare (ca unitatea)
    python -m elasticlab.ops.wafm_emit --plan          # deciziile pe care le-ar construi acum (JSON), fara
                                                       # coada, cursor sau trimitere; merge si cu WAFM_EMIT=off
    python -m elasticlab.ops.wafm_emit --verifica      # configurarea transportului, fara retea
    python -m elasticlab.ops.wafm_emit --proba         # GET /v1/health cu mTLS (fara cheie, fara decizii)
    python -m elasticlab.ops.wafm_emit --goleste       # doar golirea cozii (fara citire din ES)
"""
from __future__ import annotations

import argparse
import dataclasses
import json
import logging
import os
import sys
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable

from elasticlab.contracts import waf_decision as WD
from elasticlab.core import web_correlation as WC
from elasticlab.ops import wafm_client as C
from elasticlab.ops import wafm_map as M
from elasticlab.ops.wafm_outbox import Outbox, OutboxError
from elasticlab.paths import REPO_ROOT

log = logging.getLogger("soc.wafm_emit")

MODES = ("off", "shadow", "on")
VERDICTS_IDX = "verdicts-history"
ALERTS_IDX = ".alerts-security.alerts-*"
METRICS_IDX = "soc-metrics"
PAGE = 200
# Mai aproape de max_age_h decat atat, o decizie nu mai pleaca (ar fi refuzata 422 "prea veche").
EXPIRY_MARGIN = timedelta(minutes=10)
VERDICT_FIELDS = ["@timestamp", "classification", "confidence", "source_path", "proposed_action",
                  "evidence_refs", "mitre_techniques", "bucket_id", "cascade", "label_source",
                  "ground_truth", "labeled_at"]


# ------------------------------------------------------------------ configurare

def _int(env, name: str, default: int, lo: int, hi: int) -> int:
    raw = (env.get(name) or "").strip()
    if not raw:
        return default
    try:
        v = int(raw)
    except ValueError:
        raise ValueError(f"{name} nu e un numar intreg") from None
    if not lo <= v <= hi:
        raise ValueError(f"{name} trebuie in [{lo}, {hi}]")
    return v


@dataclass(frozen=True)
class EmitConfig:
    mode: str
    outbox: Path
    kill_file: Path
    lookback: timedelta
    overlap: timedelta
    max_verdicts: int
    max_send: int
    max_events: int
    hosts: frozenset[str] = frozenset()
    # Faza 34: corelarea proceselor / fisierelor web cu cererea HTTP (WAFM_CORRELATE=on|off, implicit on;
    # configurarea in config/web-correlation.yml sau WEB_CORRELATION_CONFIG).
    correlate: bool = True
    corr: WC.Config = WC.DEFAULT_CONFIG
    max_correlations: int = 200

    @staticmethod
    def from_env(env) -> "EmitConfig":
        mode = (env.get("WAFM_EMIT") or "off").strip().lower() or "off"
        if mode not in MODES:
            raise ValueError(f"WAFM_EMIT={mode!r} necunoscut (permise: off, shadow, on)")
        hosts = frozenset(h.strip().lower() for h in (env.get("WAFM_HOSTS") or "").replace(",", " ").split())
        bad = [h for h in hosts if not WD.hostname_ok(h)]
        if bad:
            raise ValueError("WAFM_HOSTS contine nume de gazda invalide")
        corr_mode = (env.get("WAFM_CORRELATE") or "on").strip().lower() or "on"
        if corr_mode not in ("on", "off"):
            raise ValueError(f"WAFM_CORRELATE={corr_mode!r} necunoscut (permise: on, off)")
        corr_path = Path(env.get("WEB_CORRELATION_CONFIG") or REPO_ROOT / "config" / "web-correlation.yml")
        if env.get("WEB_CORRELATION_CONFIG") and not corr_path.exists():
            raise ValueError("WEB_CORRELATION_CONFIG indica un fisier care nu exista")
        try:
            corr = WC.load_config(corr_path)
        except (WC.ConfigError, OSError) as e:
            raise ValueError(f"configurarea corelarii web: {e}") from None
        except Exception as e:  # noqa: BLE001 - YAML stricat
            raise ValueError(f"configurarea corelarii web: {type(e).__name__}") from None
        return EmitConfig(
            correlate=corr_mode == "on", corr=corr,
            max_correlations=_int(env, "WAFM_MAX_CORRELATIONS_PER_RUN", 200, 1, 5000),
            mode=mode,
            outbox=Path(env.get("WAFM_OUTBOX") or REPO_ROOT / "data" / "wafm-outbox"),
            kill_file=Path(env.get("WAFM_KILL_FILE") or REPO_ROOT / "data" / "wafm-emit.disabled"),
            lookback=timedelta(hours=_int(env, "WAFM_LOOKBACK_H", 24, 1, 167)),
            overlap=timedelta(minutes=_int(env, "WAFM_OVERLAP_MIN", 10, 0, 120)),
            max_verdicts=_int(env, "WAFM_MAX_VERDICTS_PER_RUN", 2000, 1, 100_000),
            max_send=_int(env, "WAFM_MAX_SEND_PER_RUN", 500, 1, 100_000),
            max_events=_int(env, "WAFM_MAX_EVENTS_PER_VERDICT", M.MAX_EVENTS_PER_VERDICT, 1, 50),
            hosts=hosts)


# ------------------------------------------------------------------ dependintele (injectate in teste)

@dataclass
class Deps:
    reader: object | None                                  # client ES (ES_READER_API_KEY) sau None
    post: Callable[[dict], C.Result] | None                # trimiterea unei decizii (doar WAFM_EMIT=on)
    audit: Callable[[dict, str], None]                     # (document, _id) in soc-audit
    metric: Callable[[dict], None]                         # document in soc-metrics
    sleep: Callable[[float], None] = lambda s: None


def _es(var: str):
    from elasticlab.store import writer
    return writer._client(var)


def default_audit(doc: dict, doc_id: str) -> None:
    from elasticlab.store import writer
    es = writer.verdict_client()
    if es is None:
        raise RuntimeError("ES_WRITER_API_KEY lipsa: auditul nu se poate scrie")
    writer.index_audit(es, doc, doc_id=doc_id)


def default_metric(doc: dict) -> None:
    es = _es("ES_METRICS_WRITER_API_KEY")
    if es is None:
        raise RuntimeError("ES_METRICS_WRITER_API_KEY lipsa: metricile nu se pot scrie")
    es.index(index=METRICS_IDX, document=doc)


def default_deps(cfg: EmitConfig, env) -> Deps:
    post = None
    if cfg.mode == "on":
        cc = C.ClientConfig.from_env(env)
        # Aceeasi verificare ca --verifica (fara retea): un fisier TLS lipsa / cu drepturi largi sau o
        # pereche certificat-cheie gresita = configurare invalida (iesire 2), inainte de orice citire
        # sau trimitere; altfel ar ajunge exceptie neprinsa in mijlocul golirii cozii.
        probs = cc.problems()
        if probs:
            raise C.ConfigError("; ".join(probs))
        sender = C.Sender(cc)
        post = sender.post
    import time
    return Deps(reader=_es("ES_READER_API_KEY"), post=post, audit=default_audit, metric=default_metric,
                sleep=time.sleep)


# ------------------------------------------------------------------ rezumatul rularii

@dataclass
class Summary:
    mode: str
    counts: Counter = field(default_factory=Counter)
    refused: Counter = field(default_factory=Counter)
    errors: list[str] = field(default_factory=list)
    planned: list[dict] = field(default_factory=list)

    def err(self, msg: str) -> None:
        self.errors.append(msg[:300])
        log.error("%s", msg[:300])


# ------------------------------------------------------------------ citirea din Elasticsearch

def _search_verdicts(es, query: dict, sort_field: str, since: datetime, until: datetime,
                     budget: int) -> list[tuple[str, dict]]:
    """Verdictele cu `sort_field` in [since, until], crescator, cel mult `budget`. Paginare pe
    valoarea campului (gte ultima valoare vazuta; dublurile de la granita se sar dupa _id)."""
    out: list[tuple[str, dict]] = []
    seen: set[str] = set()
    lo = since
    while len(out) < budget:
        q = {"bool": {"filter": [*query["filter"],
                                 {"range": {sort_field: {"gte": lo.isoformat(), "lte": until.isoformat()}}}]}}
        r = es.search(index=VERDICTS_IDX, size=PAGE, query=q, sort=[{sort_field: {"order": "asc"}}],
                      source=VERDICT_FIELDS)
        hits = r["hits"]["hits"]
        new = [(h["_id"], h.get("_source") or {}) for h in hits if h.get("_id") not in seen]
        for vid, src in new:
            seen.add(vid)
            out.append((vid, src))
        if len(hits) < PAGE or not new:
            break
        last = WD.parse_date(new[-1][1].get(sort_field))
        if last is None:
            break
        lo = last           # pagina urmatoare: gte ultima valoare; o pagina fara nimic nou opreste bucla
    return out[:budget]


def _fetch_alerts(es, ids: list[str]) -> dict[str, tuple[str | None, dict]]:
    out: dict[str, tuple[str | None, dict]] = {}
    for i in range(0, len(ids), PAGE):
        chunk = ids[i:i + PAGE]
        r = es.search(index=ALERTS_IDX, size=len(chunk), query={"ids": {"values": chunk}})
        for h in r["hits"]["hits"]:
            out[h["_id"]] = (h.get("_index"), h.get("_source") or {})
    return out


def _alert_ids(vdocs: list[tuple[str, dict]]) -> list[str]:
    ids: list[str] = []
    for _, v in vdocs:
        for ref in v.get("evidence_refs") or []:
            if (isinstance(ref, dict) and str(ref.get("index") or "").startswith(M.ALERTS_PREFIXES)
                    and isinstance(ref.get("doc_id"), str) and ref["doc_id"] not in ids):
                ids.append(ref["doc_id"])
    return ids


def correlations(es, cfg: EmitConfig, alerts: dict[str, tuple[str | None, dict]]) -> dict[str, WC.Correlation]:
    """Faza 34: pentru alertele de proces / fisier web din dovezi (nu cele web), cererea HTTP corelata.
    O cautare per declansator (term pe gazda + range pe timp, indexul din configurare), cel mult
    `max_correlations` pe rulare (restul raman fara decizie in rularea asta; suprapunerea le reia).
    Exceptiile ES urca la apelant (ca la verdicte: rularea se vede esuata, cursorul nu avanseaza)."""
    out: dict[str, WC.Correlation] = {}
    if not cfg.correlate:
        return out
    cc = cfg.corr
    for aid, (_, alert) in alerts.items():
        if M.is_web_alert(alert):
            continue
        tr = WC.trigger_from_alert(alert, cc)
        if tr is None:
            continue
        if len(out) >= cfg.max_correlations:
            log.warning("plafonul de corelari pe rulare (%d) atins", cfg.max_correlations)
            break
        r = es.search(index=cc.index, size=cc.max_docs, query=WC.http_query(tr, cc),
                      sort=[{cc.fields.timestamp: {"order": "asc"}}])
        hits = r["hits"]["hits"]
        docs = [(h.get("_id"), h.get("_source") or {}) for h in hits]
        out[aid] = WC.correlate(tr, docs, cc, truncated=len(hits) >= cc.max_docs)
    return out


def collect(es, cfg: EmitConfig, cursor: dict[str, datetime], now: datetime
            ) -> tuple[list[M.Built], dict[str, datetime]]:
    """Deciziile noi (verdicte + etichete umane) si cursorul nou. Exceptiile ES urca la apelant."""
    floor = now - M.MAX_AGE + EXPIRY_MARGIN
    new_cursor = dict(cursor)
    built: list[M.Built] = []
    for kind, fld, flt in (("system", "@timestamp", []),
                           ("human", "labeled_at", [{"term": {"label_source.keyword": "human"}}])):
        start = cursor.get(kind)
        since = (start - cfg.overlap) if start else (now - cfg.lookback)
        since = max(since, floor)
        vdocs = _search_verdicts(es, {"filter": flt}, fld, since, now, cfg.max_verdicts)
        alerts = _fetch_alerts(es, _alert_ids(vdocs)) if vdocs else {}
        corrs = correlations(es, cfg, alerts) if alerts else {}
        for vid, v in vdocs:
            built += M.build(v, vid, alerts, kind=kind, now=now, max_events=cfg.max_events,
                             hosts=cfg.hosts or None, correlations=corrs, corr_cfg=cfg.corr)
        seen = [d for d in (WD.parse_date(v.get(fld)) for _, v in vdocs) if d is not None]
        if seen:
            new_cursor[kind] = max(max(seen), start) if start else max(seen)
        elif start is None:
            new_cursor[kind] = since
    return built, new_cursor


# ------------------------------------------------------------------ audit

def _audit_doc(now: datetime, outcome: str, key: str, decision: dict, meta: dict, *,
               status: int | None = None, manager_id: str | None = None, detail: str | None = None) -> dict:
    d = decision.get("decision") or {}
    ev = decision.get("event") or {}
    return {"@timestamp": now.isoformat(), "record_type": "wafm",
            "wafm": {"outcome": outcome, "key": key, "job_id": d.get("job_id"), "event_id": d.get("event_id"),
                     "result_label": d.get("result_label"), "confidence_score": d.get("confidence_score"),
                     "decided_at": d.get("decided_at"), "bucket_id": d.get("bucket_id"),
                     "host": (ev.get("host") or {}).get("name"), "alert_id": (ev.get("alert") or {}).get("id"),
                     "rule": (ev.get("rule") or {}).get("name"), "attack": (ev.get("attack") or {}).get("type"),
                     "verdict_id": meta.get("verdict_id"), "kind": meta.get("kind"),
                     "http_status": status, "manager_id": manager_id, "detail": (detail or None) and detail[:300]}}


def _audit(deps: Deps, s: Summary, doc: dict, key: str, outcome: str) -> None:
    try:
        deps.audit(doc, f"wafm-{outcome}-{key[:40]}")
    except Exception as e:  # noqa: BLE001 - auditul nu are voie sa piarda starea cozii
        s.counts["audit_errors"] += 1
        s.err(f"audit ({outcome}): {type(e).__name__}: {str(e)[:150]}")


# ------------------------------------------------------------------ golirea cozii

def flush(box: Outbox, deps: Deps, s: Summary, cfg: EmitConfig, now: datetime) -> None:
    """Trimite intrarile scadente, cele mai vechi primele. Se opreste la prima eroare trecatoare
    (Manager-ul / reteaua e cazuta: restul ar esua la fel) si la orice eroare de autentificare."""
    assert deps.post is not None
    sent = 0
    for item in box.pending():
        dec = item.decision.get("decision") or {}
        at = WD.parse_date(dec.get("decided_at"))
        if at is None or at < now - M.MAX_AGE + EXPIRY_MARGIN:
            box.mark_dead(item, now, "expirata local: mai veche decat max_age_h (Manager-ul ar refuza-o)")
            s.counts["expired"] += 1
            s.err(f"decizia {item.key[:12]} a expirat in coada (Manager indisponibil prea mult?)")
            _audit(deps, s, _audit_doc(now, "expired", item.key, item.decision, item.meta), item.key, "expired")
            continue
        if item.next_at and item.next_at > now:
            s.counts["waiting"] += 1
            continue
        if sent >= cfg.max_send:
            s.counts["deferred_cap"] += 1
            continue
        res = C.post_with_retry(deps.post, item.decision, sleep=deps.sleep)
        sent += 1
        if res.outcome in (C.Outcome.SENT, C.Outcome.DUPLICATE):
            box.mark_sent(item, now, {"status": res.status, "id": res.manager_id, "outcome": res.outcome.value})
            s.counts[res.outcome.value] += 1
            log.info("trimisa %s %s/%s -> %s", item.key[:12], dec.get("job_id"), dec.get("result_label"), res.detail)
            _audit(deps, s, _audit_doc(now, res.outcome.value, item.key, item.decision, item.meta,
                                       status=res.status, manager_id=res.manager_id), item.key, res.outcome.value)
            continue
        if res.outcome is C.Outcome.DEAD:
            box.mark_dead(item, now, res.detail, {"status": res.status})
            s.counts["dead"] += 1
            s.err(f"decizia {item.key[:12]} refuzata definitiv de Manager: {res.detail}")
            _audit(deps, s, _audit_doc(now, "dead", item.key, item.decision, item.meta,
                                       status=res.status, detail=res.detail), item.key, "dead")
            continue
        item.attempts += 1
        item.last_error = res.detail[:300]
        if res.outcome is C.Outcome.RETRY:
            item.next_at = now + timedelta(seconds=C.retry_delay_s(item.attempts))
            box.update(item)
            s.counts["retry"] += 1
            s.err(f"Manager indisponibil ({res.detail}); {item.key[:12]} reincercata dupa "
                  f"{C.retry_delay_s(item.attempts)} s; restul cozii asteapta rularea urmatoare")
        else:
            box.update(item)
            s.counts[res.outcome.value] += 1
            s.err(f"trimiterea oprita: {res.outcome.value} ({res.detail}); verifica cheia / certificatul / WAFM_URL")
        break


# ------------------------------------------------------------------ rularea

def run(*, env=None, now: datetime | None = None, deps: Deps | None = None, plan: bool = False,
        flush_only: bool = False) -> int:
    env = dict(os.environ) if env is None else env
    now = now or datetime.now(timezone.utc)
    try:
        cfg = EmitConfig.from_env(env)
        if plan:            # --plan: fara transport (nici cheie, nici certificat), merge si cu WAFM_EMIT=off
            cfg = dataclasses.replace(cfg, mode="shadow")
    except ValueError as e:
        log.error("configurare invalida: %s", e)
        return 2
    if cfg.mode == "off":
        log.info("WAFM_EMIT=off: nimic de facut")
        return 0
    if cfg.kill_file.exists() and not plan:
        log.warning("%s exista: emitatorul e oprit (nimic citit, nimic trimis; coada ramane)", cfg.kill_file)
        return 0
    try:
        deps = deps or default_deps(cfg, env)
    except C.ConfigError as e:
        log.error("configurare invalida: %s", e)
        return 2
    s = Summary(mode=cfg.mode)
    box = Outbox(cfg.outbox)
    if plan:
        return _plan(deps, cfg, now)
    try:
        with box.locked():
            s.counts["pruned"] += box.prune(now)
            if not flush_only:
                _collect_into(box, deps, s, cfg, now)
            if cfg.mode == "on":
                flush(box, deps, s, cfg, now)
            q = box.counts()
    except OutboxError as e:
        log.error("%s", e)
        return 1
    doc = {"@timestamp": now.isoformat(), "type": "wafm_emit", "ok": not s.errors,
           "error": "; ".join(s.errors)[:1000] or None,
           "wafm": {"mode": cfg.mode, **dict(s.counts), "queue": q,
                    "refused": dict(s.refused.most_common(20))}}
    try:
        deps.metric(doc)
    except Exception as e:  # noqa: BLE001
        s.err(f"metrici: {type(e).__name__}: {str(e)[:150]}")
    log.info("gata: mod=%s %s coada=%s refuzuri=%s", cfg.mode, dict(s.counts), q, dict(s.refused))
    return 1 if s.errors else 0


def _collect_into(box: Outbox, deps: Deps, s: Summary, cfg: EmitConfig, now: datetime) -> None:
    if deps.reader is None:
        s.err("ES_READER_API_KEY lipsa: verdictele nu se pot citi (coada se goleste totusi)")
        return
    try:
        cursor = box.load_cursor()
        built, new_cursor = collect(deps.reader, cfg, cursor, now)
    except OutboxError as e:
        s.err(str(e))
        return
    except Exception as e:  # noqa: BLE001 - ES cazut / 403: se vede, coada se goleste totusi
        s.err(f"citirea din Elasticsearch: {type(e).__name__}: {str(e)[:150]}")
        return
    for b in built:
        if b.decision is None:
            s.refused[b.reason or "-"] += 1
            continue
        body = b.decision.body()
        meta = {"verdict_id": b.verdict_id[:128], "alert_id": (b.alert_id or "")[:128], "kind": b.kind}
        if cfg.mode == "on":
            if box.enqueue(b.key, body, now, meta):
                s.counts["queued"] += 1
            else:
                s.counts["already_known"] += 1
        elif box.mark_shadow(b.key, now, {"job_id": body["decision"]["job_id"]}):
            s.counts["would_emit"] += 1
            d = body["decision"]
            log.info("shadow: AR trimite %s %s %s/%s %.2f", b.key[:12], d["event_id"], d["job_id"],
                     d["result_label"], d["confidence_score"])
            _audit(deps, s, _audit_doc(now, "would_emit", b.key, body, meta), b.key, "would_emit")
        else:
            s.counts["already_known"] += 1
    box.save_cursor(new_cursor)


def _plan(deps: Deps, cfg: EmitConfig, now: datetime) -> int:
    """--plan: deciziile pe care le-ar construi acum, pe stdout (JSON pe linie), fara efecte."""
    if deps.reader is None:
        log.error("ES_READER_API_KEY lipsa")
        return 1
    try:
        cursor = Outbox(cfg.outbox).load_cursor() if (cfg.outbox / "cursor.json").exists() else {}
        built, _ = collect(deps.reader, cfg, cursor, now)
    except Exception as e:  # noqa: BLE001
        log.error("citirea din Elasticsearch: %s: %s", type(e).__name__, str(e)[:150])
        return 1
    for b in built:
        line = {"verdict_id": b.verdict_id, "alert_id": b.alert_id, "kind": b.kind}
        if b.decision is not None:
            line |= {"key": b.key, "decision": b.decision.body()}
        else:
            line |= {"refused": b.reason}
        print(json.dumps(line, ensure_ascii=True))
    return 0


def verify(env=None) -> int:
    """--verifica: configurarea (fara retea, fara Elasticsearch). 0 = buna, 2 = nu."""
    env = dict(os.environ) if env is None else env
    try:
        cfg = EmitConfig.from_env(env)
        cc = C.ClientConfig.from_env(env)
    except (ValueError, C.ConfigError) as e:
        print(f"configurare invalida: {e}", file=sys.stderr)
        return 2
    probs = cc.problems()
    for p in probs:
        print(f"PROBLEMA: {p}", file=sys.stderr)
    print(f"WAFM_EMIT={cfg.mode} WAFM_URL={cc.url} coada={cfg.outbox} oprire={cfg.kill_file}"
          f"{' (EXISTA)' if cfg.kill_file.exists() else ''} schema={WD.SCHEMA_SOURCE}")
    return 2 if probs else 0


def probe(env=None) -> int:
    """--proba: GET /v1/health prin mTLS (fara cheie API in cerere, fara decizii)."""
    env = dict(os.environ) if env is None else env
    try:
        res = C.Sender(C.ClientConfig.from_env(env)).health()
    except C.ConfigError as e:
        print(f"configurare invalida: {e}", file=sys.stderr)
        return 2
    print(f"WAF Manager /v1/health: {res.detail}")
    return 0 if res.outcome is C.Outcome.SENT else 1


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s", stream=sys.stderr)
    ap = argparse.ArgumentParser(description="emitatorul deciziilor SOC spre WAF Manager (faza 33)")
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--plan", action="store_true", help="arata deciziile pe care le-ar construi (fara efecte)")
    g.add_argument("--verifica", action="store_true", help="verifica configurarea transportului (fara retea)")
    g.add_argument("--proba", action="store_true", help="GET /v1/health cu certificatul de client")
    g.add_argument("--goleste", action="store_true", help="doar golirea cozii (fara citire din ES)")
    a = ap.parse_args(argv)
    if a.verifica:
        return verify()
    if a.proba:
        return probe()
    return run(plan=a.plan, flush_only=a.goleste)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:  # noqa: BLE001 - orice exceptie neprinsa = esec vizibil (OnFailure)
        log.exception("wafm_emit a esuat: %s", type(e).__name__)
        sys.exit(1)

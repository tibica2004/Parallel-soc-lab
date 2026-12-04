#!/usr/bin/env python3
"""
METRICI — calculate din audit, urme si etichete, IN AFARA grafului.

Ce masuram, pe o fereastra de timp, per nivel (fast = Tier 1, hunt = calea lenta
si Tier 2) si pe total:
  - volum, rata de escaladare Tier 1 -> Tier 2, motivele, bugetul Tier 2
  - esecuri (model cazut, timeout, eroare) si cazuri fara verdict de model
  - latenta per caz (p50, p95) din started_at / finished_at
  - tokeni si apeluri de unelte, din soc-traces
  - coroborarea pe calea lenta: acord / dezacord A-B, B indisponibil
  - pe etichete UMANE (label_source=human): TP/FP/FN/TN, precizie, recall,
    rata de atacuri ratate
  - coada omului (faza 23): timpul pana la prima privire a omului (labeled_at - @timestamp,
    mediana si p90, doar label_source=human) si cazurile escaladate pe zi
  - faza 30: timpul pana la prima privire pe CAZ (soc-cases), pe severitate: p50/p95 si termenele
    depasite, cu termenele cozii /cases (store/cases.sla_minutes, SOC_SLA_*_MIN); doar pe documentul
    `tier=all` (cazurile nu au nivel)
  - drift fata de fereastra anterioara: rata de escaladare si distributia
    clasificarilor (distanta de variatie totala, 0..1)

compute() e functie pura (testabila fara Elasticsearch). Rezultatul e o lista de
documente plate, cate unul per nivel, scrise in soc-metrics: Kibana doar le
afiseaza (ultima valoare, medie in timp), fara formule.

    source env.sh
    python3 -m elasticlab.ops.metrics --zile 7            # tipareste
    python3 -m elasticlab.ops.metrics --zile 7 --scrie    # si scrie instantaneul in soc-metrics
"""

from __future__ import annotations

import argparse
import os
import sys
from collections import Counter
from datetime import datetime, timedelta, timezone

from elasticlab.core import stats
from elasticlab.store import cases as C

AUDIT_IDX = "soc-audit"
TRACES_IDX = "soc-traces"
VERDICTS_IDX = "verdicts-history"
METRICS_IDX = "soc-metrics"
MAX_DOCS = 10000
TIERS = ("fast", "hunt")
CLASSES = ("benign", "suspicious", "malicious", "undetermined")


def _ts(s) -> datetime | None:
    if not s:
        return None
    try:
        return datetime.fromisoformat(str(s).replace("Z", "+00:00"))
    except ValueError:
        return None


def _pct(values: list[float], p: float) -> float | None:
    if not values:
        return None
    v = sorted(values)
    k = (len(v) - 1) * p
    lo, hi = int(k), min(int(k) + 1, len(v) - 1)
    return round(v[lo] + (v[hi] - v[lo]) * (k - lo), 1)


def _ratio(a: int, b: int) -> float | None:
    return round(a / b, 4) if b else None


def _tvd(p: Counter, q: Counter) -> float | None:
    """Distanta de variatie totala intre doua distributii de clasificari (0 = identice)."""
    np_, nq = sum(p.values()), sum(q.values())
    if not np_ or not nq:
        return None
    return round(0.5 * sum(abs(p[c] / np_ - q[c] / nq) for c in CLASSES), 4)


def _tier_of(doc: dict) -> str | None:
    sp = (doc.get("verdict") or {}).get("source_path") or doc.get("source_path")
    return sp if sp in TIERS else None


def _in(doc: dict, start: datetime, end: datetime) -> bool:
    t = _ts(doc.get("@timestamp"))
    return t is not None and start <= t < end


def _audit_metrics(docs: list[dict]) -> dict:
    n = len(docs)
    decided = [d for d in docs if d.get("escalate") is not None]
    esc = [d for d in decided if d.get("escalate")]
    reasons = Counter(r for d in esc for r in (d.get("escalation_reasons") or []))
    failures = Counter(d.get("failure") for d in docs if d.get("failure"))
    tier2 = Counter(d.get("tier2") for d in docs if d.get("tier2"))
    lat = []
    for d in docs:
        a, b = _ts(d.get("started_at")), _ts(d.get("finished_at"))
        if a and b:
            lat.append((b - a).total_seconds() * 1000)
    cls = Counter((d.get("verdict") or {}).get("classification") for d in docs)
    corr = Counter((d.get("verdict") or {}).get("corroboration_status") for d in docs
                   if (d.get("verdict") or {}).get("source_path") == "hunt")
    no_model = sum(1 for d in docs if (d.get("verdict") or {}).get("model_id") == "none")
    out = {
        "cases": n,
        "escalation_decided": len(decided),
        "escalated": len(esc),
        "escalation_rate": _ratio(len(esc), len(decided)),
        "tier2_investigated": tier2.get("investigated", 0),
        "tier2_skipped_budget": tier2.get("skipped_budget", 0),
        "tier2_queued": tier2.get("queued", 0),          # faza 29: trimise de Tier 1 (investigated = scrise de Tier 2)
        "no_model": no_model,
        "no_model_rate": _ratio(no_model, n),
        "latency_ms_p50": _pct(lat, 0.5),
        "latency_ms_p95": _pct(lat, 0.95),
        "ab_agreement": corr.get("agreement", 0),
        "ab_disagreement": corr.get("disagreement", 0),
        "ab_secondary_unavailable": corr.get("secondary_unavailable", 0),
        "ab_budget_exhausted": corr.get("budget_exhausted", 0),
        "ab_agreement_rate": _ratio(corr.get("agreement", 0),
                                    corr.get("agreement", 0) + corr.get("disagreement", 0)),
    }
    for r, c in reasons.items():
        out[f"reason_{r}"] = c
    for f, c in failures.items():
        out[f"failure_{f}"] = c
    for c in CLASSES:
        out[f"class_{c}"] = cls.get(c, 0)
    return out


def _mean(values: list[float], nd: int = 2) -> float | None:
    return round(sum(values) / len(values), nd) if values else None


def _retrieval_metrics(docs: list[dict]) -> dict:
    """Regasirile tipizate (urmele scrise dupa valul 2 au `totals.tools_success` si
    `classification`; cele vechi nu intra in aceste numaratori, ca sa nu para "zero regasiri").

    benign_zero_success = verdicte BENIGN date de model (cel putin un apel de model in urma) fara
    NICIUN apel de unealta reusit: inchiderea nu se sprijina pe nimic adus din telemetrie de agent.
    Pe Tier 1 fara agentul L1 nu exista unelte (faptele le aduce codul), deci acolo cifra arata
    cat din triaj inchide doar pe contextul preadus; pe `hunt` e modul de ratare citat de R1."""
    typed = [d for d in docs if "tools_success" in (d.get("totals") or {}) and d.get("classification")]
    judged = [d for d in typed if (d["totals"].get("llm_calls") or 0) > 0]
    benign = [d for d in judged if d.get("classification") == "benign"]
    other = [d for d in judged if d.get("classification") != "benign"]
    zero = [d for d in benign if not d["totals"].get("tools_success")]
    succ = lambda ds: [float(d["totals"].get("tools_success") or 0) for d in ds]  # noqa: E731
    tot = lambda k: sum(int((d.get("totals") or {}).get(k) or 0) for d in typed)  # noqa: E731
    calls = tot("tool_calls")
    sup = [d for d in docs if isinstance(d.get("support_claimed"), int)
           and isinstance(d.get("support_verified"), int)]
    claimed = [d for d in sup if d["support_claimed"] > 0]
    return {
        "typed_traces": len(typed),
        "tools_success": tot("tools_success"), "tools_empty": tot("tools_empty"),
        "tools_failed": tot("tools_failed"),
        "tool_empty_rate": _ratio(tot("tools_empty"), calls),
        "benign_judged": len(benign),
        "benign_zero_success": len(zero),
        "benign_zero_success_rate": _ratio(len(zero), len(benign)),
        "benign_zero_tool_calls": sum(1 for d in zero if not d["totals"].get("tool_calls")),
        "success_per_case_benign": _mean(succ(benign)),
        "success_per_case_flagged": _mean(succ(other)),
        # Garzile Tier 2 in mod observare (R3 B1/B2) si iesirile de model in afara formatului (B4).
        "tool_args_out_of_case": tot("tool_args_out_of_case"),
        "cases_out_of_case": sum(1 for d in typed if d["totals"].get("tool_args_out_of_case")),
        "tool_result_chars_per_case": _mean([float(d["totals"].get("tool_result_chars") or 0)
                                             for d in typed if d["totals"].get("tool_calls")], 0),
        "tool_result_chars_max": max((int(d["totals"].get("tool_result_chars_max") or 0)
                                      for d in typed), default=0),
        "output_checked": tot("output_checked"), "output_invalid": tot("output_invalid"),
        "output_invalid_rate": _ratio(tot("output_invalid"), tot("output_checked")),
        # Suportul declarat de model fata de cel acoperit de unelte (core/evidence_check).
        "support_cases": len(sup),
        "support_claimed_cases": len(claimed),
        "support_unbacked_cases": sum(1 for d in claimed if d["support_verified"] < d["support_claimed"]),
        "support_unbacked_rate": _ratio(sum(1 for d in claimed
                                            if d["support_verified"] < d["support_claimed"]), len(claimed)),
        "support_claimed_mean": _mean([float(d["support_claimed"]) for d in sup]),
        "support_verified_mean": _mean([float(d["support_verified"]) for d in sup]),
    }


def _trace_metrics(docs: list[dict]) -> dict:
    tok = [(d.get("totals") or {}).get("tokens", 0) for d in docs]
    tools = [(d.get("totals") or {}).get("tool_calls", 0) for d in docs]
    errs = sum((d.get("totals") or {}).get("tool_errors", 0) for d in docs)
    return {
        "traced_cases": len(docs),
        "tokens_total": sum(tok),
        "tokens_per_case": round(sum(tok) / len(tok), 1) if tok else None,
        "tool_calls_per_case": round(sum(tools) / len(tools), 2) if tools else None,
        "tool_error_rate": _ratio(errs, sum(tools)),
        **_retrieval_metrics(docs),
    }


def _label_metrics(docs: list[dict]) -> dict:
    """Doar etichete puse de OM. Verdictele fara label_source=human nu conteaza:
    altfel sistemul si-ar masura propriile verdicte ca adevar."""
    human = [d for d in docs if d.get("label_source") == "human" and d.get("label_outcome")]
    o = Counter(d["label_outcome"] for d in human)
    tp, fp, fn, tn = (o.get(k, 0) for k in ("TP", "FP", "FN", "TN"))
    # Increderea ca probabilitate (R1 R5): pe cosuri de incredere, cat din verdicte a confirmat omul
    # (TP/TN = corect). Doar verdictele care au `confidence` in documentul citit.
    pairs = [(d.get("confidence"), d["label_outcome"] in ("TP", "TN")) for d in human
             if d["label_outcome"] in ("TP", "FP", "FN", "TN")]
    lo_hi = stats.wilson(fn, tp + fn)
    return {
        "labeled": len(human), "TP": tp, "FP": fp, "FN": fn, "TN": tn,
        "precision": _ratio(tp, tp + fp),
        "recall": _ratio(tp, tp + fn),
        "missed_attack_rate": _ratio(fn, tp + fn),
        "false_positive_rate": _ratio(fp, fp + tn),
        # F-beta, beta = 3: recall-ul cantareste de 9 ori cat precizia (atacul ratat costa mai mult).
        "f_beta3": stats.fbeta(tp, fp, fn, 3.0),
        "missed_attack_rate_upper95": lo_hi[1] if lo_hi else None,
        # Tabelul de fiabilitate, plat: rel_<cos>_{n,correct,conf_mean,observed,ci95_low,ci95_high}.
        **stats.reliability_flat(stats.reliability_table(pairs)),
    }


def human_first_label(d: dict) -> datetime | None:
    """Momentul primei etichete UMANE pe un verdict (cel mai vechi labeled_at din label_history si
    din document), sau None. Doar label_source=human. Pur."""
    if d.get("label_source") != "human":
        return None
    seen = [_ts(h.get("labeled_at")) for h in (d.get("label_history") or [])
            if isinstance(h, dict) and h.get("label_source") == "human"]
    seen.append(_ts(d.get("labeled_at")))
    seen = [_utc(t) for t in seen if t is not None]
    return min(seen) if seen else None


def _utc(t: datetime) -> datetime:
    return t if t.tzinfo else t.replace(tzinfo=timezone.utc)


def time_to_first_look_s(docs: list[dict]) -> list[float]:
    """Secunde de la verdict (@timestamp) pana la prima eticheta a omului. Doar label_source=human.
    Prima privire: daca exista label_history, cel mai vechi labeled_at de acolo (o reetichetare
    nu muta momentul primei priviri). Valorile negative sau lipsa sunt sarite. Pur."""
    out = []
    for d in docs:
        t0 = _ts(d.get("@timestamp"))
        first = human_first_label(d)
        if t0 is None or first is None:
            continue
        dt = (first - _utc(t0)).total_seconds()
        if dt >= 0:
            out.append(dt)
    return out


def _first_look_metrics(docs: list[dict]) -> dict:
    v = time_to_first_look_s(docs)
    return {"first_look_n": len(v), "first_look_s_p50": _pct(v, 0.5), "first_look_s_p90": _pct(v, 0.9)}


HUMAN_STATES = (C.CaseState.escalated.value, C.CaseState.closed.value)


def case_first_look(cases_docs: list[dict] | None, verdicts: list[dict], now: datetime,
                    start: datetime, end: datetime, sla: dict[str, int] | None = None) -> dict:
    """Faza 30: timpul pana la PRIMA PRIVIRE a omului pe un caz (soc-cases), pe severitate, pentru
    cazurile deschise in [start, end). Pur.

    Prima privire = cel mai vechi dintre: inchiderea de catre om (closed_by=human, closed_at) si
    prima eticheta umana pe un verdict al cazului (verdicts-history, chain_id = case_id). Cazurile
    nu au alt semn al omului (o deschidere a paginii /cases nu se inregistreaza).
    Severitatea si termenul vin din aceeasi sursa ca coada /cases (store/cases.queue_priority:
    severitate necunoscuta -> medium; termenul din sla_minutes / SOC_SLA_*_MIN).
    Depasit = privit dupa termen (>=, ca in coada), SAU inca neprivit si mai vechi decat termenul.
    Se numara doar cazurile care au ajuns la om: `escalated` (coada /cases) si `closed` (inchise de
    om); cele `open` / `investigating` (ex. benign inchis la Tier 1) nu asteapta pe nimeni. Varsta se
    masoara de la opened_at, ca in coada (un caz escaladat tarziu are termenul de la deschidere).
    `cases_docs=None` = soc-cases indisponibil: doar case_first_look_available=False."""
    if cases_docs is None:
        return {"case_first_look_available": False}
    sla = sla or C.sla_minutes()
    first_label: dict[str, datetime] = {}
    for v in verdicts:
        cid, t = v.get("chain_id"), human_first_label(v)
        if isinstance(cid, str) and t is not None and (cid not in first_label or t < first_label[cid]):
            first_label[cid] = t
    per = {sev: {"n": 0, "looked": [], "breached": 0, "pending": 0} for sev in C.SEVERITY_ORDER}
    for d in cases_docs:
        if not isinstance(d, dict) or d.get("state") not in HUMAN_STATES:
            continue
        opened = _ts(d.get("opened_at"))
        if opened is None:
            continue
        opened = _utc(opened)
        if not start <= opened < end:
            continue
        q = C.queue_priority(d, now, sla)
        sev, limit_s = q["severity"], q["sla_min"] * 60
        looks = [first_label.get(str(d.get("case_id") or ""))]
        if d.get("closed_by") == "human":
            looks.append(_ts(d.get("closed_at")))
        looks = [_utc(t) for t in looks if t is not None and _utc(t) >= opened]
        b = per[sev]
        b["n"] += 1
        if looks:
            dt = (min(looks) - opened).total_seconds()
            b["looked"].append(dt)
            b["breached"] += int(dt >= limit_s)
        else:
            b["pending"] += 1
            b["breached"] += int((now - opened).total_seconds() >= limit_s)
    out: dict = {"case_first_look_available": True,
                 "case_first_look_n": sum(b["n"] for b in per.values()),
                 "case_first_look_looked": sum(len(b["looked"]) for b in per.values()),
                 "case_first_look_breached": sum(b["breached"] for b in per.values())}
    for sev, b in per.items():
        p = f"case_first_look_{sev}"
        out.update({f"{p}_n": b["n"], f"{p}_looked": len(b["looked"]), f"{p}_pending": b["pending"],
                    f"{p}_breached": b["breached"], f"{p}_sla_min": int(sla.get(sev) or C.SLA_DEFAULT_MIN[sev]),
                    f"{p}_s_p50": _pct(b["looked"], 0.5), f"{p}_s_p95": _pct(b["looked"], 0.95)})
    return out


def escalated_by_day(audits: list[dict]) -> dict[str, int]:
    """Cazuri escaladate (escalate=True) pe zi UTC, 'AAAA-LL-ZZ' -> numar. Pur."""
    c: Counter = Counter()
    for d in audits:
        t = _ts(d.get("@timestamp"))
        if d.get("escalate") and t is not None:
            c[t.astimezone(timezone.utc).date().isoformat()] += 1
    return dict(sorted(c.items()))


def compute(audits: list[dict], traces: list[dict], verdicts: list[dict],
            now: datetime, days: float, cases_docs: list[dict] | None = None) -> list[dict]:
    """Un document per nivel (fast, hunt) si unul total, pentru fereastra
    [now - days, now). Drift-ul compara cu fereastra [now - 2*days, now - days).
    `cases_docs` (faza 30): documentele soc-cases; prima privire pe caz merge pe documentul `all`
    (None = nu s-au putut citi; [] = niciun caz)."""
    end, start, prev = now, now - timedelta(days=days), now - timedelta(days=2 * days)
    out = []
    for tier in TIERS + ("all",):
        pick = (lambda d: True) if tier == "all" else (lambda d, t=tier: _tier_of(d) == t)
        cur_a = [d for d in audits if pick(d) and _in(d, start, end)]
        old_a = [d for d in audits if pick(d) and _in(d, prev, start)]
        doc = {"@timestamp": now.isoformat(), "window_days": days, "tier": tier}
        doc.update(_audit_metrics(cur_a))
        doc.update(_trace_metrics([d for d in traces if pick(d) and _in(d, start, end)]))
        cur_v = [d for d in verdicts if pick(d) and _in(d, start, end)]
        doc.update(_label_metrics(cur_v))
        doc.update(_first_look_metrics(cur_v))
        doc["escalated_per_day"] = round(doc["escalated"] / days, 2) if days > 0 else None
        old = _audit_metrics(old_a)
        doc["prev_escalation_rate"] = old["escalation_rate"]
        doc["drift_escalation_rate"] = (round(doc["escalation_rate"] - old["escalation_rate"], 4)
                                        if doc["escalation_rate"] is not None
                                        and old["escalation_rate"] is not None else None)
        doc["drift_classes_tvd"] = _tvd(Counter((d.get("verdict") or {}).get("classification") for d in cur_a),
                                        Counter((d.get("verdict") or {}).get("classification") for d in old_a))
        if tier == "all":
            doc.update(case_first_look(cases_docs, verdicts, now, start, end))
        out.append(doc)
    return out


# --------------------------------------------------------------------------
# Elasticsearch: citire (cheia de writer citeste soc-audit; cea read-only nu)
# --------------------------------------------------------------------------


def _client():
    from elasticsearch import Elasticsearch
    return Elasticsearch(os.environ.get("ES_URL", "http://localhost:9200"),
                         api_key=os.environ["ES_WRITER_API_KEY"], request_timeout=60)


def _fetch(es, index: str, since: datetime, fields: list[str]) -> list[dict]:
    try:
        r = es.search(index=index, size=MAX_DOCS, source=fields, sort=[{"@timestamp": "asc"}],
                      query={"range": {"@timestamp": {"gte": since.isoformat()}}})
    except Exception as e:
        print(f"[metrici] {index} indisponibil: {type(e).__name__}", file=sys.stderr)
        return []
    hits = r["hits"]["hits"]
    if len(hits) >= MAX_DOCS:
        print(f"[metrici] {index}: limita de {MAX_DOCS} documente atinsa, fereastra trunchiata",
              file=sys.stderr)
    return [h["_source"] for h in hits]


CASES_FIELDS = ["case_id", "severity", "opened_at", "updated_at", "closed_at", "closed_by", "state"]


_CASES_CLIENT = None


def _cases_client():
    """soc-cases se citeste cu cheia de citire larga (ES_READER_API_KEY are soc-cases din
    `deploy/install.sh admin`); cheia de writer a metricilor nu il vede. Fara cheie: None.
    Un singur client pe proces (orchestratorul cere instantaneul la cateva cicluri, luni la rand)."""
    global _CASES_CLIENT
    key = os.environ.get("ES_READER_API_KEY")
    if not key:
        return None
    if _CASES_CLIENT is None:
        from elasticsearch import Elasticsearch
        _CASES_CLIENT = Elasticsearch(os.environ.get("ES_URL", "http://localhost:9200"), api_key=key,
                                      request_timeout=60)
    return _CASES_CLIENT


def fetch_cases(es, since: datetime) -> list[dict] | None:
    """Cazurile deschise de la `since` (soc-cases), sau None daca nu se pot citi (fara cheie,
    403, index lipsa): metrica lipseste, nu devine "zero cazuri"."""
    if es is None:
        return None
    try:
        r = es.search(index=C.INDEX, size=MAX_DOCS, source=CASES_FIELDS, sort=[{"opened_at": "asc"}],
                      query={"range": {"opened_at": {"gte": since.isoformat()}}})
    except Exception as e:  # noqa: BLE001
        print(f"[metrici] {C.INDEX} indisponibil: {type(e).__name__}", file=sys.stderr)
        return None
    hits = r["hits"]["hits"]
    if len(hits) >= MAX_DOCS:
        print(f"[metrici] {C.INDEX}: limita de {MAX_DOCS} documente atinsa, fereastra trunchiata",
              file=sys.stderr)
    return [h["_source"] for h in hits]


def collect(es, now: datetime, days: float, cases_es=None) -> list[dict]:
    since = now - timedelta(days=2 * days)
    audits = _fetch(es, AUDIT_IDX, since, ["@timestamp", "escalate", "escalation_reasons", "failure",
                                           "tier2", "started_at", "finished_at", "verdict.source_path",
                                           "verdict.classification", "verdict.corroboration_status",
                                           "verdict.model_id", "record_type"])
    # faza 29 (autoinchidere): inregistrarile actiunilor autonome din soc-audit nu sunt cazuri
    audits = [a for a in audits if not a.get("record_type")]
    traces = _fetch(es, TRACES_IDX, since, ["@timestamp", "source_path", "totals", "classification",
                                            "support_claimed", "support_verified"])
    verdicts = _fetch(es, VERDICTS_IDX, since, ["@timestamp", "source_path", "label_source", "label_outcome",
                                                 "labeled_at", "label_history", "confidence", "chain_id"])
    try:
        cases_es = cases_es if cases_es is not None else _cases_client()
    except Exception:  # noqa: BLE001 — metrica cazurilor nu are voie sa opreasca instantaneul
        cases_es = None
    cases_docs = fetch_cases(cases_es, now - timedelta(days=days))
    return compute(audits, traces, verdicts, now, days, cases_docs=cases_docs)


def write_snapshot(es, docs: list[dict]) -> None:
    for d in docs:
        es.index(index=METRICS_IDX, document=d)


def compute_and_write(es, now: datetime, days: float = 1, cases_es=None) -> list[dict]:
    """Folosita de orchestrator: calculeaza fereastra si scrie instantaneul."""
    docs = collect(es, now, days, cases_es=cases_es)
    write_snapshot(es, docs)
    return docs


RATE_KEYS = {"escalation_rate", "drift_escalation_rate", "drift_classes_tvd", "no_model_rate",
             "tool_error_rate", "ab_agreement_rate", "precision", "recall", "missed_attack_rate",
             "false_positive_rate", "benign_zero_success_rate", "tool_empty_rate",
             "support_unbacked_rate", "output_invalid_rate", "missed_attack_rate_upper95"}


def _fmt(k: str, v) -> str:
    if v is None:
        return "—"
    return f"{v:.1%}" if k in RATE_KEYS else str(v)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--zile", type=float, default=7)
    ap.add_argument("--scrie", action="store_true", help="scrie instantaneul in soc-metrics")
    args = ap.parse_args()
    es = _client()
    docs = collect(es, datetime.now(timezone.utc), args.zile)
    keys = ["cases", "escalated", "escalation_rate", "drift_escalation_rate", "drift_classes_tvd",
            "tier2_investigated", "tier2_skipped_budget", "no_model", "latency_ms_p50", "latency_ms_p95",
            "tokens_per_case", "tool_calls_per_case", "tool_error_rate", "ab_agreement_rate",
            "labeled", "TP", "FP", "FN", "TN", "precision", "recall", "missed_attack_rate",
            "missed_attack_rate_upper95", "f_beta3",
            "benign_judged", "benign_zero_success", "benign_zero_success_rate",
            "success_per_case_benign", "success_per_case_flagged", "tool_empty_rate",
            "support_claimed_cases", "support_unbacked_cases", "support_unbacked_rate",
            "tool_args_out_of_case", "tool_result_chars_max", "output_checked", "output_invalid",
            "escalated_per_day", "first_look_n", "first_look_s_p50", "first_look_s_p90",
            "case_first_look_n", "case_first_look_looked", "case_first_look_breached"]
    print(f"Metrici pe ultimele {args.zile:g} zile\n")
    print(f"{'':24s}" + "".join(f"{d['tier']:>12s}" for d in docs))
    for k in keys:
        print(f"{k:24s}" + "".join(f"{_fmt(k, d.get(k)):>12s}" for d in docs))
    bins = [f"{a}_{b}" for a, b in zip(stats.RELIABILITY_EDGES, stats.RELIABILITY_EDGES[1:])]
    for d in docs:
        rows = [b for b in bins if d.get(f"rel_{b}_n")]
        if rows:
            print(f"\nFiabilitatea increderii ({d['tier']}; observat = confirmat de om, Wilson 95%):")
            for b in rows:
                g = lambda k: d.get(f"rel_{b}_{k}")  # noqa: E731
                obs = "—" if g("observed") is None else f"{g('observed'):.1%}"
                print(f"  {b.replace('_', '-'):>7s}  n={g('n'):<4d} incredere medie {g('conf_mean'):>5}  "
                      f"observat {obs:>6s}  [{g('ci95_low')}, {g('ci95_high')}]")
    tot = next((d for d in docs if d.get("tier") == "all"), {})
    if tot.get("case_first_look_available"):
        print("\nPrima privire pe caz (soc-cases; termenul cozii /cases):")
        for sev in reversed(C.SEVERITY_ORDER):
            g = lambda k: tot.get(f"case_first_look_{sev}_{k}")  # noqa: E731
            if g("n"):
                print(f"  {sev:>8s}  n={g('n'):<4d} privite {g('looked'):<4d} p50 {_fmt('', g('s_p50'))} s  "
                      f"p95 {_fmt('', g('s_p95'))} s  depasite {g('breached')} (termen {g('sla_min')} min)")
    else:
        print("\nPrima privire pe caz: soc-cases indisponibil (ES_READER_API_KEY)")
    now = datetime.now(timezone.utc)
    per_day = escalated_by_day(_fetch(es, AUDIT_IDX, now - timedelta(days=args.zile), ["@timestamp", "escalate"]))
    print("\nEscaladate pe zi (UTC): " + (", ".join(f"{d} {n}" for d, n in per_day.items()) or "—"))
    if args.scrie:
        write_snapshot(es, docs)
        print(f"\nInstantaneu scris in {METRICS_IDX} ({len(docs)} documente).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

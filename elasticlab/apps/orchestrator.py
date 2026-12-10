#!/usr/bin/env python3
"""
ORCHESTRATOR — bucla principala a SOC-ului (serviciul soc-orchestrator, ciclu la 120 s).

Un ciclu (run_positioned):
  1. Pozitia: cursorul din soc-state (load_cursor; lipsa = prima rulare, orice alta eroare sare
     ciclul fara sa mute cursorul) si fereastra pana la acum minus lag (window_end).
  2. Fetch: alertele din .alerts-security.alerts-* intre cursor si fereastra (fetch_alerts_between).
  3. Dedup + plafon: group_alerts grupeaza in cazuri (regula + entitate), BoundedSeen sare
     duplicatele deja vazute (persistat in soc-state, cu TTL), take_until_cap opreste la --limit
     CAZURI NOI per ciclu; restul raman pentru ciclul urmator.
  4. Sanatatea modelului (degraded.llm_healthy): model cazut -> totul escaladeaza fara verdict.
  5. Restanta peste prag: coada ordonata dupa severitate si criticitate; critical escaladeaza
     direct, fara model.
  6. process_alerts: alerta -> Tier 1 (fast_path) -> should_escalate -> Case (case_adapter, fara
     verdictul Tier 1) -> Tier 2 (hunt_path, buget --t2-limit) -> policy.decide -> persist
     (verdicts-history, soc-audit, soc-traces, soc-cases) + notificarea escaladarilor critice.
  7. Cursorul avanseaza la capatul ferestrei (golita) sau la ultima alerta consumata.
  8. Metrici (soc-metrics type=cycle la fiecare ciclu, instantaneu la --metrics-every), integritatea
     canarului si a prompturilor (_integrity_watch; nepotrivire = conditie de oprire), WATCHDOG=1.
  9. Sweep-ul de raritate (run_full_sweep) la fiecare --sweep-every cicluri -> findings -> Tier 2
     (--hunt-limit per ciclu).

Faza 26: SOC_PIPELINE (din mediu) alege intrarea. `legacy` (implicit) = pasii 2-3 de mai sus,
neschimbati. `intake` = citire paginata a ferestrei intregi (intake.adapter), grupare cu potop
si contabilitate (intake.grouping), clasele critice notificate la intrare (intake.critical);
judecata (pasii 4-6) e aceeasi.

Faza 24 (decizia invatata, T1_CASCADE=off|shadow|on, implicit off): inaintea caii rapide, cascada
(tier1/cascade.py) calculeaza faptele o singura data, grupul (punctele de decizie) si decizia din
etichetele umane / modelul pipeline-ului. Cu off nimic din ea nu ruleaza (verdicte identice, L5);
cu shadow doar se inregistreaza; cu on inchide doar pe pipeline-urile cu model activ, niciodata o
clasa critica sau un caz cu podea (L4). Nivelurile comunica prin magistrala (elasticlab/bus):
Tier 1 -> Tier 2 (`tier2.caz`), decizia cascadei (`cascada.decizie`), rezumatul Tier 2
(`tier2.rezumat`). Scrierile in indici trec prin store/writer.py.

SHADOW_MODE e fortat in ExecStart (deploy/soc-orchestrator.service): decide() calculeaza si
logheaza, nu executa. Rularea manuala (fara --loop) foloseste aceleasi functii, dedup doar in
memorie, si nu atinge pozitia serviciului:

    SHADOW_MODE=true python3 orchestrator.py --minutes 60 --limit 5     # fara scriere daca lipseste ES_WRITER_API_KEY
    python3 orchestrator.py --loop --interval 120 --sweep-every 30     # modul serviciului
"""

from __future__ import annotations

import argparse
import collections
import hashlib
import os
import signal
import time
import traceback
import uuid
from datetime import datetime, timedelta, timezone

# Faza 26: cheia de deduplicare, gruparea, plafonul si cheile vazute stau in intake.grouping
# (mutate, nu rescrise); raman importabile de aici sub aceleasi nume.
from elasticlab.intake.grouping import (CASE_MAX_REFS, SEEN_TTL_HOURS, BoundedSeen,  # noqa: F401
                                        FloodTracker, case_extra, dedup_key_alert, group_alerts,
                                        plan_cycle, take_until_cap)
from elasticlab.tier2 import case_adapter
from elasticlab.core import degraded
from elasticlab.tier1 import behavioral_rules
from elasticlab.core import honeytokens
from elasticlab.ops import cycle_metrics
from elasticlab.core import prompts
from elasticlab.core import sdnotify
from elasticlab.ops import notify
from elasticlab.tier1 import sensor_rules
from elasticlab.core import tracing
from elasticlab.core.escalation import EscalationDecision, should_escalate
from elasticlab.contracts.schemas import EscalationReason
from elasticlab.core.policy import decide, shadow_mode
from elasticlab.store.state import (StateConfigError, load_cursor, load_seen, save_cursor, save_seen,
                                     window_end)
# faza 29 (llm-fiabil): amanarea, rezerva locala, scrierile conditionate in soc-state
from elasticlab.core import deferral, envcfg
from elasticlab.core import llm as llm_core
from elasticlab.store.state import StateConflict, load_deferred, save_deferred
from elasticlab.store import esread, writer
from elasticlab.bus.factory import make_bus
from elasticlab.contracts.messages import AlertRef, CazDeInvestigat, DecizieCascada, RezumatTier2

from elasticsearch import Elasticsearch

ES = Elasticsearch(
    os.environ.get("ES_URL", "http://localhost:9200"),
    api_key=esread.read_api_key(),
    request_timeout=60,
)

ALERTS_IDX = ".alerts-security.alerts-*"
AUDIT_IDX = "soc-audit"
VERDICTS_IDX = "verdicts-history"
TRACES_IDX = "soc-traces"

# Client separat DOAR pentru scriere in audit + verdicte. Cheia lui poate scrie
# doar in aceste indici; nu poate atinge logurile sau alertele. In dry-run e None.
WRITER = None
_wk = os.environ.get("ES_WRITER_API_KEY")
if _wk:
    WRITER = Elasticsearch(os.environ.get("ES_URL", "http://localhost:9200"),
                           api_key=_wk, request_timeout=30)


def _g(d: dict, path: str):
    if path in d:
        return d[path]
    cur = d
    for p in path.split("."):
        if not isinstance(cur, dict) or p not in cur:
            return None
        cur = cur[p]
    return cur


# Regulile Tier 3 in shadow alerteaza, dar nu intra in coada Tier 1: o regula
# proaspata si inca nemasurata nu are voie sa inunde triajul (rules.py).
SHADOW_RULE_TAG = "tier3-shadow"

# Comutatorul caii de intrare (din mediu, nu din ExecStart):
#   legacy  — calea de azi: o pagina de --fetch-limit alerte, take_until_cap, paginare dupa verdict.
#   intake  — faza 26, in acelasi proces: citire paginata (intake.adapter), grupare cu potop si
#             contabilitate (intake.grouping), notificarea claselor critice la intrare (intake.critical).
#   queue   — faza cozilor; nu exista inca, orchestratorul refuza sa porneasca.
# `legacy` ramane implicit pana trece testul de incarcare.
PIPELINES = ("legacy", "intake")


def pipeline() -> str:
    return os.environ.get("SOC_PIPELINE", "legacy").strip().lower() or "legacy"


def fetch_alerts_between(since, until, limit: int) -> list[dict]:
    """Alertele deschise din intervalul (since, until], cele mai vechi intai.
    Fara cele ale regulilor Tier 3 aflate in shadow."""
    r = ES.search(index=ALERTS_IDX, size=limit,
                  sort=[{"@timestamp": "asc"}],
                  query={"bool": {"filter": [
                      {"range": {"@timestamp": {"gte": since.isoformat(),
                                                "lte": until.isoformat()}}},
                  ], "must_not": [
                      {"term": {"kibana.alert.workflow_status": "closed"}},
                      {"term": {"kibana.alert.rule.tags": SHADOW_RULE_TAG}},
                  ]}})
    # _soc_ref: referinta opaca la documentul alertei, pentru evidence_refs.
    # Nu intra in contextul modelului (fast_path alege campurile explicit).
    return [{**h["_source"], "_soc_ref": {"index": h["_index"], "id": h["_id"]}}
            for h in r["hits"]["hits"]]


def fetch_new_alerts(minutes: int, limit: int) -> list[dict]:
    """Varianta manuala: ultimele N minute, fara pozitie."""
    now = datetime.now(timezone.utc)
    return fetch_alerts_between(now - timedelta(minutes=minutes), now, limit)


# Ce identifica un finding, pe tip (fara contoare, care cresc de la un sweep la altul).
FINDING_KEY = {
    "new_webroot_write": ("path", "written_by"),
    "new_destination_asn": ("process", "destination_ip"),
    "new_listening_port": ("process", "port"),
    "new_url_path": ("url_path",),
    "web_enumeration": ("source_ip",),
    "wp_recon_path": ("url_path",),
    "response_size_outlier": ("url_path",),
    "beaconing": ("process", "destination_ip"),
    "dns_anomaly": ("process", "domain"),
    "new_ja4": ("ja4",),
    "suspicious_exec_path": ("exec", "process"),
    "new_executable": ("exec",),
    "new_user": ("user",),
    "sbom_drift": ("component_type", "name", "change", "version"),
    "entity_risk": ("entity_type", "entity"),
}


def dedup_key_finding(f) -> str:
    d = f.detail or {}
    if f.kind == "new_parent_child":
        # forma veche, ca cheile deja salvate in soc-state sa ramana valabile
        return f"finding|{f.entity_id}|{d.get('parent')}|{d.get('child')}"
    fields = FINDING_KEY.get(f.kind, tuple(sorted(k for k in d if k != "count")))
    return "|".join(["finding", f.kind, f.entity_id, *(str(d.get(k)) for k in fields)])


def describe_finding(f) -> str:
    d = f.detail or {}
    if f.kind == "new_parent_child":
        return f"{f.entity_id} · {d.get('parent')} -> {d.get('child')}"
    fields = FINDING_KEY.get(f.kind, ())
    return f"{f.entity_id} · {f.kind} " + " ".join(str(d.get(k)) for k in fields)[:120]




def with_chain(verdict, chain_id: str | None = None):
    """Verdictul cu chain_id: cel dat (Tier 2 continua lantul Tier 1) sau unul nou.
    Identificatorul il da codul, nu modelul; model_validate (nu model_copy) ca
    validarea Pydantic sa ruleze si aici."""
    from elasticlab.contracts.schemas import Verdict
    return Verdict.model_validate({**verdict.model_dump(), "chain_id": chain_id or str(uuid.uuid4())})


def alert_ref(a: dict):
    """EvidenceRef pentru documentul alertei (doar ID-uri, niciun continut)."""
    from elasticlab.contracts.schemas import EvidenceRef
    ref, ts = a.get("_soc_ref") or {}, _g(a, "@timestamp")
    if not (ref.get("index") and ref.get("id") and ts):
        return None
    try:
        return EvidenceRef(index=ref["index"], doc_id=ref["id"],
                           timestamp=datetime.fromisoformat(ts.replace("Z", "+00:00")))
    except (ValueError, TypeError):
        return None


def with_evidence(verdict, refs):
    """Adauga referinte la verdict: unice, cel mult 50, validate de Pydantic.
    Le construieste CODUL (din alerta si din urma uneltelor), nu modelul."""
    from elasticlab.contracts.schemas import Verdict
    seen, out = set(), []
    for r in list(verdict.evidence_refs) + [r for r in refs if r is not None]:
        if (r.index, r.doc_id) not in seen:
            seen.add((r.index, r.doc_id))
            out.append(r)
    return Verdict.model_validate({**verdict.model_dump(), "evidence_refs": [x.model_dump() for x in out[:50]]})


_trace_warned = False
_metrics_warned = False

ERR_CHARS = 300


def _err(e: BaseException) -> str:
    """Eroarea pentru jurnal: tipul + inceputul mesajului, pe un rand. Mesajul unei exceptii poate
    cita corpul unui raspuns (ES, model), adica text controlat de atacator si oricat de lung."""
    return f"{type(e).__name__}: {' '.join(str(e).split())[:ERR_CHARS]}"


# Esecurile efectelor secundare (urme, cazuri, metrici, salvarea cheilor vazute...) nu opresc
# ciclul si se anunta in jurnal o singura data; inainte nu se vedeau NICAIERI altundeva, deci
# puteau dura saptamani. Acum se numara si ajung in documentul type=cycle (`side_errors`).
_SIDE_ERRORS: collections.Counter = collections.Counter()


def _side_error(kind: str) -> None:
    _SIDE_ERRORS[kind] += 1


def take_side_errors() -> dict[str, int]:
    out = dict(_SIDE_ERRORS)
    _SIDE_ERRORS.clear()
    return out


def _metrics_snapshot() -> None:
    """Instantaneu de metrici in soc-metrics (metrics.py), pentru dashboard-ul din
    Kibana. Calculat in afara grafului; un esec nu opreste ciclul."""
    global _metrics_warned
    if WRITER is None:
        return
    try:
        from elasticlab.ops import metrics
        docs = metrics.compute_and_write(WRITER, datetime.now(timezone.utc), days=1)
        print(f"  [metrici] instantaneu scris ({len(docs)} documente)", flush=True)
    except Exception as e:
        _side_error("metrics_snapshot")
        if not _metrics_warned:
            print(f"  [metrici] instantaneul a esuat: {type(e).__name__} "
                  f"(se reincearca la urmatorul interval, fara alte mesaje)", flush=True)
            _metrics_warned = True


def persist_trace(doc: dict) -> None:
    """Urma cazului in soc-traces. Un esec aici nu opreste auditul (ex. cheia de
    writer fara drept pe soc-traces): se semnaleaza o data, apoi se continua."""
    global _trace_warned
    if WRITER is None:
        return
    try:
        writer.index_trace(WRITER, doc)
    except Exception as e:
        _side_error("trace")
        if not _trace_warned:
            print(f"  [trasare] scrierea in {TRACES_IDX} a esuat: {type(e).__name__} "
                  f"(urmele nu se salveaza pana se rezolva)", flush=True)
            _trace_warned = True


def make_plan(verdict, decision):
    """Planul executorului (dry-run) pentru o actiune care nu e gratuita.
    Intoarce (plan sau None, text pentru action_result). Nu executa nimic."""
    from elasticlab.core import executor
    now = datetime.now(timezone.utc)
    if not decision.executable:
        return None, None
    try:
        p = executor.plan(verdict, decision, now,
                          stats=executor.fetch_stats(ES, decision.chosen, now),
                          criticality=executor.fetch_criticality(ES, verdict.entity_id),
                          agent_id=(executor.fetch_agent_id(ES, verdict.entity_id)
                                    if decision.chosen.value == "isolate_host" else None))
    except executor.PlanError as e:
        return None, f"dry-run: fara plan ({e}); ramane la om"[:500]
    text = executor.summary(p)
    if decision.chosen.value == "block_ip_ttl":
        # 9.2: rezultatul garzilor (in shadow: would_block), in acelasi rand de audit.
        try:
            req = executor.BlockIpTtl(ip=p.target, ttl_s=3600, reason="verdict Tier 1/2",
                                      confidence=verdict.confidence, case_id=(verdict.chain_id or "")[:64])
            res, why = executor.block_guard(req, shadow=shadow_mode(),
                                            ready=None, protected_ips=frozenset())
            text = f"{text}; garzi: {res} ({why})"
        except Exception as e:  # noqa: BLE001 — garzile nu au voie sa piarda auditul
            text = f"{text}; garzi: eroare {type(e).__name__}"
    return p, text[:500]


def _prompt_set() -> str | None:
    try:
        return prompts.prompt_set(prompts.current())
    except Exception:  # noqa: BLE001 — identificatorul nu are voie sa opreasca scrierea verdictului
        return None


PROMPT_SET: str | None = None     # calculat lenes la primul verdict (importurile sunt grele)


def persist(verdict, narrative: str, decision, started, finished, extra: dict | None = None,
            escalation: EscalationDecision | None = None, failure=None, tier2=None,
            plan=None, action_result: str | None = None, doc_key: str | None = None) -> None:
    """Scrie verdictul in istoric si o inregistrare de audit. ground_truth ramane
    GOL — doar omul il completeaza. Fara cheie de writer (dry-run), nu scrie nimic.
    `escalation` = decizia Tier 1 -> Tier 2 (None pe calea lenta).
    `failure` = FailureKind cand verdictul e scris de cod, fara model.
    `doc_key` (faza 29) = identitatea cazului: verdictul si auditul primesc acelasi _id determinist,
    deci reluarea unui caz al carui audit a cazut nu mai lasa un verdict in plus."""
    if WRITER is None:
        return
    global PROMPT_SET
    if PROMPT_SET is None:
        PROMPT_SET = _prompt_set()
    from elasticlab.contracts.schemas import AuditRecord
    vdoc = verdict.model_dump(mode="json")
    vdoc["@timestamp"] = finished.isoformat()
    vdoc["ground_truth"] = None            # NICIODATA setat automat
    vdoc["rule_name"] = (extra or {}).get("rule_name")
    vdoc["prompt_set"] = PROMPT_SET                      # 8.2: prompturile exacte ale verdictului
    if (extra or {}).get("case_alert_count"):
        vdoc["case_alert_count"] = extra["case_alert_count"]   # 10.2: alerte judecate ca un caz
    if (extra or {}).get("cascade"):
        # Faza 24: decizia cascadei (doar cu T1_CASCADE != off). NU e eticheta: ground_truth ramane gol.
        vdoc["cascade"] = extra["cascade"]
        vdoc["bucket_id"] = extra["cascade"].get("bucket_id")
    for k, val in ((extra or {}).get("llm_meta") or {}).items():
        vdoc[k] = val                        # faza 29: llm_fallback, models_used, deferred_*
    doc_id = (hashlib.sha256(doc_key.encode()).hexdigest()[:40]) if doc_key else None
    writer.index_verdict(WRITER, vdoc, doc_id=doc_id)

    audit = AuditRecord(
        investigation_id=verdict.investigation_id, chain_id=verdict.chain_id,
        verdict=verdict, narrative=narrative,
        escalate=escalation.escalate if escalation else None,
        escalation_reasons=escalation.reasons if escalation else [],
        failure=failure, tier2=tier2,
        hypotheses_considered=(extra or {}).get("hypotheses", []),
        queries_run=(extra or {}).get("queries_run", []),
        policy_decision=f"{decision.chosen.value}: {decision.reason}",
        action_executed=decision.chosen,
        action_result=action_result or ("shadow: nu s-a executat" if decision.shadow_mode else "executat"),
        execution_plan=plan,
        started_at=started, finished_at=finished, shadow_mode=decision.shadow_mode,
    )
    adoc = audit.model_dump(mode="json")
    adoc["@timestamp"] = finished.isoformat()
    writer.index_audit(WRITER, adoc, doc_id=doc_id)

    # plann.md A1/A2: cazul (soc-cases) = vederea de lucru a omului; esecul lui nu atinge auditul.
    try:
        _upsert_case(verdict, finished, extra or {}, escalation, plan)
    except Exception as e:  # noqa: BLE001
        _side_error("case")
        print(f"    [caz nescris, audit scris] {_err(e)}", flush=True)

    # 0.4: pagineaza omul DOAR pentru escaladarile critice (momeala/senzor/detectie
    # nativa). Merge si in shadow (vrei sa stii ca s-a atins momeala, chiar fara actiune).
    # Garda: o eroare de notificare nu are voie sa strice calea de audit.
    # Faza 26 (SOC_PIPELINE=intake): omul a fost notificat deja la intrare -> nu se pagineaza iar.
    if (extra or {}).get("notified_at_intake"):
        return
    try:
        notify.maybe_notify_escalation(verdict, narrative, escalation, failure,
                                       rule_name=(extra or {}).get("rule_name"),
                                       shadow=decision.shadow_mode)
    except Exception as e:
        _side_error("notify")
        print(f"    [notificare esuata, audit scris] {type(e).__name__}", flush=True)


_CASES_ES = None
_cases_warned = False
_ORIGIN = {"RAPID": "tier1_alert", "TIER2": "tier1_alert", "POTOP": "tier1_alert", "LENT": "rarity_sweep",
           "VANATOARE": "tier3_hunt", "N-DAY": "tier3_hunt"}


# Indicii alertelor de securitate in evidence_refs: aliasul si indexul CONCRET. `_index`-ul unei alerte
# citite e `.internal.alerts-security.alerts-default-NNNNNN` (nu incepe cu ".alerts"); ca in
# ops/kibana_close.py (ALERT_INDEX_PREFIXES) si ops/wafm_map.py (ALERTS_PREFIXES).
ALERT_INDEX_PREFIXES = (".alerts-security.alerts-", ".internal.alerts-security.alerts-")


def case_alert_ids(evidence_refs, limit: int) -> list[str]:
    """Id-urile alertelor din dovezile verdictului, pentru caz (soc-cases.alert_ids, din care inchiderea
    automata ia alertele de inchis). Pura."""
    return [r.doc_id for r in evidence_refs if str(r.index).startswith(ALERT_INDEX_PREFIXES)][:limit]


def _upsert_case(verdict, now, extra: dict, escalation, plan) -> None:
    global _CASES_ES, _cases_warned
    from elasticlab.store import cases
    if _CASES_ES is None:
        _CASES_ES = cases.client()
        if _CASES_ES is None:
            if not _cases_warned:
                print("    [cazuri] fara ES_CASES_WRITER_API_KEY: soc-cases nu se scrie", flush=True)
                _cases_warned = True
            return
    # Verdict pe host -> cazul e al hostului; pe user / IP sursa (entity_risk, A3) -> cazul se
    # leaga de hostul monitorizat, cu entitatea pastrata in caz. Procesele/serviciile nu deschid caz.
    if verdict.entity_type.value == "host":
        host = verdict.entity_id
    elif verdict.entity_type.value in ("user", "source_ip"):
        host = cases.MONITORED_HOST
    else:
        return
    alert_ids = case_alert_ids(verdict.evidence_refs, cases.MAX_ALERTS)
    cases.upsert_from_verdict(
        _CASES_ES, verdict, 1 if verdict.source_path == "fast" else 2, now, host=host,
        origin=_ORIGIN.get(extra.get("origin"), "tier1_alert"), rule_name=extra.get("rule_name"),
        alert_ids=alert_ids, reasons=list(escalation.reasons) if escalation else None,
        escalate=escalation.escalate if escalation else None, plan=plan)


def show(kind: str, entity: str, verdict, narrative: str, decision=None,
         escalation: EscalationDecision | None = None) -> None:
    print(f"  [{kind}] {entity}")
    print(f"    verdict: {verdict.classification.value} / {verdict.confidence} / "
          f"{verdict.proposed_action.value}"
          + (f" pe {verdict.action_target}" if verdict.action_target else ""))
    if decision is not None:
        mark = "SHADOW" if decision.shadow_mode else ("EXECUTAT" if decision.executed else "-")
        print(f"    politica: {decision.chosen.value}  [{mark}]  ({decision.reason})")
    if escalation is not None:
        why = ", ".join(r.value for r in escalation.reasons)
        print(f"    escaladare Tier 2: {'DA (' + why + ')' if escalation.escalate else 'nu, inchis la Tier 1'}")
    if verdict.mitre_techniques:
        print(f"    MITRE: {', '.join(verdict.mitre_techniques)}")
    if narrative:
        print(f"    {narrative[:180]}")




def _save_seen(seen: BoundedSeen) -> None:
    """O salvare esuata nu opreste ciclul: in cel mai rau caz, dupa o repornire
    se reproceseaza cateva cazuri (sigur), nu se sare peste ele."""
    try:
        save_seen(seen.entries())
    except Exception as e:
        _side_error("seen_save")
        print(f"  [dedup] salvare esuata: {_err(e)}", flush=True)


# Salvarea cheilor vazute IN TIMPUL lotului. Inainte se salvau doar la sfarsit: un proces omorat
# la mijlocul unui ciclu lung (masurat: pana la 12 min; OOM, watchdog, SIGKILL la oprire, reboot)
# rejudeca dupa repornire toate cazurile ciclului -> verdicte, audit si paginari duble.
# Activ doar pentru obiectul `seen` al serviciului (run_positioned): rularea manuala nu atinge
# cheile salvate.
SEEN_CHECKPOINT_S = 30.0
_CKPT: dict = {"seen": None, "at": 0.0}


def _checkpoint_seen(seen: BoundedSeen) -> None:
    if _CKPT["seen"] is not seen:
        return
    now = time.monotonic()
    if now - _CKPT["at"] >= SEEN_CHECKPOINT_S:
        _CKPT["at"] = now
        _save_seen(seen)


# Un caz al carui verdict/audit NU s-a putut scrie. Inainte: un rand in jurnal si cursorul trecea
# mai departe, deci alerta era pierduta definitiv, fara nicio urma in indici (contrar "esecul
# escaladeaza, nu inchide"). Acum cursorul ramane la cea mai veche alerta nescrisa si cazul se
# reia la ciclul urmator. Un caz care esueaza de RECORD_MAX_RETRIES ori in timp ce alte cazuri se
# scriu (document "otravit", nu ES cazut) primeste intai un verdict MINIM scris de cod
# (undetermined + escalate_human, doar referintele alertelor): asa ajunge in coada omului. Doar
# daca nici acela nu se poate scrie cazul e abandonat, si numai dupa ce omul a fost paginat cu
# adevarat (ori dupa RECORD_HARD_CAP incercari, ca un webhook cazut sa nu tina cursorul pe loc la
# nesfarsit).
RECORD_MAX_RETRIES = envcfg.env_int("RECORD_MAX_RETRIES", 3, 1, 1000)      # faza 29: fara exceptie la import
RECORD_HARD_CAP_FACTOR = 4      # plafonul dur = RECORD_MAX_RETRIES x atat
_RECORD_RETRIES: collections.OrderedDict[str, int] = collections.OrderedDict()
_RECORD_RETRIES_MAX = 1000
# Cicluri la rand in care NIMIC nu s-a putut inregistra (pana de scriere: index blocat, cheie fara
# drept, mapping respins). Ciclul in sine nu esueaza (cycle_error ramane None), deci fara pagina de
# aici alertele ar ramane nejudecate in tacere cat timp soc-metrics inca se scrie.
RECORD_STALL_NOTIFY = 3
_RECORD_STALL = {"n": 0}

FALLBACK_NARRATIVE = ("Verdictul acestui caz nu s-a putut inregistra dupa mai multe incercari. Caz "
                      "escaladat la om cu un verdict minim scris de cod, fara verdict de model.")


def _ts(v) -> datetime | None:
    try:
        t = datetime.fromisoformat(str(v).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None
    return t if t.tzinfo else t.replace(tzinfo=timezone.utc)


def _record_failed(stats: dict | None, key: str, members: list[dict], entity: str,
                   e: BaseException) -> None:
    print(f"  [EROARE la inregistrare, ar escalada la om; se reia] {entity[:300]}: {_err(e)}", flush=True)
    if stats is None:
        return
    stats["fail_record_error"] = stats.get("fail_record_error", 0) + 1
    first = min((t for t in (_ts(_g(a, "@timestamp")) for a in members) if t), default=None)
    stats.setdefault("_record_failed", []).append((key, first, entity, members))


def case_doc_key(key: str, members: list[dict]) -> str:
    """Faza 29: identitatea DETERMINISTA a verdictului Tier 1 al unui caz: cheia de deduplicare +
    prima alerta a cazului (index/_id). Aceeasi la reluare (aceleasi alerte), diferita pentru o
    reaparitie a aceleiasi chei peste 24 h (alte alerte). Pur."""
    refs = sorted(f"{(m.get('_soc_ref') or {}).get('index')}/{(m.get('_soc_ref') or {}).get('id')}"
                  for m in members if (m.get("_soc_ref") or {}).get("id"))
    return f"t1|{key}|{refs[0] if refs else ''}"


def finding_doc_key(key: str, at: datetime | None, outcome: str,
                    ttl_hours: float = SEEN_TTL_HOURS) -> str:
    """Faza 30: identitatea DETERMINISTA a verdictului LENT (finding de sweep): cheia de deduplicare
    a finding-ului + fereastra de `ttl_hours` (cat ramane cheia "vazuta") in care cade momentul
    sweep-ului (`observed_at`) + rezultatul (`ok` sau tipul esecului). Pur.
      - o reluare (auditul a cazut, finding-ul nemarcat se reia la sweep-ul urmator) cade in aceeasi
        fereastra -> acelasi _id: verdictul orfan se inlocuieste, nu se dubleaza;
      - o reaparitie dupa ce cheia a expirat din `seen` e la cel putin `ttl_hours` distanta, deci
        in alta fereastra -> document nou (atacul de saptamana viitoare nu suprascrie verdictul vechi);
      - rezultatul e in cheie: verdictul modelului NU inlocuieste escaladarea scrisa de cod cand
        modelul era cazut (raman doua documente, ca inainte); doar reluarile cu acelasi rezultat
        (ex. modelul cazut la fiecare sweep) se strang intr-unul.
    Limita: o reluare care trece peste granita ferestrei da un _id nou (ca inainte de faza 30)."""
    span = (ttl_hours if ttl_hours and ttl_hours > 0 else 24.0) * 3600
    t = at if at is not None else datetime.now(timezone.utc)
    t = t if t.tzinfo else t.replace(tzinfo=timezone.utc)
    return f"lent|{key}|{int(t.timestamp() // span)}|{outcome}"


def _record_fallback(entity: str, members: list[dict], key: str | None = None) -> bool:
    """Verdictul MINIM al unui caz care nu s-a putut inregistra: scris de cod, undetermined +
    escalate_human, cu referintele alertelor si motivele critice (momeala, senzor) recalculate din
    alerta. Fara naratiunea modelului, fara cascada, fara plan: cat mai putin din ce ar fi putut
    otravi documentul. Intoarce True daca verdictul si auditul s-au scris."""
    try:
        a = members[0] if members else {}
        host = _g(a, "host.name")
        esc = degraded.failure_escalation()
        for flag, reason in ((honeytokens.escalation_reason(a) is not None, honeytokens.escalation_reason(a)),
                             (sensor_rules.is_sensor_alert(a), EscalationReason.SENSOR_DETECTION)):
            if flag and reason not in esc.reasons:
                esc = EscalationDecision(escalate=True, reasons=[*esc.reasons, reason])
        rule = _g(a, "kibana.alert.rule.name")
        _record("RAPID", entity, degraded.no_model_verdict(host if isinstance(host, str) else None, "fast"),
                FALLBACK_NARRATIVE, datetime.now(timezone.utc),
                {"rule_name": rule if isinstance(rule, str) else None},
                escalation=esc, failure=degraded.FailureKind.PROCESSING_ERROR,
                refs=[alert_ref(x) for x in members[:CASE_MAX_REFS]], tier2="skipped_budget",
                doc_key=case_doc_key(key, members) if key else None)
        return True
    except Exception as e:  # noqa: BLE001 — plasa de siguranta: daca nici ea nu merge, ramane pagina
        print(f"  [verdictul minim nu s-a putut scrie] {entity[:300]}: {_err(e)}", flush=True)
        return False


def cursor_hold(target: datetime, stats: dict, seen: BoundedSeen) -> datetime:
    """Unde are voie sa ajunga cursorul cand unele cazuri nu s-au putut inregistra: cel mult la
    cea mai veche alerta nescrisa (interogarea e `gte`, cazurile deja scrise se recunosc ca
    vazute). Cazurile care au epuizat reincercarile primesc un verdict minim scris de cod; daca
    nici acela nu se scrie sunt abandonate, dar numai cu omul paginat (vezi mai sus)."""
    failed = stats.pop("_record_failed", [])
    if not failed:
        _RECORD_STALL["n"] = 0
        return target
    # Nimic nu s-a putut scrie in acest ciclu = probabil problema e a scrierii (ES, cheie, index
    # blocat), nu a unui caz anume: nu se abandoneaza nimic, cursorul asteapta. Dar un singur caz
    # "otravit" intr-o perioada linistita arata la fel; deosebirea o face verdictul MINIM: daca el
    # se scrie, scrierea merge si cazul e rezolvat; daca nici el nu se scrie, se asteapta.
    systemic = not (stats.get("total", 0) or stats.get("flood_cases", 0))
    probe_failed = False             # in ciclul "sistemic" verdictul minim se incearca o singura data
    wrote = 0
    hold = None
    for key, first, entity, *rest in failed:
        members = rest[0] if rest else []
        n = _RECORD_RETRIES.get(key, 0) + 1
        _RECORD_RETRIES[key] = n
        _RECORD_RETRIES.move_to_end(key)
        while len(_RECORD_RETRIES) > _RECORD_RETRIES_MAX:
            _RECORD_RETRIES.popitem(last=False)
        if first is None or n >= RECORD_MAX_RETRIES:
            waiting = systemic and first is not None      # fara verdict minim scris, cazul asteapta
            if members and not (waiting and probe_failed) and _record_fallback(entity, members, key):
                _RECORD_RETRIES.pop(key, None)
                seen.add(key)
                wrote += 1
                stats["record_fallback"] = stats.get("record_fallback", 0) + 1
                stats["total"] = stats.get("total", 0) + 1
                stats["escalated"] = stats.get("escalated", 0) + 1
                stats["no_model"] = stats.get("no_model", 0) + 1
                print(f"  [verdict MINIM scris dupa {n} incercari de inregistrare, cazul e la om] "
                      f"{entity[:300]}", flush=True)
                continue
            if waiting:
                probe_failed = True
                hold = first if hold is None else min(hold, first)
                continue
            paged = notify.notify_human(
                "Caz NEINREGISTRAT: verdictul nu s-a putut scrie",
                f"{entity[:300]}\n{n} incercari esuate; cazul nu are verdict in verdicts-history / "
                "soc-audit. Vezi jurnalul soc-orchestrator si alerta in Kibana.",
                severity="critical", dedup_minutes=60, host="es-node-1",
                dedup_key="record:" + hashlib.sha256(key.encode()).hexdigest()[:16])
            # Abandonat DOAR cu omul anuntat. Pagina neplecata (webhook cazut sau nesetat): cazul
            # mai e tinut, pana la plafonul dur; dupa el se abandoneaza cu urma in jurnal si in
            # documentul ciclului (`record_abandoned_unpaged`), ca SOC-ul sa nu ramana pe loc.
            hard = n >= RECORD_MAX_RETRIES * RECORD_HARD_CAP_FACTOR
            if paged is not True and first is not None and not hard:
                hold = first if hold is None else min(hold, first)
                continue
            _RECORD_RETRIES.pop(key, None)
            seen.add(key)
            stats["record_abandoned"] = stats.get("record_abandoned", 0) + 1
            if paged is not True:
                stats["record_abandoned_unpaged"] = stats.get("record_abandoned_unpaged", 0) + 1
                _side_error("record_abandoned_unpaged")
            print(f"  [ABANDONAT dupa {n} incercari de inregistrare, "
                  f"{'omul e anuntat' if paged is True else 'PAGINA NU A PLECAT'}] {entity[:300]}",
                  flush=True)
            continue
        hold = first if hold is None else min(hold, first)
    # Omul afla dupa RECORD_STALL_NOTIFY cicluri la rand in care NIMIC nu s-a putut scrie (nici
    # verdictul minim), apoi din ora in ora.
    _RECORD_STALL["n"] = _RECORD_STALL["n"] + 1 if (systemic and not wrote) else 0
    if _RECORD_STALL["n"] and (_RECORD_STALL["n"] == RECORD_STALL_NOTIFY or _RECORD_STALL["n"] % 30 == 0):
        _side_error("record_stall")
        notify.notify_human(
            f"Orchestratorul: niciun verdict nu se poate scrie de {_RECORD_STALL['n']} cicluri",
            f"{len(failed)} cazuri neinregistrate in ultimul ciclu; cursorul sta pe loc si alertele NU "
            "sunt judecate. Verifica verdicts-history / soc-audit (index blocat, cheie, mapping) si "
            "`journalctl -u soc-orchestrator` (randurile `EROARE la inregistrare`).",
            severity="critical", dedup_key="record:stall", dedup_minutes=60, host="es-node-1")
    if hold is None or hold >= target:
        return target
    print(f"  [cursor] tinut la {hold.isoformat()} (cazuri neinregistrate, se reiau)", flush=True)
    return hold


def _record(kind: str, entity: str, v, narrative: str, t0, extra=None, escalation=None,
            failure=None, trace=None, refs=(), chain_id=None, tier2=None, trace_meta=None,
            doc_key: str | None = None):
    """Lant + dovezi + politica + afisare + audit + urma, comun tuturor cazurilor
    (cu sau fara model)."""
    v = with_chain(v, chain_id)
    v = with_evidence(v, list(refs) + (trace.refs() if trace else []))
    d = decide(v)
    try:
        plan, result = make_plan(v, d)
    except Exception as e:
        # Executorul doar descrie; o eroare a lui nu are voie sa piarda auditul.
        plan, result = None, f"dry-run: eroare la plan ({type(e).__name__}); ramane la om"
    show(kind, entity, v, narrative, d, escalation)
    if plan is not None or (result or "").startswith("dry-run"):
        print(f"    executor: {result}", flush=True)
    persist(v, narrative, d, t0, datetime.now(timezone.utc), {**(extra or {}), "origin": kind},
            escalation=escalation, failure=failure, tier2=tier2, plan=plan, action_result=result,
            doc_key=doc_key)
    if trace is not None:
        # `classification` / `model_id` in urma (aditiv): metrics.py numara din soc-traces verdictele
        # benign inchise fara nicio regasire reusita, fara sa mai uneasca doua indexuri.
        # `trace_meta`: masuratori calculate de apelant (Tier 2: suportul verificat).
        persist_trace(trace.document(chain_id=v.chain_id, investigation_id=v.investigation_id,
                                     source_path=v.source_path, entity=entity,
                                     failure=failure.value if failure else None,
                                     classification=v.classification.value, model_id=v.model_id,
                                     **(trace_meta or {})))
    return v


def _support_meta(out: dict, trace) -> dict:
    """Suportul VERIFICAT al verdictului Tier 2 (core/evidence_check), pentru soc-traces. Doar
    masuratoare: verdictul e deja construit. Orice eroare -> nimic de adaugat."""
    try:
        from elasticlab.core import evidence_check
        return evidence_check.support_record(out.get("draft_a"), out.get("draft_b"),
                                             list(trace.events) if trace is not None else [])
    except Exception:  # noqa: BLE001
        _side_error("support_check")
        return {}


# ---------------- faza 29 (llm-fiabil): rezerva locala, amanare ----------------

def llm_meta(tr) -> dict:
    """Ce model a dat verdictul (aditiv in verdicts-history): doar cand un model a raspuns."""
    models = list(getattr(tr, "models", None) or [])
    if not models:
        return {}
    return {"llm_fallback": bool(getattr(tr, "fallback", False)), "models_used": sorted(set(models))[:5]}


def fallback_gate(v, esc, tr, *, hunt: bool = False):
    """Verdictul dat (macar partial) de modelul LOCAL DE REZERVA. Decide CODUL:
      - model_id = numele rezervei (nu al principalului), ca verdictul sa spuna cine l-a dat;
      - FALLBACK_MAY_CLOSE=off (implicit): rezerva nu inchide. Tier 1: cazul escaladeaza cu motivul
        `model_fallback` (la Tier 2 / om). Tier 2: actiunea propusa devine escalate_human (rezerva
        nu propune actiuni; poate doar sustine cazul cu naratiunea si dovezile ei).
    Fara rezerva folosita: verdictul si escaladarea raman neatinse. Intoarce (v, esc, folosita)."""
    if tr is None or not getattr(tr, "fallback", False):
        return v, esc, False
    from elasticlab.contracts.schemas import ActionType, Verdict
    upd = {"model_id": (getattr(tr, "fallback_models", None) or ["fallback"])[0][:128]}
    if not llm_core.fallback_may_close():
        if hunt and v.proposed_action is not ActionType.ESCALATE_HUMAN:
            upd.update(proposed_action=ActionType.ESCALATE_HUMAN, action_target=None)
        if esc is not None and EscalationReason.MODEL_FALLBACK not in esc.reasons:
            esc = EscalationDecision(escalate=True, reasons=[*esc.reasons, EscalationReason.MODEL_FALLBACK])
    v = Verdict.model_validate({**v.model_dump(), **upd})
    return v, esc, True


def never_defer(a: dict) -> bool:
    """Clasele care NU asteapta modelul (escaladeaza pe loc, ca inainte): alerta critical sau
    momeala (degraded.is_severe), senzor, regula comportamentala, detectie nativa. Decis de cod,
    din alerta. Podelele din fast_path (contul serviciului web etc.) cer fapte calculate cu
    interogari: nu se stiu fara pasul de model, deci nu sunt aici."""
    from elasticlab.tier1 import defend_native
    try:
        return bool(degraded.is_severe(a) or honeytokens.escalation_reason(a) is not None
                    or sensor_rules.is_sensor_alert(a) or behavioral_rules.is_behavioral(a)
                    or defend_native.is_native(a))
    except Exception:  # noqa: BLE001 — predicat stricat = prudent: nu se amana
        return True


def defer_case(deferq, stats: dict | None, key: str, members: list[dict], why: str, entity: str) -> bool:
    """Pune cazul in coada de amanare. False = nu se poate amana (termen deja trecut, fara
    referinte): apelantul il escaladeaza pe loc, ca inainte."""
    from elasticlab.store import cases as _cases
    a = members[0] if members else {}
    ts = [t for t in (_ts(_g(m, "@timestamp")) for m in members) if t]
    now = datetime.now(timezone.utc)
    first = min(ts) if ts else now
    sev = (_g(a, "kibana.alert.severity") or "")
    sla = _cases.sla_minutes()
    if now >= deferral.deadline_for(first, sev, sla) and key not in deferq:
        return False
    try:
        e = deferq.put(key, refs=[m.get("_soc_ref") or {} for m in members], severity=sev,
                       first_ts=first, now=now, why=why, host=_g(a, "host.name"),
                       rule=_g(a, "kibana.alert.rule.name"), alert_count=len(members), sla_min=sla)
    except (ValueError, TypeError) as err:
        print(f"  [amanare imposibila, escaladat pe loc] {entity[:300]}: {_err(err)}", flush=True)
        return False
    if now >= e.deadline:                 # reamanat dupa termen: nu mai asteapta
        deferq.remove(key)
        return False
    if stats is not None:
        stats.setdefault("_deferred_keys", set()).add(key)
        stats[f"deferred_new_{why}"] = stats.get(f"deferred_new_{why}", 0) + 1
    print(f"  [AMANAT: {'model cazut' if why == 'model_down' else 'bugetul ciclului'}; termen "
          f"{e.deadline.strftime('%H:%M')}, incercarea {e.attempts}] {entity[:300]}", flush=True)
    return True


class HuntRunner:
    """Calea lenta, comuna sweep-ului si Tier 2: graful construit o singura data,
    sanatatea modelului verificata la primul caz si din nou la prima eroare.
    Esecul (model cazut, timeout, eroare) devine undetermined + escalate_human."""

    def __init__(self, model_ok: bool | None = None):
        self.graph = None
        self.model_ok = model_ok      # None = inca neverificat

    def run(self, inp: dict, kind: str, entity: str, host: str | None, refs=(),
            chain_id: str | None = None, bucket_id: str | None = None, tier2: str | None = None,
            doc_key_for=None):
        """Investigheaza si inregistreaza. Intoarce FailureKind sau None (succes).
        `bucket_id` (faza 24): rezumatul investigatiei ajunge in pagina grupului (`tier2.rezumat`).
        `doc_key_for` (faza 30, doar LENT): functie rezultat -> identitatea documentului (`ok` sau
        FailureKind.value), vezi finding_doc_key; None = _id aleator, ca inainte (Tier 2)."""
        if self.model_ok is None:
            self.model_ok = degraded.llm_healthy("hunt")
        # faza 29: auditul Tier 2 poarta tier2="investigated", scris DUPA investigatie (Tier 1: "queued")
        tier2 = tier2 or ("investigated" if kind == "TIER2" else None)
        t0 = datetime.now(timezone.utc)
        failure = None
        with tracing.case() as tr:
            if not self.model_ok:
                failure = degraded.FailureKind.MODEL_UNAVAILABLE
            else:
                if self.graph is None:
                    from elasticlab.tier2.hunt_path import build_hunt_path
                    self.graph = build_hunt_path()
                try:
                    out = degraded.run_with_timeout(
                        lambda: self.graph.invoke(inp, config={"recursion_limit": 80}),
                        degraded.CASE_TIMEOUT_HUNT_S)
                except degraded.CaseTimeout:
                    failure = degraded.FailureKind.CASE_TIMEOUT
                except Exception as e:
                    print(f"  [EROARE] {entity[:300]}: {_err(e)}", flush=True)
                    self.model_ok = degraded.llm_healthy("hunt")
                    failure = (degraded.FailureKind.PROCESSING_ERROR if self.model_ok
                               else degraded.FailureKind.MODEL_UNAVAILABLE)
            if failure is not None:
                _record(kind, entity, degraded.no_model_verdict(host, "hunt"),
                        degraded.NARRATIVE[failure], t0, failure=failure, trace=tr,
                        refs=refs, chain_id=chain_id, tier2=tier2,
                        doc_key=doc_key_for(failure.value) if doc_key_for else None)
            else:
                # faza 29: verdictul dat de rezerva locala nu propune actiuni (FALLBACK_MAY_CLOSE=off)
                hv, _, _ = fallback_gate(out["verdict"], None, tr, hunt=True)
                meta = llm_meta(tr)
                v = _record(kind, entity, hv, out.get("narrative", ""), t0,
                            {"hypotheses": out.get("hypotheses", []), "queries_run": out.get("queries_run", []),
                             **({"llm_meta": meta} if meta else {})},
                            trace=tr, refs=refs, chain_id=chain_id, trace_meta=_support_meta(out, tr),
                            tier2=tier2, doc_key=doc_key_for("ok") if doc_key_for else None)
                if bucket_id:
                    BUS.publish("tier2.rezumat", RezumatTier2(
                        bucket_id=bucket_id, chain_id=v.chain_id, summary=(out.get("narrative") or "")[:2000],
                        at=datetime.now(timezone.utc)))
        return failure


def finding_pair_refs(f) -> list:
    """Referinte la evenimentele perechii parinte-copil a unui finding de sweep.
    Merg doar in verdict (pentru Tier 3), nu in intrarea modelului. Un esec aici
    nu opreste investigatia."""
    d = f.detail or {}
    if f.kind != "new_parent_child" or not (d.get("parent") and d.get("child")):
        return []
    try:
        from elasticlab.tier2.elastic_tools import pair_event_refs
        return pair_event_refs(f.entity_id, d["parent"], d["child"], window_hours=2,
                               at=getattr(f, "observed_at", None))
    except Exception as e:
        print(f"  [dovezi sweep] {_err(e)}", flush=True)
        return []


def process_findings(findings, seen, limit: int, model_ok: bool = True) -> None:
    """Findings de raritate -> calea lenta -> politica -> audit.
    Model cazut / timeout / eroare -> undetermined + escalate_human, scris de cod;
    finding-ul NU e marcat vazut, deci se reia la sweep-ul urmator."""
    print(f"  FINDINGS: {len(findings)} (procesez cel mult {limit}, model "
          f"{'OK' if model_ok else 'CAZUT'})", flush=True)
    hunt = HuntRunner(model_ok)
    done = 0
    over: list = []
    for f in findings:
        degraded.check_stop()
        sdnotify.watchdog()
        k = dedup_key_finding(f)
        if k in seen:
            continue
        entity = describe_finding(f)
        if done >= limit:
            over.append((f, k, entity))
            continue
        done += 1
        try:
            refs = list(f.evidence_refs) + finding_pair_refs(f)
            failure = hunt.run({"finding": f}, "LENT", entity, f.entity_id, refs,
                               doc_key_for=lambda outcome, k=k, at=f.observed_at: finding_doc_key(k, at, outcome))
            # Marcat DOAR dupa succes: un esec nu are voie sa scoata cazul din lucru.
            if failure is None:
                seen.add(k)
                _checkpoint_seen(seen)
        except Exception as e:
            # Nici auditul nu s-a putut scrie (ex. Elasticsearch cazut). Nemarcat: se reia la
            # sweep-ul urmator (cat timp perechea nu a intrat in baseline).
            _side_error("finding_record")
            print(f"  [EROARE la inregistrare, ar escalada la om] {entity[:300]}: {_err(e)}", flush=True)
    # R9: bugetul de investigatii epuizat escaladeaza, nu pierde. Cu baseline-ul glisant, un
    # finding nemarcat intra in baseline la sweep-ul urmator si nu mai revine niciodata
    # (masurat 2026-10-30: 9 sweep-uri peste limita in 7 zile, pana la 511 findings pierdute).
    for f, k, entity in over:
        try:
            _record("LENT", entity, degraded.no_model_verdict(f.entity_id, "hunt"),
                    OVER_BUDGET_NARRATIVE, datetime.now(timezone.utc),
                    escalation=degraded.backlog_escalation(), refs=list(f.evidence_refs),
                    doc_key=finding_doc_key(k, f.observed_at, "over_budget"))
            seen.add(k)
        except Exception as e:
            _side_error("finding_record")
            print(f"  [EROARE la inregistrare, ar escalada la om] {entity[:300]}: {_err(e)}", flush=True)
    if over:
        print(f"  FINDINGS peste buget: {len(over)} escaladate la om fara model", flush=True)


OVER_BUDGET_NARRATIVE = ("Peste bugetul de investigatii al sweep-ului: escaladat la om fara "
                         "verdict de model, ca sa nu fie pierdut (R9).")


def flood_narrative(fc) -> str:
    return (f"Potop: {len(fc.distinct_keys)} cazuri distincte ({len(fc.members)} alerte) din aceeasi "
            f"regula de la aceeasi sursa, in fereastra care incepe la {fc.window}, peste pragul de "
            f"cazuri pe (regula, sursa). Escaladat la om ca un singur incident, fara verdict de model.")


def process_floods(floods, seen, stats: dict | None = None) -> None:
    """Faza 26: un incident de potop = UN verdict scris de cod (undetermined + escalate_human,
    motiv `flood`), cu referinte la primele CASE_MAX_REFS alerte si contorul tuturor. Marcat
    vazut doar dupa ce s-a scris; altfel cursorul ramane la prima lui alerta (cursor_hold) si
    incidentul se reemite la ciclul urmator (nu se pierde)."""
    from elasticlab.contracts.schemas import EscalationReason
    for fc in floods:
        degraded.check_stop()
        sdnotify.watchdog()
        entity = f"{fc.host} · {fc.rule} (potop de la {fc.source}, {len(fc.members)} alerte)"
        try:
            ts = sorted(t for t in (_g(a, "@timestamp") for a in fc.members) if t)
            _record("POTOP", entity, degraded.no_model_verdict(fc.host, "fast"), flood_narrative(fc),
                    datetime.now(timezone.utc),
                    {"rule_name": fc.rule, "case_alert_count": len(fc.members),
                     "case_first_ts": ts[0] if ts else None, "case_last_ts": ts[-1] if ts else None},
                    escalation=EscalationDecision(escalate=True, reasons=[EscalationReason.FLOOD]),
                    refs=[alert_ref(x) for x in fc.members[:CASE_MAX_REFS]])
            seen.add(fc.key)
            if stats is not None:
                stats["flood_cases"] = stats.get("flood_cases", 0) + 1
        except Exception as e:
            _record_failed(stats, fc.key, fc.members, entity, e)


def intake_cycle(since, until, seen, cap: int, flood: FloodTracker, *, max_alerts: int,
                 page_size: int):
    """Faza 26: citire paginata + normalizare + grupare + potop + contabilitate (fara model).
    Intoarce PlanCiclu (intake.grouping)."""
    from elasticlab.intake import adapter
    fetched, pages, truncated = adapter.read_window(ES, since, until, page_size=page_size,
                                                    max_alerts=max_alerts)
    return plan_cycle(fetched, seen, cap, normalize=adapter.normalize, flood=flood,
                      truncated=truncated, pages=pages)


INTEGRITY_MAX_AGE_MIN = envcfg.env_float("INTEGRITY_MAX_AGE_MIN", 5.0, 0.1, 1440)
_integrity_warned = False


def _integrity_watch(now: datetime) -> None:
    """Paznicul paznicului (3.D): absence_check scrie un puls integrity_check in soc-metrics
    la fiecare minut; daca pulsul lipseste, monitorul de integritate e mort (timer oprit,
    cheie revocata) si nimic altceva n-ar observa. absence_check verifica la randul lui ca
    orchestratorul ruleaza. Citeste cu WRITER (are read pe soc-metrics); un esec nu opreste ciclul."""
    global _integrity_warned
    if WRITER is None:
        return
    try:
        r = WRITER.search(index="soc-metrics", size=0,
                          query={"term": {"type.keyword": "integrity_check"}},
                          aggs={"last": {"max": {"field": "@timestamp"}}})
        last = r["aggregations"]["last"].get("value_as_string")
        age = None if not last else (now - datetime.fromisoformat(last.replace("Z", "+00:00"))
                                     ).total_seconds() / 60
        if age is None or age > INTEGRITY_MAX_AGE_MIN:
            shown = "niciun puls" if age is None else f"ultimul puls acum {age:.0f} min"
            print(f"  [integritate] monitorul tace: {shown}", flush=True)
            notify.notify_human("Monitorul de integritate tace",
                                f"soc-absence (absence_check.py): {shown} (prag "
                                f"{INTEGRITY_MAX_AGE_MIN:.0f} min). Verifica soc-absence.timer.",
                                severity="critical", dedup_key="integrity:checker_down",
                                dedup_minutes=30, host="es-node-1")
    except Exception as e:
        _side_error("integrity_watch")
        if not _integrity_warned:
            print(f"  [integritate] verificarea pulsului a esuat: {type(e).__name__} "
                  f"(se reincearca, fara alte mesaje)", flush=True)
            _integrity_warned = True


# ---------------- faza 29 (llm-fiabil): coada de amanare in ciclu ----------------

_DEFER: dict = {"q": None}           # coada de amanare a serviciului (incarcata la pornire)


def _fetch_by_refs(refs) -> list[dict]:
    """Alertele unui caz amanat, dupa _id, prin ACEEASI cale de citire ca fetch_alerts_between
    (cheia de citire are drept pe sablonul .alerts-security.alerts-*, nu pe indicii din spate)."""
    ids = [r.id for r in refs][:CASE_MAX_REFS]
    if not ids:
        return []
    r = ES.search(index=ALERTS_IDX, size=len(ids), query={"ids": {"values": ids}})
    return [{**h["_source"], "_soc_ref": {"index": h["_index"], "id": h["_id"]}}
            for h in r["hits"]["hits"]]


def _escalate_deferred(e, members: list[dict], failure, stats: dict | None) -> bool:
    """Cazul amanat ajuns la termen (sau care nu mai incape in coada): verdictul scris de cod,
    undetermined + escalate_human, EXACT ca inainte de amanare (principiul 8). True = scris."""
    esc = degraded.failure_escalation()
    for a in members[:1]:
        ht = honeytokens.escalation_reason(a)
        for flag, reason in ((ht is not None, ht), (sensor_rules.is_sensor_alert(a), EscalationReason.SENSOR_DETECTION)):
            if flag and reason not in esc.reasons:
                esc = EscalationDecision(escalate=True, reasons=[*esc.reasons, reason])
    entity = f"{e.host} · {e.rule}" + (f" ({e.alert_count} alerte)" if e.alert_count > 1 else "")
    meta = {"deferred_s": int((datetime.now(timezone.utc) - e.since).total_seconds()),
            "deferred_why": e.why, "deferred_attempts": e.attempts, "deferred_expired": True}
    try:
        _record("RAPID", entity, degraded.no_model_verdict(e.host, "fast"), degraded.NARRATIVE[failure],
                datetime.now(timezone.utc), {"rule_name": e.rule, "llm_meta": meta,
                                             **(case_extra(members) if members else {})},
                escalation=esc, failure=failure,
                refs=[alert_ref(x) for x in members[:CASE_MAX_REFS]], tier2="skipped_budget",
                doc_key=case_doc_key(e.key, members))
    except Exception as err:  # noqa: BLE001 — ramane in coada; se reia la ciclul urmator
        _side_error("deferred_escalate")
        print(f"  [EROARE la escaladarea cazului amanat; ramane in coada] {entity[:300]}: {_err(err)}", flush=True)
        return False
    if stats is not None:
        stats["total"] = stats.get("total", 0) + 1
        stats["escalated"] = stats.get("escalated", 0) + 1
        stats["no_model"] = stats.get("no_model", 0) + 1
        stats["tier2_skipped"] = stats.get("tier2_skipped", 0) + 1
        fk = f"fail_{failure.value}"
        stats[fk] = stats.get(fk, 0) + 1
    print(f"  [AMANAT -> TERMEN atins, escaladat fara model] {entity[:300]}", flush=True)
    return True


def _resume_deferred(q, limit: int, stats: dict) -> tuple[list[dict], set[str]]:
    """Cazurile din coada de reluat ACUM (modelul raspunde), in ordinea severitate, apoi varsta.
    Alertele inchise intre timp in Kibana de om ies din coada; cele disparute escaladeaza."""
    alerts: list[dict] = []
    keys: set[str] = set()
    for e in q.ordered()[:max(1, limit)]:
        degraded.check_stop()
        try:
            members = _fetch_by_refs(e.refs)
        except Exception as err:  # noqa: BLE001 — citirea cade: cazul ramane in coada
            _side_error("deferred_fetch")
            print(f"  [coada de amanare] citire esuata: {_err(err)}", flush=True)
            break
        live = [m for m in members if _g(m, "kibana.alert.workflow_status") != "closed"]
        if members and not live:
            q.remove(e.key)
            stats["deferred_dropped_closed"] = stats.get("deferred_dropped_closed", 0) + 1
            print(f"  [AMANAT -> inchis de om in Kibana, scos din coada] {e.host} · {e.rule}", flush=True)
            continue
        if not members:
            if _escalate_deferred(e, [], degraded.FailureKind.MODEL_UNAVAILABLE
                                  if e.why == "model_down" else degraded.FailureKind.DEFER_EXPIRED, stats):
                q.remove(e.key)
            continue
        alerts.extend(live)
        keys.add(e.key)
    return alerts, keys


def _expire_deferred(q, stats: dict) -> None:
    """Termenul atins (sau coada plina): escaladare fara model, ca inainte de amanare."""
    now = datetime.now(timezone.utc)
    todo = {e.key: e for e in q.due(now)}
    for e in q.overflow():
        todo.setdefault(e.key, e)
    for e in todo.values():
        degraded.check_stop()
        sdnotify.watchdog()
        try:
            members = _fetch_by_refs(e.refs)
        except Exception:  # noqa: BLE001 — fara alerte: referintele se pierd, verdictul tot se scrie
            members = []
        failure = (degraded.FailureKind.MODEL_UNAVAILABLE if e.why == "model_down"
                   else degraded.FailureKind.DEFER_EXPIRED)
        if _escalate_deferred(e, members, failure, stats):
            q.remove(e.key)
            stats["deferred_expired"] = stats.get("deferred_expired", 0) + 1


def _judge(alerts: list[dict], seen, stats: dict, args, notified: set[str] | None = None) -> None:
    """Judecata unui ciclu (comuna celor doua intrari): sanatatea modelului, cazurile reluate din
    coada de amanare, process_alerts cu bugetul ciclului, apoi termenele cozii."""
    q = _DEFER["q"]
    use_q = q is not None and deferral.enabled()
    fast_ok = degraded.llm_healthy("fast") if (alerts or (q is not None and len(q))) else True
    stats["llm_available"] = bool(fast_ok)
    resumed, keys = [], set()
    if q is not None and len(q) and fast_ok:
        resumed, keys = _resume_deferred(q, args.limit, stats)
        if keys:
            print(f"  COADA DE AMANARE: {len(keys)} cazuri reluate (modelul raspunde)", flush=True)
    have = {((a.get("_soc_ref") or {}).get("id")) for a in resumed}
    batch = resumed + [a for a in alerts if (a.get("_soc_ref") or {}).get("id") not in have or
                       not (a.get("_soc_ref") or {}).get("id")]
    budget = deferral.cycle_budget_s()
    deadline = time.monotonic() + budget if (use_q and budget > 0) else None
    if q is None:                    # fara coada (rulare fara pozitie): apelul de dinainte
        process_alerts(batch, seen, stats, model_ok=fast_ok, t2_limit=args.t2_limit,
                       **({"notified": notified} if notified is not None else {}))
        return
    process_alerts(batch, seen, stats, model_ok=fast_ok, t2_limit=args.t2_limit, notified=notified,
                   deferq=q, allow_defer=use_q, budget_deadline=deadline, resume=keys)
    if q is not None and len(q):
        _expire_deferred(q, stats)


def _commit_deferred(seen, stats: dict) -> None:
    """Coada se scrie INAINTEA cheilor vazute si a cursorului: un caz amanat nu se poate pierde
    intre ele (daca scrierea cozii cade, cursorul nu se muta si cazul se reciteste)."""
    q = _DEFER["q"]
    if q is None:
        return
    if q.dirty:
        save_deferred(q.to_docs())
        q.dirty = False
    for k in stats.pop("_deferred_keys", ()) or ():
        seen.add(k)


def llm_cycle_fields(stats: dict, q) -> dict:
    """Campurile faza 29 din type=cycle (citite de absence_check si readiness): disponibilitatea
    modelului, starea circuitelor, verdictele date de rezerva, coada de amanare. Nu arunca."""
    out: dict = {}
    try:
        if "llm_available" in stats:
            out["llm_available"] = bool(stats["llm_available"])
        out["llm_circuit"] = llm_core.circuit_states()
        cnt = llm_core.take_counters()
        if cnt:
            out["llm_calls_by_endpoint"] = cnt
        out["fallback_verdicts"] = int(stats.get("fallback_verdicts", 0))
        new = {w: int(stats.get(f"deferred_new_{w}", 0)) for w in ("model_down", "cycle_budget")}
        out["deferred_new"] = sum(new.values())
        out["deferred_resumed"] = int(stats.get("deferred_resumed", 0))
        out["deferred_expired"] = int(stats.get("deferred_expired", 0))
        if q is not None:
            now = datetime.now(timezone.utc)
            out["deferred"] = len(q)
            out["deferred_oldest_min"] = q.oldest_age_min(now)
            out["deferred_by_why"] = q.counts()
        if out.get("llm_available") is False:
            out["degraded"] = "model_down"
        elif new["cycle_budget"]:
            out["degraded"] = "cycle_budget"
    except Exception:  # noqa: BLE001 — metricile nu au voie sa strice ciclul
        _side_error("llm_cycle_fields")
    return out


def _run_legacy(since, until, seen, stats: dict, args, cycle: int, stamp: str) -> list[dict]:
    """Calea de azi (SOC_PIPELINE=legacy), neschimbata. Intoarce alertele consumate."""
    # Citim mai mult decat judecam: plafonul --limit e pe CAZURI NOI (judecate cu
    # model), nu pe alerte brute; duplicatele se dreneaza gratis (take_until_cap).
    fetched = fetch_alerts_between(since, until, max(args.fetch_limit, args.limit))
    alerts = take_until_cap(fetched, seen, args.limit)
    left = len(fetched) - len(alerts)
    print(f"[{stamp}] ciclu {cycle}: {len(alerts)} alerte in "
          f"[{since.strftime('%H:%M:%S')}, {until.strftime('%H:%M:%S')}]"
          + (f" (+{left} ramase pentru ciclul urmator)" if left else ""), flush=True)
    last_ts = max((_g(a, "@timestamp") or "" for a in alerts), default="") or None
    _judge(alerts, seen, stats, args)            # faza 29: amanare, buget, prioritate
    target = until           # fereastra golita (sau goala): avansam
    full = len(fetched) >= max(args.fetch_limit, args.limit)
    if (left or full) and last_ts:
        # fereastra nu s-a golit: continuam exact de la ultima alerta consumata
        target = _ts(last_ts) or since
        if full and not left and target <= since:
            # O pagina intreaga cu ACELASI @timestamp ca pozitia, consumata toata: interogarea
            # `gte` ar reciti la nesfarsit aceeasi pagina si SOC-ul ar ramane pe loc (calea veche
            # nu pagineaza). Se trece cu 1 ms mai departe; alertele cu acel @timestamp de dincolo
            # de pagina raman necitite, deci omul e anuntat. SOC_PIPELINE=intake nu are limita asta.
            target = since + timedelta(milliseconds=1)
            _side_error("cursor_stall")
            print(f"  [cursor] BLOCAJ evitat: {len(fetched)} alerte cu acelasi @timestamp "
                  f"({since.isoformat()}); cursorul sare 1 ms", flush=True)
            notify.notify_human(
                "Orchestratorul: pagina plina de alerte cu acelasi @timestamp",
                f"{len(fetched)} alerte la {since.isoformat()} (--fetch-limit). Cursorul a sarit 1 ms; "
                "alertele de la acel moment aflate dincolo de pagina NU au fost judecate. "
                "Verifica-le in Kibana; SOC_PIPELINE=intake pagineaza.",
                severity="critical", dedup_key="cursor:stall", dedup_minutes=60, host="es-node-1")
    target = cursor_hold(target, stats, seen)
    _commit_deferred(seen, stats)
    _save_seen(seen)
    save_cursor(target)
    return alerts


def _run_intake(since, until, seen, stats: dict, flood: FloodTracker, args, cycle: int,
                stamp: str) -> list[dict]:
    """Faza 26 (SOC_PIPELINE=intake): intrarea noua, apoi ACEEASI judecata ca pe calea veche.

    1. citire paginata a ferestrei intregi; normalizare; grupare; potop; contabilitate;
    2. clasele critice notificate ACUM, inainte de model si de plafon;
    3. process_alerts pe cazurile obisnuite (neschimbat), process_floods pe incidentele de potop;
    4. cursorul: capatul ferestrei daca s-a golit, altfel ultima alerta consumata.
    Intoarce alertele consumate (fara cele absorbite in potop)."""
    from elasticlab.intake import adapter, critical
    plan = intake_cycle(since, until, seen, args.limit, flood, max_alerts=args.intake_max,
                        page_size=args.intake_page)
    acct = plan.acct
    print(f"[{stamp}] ciclu {cycle}: citite {acct.citite} in "
          f"[{since.strftime('%H:%M:%S')}, {until.strftime('%H:%M:%S')}] -> {acct.cazuri} cazuri, "
          f"{acct.grupate} grupate, {acct.in_potop} in potop ({acct.incidente_potop} incidente), "
          f"{acct.amanate} amanate" + (" [citire trunchiata]" if acct.trunchiat else ""), flush=True)
    if not acct.ok():                       # nu se intampla; daca se intampla, se vede
        print(f"  [contabilitate] NEECHILIBRATA: {acct.model_dump()}", flush=True)
    notified: set[str] = set()
    if plan.critical:
        notified = critical.notify_critical(plan.critical, send=notify.notify_human,
                                            recent=notify.recent, shadow=shadow_mode())
        acct.critice_notificate = len(notified)
        print(f"  CRITICE la intrare: {len(plan.critical)} cazuri noi, {len(notified)} notificate",
              flush=True)
    _judge(plan.alerts, seen, stats, args, notified=notified)      # faza 29
    process_floods(plan.floods, seen, stats)
    stats["intake"] = acct.model_dump()
    target = cursor_hold(adapter.next_cursor(since, until, plan.last_ts, acct.amanate, acct.trunchiat),
                         stats, seen)
    _commit_deferred(seen, stats)
    _save_seen(seen)
    save_cursor(target)
    return plan.alerts


STATE_WAIT_S = envcfg.env_float("STATE_WAIT_S", 300.0, 0, 86_400)
FAIL_STREAK_NOTIFY = 3          # atatea cicluri esuate la rand -> omul e anuntat


def wait_for_state(load=None, *, wait_s: float | None = None, step_s: float = 5.0,
                   clock=time.monotonic) -> list[tuple[str, float]]:
    """Cheile vazute, asteptand Elasticsearch la pornire (dupa un reboot ES-ul din Docker porneste
    dupa serviciu). Reincearca pana la `wait_s`, apoi ridica ultima eroare: orchestratorul iese cu
    cod != 0 si systemd il reporneste (Restart=on-failure), in loc sa porneasca cu memoria de
    deduplicare goala si sa o suprascrie pe cea salvata."""
    load = load or load_seen
    wait_s = STATE_WAIT_S if wait_s is None else wait_s
    deadline = clock() + wait_s
    warned = False
    while True:
        try:
            return load()
        except Exception as e:
            if isinstance(e, StateConfigError) or clock() >= deadline:
                raise                       # cheie lipsa (configurare) sau timp epuizat
            if not warned:
                print(f"[pornire] soc-state nu raspunde ({type(e).__name__}); astept Elasticsearch "
                      f"cel mult {wait_s:.0f} s", flush=True)
                warned = True
            if degraded.STOP.wait(step_s):
                raise degraded.Shutdown()


def _on_stop_signal(signum, frame) -> None:
    # Doar steagul: fara print / I/O in handler (poate intrerupe o scriere in acelasi flux).
    degraded.STOP.set()


def run_positioned(args) -> int:
    """Mod autonom. La fiecare ciclu: alertele de la pozitie pana la (acum - lag),
    apoi, la fiecare `sweep_every` cicluri, sweep-ul pe calea lenta. O eroare
    intr-un ciclu (Elasticsearch cazut, model indisponibil) nu opreste bucla.

    Oprire (SIGTERM/SIGINT): cazul in lucru e abandonat fara verdict (nemarcat, deci reluat la
    repornire), cheile vazute se salveaza, cursorul NU se muta, procesul iese cu 0."""
    degraded.STOP.clear()
    previous = {}
    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            previous[sig] = signal.signal(sig, _on_stop_signal)
        except ValueError:               # nu suntem pe firul principal (teste): fara handler
            pass
    try:
        return _run_loop(args)
    except degraded.Shutdown:
        print("[oprire] semnal primit inainte de primul ciclu; ies", flush=True)
        return 0
    finally:
        for sig, old in previous.items():
            signal.signal(sig, old)
        _CKPT["seen"] = None
        _DEFER["q"] = None               # faza 29: coada apartine rularii serviciului


def _run_loop(args) -> int:
    seen = BoundedSeen(entries=wait_for_state())
    _CKPT.update(seen=seen, at=time.monotonic())
    print(f"[dedup] {len(seen)} chei incarcate din soc-state", flush=True)
    # faza 29: coada de amanare (se incarca si cu LLM_DEFER=off: ce e deja in ea nu se pierde)
    _DEFER["q"] = deferral.DeferredQueue.from_docs(load_deferred())
    print(f"[amanare] LLM_DEFER={'on' if deferral.enabled() else 'off'}, {len(_DEFER['q'])} cazuri in "
          f"coada, buget ciclu {deferral.cycle_budget_s():.0f} s, rezerva poate inchide: "
          f"{'DA' if llm_core.fallback_may_close() else 'nu'}", flush=True)
    mode = pipeline()
    flood = FloodTracker()
    print(f"[intrare] SOC_PIPELINE={mode}"
          + (f" (potop: prag {flood.threshold} cazuri / (regula, sursa) / {flood.window})"
             if mode == "intake" else ""), flush=True)
    sdnotify.ready()
    tracing.take_llm_totals()        # porneste de la zero (verificarile de pornire pot fi apelat deja modelul)
    tracing.take_observations()
    take_side_errors()
    cycle = 0
    fail_streak = 0
    while True:
        cycle += 1
        started = datetime.now(timezone.utc)
        stamp = started.strftime("%Y-%m-%d %H:%M:%S")
        alerts, stats, run_sweep, cycle_error, stopping = [], {}, False, None, False
        try:
            degraded.check_stop()
            since, until = load_cursor(), window_end()
            stats = {"total": 0, "escalated": 0, "no_model": 0}
            if mode == "intake":
                alerts = _run_intake(since, until, seen, stats, flood, args, cycle, stamp)
            else:
                alerts = _run_legacy(since, until, seen, stats, args, cycle, stamp)
            if stats["total"]:
                print(f"  escaladare Tier 1 -> Tier 2: {stats['escalated']}/{stats['total']}"
                      f" (fara model: {stats['no_model']}; Tier 2: {stats.get('tier2', 0)} investigate, "
                      f"{stats.get('tier2_skipped', 0)} peste buget)", flush=True)

            if args.metrics_every > 0 and (cycle - 1) % args.metrics_every == 0:
                _metrics_snapshot()
            _integrity_watch(datetime.now(timezone.utc))

            run_sweep = (args.sweep if not args.loop
                         else args.sweep_every > 0 and (cycle - 1) % args.sweep_every == 0)
            if run_sweep:
                from elasticlab.tier2.elastic_tools import run_full_sweep
                process_findings(run_full_sweep(1), seen, args.hunt_limit,
                                 model_ok=degraded.llm_healthy("hunt"))
                _save_seen(seen)
        except degraded.Shutdown:
            # Cursorul nu s-a mutat (se muta doar dupa lot); cazurile deja scrise sunt in `seen`.
            stopping = True
            _save_seen(seen)
        except Exception as e:
            cycle_error = _err(e)[:160]
            if isinstance(e, StateConflict):
                # faza 29: alt orchestrator scrie in soc-state (cursor / chei / coada): nu s-a scris
                notify.notify_human(
                    "Orchestratorul: soc-state scris de ALTA instanta",
                    "Scrierea conditionata a pozitiei a dat conflict: un al doilea orchestrator ruleaza "
                    "(sau a rulat manual cu --once/--loop). Opreste-l; doua instante judeca aceleasi "
                    "alerte de doua ori. Vezi `systemctl status soc-orchestrator` si `ps aux | grep orchestrator`.",
                    severity="critical", dedup_key="state:conflict", dedup_minutes=60, host="es-node-1")
            tb = traceback.extract_tb(e.__traceback__)
            where = f"{os.path.basename(tb[-1].filename)}:{tb[-1].lineno} in {tb[-1].name}" if tb else "?"
            print(f"[{stamp}] EROARE in ciclul {cycle}: {_err(e)} [{where}] — continui", flush=True)
            if stats:                    # eroare dupa citirea pozitiei: cazurile deja scrise nu se rejudeca
                _save_seen(seen)

        fail_streak = fail_streak + 1 if cycle_error else 0
        if cycle_error and (fail_streak == FAIL_STREAK_NOTIFY or fail_streak % 30 == 0):
            # absence_check vede doar ca documentele type=cycle exista, nu ca ciclurile esueaza.
            notify.notify_human(
                f"Orchestratorul: {fail_streak} cicluri esuate la rand",
                f"ultima eroare: {cycle_error.split(':', 1)[0]}; alertele NU sunt judecate. "
                "Vezi `journalctl -u soc-orchestrator` (randurile `EROARE in ciclul`).",
                severity="critical", dedup_key="cycle:failing", dedup_minutes=60, host="es-node-1")

        # Pasul 7: un document type=cycle per ciclu (dashboard + absence_check). Nu arunca.
        doc = cycle_metrics.build_cycle_doc(
            cycle=cycle, cycle_id=f"{started:%Y%m%dT%H%M%S}-{cycle}", started=started,
            ended=datetime.now(timezone.utc), alerts_fetched=len(alerts), stats=stats,
            llm=tracing.take_llm_totals(), backlog=bool(stats.get("backlog")),
            sweep_ran=bool(run_sweep), interval_s=args.interval)
        # Masuratori per ciclu (aditive): rezultatele tipizate ale uneltelor, marimea lor,
        # argumentele din afara cazului, iesirile de model care nu respecta formatul.
        doc["llm_observe"] = tracing.take_observations()
        doc.update(cycle_metrics.served_model())     # digestul modelului servit, din ultima sonda
        doc["error"] = cycle_error
        doc["consecutive_failures"] = fail_streak
        doc["prompt_set"] = PROMPT_SET or _prompt_set()
        doc["pipeline"] = mode
        if stopping:
            doc["interrupted"] = True
        side = take_side_errors()
        if side:
            doc["side_errors"] = side        # efecte secundare esuate in acest ciclu, pe tip
        for k in ("record_abandoned", "record_abandoned_unpaged", "record_fallback"):
            if stats.get(k):
                doc[k] = int(stats[k])
        if "cascade" in stats:
            doc["cascade"] = stats["cascade"]           # faza 24: pasii cascadei in acest ciclu
        if "autoclose" in stats:
            doc["autoclose"] = stats["autoclose"]       # faza 29 (autoinchidere): inchideri / umbra / esecuri
        if "intake" in stats:
            doc["intake"] = stats["intake"]          # faza 26: contabilitatea intrarii
            doc["flood_cases"] = int(stats.get("flood_cases", 0))
        doc.update(llm_cycle_fields(stats, _DEFER["q"]))     # faza 29: disponibilitate, rezerva, amanare
        err = cycle_metrics.write(WRITER, doc)
        if err:
            print(f"  [metrici ciclu] nescrise: {err}", flush=True)
        # Watchdog-ul se hraneste la sfarsit DOAR dupa un ciclu dus la capat. Un ciclu esuat nu e
        # semn de viata: daca toate esueaza 15 min (WatchdogSec), systemd reporneste serviciul
        # (client blocat, mediu schimbat); pingurile per caz raman pentru ciclurile lungi.
        if cycle_error is None and not stopping:
            sdnotify.watchdog()

        if stopping or not args.loop:
            break
        if degraded.STOP.wait(args.interval):
            stopping = True
            break
    if stopping:
        print("[oprire] SIGTERM: chei vazute salvate, cursor nemutat; ies curat", flush=True)
    return 0


# ---------------- faza 24: magistrala, cascada, grupuri, post-decizie ----------------

BUS = make_bus()
LEARNING = writer.learning_client()      # soc-buckets (citire + scriere); None = grupurile nu se scriu
_T2_CTX: dict = {}
_learning_warned = False


def _event_at(a: dict):
    from elasticlab.core import eventtime
    try:
        return eventtime.alert_time(a)
    except Exception:  # noqa: BLE001
        return None


def _cascade_runtime():
    """Runtime-ul cascadei pentru lotul curent, sau None cand T1_CASCADE=off (ori fisierul de
    oprire de urgenta exista). Nu ridica: o eroare de incarcare devine pasul 4 pe fiecare caz."""
    from elasticlab.contracts.learning import CascadeMode
    from elasticlab.tier1 import cascade as t1c
    mode = t1c.current_mode()
    if mode is CascadeMode.OFF:
        return None
    from elasticlab.store import buckets as B
    return t1c.load_runtime(mode, bucket_reader=lambda bid: _read_bucket(B, bid))


def _read_bucket(B, bid: str):
    try:
        return B.load(LEARNING, bid)
    except Exception:  # noqa: BLE001 — grup necitit = fara consens (pasul urmator), niciodata inchidere
        return None


def _cascade_stats(stats: dict | None, d) -> None:
    if stats is None:
        return
    c = stats.setdefault("cascade", {"mode": d.mode.value, "steps": {}, "would_close": 0,
                                     "closed": 0, "control": 0, "errors": 0, "outliers": 0})
    c["steps"][d.step.value] = c["steps"].get(d.step.value, 0) + 1
    c["would_close"] += int(d.would_close)
    c["closed"] += int(d.applied)
    c["control"] += int(d.control_sample)
    c["errors"] += int(d.step.value == "error")
    c["outliers"] += int(bool(d.prediction and d.prediction.outlier))


def _on_tier2_case(msg: CazDeInvestigat) -> None:
    """Handler-ul Tier 2 (abonat la `tier2.caz`): aceeasi investigatie ca apelul direct de dinainte.
    Exceptiile urca la publicator (process_alerts le prinde, ca inainte)."""
    hunt, stats = _T2_CTX.get("hunt") or HuntRunner(), _T2_CTX.get("stats")
    # bucket_id doar cand exista: apelul ramane identic cu cel de dinainte pe T1_CASCADE=off.
    kw = {"bucket_id": msg.bucket_id} if msg.bucket_id else {}
    hunt.run({"case": msg.case}, "TIER2", msg.entity, msg.case.host, msg.case.evidence_refs,
             chain_id=msg.case.chain_id, **kw)
    if stats is not None:
        stats["tier2"] = stats.get("tier2", 0) + 1


def _on_cascade_bucket(msg: DecizieCascada) -> None:
    """Grupul (soc-buckets): contor, aparitii, exemple, decizia sistemului. Izolat: un esec aici nu
    atinge verdictul deja scris."""
    global _learning_warned
    d = msg.decision
    if d.bucket_id is None or d.pipeline is None or d.dp_version is None:
        return
    if LEARNING is None:
        if not _learning_warned:
            print("  [grupuri] fara ES_LEARNING_WRITER_API_KEY: soc-buckets nu se scrie", flush=True)
            _learning_warned = True
        return
    from elasticlab.contracts.learning import BucketKey
    writer.observe_bucket(LEARNING, BucketKey(pipeline=d.pipeline, dp_version=d.dp_version,
                                              values=d.values, bucket_id=d.bucket_id),
                          d, at=datetime.now(timezone.utc), alert_count=msg.alert_count,
                          examples=[r.model_dump() for r in msg.alert_refs], chain_id=msg.chain_id,
                          final_classification=msg.final_classification)


_TAGGER = None


def _on_cascade_tag(msg: DecizieCascada) -> None:
    """Post-decizia: eticheta pe alerta prin API-ul Kibana, doar pe pipeline activ, mod on."""
    global _TAGGER
    from elasticlab.ops import kibana_tags
    tag = kibana_tags.tag_for(msg.decision)
    if tag is None or not msg.alert_refs:
        return
    if _TAGGER is None:
        _TAGGER = kibana_tags.Tagger()
    _TAGGER.tag([r.id for r in msg.alert_refs], tag)


def _on_tier2_summary(msg: RezumatTier2) -> None:
    if LEARNING is not None:
        writer.set_bucket_tier2(LEARNING, msg.bucket_id, summary=msg.summary, chain_id=msg.chain_id,
                                at=msg.at)


# faza 29 (autoinchidere): inchiderea automata in Kibana a benignelor clare (ops/kibana_close.py,
# core/autonomy.py). AUTONOMY_AUTO_CLOSE=off (implicit) -> nimic; shadow sau SHADOW_MODE=true -> doar
# auditul "would_close"; on + autonomie castigata + fara fisier de oprire -> inchidere reala.
_AUTOCLOSER = None


def _autoclose(cdec, v, esc, failure, members, k, rule, stats) -> None:
    global _AUTOCLOSER
    try:
        from elasticlab.ops import kibana_close
        if _AUTOCLOSER is None:
            _AUTOCLOSER = kibana_close.AutoCloser(audit_es=WRITER, learning_es=LEARNING)
        _AUTOCLOSER.check_demotions(stats=stats)      # rollback la retrogradarea modelului (rar)
        _AUTOCLOSER.handle(cdec=cdec, verdict=v, escalate=bool(esc.escalate), failed=failure is not None,
                           members=members, sample_key=k, rule=rule, stats=stats)
    except Exception as e:  # noqa: BLE001 — efect secundar: verdictul si auditul sunt deja scrise
        _side_error("autoclose")
        print(f"  [autoinchidere] {_err(e)}", flush=True)


BUS.subscribe("tier2.caz", _on_tier2_case)
BUS.subscribe("cascada.decizie", _on_cascade_bucket, isolated=True)
BUS.subscribe("cascada.decizie", _on_cascade_tag, isolated=True)
BUS.subscribe("tier2.rezumat", _on_tier2_summary, isolated=True)


def process_alerts(alerts: list[dict], seen: BoundedSeen, stats: dict | None = None,
                   model_ok: bool = True, t2_limit: int = 0,
                   hunt: HuntRunner | None = None, notified: set[str] | None = None,
                   deferq=None, budget_deadline: float | None = None,
                   resume: set[str] | None = None, allow_defer: bool = True) -> str | None:
    """Trece fiecare alerta prin calea rapida + politica + escaladare + audit.
    Folosita si de modul manual si de cel cu pozitie (o singura implementare).

    Mod degradat (degraded.py): model cazut -> fiecare alerta escaladeaza fara
    model; peste BACKLOG_THRESHOLD alerte -> coada ordonata dupa severitate si
    criticitate, iar alertele critical escaladeaza direct; plafon de timp per caz.

    Tier 2: primele `t2_limit` alerte escaladate (in ordinea cozii) devin Case
    (case_adapter, FARA verdictul Tier 1) si trec prin calea lenta, cu acelasi
    chain_id; restul raman escaladate la om, marcate tier2=skipped_budget.

    `notified` (faza 26) = cheile cazurilor deja notificate la intrare: verdictul lor nu mai
    pagineaza omul a doua oara (persist).

    Faza 29 (llm-fiabil): `deferq` (coada de amanare, doar in modul serviciului cu LLM_DEFER=on):
    cu modelul cazut, cazurile obisnuite se AMANA (nu primesc pe loc undetermined); clasele critice
    escaladeaza pe loc, ca inainte. `budget_deadline` (time.monotonic) = bugetul de timp al ciclului:
    peste el, cazurile necritice raman in coada pentru ciclul urmator. `resume` = cheile reluate din
    coada (deja in `seen`, dar de judecat acum). Fara `deferq` nimic din toate astea nu ruleaza.
    Ordinea in ciclu: severitate, apoi varsta (degraded.order_priority).

    Intoarce cel mai nou @timestamp din lot (pentru avansarea pozitiei).
    `stats`, daca e dat, numara alertele procesate, escaladate, fara model si Tier 2."""
    hunt = hunt or HuntRunner()
    t2_used = 0
    # Faza 24: cascada. Cu T1_CASCADE=off (implicit) `rt` ramane None si nimic de mai jos nu se schimba.
    rt = _cascade_runtime()
    prefetched = None
    _T2_CTX.update(hunt=hunt, stats=stats)
    last_ts = max((_g(a, "@timestamp") or "" for a in alerts), default="") or None
    # 10.2: restanta se masoara in CAZURI noi, nu in alerte brute (o rafala de la un IP pe o
    # regula e un singur caz; inainte, 100 de duplicate treceau tot SOC-ul pe modul fara model).
    groups = group_alerts(alerts)
    new_cases = sum(1 for k, _ in groups if k not in seen)
    if stats is not None:
        stats["alerts_in_cases"] = stats.get("alerts_in_cases", 0) + sum(len(m) - 1 for _, m in groups)
    backlog = degraded.is_backlog(new_cases)
    if stats is not None:
        stats["backlog"] = stats.get("backlog", False) or backlog
    if backlog:
        from elasticlab.tier1.fast_path import lookup_asset
        crit: dict[str, str | None] = {}
        def crit_of(host: str):
            if host not in crit:
                crit[host] = lookup_asset(host).get("criticality")
            return crit[host]
        by_lead = {id(m[0]): (k, m) for k, m in groups}
        groups = [by_lead[id(a)] for a in degraded.order_backlog([m[0] for _, m in groups], crit_of)]
        print(f"  RESTANTA: {new_cases} cazuri noi ({len(alerts)} alerte) > {degraded.BACKLOG_THRESHOLD}; "
              f"coada ordonata, alertele critical escaladeaza fara model", flush=True)
    else:
        # faza 29: si fara restanta, in fiecare ciclu: severitate, apoi varsta (sortare stabila)
        by_lead = {id(m[0]): (k, m) for k, m in groups}
        groups = [by_lead[id(a)] for a in degraded.order_priority([m[0] for _, m in groups])]
    if not model_ok:
        print("  MODEL CAZUT: alertele escaladeaza fara verdict de model", flush=True)
    fast = None
    for k, members in groups:
        degraded.check_stop()        # SIGTERM: iesire curata intre cazuri (restul se reiau)
        sdnotify.watchdog()          # un lot lung (Tier 2) nu trebuie sa para blocaj
        a = members[0]
        rule = _g(a, "kibana.alert.rule.name")
        host = _g(a, "host.name")
        entity = f"{host} · {rule}" + (f" ({len(members)} alerte)" if len(members) > 1 else "")
        if k in seen and not (resume and k in resume):
            print(f"  [duplicat, sarit] {entity}")
            continue
        t0 = datetime.now(timezone.utc)
        failure = None
        out = None
        cdec, cctx = (None, None)
        # faza 29: bugetul de timp al ciclului epuizat -> cazul necritic asteapta ciclul urmator
        if (deferq is not None and allow_defer and model_ok and budget_deadline is not None
                and time.monotonic() > budget_deadline and not (backlog and degraded.is_severe(a))
                and not never_defer(a) and defer_case(deferq, stats, k, members, "cycle_budget", entity)):
            continue
        if rt is not None and not (backlog and degraded.is_severe(a)):
            # (alertele grave din restanta escaladeaza oricum fara model: fara fapte de calculat)
            from elasticlab.tier1 import cascade as t1c
            cdec, cctx = t1c.evaluate(rt, a, sample_key=k)      # nu ridica exceptii (L6)
        try:
            with tracing.case() as tr:
                if backlog and degraded.is_severe(a):
                    v, narrative, esc = (degraded.no_model_verdict(host, "fast"),
                                         degraded.NARRATIVE[None], degraded.backlog_escalation())
                elif cdec is not None and cdec.applied:
                    # Cascada inchide (doar benign, pipeline activ, mod on; niciodata critic/podea).
                    v, narrative, esc = (t1c.close_verdict(cdec, host), t1c.close_narrative(cdec),
                                         EscalationDecision(escalate=False, reasons=[]))
                elif not model_ok:
                    failure = degraded.FailureKind.MODEL_UNAVAILABLE
                else:
                    if cctx is not None:
                        # Pasul 4 cu faptele deja calculate (pasul 0): aceleasi noduri fast_path.
                        if prefetched is None:
                            prefetched = t1c.build_prefetched()
                        graph, inp = prefetched, {"alert": a, "context": cctx}
                    else:
                        if fast is None:
                            from elasticlab.tier1.fast_path import build_fast_path
                            fast = build_fast_path()
                        graph, inp = fast, {"alert": a}
                    try:
                        out = degraded.run_with_timeout(
                            lambda: graph.invoke(inp, config={"recursion_limit": 25}),
                            degraded.CASE_TIMEOUT_FAST_S)
                        v, narrative = out["verdict"], out.get("narrative", "")
                        # Escaladarea o decide CODUL, din verdict + doua fapte calculate de cod.
                        # Tier 2 nu e apelat inca: decizia doar se inregistreaza in audit.
                        esc = should_escalate(v, floor_applied=bool(out.get("floor_applied")),
                                              pair_in_baseline=(out.get("context") or {}).get("pair_in_baseline"),
                                              native_detection=bool((out.get("context") or {}).get("native_detection")),
                                              honeytoken=(honeytokens.escalation_reason(a)
                                                          is EscalationReason.HONEYTOKEN),
                                              sensor_detection=sensor_rules.is_sensor_alert(a),
                                              behavioral=behavioral_rules.is_behavioral(a))
                        # faza 29: rezerva locala nu inchide (FALLBACK_MAY_CLOSE=off): decide codul
                        v, esc, used_fb = fallback_gate(v, esc, tr)
                        if used_fb and stats is not None:
                            stats["fallback_verdicts"] = stats.get("fallback_verdicts", 0) + 1
                    except degraded.CaseTimeout:
                        failure = degraded.FailureKind.CASE_TIMEOUT
                    except Exception as e:
                        print(f"  [EROARE] {entity[:300]}: {_err(e)}", flush=True)
                        # Model cazut in mijlocul lotului? Restul lotului nu mai asteapta
                        # cate un timeout fiecare: trece direct pe modul degradat.
                        model_ok = degraded.llm_healthy("fast")
                        failure = (degraded.FailureKind.PROCESSING_ERROR if model_ok
                                   else degraded.FailureKind.MODEL_UNAVAILABLE)
                # faza 29: modelul cazut -> cazul obisnuit se amana (LLM_DEFER=on), nu primeste pe loc
                # undetermined; clasele critice si cazurile ajunse la termen escaladeaza ca inainte.
                if (failure is degraded.FailureKind.MODEL_UNAVAILABLE and deferq is not None
                        and allow_defer and not never_defer(a)
                        and defer_case(deferq, stats, k, members, "model_down", entity)):
                    continue
                if failure is not None:
                    v, narrative, esc = (degraded.no_model_verdict(host, "fast"),
                                         degraded.NARRATIVE[failure], degraded.failure_escalation())
                # Momeala atinsa / detectie de senzor: motivul ajunge in audit si la Tier 2
                # si pe caile fara model (restanta, model cazut), unde should_escalate nu ruleaza.
                # Momeala atinsa de pe un IP propriu/benign: motiv separat (config_error), fara paginare.
                ht_reason = honeytokens.escalation_reason(a)
                if stats is not None:
                    if failure is not None:
                        fk = f"fail_{failure.value}"
                        stats[fk] = stats.get(fk, 0) + 1
                    if ht_reason is EscalationReason.HONEYTOKEN:
                        stats["honeytoken_hits"] = stats.get("honeytoken_hits", 0) + 1
                for flag, reason in ((ht_reason is not None, ht_reason),
                                     (sensor_rules.is_sensor_alert(a), EscalationReason.SENSOR_DETECTION)):
                    if flag and reason not in esc.reasons:
                        esc = EscalationDecision(escalate=True, reasons=[*esc.reasons, reason])
                cextra = {}
                if cdec is not None:
                    # Motivele cascadei (grup attack, model: atac probabil, esantion de control) se
                    # adauga doar cand au efect (mod on + pipeline activ); ele doar FORTEAZA escaladarea.
                    if cdec.applied_reasons:
                        for r in cdec.reasons:
                            if EscalationReason(r) not in esc.reasons:
                                esc = EscalationDecision(escalate=True, reasons=[*esc.reasons, EscalationReason(r)])
                    cextra = {"cascade": t1c.summary(cdec)}
                    _cascade_stats(stats, cdec)
                tier2 = None
                if esc.escalate:
                    # faza 29: "queued" (trimis la Tier 2), nu "investigated": investigatia abia urmeaza
                    tier2 = "queued" if t2_used < t2_limit else "skipped_budget"
                meta = llm_meta(tr) if failure is None else {}
                dent = deferq.get(k) if deferq is not None else None
                if dent is not None:          # reluat din coada de amanare
                    meta = {**meta, "deferred_s": int((datetime.now(timezone.utc) - dent.since).total_seconds()),
                            "deferred_why": dent.why, "deferred_attempts": dent.attempts}
                v = _record("RAPID", entity, v, narrative, t0,
                            {"rule_name": rule, **case_extra(members), **cextra,
                             **({"notified_at_intake": True} if notified and k in notified else {}),
                             **({"llm_meta": meta} if meta else {})},
                            escalation=esc, failure=failure, trace=tr,
                            refs=[alert_ref(x) for x in members[:CASE_MAX_REFS]], tier2=tier2,
                            doc_key=case_doc_key(k, members))
                # Alerta e rezolvata (verdict + audit scrise): fie judecata, fie escaladata la om ca
                # esec. Marcata INAINTE de efectele secundare ale cascadei: o eroare acolo nu are
                # voie sa retrimita cazul prin model si sa-i dubleze verdictul.
                seen.add(k)
                _RECORD_RETRIES.pop(k, None)
                if dent is not None:
                    deferq.remove(k)
                    if stats is not None:
                        stats["deferred_resumed"] = stats.get("deferred_resumed", 0) + 1
                _checkpoint_seen(seen)
                if cdec is not None:
                    try:
                        BUS.publish("cascada.decizie", DecizieCascada(
                            decision=cdec, chain_id=v.chain_id, alert_count=max(1, len(members)),
                            alert_refs=[AlertRef(**x["_soc_ref"]) for x in members[:CASE_MAX_REFS]
                                        if (x.get("_soc_ref") or {}).get("index") and (x.get("_soc_ref") or {}).get("id")],
                            event_at=_event_at(a), final_classification=v.classification.value,
                            escalated=esc.escalate))
                    except Exception as e:  # noqa: BLE001 — grupul/eticheta sunt efecte secundare
                        _side_error("cascade_publish")
                        print(f"  [cascada] decizia nu a ajuns pe magistrala: {_err(e)}", flush=True)
                # faza 29 (autoinchidere): verdictul e scris; inchiderea automata in Kibana (implicit
                # off; umbra = doar audit "would_close"). Esecul ei nu strica ciclul, se numara.
                _autoclose(cdec, v, esc, failure, members, k, rule, stats)
                if stats is not None:
                    stats["total"] += 1
                    stats["escalated"] += int(esc.escalate)
                    stats["no_model"] = stats.get("no_model", 0) + int(v.model_id == "none")
                    stats["tier2_skipped"] = stats.get("tier2_skipped", 0) + int(tier2 == "skipped_budget")
        except Exception as e:
            # Nici auditul nu s-a putut scrie: nemarcat, iar cursorul ramane la el (cursor_hold).
            _record_failed(stats, k, members, entity, e)
            print()
            continue
        if tier2 == "queued":
            t2_used += 1
            try:
                case = case_adapter.from_alert(a, esc, v.chain_id,
                                               facts=(out or {}).get("context"), refs=v.evidence_refs)
                bid = cdec.bucket_id if cdec is not None else None
                if bid:
                    case = case.model_copy(update={"bucket_id": bid})
                # Tier 1 -> Tier 2 prin magistrala (sincron, aceeasi ordine; handler-ul e _on_tier2_case).
                BUS.publish("tier2.caz", CazDeInvestigat(case=case, entity=entity[:600], bucket_id=bid))
            except Exception as e:
                # Cazul ramane escaladat la om din Tier 1; Tier 2 doar n-a putut adauga nimic.
                if stats is not None:
                    stats["fail_tier2_error"] = stats.get("fail_tier2_error", 0) + 1
                print(f"  [EROARE Tier 2, cazul ramane escaladat la om] {entity[:300]}: {_err(e)}", flush=True)
        print()
    return last_ts


def startup_problems(args, env=None) -> list[str]:
    """Ce impiedica serviciul sa porneasca, citit din mediu si din argumente. Pur.
    Fara verificarea asta, o cheie lipsa aparea abia ca `EROARE in ciclul N`, la nesfarsit."""
    env = os.environ if env is None else env
    out: list[str] = []
    if not (env.get("ES_WRITER_API_KEY") or "").strip():
        out.append("ES_WRITER_API_KEY lipseste: pozitia (soc-state), verdictele si auditul nu se pot scrie")
    # Adresa modelului: LLM_BASE_URL daca e pusa, altfel OLLAMA_URL (core/llm.base_url).
    llm_var = "LLM_BASE_URL" if (env.get("LLM_BASE_URL") or "").strip() else "OLLAMA_URL"
    for var, default in (("ES_URL", "http://localhost:9200"), (llm_var, "http://localhost:11434/v1")):
        url = (env.get(var) or default).strip()
        if not url.startswith(("http://", "https://")):
            out.append(f"{var} nu e o adresa http(s)")
    for name, lo, hi in (("interval", 1, 86_400), ("limit", 0, 10_000), ("fetch_limit", 1, 10_000),
                         ("t2_limit", 0, 10_000), ("hunt_limit", 0, 10_000),
                         ("sweep_every", 0, 1_000_000), ("metrics_every", 0, 1_000_000),
                         ("intake_page", 1, 10_000), ("intake_max", 1, 1_000_000)):
        v = getattr(args, name, None)
        if v is not None and not (lo <= v <= hi):
            out.append(f"--{name.replace('_', '-')}={v} in afara intervalului [{lo}, {hi}]")
    # faza 29 (llm-fiabil): variabilele numerice invalide din mediu (citite la import fara exceptie,
    # cu implicitul) opresc pornirea cu mesaj clar (cod 2), nu cu o urma de stiva in bucla.
    deferral.enabled(env)
    llm_core.fallback_may_close()
    out.extend(envcfg.problems())
    from elasticlab.core import monitored   # faza 30: config/targets.yml (`monitored:`) invalid -> refuz
    monitored.hosts()
    out.extend(monitored.problems())
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--minutes", type=int, default=60, help="rulare manuala: ultimele N min")
    ap.add_argument("--limit", type=int, default=20,
                    help="cazuri NOI judecate per ciclu (duplicatele nu se numara)")
    ap.add_argument("--fetch-limit", type=int, default=envcfg.env_int("FETCH_LIMIT", 500, 1, 10_000),
                    help="alerte citite per ciclu din care se aleg cazurile noi (drenarea duplicatelor)")
    ap.add_argument("--sweep", action="store_true")
    ap.add_argument("--once", action="store_true", help="un ciclu folosind pozitia, apoi iesi")
    ap.add_argument("--loop", action="store_true", help="cicluri la interval, folosind pozitia")
    ap.add_argument("--interval", type=int, default=120, help="secunde intre cicluri in --loop")
    ap.add_argument("--sweep-every", type=int, default=30,
                    help="in --loop: sweep la fiecare N cicluri (30 x 120s = o ora); 0 = niciodata")
    ap.add_argument("--hunt-limit", type=int, default=5,
                    help="cate findings investigheaza calea lenta pe ciclu (fiecare ~1 min)")
    ap.add_argument("--metrics-every", type=int, default=30,
                    help="in --loop: instantaneu de metrici la fiecare N cicluri (30 x 120s = o ora); 0 = niciodata")
    ap.add_argument("--t2-limit", type=int, default=3,
                    help="cate alerte escaladate de Tier 1 merg la Tier 2 pe ciclu; restul raman la om")
    ap.add_argument("--intake-page", type=int, default=envcfg.env_int("INTAKE_PAGE", 500, 1, 10_000),
                    help="SOC_PIPELINE=intake: alerte pe pagina la citire")
    ap.add_argument("--intake-max", type=int, default=envcfg.env_int("INTAKE_MAX", 20000, 1, 1_000_000),
                    help="SOC_PIPELINE=intake: plasa de memorie (alerte citite pe ciclu); restul la ciclul urmator")
    args = ap.parse_args()

    if args.once or args.loop:
        mode = pipeline()
        if mode not in PIPELINES:
            msg = (f"SOC_PIPELINE={mode!r} necunoscut sau inca neimplementat (valori: "
                   f"{', '.join(PIPELINES)}). Orchestratorul NU porneste.")
            print(f"[intrare] REFUZ: {msg}", flush=True)
            notify.notify_human("Orchestratorul refuza sa porneasca: SOC_PIPELINE", msg,
                                severity="critical", dedup_key="pipeline:unknown",
                                dedup_minutes=60, host="es-node-1")
            return 4
        bad_cfg = startup_problems(args)
        if bad_cfg:
            msg = "; ".join(bad_cfg) + ". Orchestratorul NU porneste."
            print(f"[pornire] REFUZ: {msg}", flush=True)
            notify.notify_human("Orchestratorul refuza sa porneasca: configurare", msg,
                                severity="critical", dedup_key="startup:config",
                                dedup_minutes=60, host="es-node-1")
            return 2
        # Pasul 8.2: un prompt schimbat fara bump de versiune (prompts/MANIFEST.json) -> refuz.
        ok, bad, pset = prompts.verify()
        if not ok:
            msg = (f"Prompturi schimbate fara bump de versiune: {', '.join(bad)}. Ruleaza `make "
                   "regression`, apoi `python prompts.py --update --reason ...`. Orchestratorul NU porneste.")
            print(f"[prompturi] REFUZ: {msg}", flush=True)
            notify.notify_human("Orchestratorul refuza sa porneasca: prompturi neversionate", msg,
                                severity="critical", dedup_key="prompts:mismatch",
                                dedup_minutes=60, host="es-node-1")
            return 3
        print(f"[prompturi] la zi, prompt_set={pset}", flush=True)
        print(f"[pornire] shadow={shadow_mode()} pipeline={mode} interval={args.interval}s "
              f"limit={args.limit} t2_limit={args.t2_limit} scriere={'da' if WRITER is not None else 'NU'}",
              flush=True)
        try:
            return run_positioned(args)
        except Exception as e:  # noqa: BLE001 — pornire esuata (ex. soc-state de necitit): mesaj clar, cod != 0
            print(f"[pornire] ESEC: {_err(e)}. Orchestratorul iese (systemd il reporneste).", flush=True)
            return 5

    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    mode = ("SCRIE audit+verdicte" if WRITER is not None else "DRY-RUN, nu scrie nimic")
    shadow = shadow_mode()
    print(f"=== Orchestrator {stamp} | {mode} | shadow={shadow} ===\n")

    # Aceleasi functii ca modul cu pozitie. Dedup doar in memorie: o rulare manuala
    # nu atinge pozitia si nici cheile salvate ale serviciului.
    seen = BoundedSeen()
    alerts = fetch_new_alerts(args.minutes, args.limit)
    print(f"ALERTE: {len(alerts)} in ultimele {args.minutes} min\n")
    stats = {"total": 0, "escalated": 0, "no_model": 0}
    fast_ok = degraded.llm_healthy("fast") if alerts else True
    print(f"Model Tier 1: {'OK' if fast_ok else 'CAZUT -> mod degradat'}\n")
    process_alerts(alerts, seen, stats, model_ok=fast_ok, t2_limit=args.t2_limit)
    if stats["total"]:
        print(f"Escaladare Tier 1 -> Tier 2: {stats['escalated']}/{stats['total']} "
              f"({stats['escalated'] / stats['total']:.0%}), fara model: {stats['no_model']}; "
              f"Tier 2: {stats.get('tier2', 0)} investigate, {stats.get('tier2_skipped', 0)} peste buget\n")

    if args.sweep:
        from elasticlab.tier2.elastic_tools import run_full_sweep
        process_findings(run_full_sweep(1), seen, args.limit,
                         model_ok=degraded.llm_healthy("hunt"))

    if WRITER is None:
        print("=== Sfarsit. DRY-RUN: nimic nu a fost scris. ===")
    else:
        print("=== Sfarsit. Verdicte si audit scrise (ground_truth gol). ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

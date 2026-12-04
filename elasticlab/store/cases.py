"""
CICLUL DE VIATA AL CAZULUI (plann.md A1 + A2) — unitatea de lucru a SOC-ului e cazul, nu alerta.

Un caz = un chain_id (acelasi prin Tier 1 -> 2 -> 3). Stari (enumerare inchisa):
  open -> investigating (Tier 2 a inceput) -> escalated (asteapta omul) -> closed (DOAR omul).
Codul doar deschide, avanseaza si ataseaza verdicte, motive si playbook-ul (planul dry-run al
executorului, A2: "ce ai de rulat, in ce ordine, cum anulezi"). Inchiderea, motivul inchiderii si
eticheta raman la om (principiile 5 si 6), din interfata de etichetare (coada de cazuri).

Scriere: index soc-cases, _id = chain_id (citeste-modifica-scrie cu control de concurenta optimist:
if_seq_no / if_primary_term, reluare pe documentul proaspat — vezi _rmw), cheia ES_CASES_WRITER_API_KEY
(create_doc/index/read/view_index_metadata, fara delete). Fara cheie: orchestratorul merge ca
inainte (cazurile sunt o vedere peste audit, nu o conditie a lui).
"""
from __future__ import annotations

import os
import random
import time
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Callable, Literal

from pydantic import BaseModel, ConfigDict, Field

from elasticlab.contracts.schemas import CHAIN_ID_RE, ActionPlan, EntityType, EscalationReason, Verdict
from elasticlab.core import monitored

INDEX = "soc-cases"
MAX_VERDICTS = 20
MAX_ALERTS = 50
# Hostul monitorizat: cazurile pe entitati non-host (user, IP sursa din entity_risk, A3) se
# leaga de hostul pe care au fost observate alertele (laboratorul are un singur host monitorizat).
# Faza 30: MONITORED_HOST din mediu daca e pus, altfel prima gazda web din config/targets.yml
# (`monitored:`; implicit web-prod). Cu mai multe gazde, cazurile pe user/IP raman pe prima.
MONITORED_HOST = monitored.env_or("MONITORED_HOST", monitored.primary_host)


class CaseState(str, Enum):
    open = "open"
    investigating = "investigating"
    escalated = "escalated"
    closed = "closed"


class CloseReason(str, Enum):
    true_positive = "true_positive"
    false_positive = "false_positive"
    benign_confirmed = "benign_confirmed"
    duplicate = "duplicate"
    inconclusive = "inconclusive"


class CaseVerdict(BaseModel):
    model_config = ConfigDict(extra="forbid")
    tier: Literal[1, 2, 3]
    investigation_id: str = Field(max_length=64)
    classification: str = Field(max_length=16)
    confidence: int = Field(ge=0, le=100)
    proposed_action: str = Field(max_length=32)
    at: datetime


class CaseRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")
    case_id: str = Field(pattern=CHAIN_ID_RE)
    host: str = Field(max_length=253)
    entity_type: EntityType = EntityType.HOST   # A3: user / source_ip pentru cazurile entity_risk
    entity: str = Field(default="", max_length=128)   # gol = hostul insusi
    state: CaseState = CaseState.open
    origin: str = Field(max_length=32)
    opened_at: datetime
    updated_at: datetime
    current_tier: Literal[1, 2, 3] = 1
    rule_names: list[str] = Field(default_factory=list, max_length=10)
    alert_ids: list[str] = Field(default_factory=list, max_length=MAX_ALERTS)
    escalation_reasons: list[EscalationReason] = Field(default_factory=list, max_length=10)
    verdicts: list[CaseVerdict] = Field(default_factory=list, max_length=MAX_VERDICTS)
    severity: Literal["low", "medium", "high", "critical"] = "medium"
    playbook: ActionPlan | None = None          # A2: planul dry-run al executorului
    closed_at: datetime | None = None
    closed_by: Literal["human"] | None = None   # NICIODATA "code"
    close_reason: CloseReason | None = None
    close_notes: str = Field(default="", max_length=1000)   # audit, text liber al omului


CRITICAL_REASONS = frozenset({EscalationReason.HONEYTOKEN, EscalationReason.SENSOR_DETECTION,
                              EscalationReason.NATIVE_DETECTION, EscalationReason.BEHAVIORAL})


# Faza 29 (etichete): Escalate = amenintare, la om CU PRIORITATE (cel putin "high", ca suspicious);
# Investigate = neclar, sensul lui "undetermined" (cel putin "medium"). Doar ridica gravitatea.
ESCALATE_REASONS = frozenset({EscalationReason.BUCKET_LABELED_ATTACK, EscalationReason.MODEL_ATTACK_LIKELY})
INVESTIGATE_REASONS = frozenset({EscalationReason.BUCKET_LABELED_INVESTIGATE,
                                 EscalationReason.MODEL_INVESTIGATE_LIKELY})


def severity_of(classification: str, reasons: list[EscalationReason]) -> str:
    if classification == "malicious" or CRITICAL_REASONS & set(reasons):
        return "critical"
    if classification == "suspicious" or ESCALATE_REASONS & set(reasons):
        return "high"
    if classification == "undetermined" or INVESTIGATE_REASONS & set(reasons):
        return "medium"
    return "low"


def open_case(chain_id: str, host: str, origin: str, now: datetime, rule_name: str | None = None,
              alert_ids: list[str] | None = None, entity_type: EntityType = EntityType.HOST,
              entity: str = "") -> CaseRecord:
    return CaseRecord(case_id=chain_id, host=host, origin=origin, opened_at=now, updated_at=now,
                      entity_type=entity_type, entity="" if entity_type is EntityType.HOST else entity[:128],
                      rule_names=[rule_name] if rule_name else [],
                      alert_ids=list(alert_ids or [])[:MAX_ALERTS])


def record_verdict(rec: CaseRecord, verdict: Verdict, tier: Literal[1, 2, 3], now: datetime,
                   reasons: list[EscalationReason] | None = None, escalate: bool | None = None,
                   plan: ActionPlan | None = None) -> CaseRecord:
    """Tranzitiile pe care le face CODUL. Un caz inchis de om nu se mai redeschide de cod:
    verdictul se adauga, starea ramane closed (omul vede ca a venit ceva nou). Pur."""
    r = rec.model_copy(deep=True)
    r.verdicts = (r.verdicts + [CaseVerdict(
        tier=tier, investigation_id=verdict.investigation_id, classification=verdict.classification.value,
        confidence=verdict.confidence, proposed_action=verdict.proposed_action.value, at=now)])[-MAX_VERDICTS:]
    for x in reasons or []:
        if x not in r.escalation_reasons and len(r.escalation_reasons) < 10:
            r.escalation_reasons.append(x)
    r.current_tier = max(r.current_tier, tier)
    r.severity = max((r.severity, severity_of(verdict.classification.value, r.escalation_reasons)),
                     key=["low", "medium", "high", "critical"].index)
    if plan is not None:
        r.playbook = plan
    if r.state is not CaseState.closed:
        # Un caz ajuns la om nu se intoarce in "investigating" (Tier 2 doar adauga); orice actiune
        # propusa in afara de none/enrich_only cere un om, deci escaladeaza.
        if tier >= 2 and r.state is CaseState.open:
            r.state = CaseState.investigating
        if escalate or verdict.proposed_action.value not in ("none", "enrich_only"):
            r.state = CaseState.escalated
    r.updated_at = now
    return r


def close_by_human(rec: CaseRecord, reason: CloseReason, notes: str, now: datetime) -> CaseRecord:
    """Singura cale spre closed: actiunea unui om in interfata."""
    r = rec.model_copy(deep=True)
    r.state, r.closed_at, r.closed_by = CaseState.closed, now, "human"
    r.close_reason, r.close_notes, r.updated_at = reason, notes[:1000], now
    return r


# ---------------- coada omului: prioritate, varsta, termen (cod determinist, pur) ----------------

SEVERITY_ORDER = ("low", "medium", "high", "critical")
# Termenul pana la care un om ar trebui sa se uite la un caz, in minute de la deschidere, pe
# severitate. Implicitele sunt alegerea proiectului (nu vin dintr-un standard); se schimba din
# mediu: SOC_SLA_CRITICAL_MIN, SOC_SLA_HIGH_MIN, SOC_SLA_MEDIUM_MIN, SOC_SLA_LOW_MIN.
SLA_DEFAULT_MIN = {"critical": 30, "high": 120, "medium": 480, "low": 1440}
SLA_WARN_FRACTION = 0.75      # de la 75% din termen cazul e "aproape" (warning)
SLA_MAX_MIN = 60 * 24 * 365


def sla_minutes(env=None) -> dict[str, int]:
    """Termenele pe severitate din mediu. O valoare lipsa, nenumerica, <= 0 sau absurd de mare
    lasa implicita (pagina cazurilor nu are voie sa cada dintr-o greseala in soc.env)."""
    env = os.environ if env is None else env
    out = dict(SLA_DEFAULT_MIN)
    for sev in out:
        raw = str(env.get(f"SOC_SLA_{sev.upper()}_MIN") or "").strip()
        if raw.isdigit() and 0 < int(raw) <= SLA_MAX_MIN:
            out[sev] = int(raw)
    return out


def _when(v) -> datetime | None:
    try:
        t = v if isinstance(v, datetime) else datetime.fromisoformat(str(v).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None
    return t if t.tzinfo else t.replace(tzinfo=timezone.utc)


def queue_priority(doc: dict, now: datetime, sla: dict[str, int] | None = None) -> dict:
    """Prioritatea unui caz in coada omului, din documentul BRUT (unul vechi sau stricat nu are
    voie sa darame lista). Intoarce:
      severity      severitatea citita (necunoscuta -> "medium")
      critical      cate motive de escaladare critice are (CRITICAL_REASONS)
      age_min       minute de la opened_at (fara opened_at citibil: de la updated_at; altfel None)
      sla_min       termenul severitatii
      sla_state     "closed" | "breached" | "warning" | "ok" | "unknown" (varsta necitibila)
      sort_key      cheia de ordonare, crescator = mai urgent primul:
                    severitate (critic intai), motive critice (mai multe intai), nivelul atins
                    (mai sus intai), varsta (cel mai vechi intai; varsta necitibila inaintea
                    tuturor, ca sa fie vazuta), case_id (departajare stabila).
    Severitatea ramane primul criteriu: un caz vechi de severitate mica nu trece inaintea unuia
    critic; depasirea termenului se ARATA (sla_state), nu rastoarna ordinea severitatilor."""
    doc = doc if isinstance(doc, dict) else {}
    sla = sla or SLA_DEFAULT_MIN
    sev = doc.get("severity") if doc.get("severity") in SEVERITY_ORDER else "medium"
    crit_names = {r.value for r in CRITICAL_REASONS}
    reasons = doc.get("escalation_reasons") if isinstance(doc.get("escalation_reasons"), list) else []
    critical = len({str(r) for r in reasons} & crit_names)
    tier = doc.get("current_tier") if doc.get("current_tier") in (1, 2, 3) else 1
    opened = _when(doc.get("opened_at")) or _when(doc.get("updated_at"))
    now = now if now.tzinfo else now.replace(tzinfo=timezone.utc)
    age = None if opened is None else max(0, int((now - opened) / timedelta(minutes=1)))
    limit = int(sla.get(sev) or SLA_DEFAULT_MIN[sev])
    if doc.get("state") == CaseState.closed.value:
        state = "closed"
    elif age is None:
        state = "unknown"
    elif age >= limit:
        state = "breached"
    elif age >= limit * SLA_WARN_FRACTION:
        state = "warning"
    else:
        state = "ok"
    key = (-SEVERITY_ORDER.index(sev), -critical, -tier, 0 if age is None else 1,
           -(age or 0), str(doc.get("case_id") or ""))
    return {"severity": sev, "critical": critical, "age_min": age, "sla_min": limit,
            "sla_state": state, "sort_key": key}


def sort_queue(docs: list[dict], now: datetime, sla: dict[str, int] | None = None) -> list[dict]:
    """Cazurile in ordinea in care ar trebui luate de om; fiecare primeste `_prio` (queue_priority)."""
    out = [dict(d, _prio=queue_priority(d, now, sla)) for d in docs]
    out.sort(key=lambda d: d["_prio"]["sort_key"])
    return out


# ---------------- I/O ----------------

def client():
    key = os.environ.get("ES_CASES_WRITER_API_KEY")
    if not key:
        return None
    from elasticsearch import Elasticsearch
    return Elasticsearch(os.environ.get("ES_URL", "http://localhost:9200"), api_key=key, request_timeout=20)


def load(es, chain_id: str) -> CaseRecord | None:
    """Cazul, sau None daca NU EXISTA (ori documentul salvat nu mai trece validarea).

    O eroare de citire (timeout, 503, 403) urca la apelant. Inainte, orice exceptie insemna "nu
    exista": upsert_from_verdict deschidea un caz nou si save() il scria peste cel vechi (acelasi
    _id), stergand verdictele anterioare si inchiderea facuta de om. Orchestratorul prinde eroarea
    in jurul scrierii cazului (auditul e deja scris)."""
    from elasticsearch import NotFoundError
    from pydantic import ValidationError
    try:
        src = es.get(index=INDEX, id=chain_id)["_source"]
    except NotFoundError:
        return None
    try:
        return CaseRecord.model_validate(src)
    except ValidationError:      # document vechi / stricat: se deschide unul nou (ca inainte)
        return None


RMW_RETRIES = 6
RMW_BACKOFF_S = 0.05


def _closure_of(src: dict) -> dict | None:
    """Inchiderea facuta de om dintr-un document care nu mai trece validarea intreaga, sau None
    daca documentul nu era inchis de om. Ridica ValueError daca era inchis dar campurile inchiderii
    nu se pot citi (atunci documentul NU se suprascrie)."""
    if src.get("state") != CaseState.closed.value and src.get("closed_by") != "human":
        return None
    try:
        return {"state": CaseState.closed, "closed_by": "human",
                "closed_at": datetime.fromisoformat(str(src["closed_at"]).replace("Z", "+00:00")),
                "close_reason": CloseReason(src["close_reason"]),
                "close_notes": str(src.get("close_notes") or "")[:1000]}
    except (KeyError, ValueError, TypeError) as e:
        raise ValueError("caz inchis de om cu document necitibil: nu se suprascrie") from e


def _rmw(es, chain_id: str, change: Callable[[CaseRecord | None, dict | None], CaseRecord | None],
         refresh: str | None = None) -> CaseRecord | None:
    """Citeste-modifica-scrie cu control de concurenta optimist pe soc-cases (if_seq_no /
    if_primary_term; document nou = op_type=create). La conflict, `change` se aplica din nou pe
    documentul PROASPAT: inchiderea omului nu se pierde sub un verdict al orchestratorului si un
    verdict nu se pierde sub inchidere. `change(rec, src)`: rec = cazul valid sau None; src =
    documentul brut (None = nu exista). Intoarce None = nu scrie nimic."""
    from elasticsearch import ConflictError, NotFoundError
    from pydantic import ValidationError
    from elasticlab.store import writer
    for attempt in range(RMW_RETRIES):
        if attempt:
            time.sleep(RMW_BACKOFF_S * attempt * (0.5 + random.random()))
        try:
            got = es.get(index=INDEX, id=chain_id)
            src, seq = got["_source"], (got["_seq_no"], got["_primary_term"])
        except NotFoundError:
            src, seq = None, (None, None)
        try:
            cur = None if src is None else CaseRecord.model_validate(src)
        except ValidationError:
            cur = None
        new = change(cur, src)
        if new is None:
            return cur
        try:
            writer.write_case(es, chain_id, new.model_dump(mode="json"), seq_no=seq[0],
                              primary_term=seq[1], refresh=refresh)
            return new
        except ConflictError:
            continue
    raise RuntimeError(f"cazul {chain_id}: prea multe conflicte de scriere")


def upsert_from_verdict(es, verdict: Verdict, tier: Literal[1, 2, 3], now: datetime, *, host: str,
                        origin: str, rule_name: str | None, alert_ids: list[str],
                        reasons: list[EscalationReason] | None, escalate: bool | None,
                        plan: ActionPlan | None) -> CaseRecord | None:
    """Verdictul atasat cazului (deschis acum daca nu exista). Scriere conditionata: daca omul a
    inchis cazul intre citire si scriere, verdictul se re-aplica pe cazul inchis (record_verdict il
    lasa inchis). Un document existent care nu mai trece validarea e inlocuit cu unul nou, dar
    inchiderea omului din el se pastreaza; daca nici ea nu se poate citi, nu se scrie nimic
    (ValueError urca; orchestratorul o numara ca eroare de caz, auditul e deja scris)."""
    if es is None or not verdict.chain_id:
        return None

    def change(cur: CaseRecord | None, src: dict | None) -> CaseRecord:
        # Entitatea cazului vine din verdict (host, user, source_ip); hostul e cel observat.
        rec = cur or open_case(verdict.chain_id, host, origin, now, rule_name, alert_ids,
                               entity_type=verdict.entity_type, entity=verdict.entity_id)
        if cur is None and isinstance(src, dict):
            closure = _closure_of(src)
            if closure:
                rec = rec.model_copy(update=closure)
        for a in alert_ids:
            if a not in rec.alert_ids and len(rec.alert_ids) < MAX_ALERTS:
                rec.alert_ids.append(a)
        if rule_name and rule_name not in rec.rule_names and len(rec.rule_names) < 10:
            rec.rule_names.append(rule_name)
        return record_verdict(rec, verdict, tier, now, reasons, escalate, plan)

    return _rmw(es, verdict.chain_id, change)


CLOSE_REFRESH = "wait_for"    # inchiderea omului se vede la urmatoarea incarcare a listei


def close(es, chain_id: str, reason: CloseReason, notes: str, now: datetime
          ) -> tuple[CaseRecord | None, bool]:
    """Inchiderea de catre om, cu scriere conditionata si reluare pe documentul proaspat.
    Intoarce (cazul, inchis_acum): (None, False) = cazul nu exista (sau documentul e necitibil);
    (rec, False) = era deja inchis, prima inchidere ramane neatinsa; (rec, True) = inchis acum.
    Verdictele adaugate de orchestrator intre citire si scriere raman (se inchide cazul proaspat)."""
    done = [False]

    def change(cur: CaseRecord | None, _src: dict | None) -> CaseRecord | None:
        done[0] = False
        if cur is None or cur.state is CaseState.closed:
            return None
        done[0] = True
        return close_by_human(cur, reason, notes, now)

    rec = _rmw(es, chain_id, change, refresh=CLOSE_REFRESH)
    return rec, done[0]

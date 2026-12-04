"""Faza 29: contractul "autonomiei castigate" (decizia de a executa o actiune autonoma) si
inregistrarea ei in soc-audit.

Folosit de inchiderea automata a alertelor in Kibana (`auto_close`, ops/kibana_close.py) si, mai
tarziu, de trecerea regulilor WAF in modul de blocare (`waf_enforce`). Logica e in
core/autonomy.py (pura); aici sunt doar formele. Nu importa din restul pachetului. Toate modelele au
`extra="forbid"`; motivele sunt enumerari inchise (textul liber sta doar in `detail`, in audit).
"""
from __future__ import annotations

import re
from datetime import datetime, timezone
from enum import Enum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

AUTONOMY_SCHEMA_VERSION = 1

PIPELINE_ID_RE = r"^[a-z][a-z0-9_]{0,39}$"        # ca in contracts/learning.py
BUCKET_ID_RE = r"^b[0-9a-f]{24}$"
MODEL_HASH_RE = r"^[0-9a-f]{64}$"
CHAIN_ID_RE = r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
ACTOR_RE = r"^[a-z][a-z0-9_.\-]{0,31}$"           # "system" sau numele omului din label_ui
# _id-ul unei alerte (sha256 hex in Kibana 9) sau kibana.alert.uuid; fara spatii / ghilimele.
ALERT_ID_RE = re.compile(r"^[A-Za-z0-9_\-]{1,255}$")
MAX_ALERT_IDS = 500


def _utc(v: datetime) -> datetime:
    return v.replace(tzinfo=timezone.utc) if v.tzinfo is None else v.astimezone(timezone.utc)


class AutonomyKind(str, Enum):
    """Actiunile autonome cunoscute. O actiune noua = cod revizuit (catalog inchis)."""
    AUTO_CLOSE = "auto_close"          # inchiderea alertei Kibana (workflow_status=closed)
    WAF_ENFORCE = "waf_enforce"        # regula WAF din umbra (pass,log) in blocare (deny)


class AutonomyMode(str, Enum):
    """AUTONOMY_<KIND>=off|shadow|on (implicit off)."""
    OFF = "off"
    SHADOW = "shadow"
    ON = "on"


class AutonomyOutcome(str, Enum):
    ALLOWED = "allowed"                # actiunea se executa
    SHADOW = "shadow"                  # doar se inregistreaza ce AR fi facut
    REFUSED = "refused"                # nu se executa (motivul spune de ce)


class AutonomyReason(str, Enum):
    """De ce a iesit decizia asa. Ordinea verificarilor e in core/autonomy.decide."""
    MODE_OFF = "mode_off"                          # AUTONOMY_<KIND> lipsa / off / necunoscut
    KILL_SWITCH = "kill_switch"                    # fisierul de oprire exista (sau nu se poate verifica)
    GLOBAL_SHADOW = "global_shadow"                # SHADOW_MODE != "false" forteaza umbra
    MODE_SHADOW = "mode_shadow"                    # AUTONOMY_<KIND>=shadow
    EVIDENCE_UNAVAILABLE = "evidence_unavailable"  # etichetele nu au putut fi citite
    NOT_ENOUGH_LABELS = "not_enough_labels"        # sub minimul de etichete umane
    PRECISION_TOO_LOW = "precision_too_low"        # limita Wilson sub prag
    DEMOTION_TRIGGER = "demotion_trigger"          # contrazicere umana recenta / model retrogradat
    EARNED = "earned"                              # toate conditiile indeplinite


class EarnedEvidence(BaseModel):
    """Intrarea criteriului de autonomie castigata: numere simple, calculate de apelant din
    etichetele umane (pentru auto_close: clasa benign/Drop a pipeline-ului)."""
    model_config = ConfigDict(extra="forbid", frozen=True)

    labels: int = Field(ge=0)              # decizii ale sistemului judecate de om (numitorul)
    correct: int = Field(ge=0)             # din ele, confirmate de om (numaratorul)
    recent_contradictions: int = Field(default=0, ge=0)   # contraziceri umane in fereastra recenta
    demoted: bool = False                  # modelul pipeline-ului a fost retrogradat recent
    source: str = Field(default="", max_length=80)        # de unde vin cifrele (pentru audit)

    @field_validator("correct")
    @classmethod
    def _not_above(cls, v: int, info) -> int:
        labels = info.data.get("labels")
        if labels is not None and v > labels:
            raise ValueError("correct > labels")
        return v


class AutonomyDecision(BaseModel):
    """Decizia (pura) pentru o actiune autonoma. Se scrie in audit langa actiune."""
    model_config = ConfigDict(extra="forbid", frozen=True)

    kind: AutonomyKind
    mode: AutonomyMode
    outcome: AutonomyOutcome
    reason: AutonomyReason
    earned: bool                           # criteriul de autonomie castigata e indeplinit
    earned_reason: AutonomyReason          # EARNED sau motivul pentru care nu e
    global_shadow: bool
    kill_switch: bool
    labels: int = 0
    correct: int = 0
    precision: float | None = None
    wilson_lower: float | None = None
    min_labels: int
    min_precision: float
    recent_contradictions: int = 0
    demoted: bool = False

    @property
    def execute(self) -> bool:
        return self.outcome is AutonomyOutcome.ALLOWED


class AutonomyEvent(str, Enum):
    WOULD_CLOSE = "would_close"        # umbra (sau autonomie necastigata): ar fi inchis
    CLOSED = "closed"                  # inchisa in Kibana
    CLOSE_FAILED = "close_failed"      # incercata, esuata (ciclul merge mai departe)
    REOPENED = "reopened"              # rollback: redeschisa
    REOPEN_FAILED = "reopen_failed"


class ClosePath(str, Enum):
    CASCADE = "cascade"                # cascada (pas 2/3) cu pipeline activ, mod on
    TIER1 = "tier1"                    # calea rapida Tier 1: benign clar, neescaladat


class RollbackTrigger(str, Enum):
    HUMAN_LABEL_BUCKET = "human_label_bucket"      # omul a etichetat atac grupul
    HUMAN_LABEL_VERDICT = "human_label_verdict"    # omul a etichetat atac verdictul
    MODEL_DEMOTED = "model_demoted"                # modelul pipeline-ului a iesit din activ
    MANUAL = "manual"                              # comanda omului


class AutonomyAuditRecord(BaseModel):
    """O actiune autonoma (sau ce ar fi fost), in soc-audit, sub cheia `autonomy`, cu
    `record_type="autonomy"` alaturi. Nu are `investigation_id` la radacina: label_ui cauta auditul
    unui verdict dupa acel camp si trebuie sa gaseasca AuditRecord-ul, nu inregistrarea asta."""
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal[1] = AUTONOMY_SCHEMA_VERSION
    kind: AutonomyKind
    event: AutonomyEvent
    at: datetime
    actor: str = Field(default="system", pattern=ACTOR_RE)
    decision: AutonomyDecision | None = None
    path: ClosePath | None = None
    trigger: RollbackTrigger | None = None
    pipeline: str | None = Field(default=None, pattern=PIPELINE_ID_RE)
    bucket_id: str | None = Field(default=None, pattern=BUCKET_ID_RE)
    model_hash: str | None = Field(default=None, pattern=MODEL_HASH_RE)
    chain_id: str | None = Field(default=None, pattern=CHAIN_ID_RE)
    verdict_investigation_id: str | None = Field(default=None, max_length=64)
    alert_ids: list[str] = Field(default_factory=list, max_length=MAX_ALERT_IDS)
    alerts_updated: int | None = Field(default=None, ge=0)
    error: str | None = Field(default=None, max_length=200)
    detail: str = Field(default="", max_length=500)

    @field_validator("at")
    @classmethod
    def _at_utc(cls, v: datetime) -> datetime:
        return _utc(v)

    @field_validator("alert_ids")
    @classmethod
    def _ids(cls, v: list[str]) -> list[str]:
        bad = [i for i in v if not ALERT_ID_RE.match(i)]
        if bad:
            raise ValueError("id de alerta invalid")
        return v

    def document(self) -> dict:
        """Documentul pentru soc-audit (scris DOAR prin store/writer.index_audit)."""
        return {"@timestamp": self.at.isoformat(), "record_type": "autonomy",
                "autonomy": self.model_dump(mode="json")}

"""
AMANAREA (faza 29, llm-fiabil) — modelul local cazut nu mai inseamna "undetermined pe loc".

Inainte: tunel / model cazut -> fiecare alerta primea pe loc verdictul scris de cod
(undetermined + escalate_human). Corect (principiul 8), dar pe un model care revine in cateva
minute omul primea zeci de cazuri fara nicio judecata.

Acum (LLM_DEFER=on, implicit):
  - cazul obisnuit cu modelul cazut se pune in COADA DE AMANARE (soc-state, scriere conditionata)
    si se reia la un ciclu urmator, cand modelul raspunde: verdict normal, cu acelasi continut ca
    atunci cand modelul e sus (amanarea nu schimba nimic din judecata);
  - fiecare caz are un TERMEN: o fractiune (LLM_DEFER_SLA_PCT, implicit 50%) din termenul de
    severitate al omului (SOC_SLA_*_MIN, faza 28), socotit de la momentul alertei. Restul termenului
    ramane omului. La termen, cazul escaladeaza EXACT ca inainte (undetermined + escalate_human,
    `model_unavailable`): esecul escaladeaza, doar mai tarziu;
  - clasele critice nu asteapta niciodata (alerta critical, momeala, senzor, regula comportamentala,
    detectie nativa): escaladeaza pe loc, ca inainte. Predicatul il da orchestratorul (core nu
    importa din tier1);
  - coada e marginita (LLM_DEFER_MAX); ce nu incape escaladeaza pe loc, nu se pierde.
LLM_DEFER=off = comportamentul de dinainte, neschimbat.

Acelasi mecanism tine si cazurile ramase peste bugetul de timp al ciclului (CYCLE_BUDGET_S):
modelul e sus, dar coada e prea lunga; cazurile se reiau la ciclul urmator, in ordinea
severitate, apoi varsta. La termen escaladeaza cu `defer_expired`.

Modul e PUR (fara Elasticsearch): orchestratorul citeste / scrie documentul prin store/state.
"""
from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from elasticlab.core import envcfg

log = logging.getLogger("soc.deferral")

SEVERITY_RANK = {"critical": 3, "high": 2, "medium": 1, "low": 0}
SLA_DEFAULT_MIN = {"critical": 30, "high": 120, "medium": 480, "low": 1440}   # = store/cases (faza 28)
DEFER_MAX = envcfg.env_int("LLM_DEFER_MAX", 500, 1, 5000)
MAX_REFS = 50

Why = Literal["model_down", "cycle_budget"]


def enabled(env=None) -> bool:
    """LLM_DEFER=on|off (implicit on). Citit la fiecare ciclu."""
    return envcfg.env_choice("LLM_DEFER", "on", ("on", "off"), env=env) == "on"


def sla_pct(env=None) -> int:
    return envcfg.env_int("LLM_DEFER_SLA_PCT", 50, 1, 100, env=env)


def cycle_budget_s(env=None) -> float:
    """CYCLE_BUDGET_S (implicit 600 s, sub watchdog-ul de 900 s); 0 = fara buget. Activ doar cu
    LLM_DEFER=on (fara coada, cazurile ramase n-ar avea unde astepta)."""
    return envcfg.env_float("CYCLE_BUDGET_S", 600.0, 0, 3600, env=env)


class DeferredRef(BaseModel):
    model_config = ConfigDict(extra="forbid")
    index: str = Field(min_length=1, max_length=255, pattern=r"^\.[A-Za-z0-9_.\-]+$")
    id: str = Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9_\-]+$")


class DeferredEntry(BaseModel):
    """Un caz amanat. Doar identificatori si campuri pe care verdictul le are oricum (host, regula);
    niciun text liber din telemetrie."""
    model_config = ConfigDict(extra="forbid")
    key: str = Field(min_length=1, max_length=2000)
    refs: list[DeferredRef] = Field(min_length=1, max_length=MAX_REFS)
    severity: str = Field(max_length=16)
    first_ts: datetime                  # momentul celei mai vechi alerte a cazului
    since: datetime                     # prima amanare
    deadline: datetime                  # dupa el: escaladare fara model (ca inainte)
    why: Why
    attempts: int = Field(ge=1, le=100_000)
    host: str | None = Field(default=None, max_length=255)
    rule: str | None = Field(default=None, max_length=300)
    alert_count: int = Field(default=1, ge=1, le=100_000)


def _utc(t: datetime) -> datetime:
    return t if t.tzinfo else t.replace(tzinfo=timezone.utc)


def deadline_for(first_ts: datetime, severity: str | None, sla_min: dict[str, int] | None = None,
                 pct: int | None = None) -> datetime:
    """Termenul amanarii: momentul alertei + pct% din termenul severitatii. Severitate necunoscuta
    = termenul lui `high` (prudent: asteapta mai putin). Pur."""
    sla = sla_min or SLA_DEFAULT_MIN
    sev = (severity or "").lower()
    minutes = sla.get(sev) or sla.get("high") or SLA_DEFAULT_MIN["high"]
    p = sla_pct() if pct is None else pct
    return _utc(first_ts) + timedelta(minutes=minutes * p / 100.0)


class DeferredQueue:
    """Coada de amanare, in memorie; persistata de orchestrator in soc-state. Pura."""

    def __init__(self, entries: list[DeferredEntry] | None = None):
        self._d: dict[str, DeferredEntry] = {}
        for e in entries or []:
            self._d[e.key] = e
        self.dirty = False

    # ---- persistenta ----
    @classmethod
    def from_docs(cls, docs: list[dict]) -> "DeferredQueue":
        good, bad = [], 0
        for d in docs or []:
            try:
                good.append(DeferredEntry.model_validate(d))
            except ValidationError:
                bad += 1
        if bad:
            log.warning("coada de amanare: %d intrari invalide ignorate", bad)
        q = cls(good)
        q.invalid = bad
        return q

    def to_docs(self) -> list[dict]:
        return [e.model_dump(mode="json") for e in self.ordered()]

    # ---- operatii ----
    def __len__(self) -> int:
        return len(self._d)

    def __contains__(self, key: str) -> bool:
        return key in self._d

    def get(self, key: str) -> DeferredEntry | None:
        return self._d.get(key)

    def keys(self) -> set[str]:
        return set(self._d)

    def put(self, key: str, *, refs: list[dict], severity: str | None, first_ts: datetime,
            now: datetime, why: Why, host: str | None = None, rule: str | None = None,
            alert_count: int = 1, sla_min: dict[str, int] | None = None,
            pct: int | None = None) -> DeferredEntry:
        """Adauga sau reinnoieste (attempts + 1; prima amanare si termenul raman ale primei puneri).
        Ridica ValueError daca referintele nu sunt valide (cazul nu se poate relua -> escaladare)."""
        prev = self._d.get(key)
        clean = []
        for r in refs[:MAX_REFS]:
            if isinstance(r, dict) and r.get("index") and r.get("id"):
                clean.append(DeferredRef(index=str(r["index"]), id=str(r["id"])))
        if not clean:
            raise ValueError("fara referinte valide la alerte")
        sev = (severity or "").lower()[:16]
        first = _utc(first_ts)
        e = DeferredEntry(
            key=key, refs=clean, severity=sev, first_ts=prev.first_ts if prev else first,
            since=prev.since if prev else now, why=why,
            deadline=prev.deadline if prev else deadline_for(first, sev, sla_min, pct),
            attempts=(prev.attempts + 1) if prev else 1,
            host=(host if isinstance(host, str) else None) and host[:255],
            rule=(rule if isinstance(rule, str) else None) and rule[:300],
            alert_count=max(1, int(alert_count)))
        self._d[key] = e
        self.dirty = True
        return e

    def remove(self, key: str) -> DeferredEntry | None:
        e = self._d.pop(key, None)
        if e is not None:
            self.dirty = True
        return e

    def ordered(self) -> list[DeferredEntry]:
        """Severitate (critic intai), apoi varsta (cea mai veche intai). Pur."""
        return sorted(self._d.values(),
                      key=lambda e: (-SEVERITY_RANK.get(e.severity, -1), e.first_ts, e.key))

    def due(self, now: datetime) -> list[DeferredEntry]:
        """Cazurile ajunse la termen (de escaladat fara model)."""
        return [e for e in self.ordered() if _utc(now) >= e.deadline]

    def overflow(self, cap: int | None = None) -> list[DeferredEntry]:
        """Ce nu incape (cele mai putin prioritare): de escaladat pe loc, nu de pierdut."""
        cap = DEFER_MAX if cap is None else cap
        o = self.ordered()
        return o[cap:] if len(o) > cap else []

    def oldest_age_min(self, now: datetime) -> float | None:
        if not self._d:
            return None
        return round(max((_utc(now) - e.since).total_seconds() for e in self._d.values()) / 60, 1)

    def counts(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for e in self._d.values():
            out[e.why] = out.get(e.why, 0) + 1
        return out

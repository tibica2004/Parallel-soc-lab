"""Faza 29 (waf-generare): adaptorul subtire spre cadrul "autonomie castigata" (core/autonomy.py,
agentul autoinchidere). Tipurile WAF: `waf_shadow` (propus -> umbra: doar masoara, local aici) si
`waf_enforce` (umbra -> blocare, AutonomyKind.WAF_ENFORCE in contracts/autonomy.py).

O actiune automata se executa DOAR daca:
  - flagul ei e `on` (AUTONOMY_WAF_SHADOW / AUTONOMY_WAF_ENFORCE; implicit `off`; `shadow` = se
    calculeaza si se scrie in audit ce AR fi facut, fara schimbare);
  - nu exista fisierul de oprire: WAF_KILL_FILE (implicit data/autonomy-waf.disabled, ACELASI fisier
    pe care il citeste livrarea, ops/waf_push) si nici cel al cadrului pentru waf_enforce
    (AUTONOMY_WAF_ENFORCE_KILL_FILE, implicit data/autonomy-waf-enforce.disabled);
  - pentru `waf_enforce` in plus: SHADOW_MODE == "false" si autonomia e castigata: precizia
    regulilor judecate de om, cu limita inferioara Wilson >= 0.95 pe cel putin 50 de reguli judecate
    si nicio regula respinsa/retrasa in ultimele 7 zile (aceleasi praguri ca core/autonomy.py).

Decizia pentru waf_enforce e cea comuna (faza 29, integrare): `core.autonomy.decide(
AutonomyKind.WAF_ENFORCE, env, kill_switch=False, evidence=EarnedEvidence(labels=judecate,
correct=bune, recent_contradictions=rele_7_zile, source="soc-waf-rules"))`, iar `outcome == ALLOWED`
-> permis. WAF_EARNED_MIN_* se traduc in AUTONOMY_WAF_ENFORCE_MIN_* (doar mai stricte).
"""

from __future__ import annotations

import math
import os
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

from elasticlab.paths import REPO_ROOT

KIND_SHADOW = "waf_shadow"
KIND_ENFORCE = "waf_enforce"
MODES = ("off", "shadow", "on")
FLAG = {KIND_SHADOW: "AUTONOMY_WAF_SHADOW", KIND_ENFORCE: "AUTONOMY_WAF_ENFORCE"}
AUTO_ACTOR = "soc-auto"
Z = 1.96
MIN_LABELS = 50                 # = core/executor.MIN_LABELS (cadrul agentului autoinchidere)
MIN_PRECISION = 0.95            # = core/executor.MIN_PRECISION, pe limita Wilson
RECENT_DAYS = 7                 # = core/autonomy.DEMOTION_WINDOW_DAYS


@dataclass(frozen=True)
class Gate:
    kind: str
    mode: str            # off | shadow | on (din mediu; o valoare necunoscuta = off)
    allowed: bool        # actiunea reala e permisa ACUM
    reason: str
    successes: int = 0
    trials: int = 0
    wilson_low: float | None = None


def flag(kind: str, env=None) -> str:
    env = os.environ if env is None else env
    v = (env.get(FLAG[kind]) or "off").strip().lower()
    return v if v in MODES else "off"


def kill_files(env=None) -> list[Path]:
    """Fisierele de oprire: al WAF-ului (comun cu livrarea) si al cadrului pentru waf_enforce."""
    env = os.environ if env is None else env
    return [Path(env.get("WAF_KILL_FILE") or (REPO_ROOT / "data" / "autonomy-waf.disabled")),
            Path(env.get("AUTONOMY_WAF_ENFORCE_KILL_FILE")
                 or (REPO_ROOT / "data" / "autonomy-waf-enforce.disabled"))]


def killed(env=None) -> Path | None:
    for p in kill_files(env):
        try:
            if p.exists():
                return p
        except OSError:
            return p                  # verificarea esuata = oprit
    return None


def wilson_low(successes: int, trials: int, z: float = Z) -> float:
    """Limita inferioara Wilson a proportiei de succes (0 la 0 incercari)."""
    if trials <= 0:
        return 0.0
    p = successes / trials
    den = 1 + z * z / trials
    centre = p + z * z / (2 * trials)
    margin = z * math.sqrt(p * (1 - p) / trials + z * z / (4 * trials * trials))
    return max(0.0, (centre - margin) / den)


def _bad(h: dict) -> bool:
    return h.get("to") in ("rejected", "rolled_back")


def outcomes(docs: list[dict], now: datetime | None = None) -> tuple[int, int, int]:
    """(bune, judecate, rele_recente) din istoricul regulilor. O regula e JUDECATA daca un om a
    aprobat-o (buna) sau daca a fost respinsa / retrasa (rea: de om, sau automat dupa lovituri
    benigne sau o eticheta Drop a omului). Expirarea si aprobarea automata nu judeca nimic.
    rele_recente = regulile rele cu respingerea/retragerea in ultimele RECENT_DAYS zile."""
    now = now or datetime.now(timezone.utc)
    good = bad = recent = 0
    for d in docs:
        hist = [h for h in (d.get("history") or []) if isinstance(h, dict)]
        if any(_bad(h) for h in hist):
            bad += 1
            for h in hist:
                try:
                    at = datetime.fromisoformat(str(h.get("at")).replace("Z", "+00:00"))
                except ValueError:
                    continue
                if _bad(h) and at.tzinfo and now - at <= timedelta(days=RECENT_DAYS):
                    recent += 1
                    break
        elif any(h.get("to") in ("approved", "shadow", "enforce") and h.get("actor")
                 and h.get("actor") != AUTO_ACTOR for h in hist):
            good += 1
    return good, good + bad, recent


def _core_env(env) -> dict:
    """Mediul vazut de core/autonomy.decide: pragurile WAF_EARNED_* devin AUTONOMY_WAF_ENFORCE_MIN_*
    (core le accepta doar mai stricte), iar SHADOW_MODE vine din procesul curent daca lipseste."""
    out = dict(env)
    if "SHADOW_MODE" not in out:
        out["SHADOW_MODE"] = os.environ.get("SHADOW_MODE", "true")
    if out.get("WAF_EARNED_MIN_LABELS"):
        out.setdefault("AUTONOMY_WAF_ENFORCE_MIN_LABELS", out["WAF_EARNED_MIN_LABELS"])
    if out.get("WAF_EARNED_MIN_PRECISION"):
        out.setdefault("AUTONOMY_WAF_ENFORCE_MIN_PRECISION", out["WAF_EARNED_MIN_PRECISION"])
    return out


def gate(kind: str, docs: list[dict] | None = None, env=None, now: datetime | None = None) -> Gate:
    env = os.environ if env is None else env
    mode = flag(kind, env)
    if mode == "off":
        return Gate(kind, mode, False, f"{FLAG[kind]}=off")
    k = killed(env)
    if k is not None:
        return Gate(kind, mode, False, f"kill switch: {k}")
    if kind == KIND_SHADOW:
        # Umbra doar masoara (pass,log): nu cere autonomie castigata si nici SHADOW_MODE=false.
        return Gate(kind, mode, mode == "on", "autonomia umbrei" + ("" if mode == "on" else ": shadow"))
    s, n, recent = outcomes(docs or [], now)
    low = wilson_low(s, n)
    # faza 29 (integrare): decizia e cea comuna (core/autonomy.py, AutonomyKind.WAF_ENFORCE); aici se
    # construiesc doar dovezile din istoricul regulilor judecate de om.
    from elasticlab.contracts.autonomy import AutonomyKind, AutonomyOutcome, EarnedEvidence
    from elasticlab.core import autonomy as AU
    d = AU.decide(AutonomyKind.WAF_ENFORCE, _core_env(env), kill_switch=False,
                  evidence=EarnedEvidence(labels=n, correct=s, recent_contradictions=recent,
                                          source="soc-waf-rules"))
    return Gate(kind, mode, d.outcome == AutonomyOutcome.ALLOWED, f"core.autonomy: {d.reason.value}",
                s, n, d.wilson_lower if d.wilson_lower is not None else low)

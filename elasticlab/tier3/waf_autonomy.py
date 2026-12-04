"""Faza 29 (waf-generare): adaptorul subtire spre cadrul "autonomie castigata" (core/autonomy.py,
scris de agentul autoinchidere). Tipurile WAF: `waf_shadow` (propus -> umbra: doar masoara) si
`waf_enforce` (umbra -> blocare).

O actiune automata se executa DOAR daca:
  - flagul ei e `on` (AUTONOMY_WAF_SHADOW / AUTONOMY_WAF_ENFORCE; implicit `off`; `shadow` = se
    calculeaza si se scrie in audit ce AR fi facut, fara schimbare);
  - nu exista fisierul kill switch (WAF_KILL_FILE, implicit data/waf-autonomy.kill);
  - pentru `waf_enforce` in plus: SHADOW_MODE nu e "false" -> NU (shadow fortat = nimic real) si
    autonomia e castigata: precizia propunerilor judecate de om, cu limita inferioara Wilson
    >= WAF_EARNED_MIN_PRECISION (0.95) pe cel putin WAF_EARNED_MIN_LABELS (20) reguli judecate.

Cum se conecteaza la core/autonomy.py (cand exista): `_framework()` incearca modulul si, daca are
`decide(kind, *, successes, trials, now)` (sau `check(...)`), ii da lui decizia; altfel ramane
implementarea locala de mai jos, cu aceleasi criterii. Integrarea finala o face sesiunea principala.
"""
from __future__ import annotations

import math
import os
from dataclasses import dataclass
from pathlib import Path

from elasticlab.core.policy import shadow_mode
from elasticlab.paths import REPO_ROOT

KIND_SHADOW = "waf_shadow"
KIND_ENFORCE = "waf_enforce"
MODES = ("off", "shadow", "on")
FLAG = {KIND_SHADOW: "AUTONOMY_WAF_SHADOW", KIND_ENFORCE: "AUTONOMY_WAF_ENFORCE"}
AUTO_ACTOR = "soc-auto"
Z = 1.96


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


def kill_file(env=None) -> Path:
    env = os.environ if env is None else env
    return Path(env.get("WAF_KILL_FILE") or (REPO_ROOT / "data" / "waf-autonomy.kill"))


def wilson_low(successes: int, trials: int, z: float = Z) -> float:
    """Limita inferioara Wilson a proportiei de succes (0 la 0 incercari)."""
    if trials <= 0:
        return 0.0
    p = successes / trials
    den = 1 + z * z / trials
    centre = p + z * z / (2 * trials)
    margin = z * math.sqrt(p * (1 - p) / trials + z * z / (4 * trials * trials))
    return max(0.0, (centre - margin) / den)


def outcomes(docs: list[dict]) -> tuple[int, int]:
    """(bune, judecate) din istoricul regulilor: o regula e JUDECATA daca un om a aprobat-o (bun),
    sau daca a fost respinsa / retrasa (rau: de om, sau automat dupa lovituri benigne sau o eticheta
    Drop a omului). Regulile expirate fara alta judecata si cele aprobate doar automat nu conteaza."""
    good = bad = 0
    for d in docs:
        hist = [h for h in (d.get("history") or []) if isinstance(h, dict)]
        if any(h.get("to") in ("rejected", "rolled_back") for h in hist):
            bad += 1
        elif any(h.get("to") in ("approved", "shadow", "enforce") and h.get("actor")
                 and h.get("actor") != AUTO_ACTOR for h in hist):
            good += 1
    return good, good + bad


def _framework():
    try:
        from elasticlab.core import autonomy  # type: ignore[attr-defined]
    except Exception:  # noqa: BLE001 — modulul agentului autoinchidere nu e (inca) contopit
        return None
    fn = getattr(autonomy, "decide", None) or getattr(autonomy, "check", None)
    return fn if callable(fn) else None


def gate(kind: str, docs: list[dict] | None = None, env=None) -> Gate:
    env = os.environ if env is None else env
    mode = flag(kind, env)
    if mode == "off":
        return Gate(kind, mode, False, f"{FLAG[kind]}=off")
    if kill_file(env).exists():
        return Gate(kind, mode, False, f"kill switch: {kill_file(env)}")
    if kind == KIND_SHADOW:
        # Umbra doar masoara (pass,log): nu cere autonomie castigata si nici SHADOW_MODE=false.
        return Gate(kind, mode, mode == "on", "autonomia umbrei" + ("" if mode == "on" else ": shadow"))
    s, n = outcomes(docs or [])
    fw = _framework()
    if fw is not None:
        try:
            res = fw(kind, successes=s, trials=n)
            ok = bool(getattr(res, "allowed", res))
            why = str(getattr(res, "reason", "core.autonomy"))
            low = getattr(res, "wilson_low", None)
            return Gate(kind, mode, ok and mode == "on" and not shadow_mode(), why, s, n, low)
        except TypeError:
            pass               # alta semnatura: criteriile locale de mai jos
    min_n = int(env.get("WAF_EARNED_MIN_LABELS") or 20)
    min_p = float(env.get("WAF_EARNED_MIN_PRECISION") or 0.95)
    low = wilson_low(s, n)
    if mode != "on":
        return Gate(kind, mode, False, "AUTONOMY_WAF_ENFORCE=shadow", s, n, low)
    if shadow_mode():
        return Gate(kind, mode, False, "SHADOW_MODE fortat: nimic real", s, n, low)
    if n < min_n:
        return Gate(kind, mode, False, f"autonomie necastigata: {n} reguli judecate de om (minim {min_n})",
                    s, n, low)
    if low < min_p:
        return Gate(kind, mode, False, f"autonomie necastigata: Wilson {low:.3f} < {min_p}", s, n, low)
    return Gate(kind, mode, True, f"autonomie castigata: {s}/{n}, Wilson {low:.3f}", s, n, low)

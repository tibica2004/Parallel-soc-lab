"""Faza 29: "autonomia castigata" — cand are voie SOC-ul sa execute singur o actiune reversibila.

COD determinist, fara retea si fara Elasticsearch (singura atingere a sistemului de fisiere e
`kill_switch_active`, o verificare de existenta). Cifrele (etichetele umane) le da apelantul, ca
numere simple (`EarnedEvidence`); aici se decide doar.

O actiune reala se executa DOAR daca, in ordinea verificarilor din `decide`:
  1. AUTONOMY_<KIND> = on            (implicit off; valoare necunoscuta = off)
  2. fisierul de oprire NU exista    (data/autonomy-<kind>.disabled sau AUTONOMY_<KIND>_KILL_FILE;
                                      o eroare la verificare = oprit)
  3. SHADOW_MODE == "false"          (exact; altfel umbra: AR fi facut, scris in audit)
  4. modul nu e shadow
  5. autonomia e castigata: >= MIN_LABELS etichete umane, limita inferioara Wilson (95%) a
     preciziei >= MIN_PRECISION, nicio contrazicere umana recenta, model neretrogradat recent.

Pragurile sunt ACELEASI ca absolvirea executorului (core/executor.py: MIN_LABELS=50,
MIN_PRECISION=0.95, aprobate 2026-10-15) si ca poarta controlorului (core/controller.py:
MIN_CLOSURE_PRECISION=0.95); aici se cere in plus ca LIMITA WILSON, nu proportia punctuala, sa
treaca pragul (o actiune reala pe alerte, nu doar o activare de model). Consecinta: cu 0 erori sunt
necesare ~73 de etichete (50/50 da limita 0.929). Din mediu pragurile se pot doar STRANGE
(AUTONOMY_<KIND>_MIN_LABELS / _MIN_PRECISION mai mici decat implicitul sunt ignorate).

Pentru inchiderea automata (`auto_close`) mai sunt aici doua functii pure: `close_path` (cand un
caz e un benign/Drop clar care se poate inchide) si adaptorul de precizie pe clasa benign
(`drop_evidence`), punctul unde se leaga functia de precizie pe clasa a agentului 1 (etichetele
Escalate/Drop/Investigate).
"""
from __future__ import annotations

import os
from collections.abc import Iterable, Mapping
from datetime import datetime, timedelta, timezone
from pathlib import Path

from elasticlab.contracts.autonomy import (AutonomyDecision, AutonomyKind, AutonomyMode,
                                           AutonomyOutcome, AutonomyReason, ClosePath,
                                           EarnedEvidence)
from elasticlab.core import feedback_stats, stats
from elasticlab.core.executor import MIN_LABELS, MIN_PRECISION

MODES = {m.value: m for m in AutonomyMode}
# Fereastra in care o contrazicere umana (atac pe ceva ce sistemul a lasat sa treaca drept benign)
# sau o retrogradare de model opreste autonomia, indiferent de precizia cumulata.
DEMOTION_WINDOW_DAYS = 7
# Esantionul de control: acelasi procent ca al cascadei (Thresholds.control_sample_pct implicit).
CONTROL_SAMPLE_PCT = 10

# Etichetele omului, pe ambele scheme: binara de azi (attack/benign) si cea a fazei 29
# (Escalate/Drop/Investigate, agentul 1). Investigate pe un caz lasat de sistem = contrazicere.
DROP_LABELS = frozenset({"benign", "drop"})
ATTACK_LABELS = frozenset({"attack", "escalate", "investigate"})


def _var(kind: AutonomyKind) -> str:
    return "AUTONOMY_" + kind.value.upper()


def mode_from_env(kind: AutonomyKind, env: Mapping[str, str]) -> AutonomyMode:
    """AUTONOMY_<KIND>=off|shadow|on. Lipsa sau valoare necunoscuta = off."""
    return MODES.get(str(env.get(_var(kind), "off")).strip().lower(), AutonomyMode.OFF)


def global_shadow(env: Mapping[str, str]) -> bool:
    """Aceeasi regula ca policy.shadow_mode(): umbra daca SHADOW_MODE nu e exact "false"."""
    return str(env.get("SHADOW_MODE", "true")).strip().lower() != "false"


def kill_switch_path(kind: AutonomyKind, env: Mapping[str, str], root: Path) -> Path:
    """AUTONOMY_<KIND>_KILL_FILE sau <root>/data/autonomy-<kind>.disabled (ex. autonomy-auto-close)."""
    p = str(env.get(_var(kind) + "_KILL_FILE") or "").strip()
    return Path(p) if p else root / "data" / f"autonomy-{kind.value.replace('_', '-')}.disabled"


def kill_switch_active(path: Path) -> bool:
    """Fisierul exista? O eroare de verificare (drepturi, disc) inseamna OPRIT, nu pornit."""
    try:
        return path.exists()
    except OSError:
        return True


def thresholds(kind: AutonomyKind, env: Mapping[str, str]) -> tuple[int, float]:
    """(minimul de etichete, pragul preciziei). Din mediu doar mai stricte decat implicitele."""
    n, p = MIN_LABELS, MIN_PRECISION
    try:
        n = max(n, int(str(env.get(_var(kind) + "_MIN_LABELS", n)).strip()))
    except ValueError:
        pass
    try:
        v = float(str(env.get(_var(kind) + "_MIN_PRECISION", p)).strip())
        p = max(p, v) if v <= 1.0 else p
    except ValueError:
        pass
    return n, p


def earned(ev: EarnedEvidence | None, min_labels: int, min_precision: float
           ) -> tuple[bool, AutonomyReason, float | None, float | None]:
    """(castigata, motiv, precizia punctuala, limita Wilson). Fara cifre -> necastigata."""
    if ev is None:
        return False, AutonomyReason.EVIDENCE_UNAVAILABLE, None, None
    prec = round(ev.correct / ev.labels, 4) if ev.labels else None
    lo = stats.wilson_lower(ev.correct, ev.labels)
    if ev.demoted or ev.recent_contradictions > 0:
        return False, AutonomyReason.DEMOTION_TRIGGER, prec, lo
    if ev.labels < min_labels:
        return False, AutonomyReason.NOT_ENOUGH_LABELS, prec, lo
    if lo is None or lo < min_precision:
        return False, AutonomyReason.PRECISION_TOO_LOW, prec, lo
    return True, AutonomyReason.EARNED, prec, lo


def decide(kind: AutonomyKind, env: Mapping[str, str], *, kill_switch: bool,
           evidence: EarnedEvidence | None) -> AutonomyDecision:
    """Decizia pentru o actiune. Ordinea e contractul: oprit bate tot, oprirea de urgenta bate
    umbra, umbra (globala sau a actiunii) bate criteriul. Criteriul se calculeaza mereu, ca auditul
    din umbra sa arate daca actiunea AR fi fost permisa."""
    mode = mode_from_env(kind, env)
    shadow = global_shadow(env)
    min_n, min_p = thresholds(kind, env)
    ok, why, prec, lo = earned(evidence, min_n, min_p)
    if mode is AutonomyMode.OFF:
        outcome, reason = AutonomyOutcome.REFUSED, AutonomyReason.MODE_OFF
    elif kill_switch:
        outcome, reason = AutonomyOutcome.REFUSED, AutonomyReason.KILL_SWITCH
    elif shadow:
        outcome, reason = AutonomyOutcome.SHADOW, AutonomyReason.GLOBAL_SHADOW
    elif mode is AutonomyMode.SHADOW:
        outcome, reason = AutonomyOutcome.SHADOW, AutonomyReason.MODE_SHADOW
    elif not ok:
        outcome, reason = AutonomyOutcome.REFUSED, why
    else:
        outcome, reason = AutonomyOutcome.ALLOWED, AutonomyReason.EARNED
    ev = evidence
    return AutonomyDecision(
        kind=kind, mode=mode, outcome=outcome, reason=reason, earned=ok, earned_reason=why,
        global_shadow=shadow, kill_switch=kill_switch, labels=ev.labels if ev else 0,
        correct=ev.correct if ev else 0, precision=prec, wilson_lower=lo, min_labels=min_n,
        min_precision=min_p, recent_contradictions=ev.recent_contradictions if ev else 0,
        demoted=bool(ev and ev.demoted))


def decide_from_os(kind: AutonomyKind, root: Path, evidence: EarnedEvidence | None,
                   env: Mapping[str, str] | None = None) -> AutonomyDecision:
    """Comoditate pentru apelanti: mediul procesului + fisierul de oprire de pe disc."""
    env = os.environ if env is None else env
    return decide(kind, env, kill_switch=kill_switch_active(kill_switch_path(kind, env, root)),
                  evidence=evidence)


# ---------------------------------------------------------------------------------------------
# auto_close: ce caz se poate inchide si cu ce cifre
# ---------------------------------------------------------------------------------------------

def close_path(*, classification: str, model_id: str | None, proposed_action: str, escalate: bool,
               failed: bool, cascade_step: str | None = None, cascade_applied: bool = False,
               cascade_control: bool = False, control_sample: bool = False,
               critical: bool = False) -> tuple[ClosePath | None, str]:
    """Calea pe care un caz s-ar inchide automat, sau (None, motiv). Doar un benign/Drop CLAR:
    niciodata nedeterminat, niciodata cand modelul/LLM-ul a esuat, niciodata o clasa critica sau
    o podea, niciodata un caz escaladat, niciodata esantionul de control (merge la om)."""
    if failed or not model_id or model_id == "none":
        return None, "modelul sau LLM-ul a esuat (verdict scris de cod)"
    if classification != "benign":
        return None, f"clasificare {classification}, nu benign"
    if proposed_action not in ("none", "enrich_only"):
        return None, f"actiune propusa {proposed_action}"
    if critical or cascade_step in ("critical", "floor"):
        return None, "clasa critica sau podea"
    if cascade_step == "error":
        return None, "cascada in eroare"
    if escalate:
        return None, "cazul e escaladat"
    if cascade_control or control_sample:
        return None, "esantion de control (merge la om)"
    if cascade_applied:
        return ClosePath.CASCADE, "inchis de cascada (pipeline activ, mod on)"
    return ClosePath.TIER1, "benign clar la Tier 1, neescaladat"


def _ts(v) -> datetime | None:
    if not isinstance(v, str) or not v:
        return None
    try:
        t = datetime.fromisoformat(v.replace("Z", "+00:00"))
    except ValueError:
        return None
    return t.replace(tzinfo=timezone.utc) if t.tzinfo is None else t


def system_dropped(doc: Mapping) -> bool:
    """Sistemul a lasat grupul sa treaca drept benign/Drop: decizia modelului, inchiderea cascadei
    sau verdictul final al celui mai nou caz din grup (calea Tier 1, fara model)."""
    s = doc.get("system") or {}
    if s.get("decision") in DROP_LABELS or s.get("would_close") is True or s.get("applied") is True:
        return True
    if int(doc.get("cascade_closed") or 0) > 0:
        return True
    ex = doc.get("examples") or []
    return bool(ex) and isinstance(ex[0], Mapping) and ex[0].get("final_classification") == "benign"


def drop_precision(docs: Iterable[Mapping]) -> tuple[int, int]:
    """Precizia clasei Drop pe grupurile unui pipeline, din etichetele UMANE (consensul final al
    grupului). (corecte, judecate): judecate = grupuri cu decizie umana pe care sistemul le-a lasat
    drept Drop; corecte = omul a spus tot Drop. O eticheta Investigate conteaza ca greseala.

    Faza 29 (integrare): calculul e `feedback_stats.class_precision` (agentul 1, 3 decizii); aici se
    construiesc doar perechile (decizia omului, decizia sistemului)."""
    pairs = []
    for d in docs:
        cons = d.get("consensus")
        if cons not in DROP_LABELS and cons not in ATTACK_LABELS:
            continue                       # tie / none / necunoscut: nu intra la masurare
        if not system_dropped(d):
            continue
        pairs.append((cons, "drop"))
    r = feedback_stats.class_precision(pairs, decision="drop")
    return int(r["correct"]), int(r["n"])


def drop_evidence(docs: Iterable[Mapping], now: datetime, *, demoted: bool = False,
                  window_days: int = DEMOTION_WINDOW_DAYS, source: str = "soc-buckets") -> EarnedEvidence:
    """EarnedEvidence pentru auto_close pe un pipeline: precizia Drop + contrazicerile recente
    (grup lasat drept benign, etichetat atac de om in ultimele `window_days` zile)."""
    docs = list(docs)
    ok, n = drop_precision(docs)
    since = now - timedelta(days=window_days)
    recent = 0
    for d in docs:
        if d.get("consensus") in ATTACK_LABELS and system_dropped(d):
            t = _ts(d.get("labeled_at"))
            if t is None or t >= since:            # moment necitibil = recent (prudent)
                recent += 1
    return EarnedEvidence(labels=n, correct=ok, recent_contradictions=recent, demoted=demoted,
                          source=source)


def recently_demoted(transitions: Iterable[Mapping], pipeline: str, now: datetime,
                     window_days: int = DEMOTION_WINDOW_DAYS) -> bool:
    """Un model al pipeline-ului a iesit din `active` in fereastra (tranzitiile din MANIFEST)."""
    since = now - timedelta(days=window_days)
    for t in transitions:
        if t.get("pipeline") != pipeline or t.get("from_state") != "active" or t.get("to_state") == "active":
            continue
        at = _ts(t.get("at"))
        if at is None or at >= since:
            return True
    return False


def time_saved_cases(cascade_closed: int, tier1_auto_closed: int, reopened: int) -> int:
    """Cazurile care NU au mai ajuns la om: inchiderile cascadei (pas-27, decizia 5) + inchiderile
    automate in Kibana pe calea Tier 1 (cele ale cascadei sunt deja in primul termen) - cele
    redeschise de rollback (n-au economisit nimic). Niciodata negativ."""
    return max(0, int(cascade_closed) + int(tier1_auto_closed) - int(reopened))

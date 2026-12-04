"""Controlorul de activare (faza 24): COD determinist, nu omul si nu agentul, decide starea
modelului fiecarui pipeline. Functie pura: ControllerInput -> lista de tranzitii.

  candidat -> umbra   automat, daca metricile de validare nu scad fata de modelul din umbra
                      (masurat pe ACEEASI validare) si etichetele s-au schimbat destul (altfel
                      reantrenarea orara ar reporni la fiecare ora ceasul de 7 zile al umbrei).
  umbra -> activ      automat, cand TOATE conditiile sunt adevarate (activation_blockers() == []).
  activ -> umbra      automat si imediat, la oricare declansator (demotion_reasons()).

Fiecare tranzitie are un motiv in clar; tier3 o aplica in registru, trimite notificarea, scrie
documentul in soc-metrics si auditul.

Portile nu au voie sa treaca "din intamplare" pe esantioane mici. O precizie de 1.00 masurata pe
doua inchideri, "0 atacuri inchise" pe o validare fara niciun atac sau "0% contrazise" pe trei
inchideri in umbra nu spun nimic, deci fiecare raport are si un numar minim de cazuri:

  MIN_VALIDATION_CLOSURES   inchideri pe validare sub care precizia inchiderilor nu se considera masurata
  MIN_VALIDATION_ATTACKS    atacuri in validare sub care "nu inchide atacuri" nu se considera masurat
  MIN_SHADOW_CLOSURES       inchideri JUDECATE in umbra sub care rata de contrazise nu se considera masurata

Sub minim, poarta BLOCHEAZA (lipsa masuratorii nu e dovada). Limita inferioara Wilson (95%) a
preciziei apare in motivul blocajului, informativ: ca prag ar cere ~73 de inchideri corecte la rand
pentru 0.95, adica sute de etichete; minimul de cazuri + pragul punctual + cele 7 zile de umbra +
esantionul de control sunt compromisul ales.

Faza 29 (etichete, 3 decizii): criteriile raman cel putin la fel de stricte pentru Drop (singura
decizie care inchide): minimul de 50 de etichete e pe escalate si pe drop (investigate nu inlocuieste
escalate), "nu inchide atacuri" cere 0 inchideri si pe grupurile investigate, precizia inchiderilor
numara o inchidere pe investigate ca gresita, iar orice decizie umana care nu e Drop pe un grup
inchis retrogradeaza (`ActiveStats.human_attack_on_closed_bucket`). Pe etichete vechi (fara
investigate), fiecare criteriu da exact rezultatul de dinainte.
"""
from __future__ import annotations

from datetime import timedelta

from elasticlab.contracts.learning import (ControllerInput, ModelRecord, ModelState, Transition,
                                           ValidationMetrics)
from elasticlab.core import stats

MIN_LABELS_PER_CLASS = 50
MIN_CLOSURE_PRECISION = 0.95
MIN_SHADOW_DAYS = 7
MIN_SHADOW_DECISIONS = 100
MAX_CONTRADICTED = 0.02
MIN_LABEL_CHANGE = 5
MIN_VALIDATION_CLOSURES = 5
MIN_VALIDATION_ATTACKS = 5
MIN_SHADOW_CLOSURES = 20


def wilson_lower(ok: int, n: int, z: float = 1.96) -> float | None:
    """Limita inferioara a intervalului Wilson pentru o proportie ok/n (implicit 95%)."""
    return stats.wilson_lower(ok, n, z)


def _t(inp: ControllerInput, rec: ModelRecord, to: ModelState, reason: str) -> Transition:
    return Transition(pipeline=inp.pipeline, model_hash=rec.model_hash, from_state=rec.state,
                      to_state=to, reason=reason[:300], at=inp.now)


def demotion_reasons(inp: ControllerInput) -> list[str]:
    s, th = inp.active_stats, inp.thresholds
    out = []
    if s.hash_mismatch:
        out.append("hash-ul modelului nu corespunde manifestului")
    if s.human_attack_on_closed_bucket:
        out.append("un om a etichetat attack/escalate sau investigate un grup inchis de cascada")
    if s.control_labeled and s.control_disagreements / s.control_labeled > th.max_control_disagreement:
        out.append(f"dezacord pe esantionul de control {s.control_disagreements}/{s.control_labeled} "
                   f"> {th.max_control_disagreement:.0%}")
    if s.new_bucket_rate is not None and s.new_bucket_rate > th.max_new_bucket_rate:
        out.append(f"rata de grupuri noi {s.new_bucket_rate:.2f} > {th.max_new_bucket_rate:.2f}")
    if s.outlier_rate is not None and s.outlier_rate > th.max_outlier_rate:
        out.append(f"rata de outlieri {s.outlier_rate:.2f} > {th.max_outlier_rate:.2f}")
    return out


def not_worse(new: ValidationMetrics, old: ValidationMetrics | None) -> bool:
    """Metricile de validare nu scad: nu inchide mai multe atacuri, nu are precizie a inchiderilor
    sau recall pe attack mai mici. Fara referinta (prima umbra) -> adevarat."""
    if old is None:
        return True
    if new.closed_attacks > old.closed_attacks or new.closed_investigate > old.closed_investigate:
        return False
    for a, b in ((new.closure_precision(), old.closure_precision()), (new.recall, old.recall)):
        if b is not None and (a is None or a < b):
            return False
    return True


def _validation_blockers(val: ValidationMetrics, what: str, *, minimums: bool) -> list[str]:
    out = []
    if val.closed_attacks:
        out.append(f"pe {what} inchide {val.closed_attacks} atacuri")
    if val.closed_investigate:
        out.append(f"pe {what} inchide {val.closed_investigate} grupuri investigate")
    cp = val.closure_precision()
    if minimums and val.closures < MIN_VALIDATION_CLOSURES:
        out.append(f"precizia inchiderilor pe {what} nu e masurata: {val.closures} inchideri "
                   f"(minim {MIN_VALIDATION_CLOSURES})")
    elif cp is not None and cp < MIN_CLOSURE_PRECISION:
        out.append(f"precizia inchiderilor pe {what} {cp} < {MIN_CLOSURE_PRECISION} "
                   f"(limita Wilson 95%: {wilson_lower(val.closures_correct, val.closures)})")
    if minimums and val.n_attack < MIN_VALIDATION_ATTACKS:
        out.append(f"doar {val.n_attack} atacuri in {what} (minim {MIN_VALIDATION_ATTACKS}): "
                   f"\"nu inchide atacuri\" nu e masurat")
    return out


def activation_blockers(inp: ControllerInput) -> list[str]:
    """Conditiile umbra -> activ care NU sunt indeplinite (lista goala = se activeaza)."""
    sh = inp.shadow
    if sh is None:
        return ["niciun model in umbra"]
    out = []
    if sh.state is not ModelState.SHADOW:
        out.append(f"modelul nu e in umbra (stare {sh.state.value})")
    if not inp.shadow_hash_ok:
        out.append("artefactul modelului din umbra lipseste sau are alt hash decat in manifest")
    if inp.labels_attack < MIN_LABELS_PER_CLASS or inp.labels_benign < MIN_LABELS_PER_CLASS:
        out.append(f"etichete {inp.labels_attack} escalate / {inp.labels_benign} drop "
                   f"(minim {MIN_LABELS_PER_CLASS} din fiecare)")
    # Doua masuratori, amandoua cu minimele de cazuri. Cea de la antrenare e pe grupuri pe care
    # modelul sigur nu le-a vazut; cea de acum (aceleasi grupuri pe care e judecat si candidatul)
    # e la zi cu etichetele, dar poate contine grupuri din antrenarea umbrei, deci singura nu ajunge.
    out += _validation_blockers(sh.validation, "validarea de la antrenare", minimums=True)
    if inp.shadow_validation_now is not None:
        out += _validation_blockers(inp.shadow_validation_now, "validarea de acum", minimums=True)
    if inp.now - sh.state_since < timedelta(days=MIN_SHADOW_DAYS):
        out.append(f"in umbra de {(inp.now - sh.state_since).days} zile (minim {MIN_SHADOW_DAYS})")
    st = inp.shadow_stats
    if st.decisions < MIN_SHADOW_DECISIONS:
        out.append(f"{st.decisions} decizii in umbra (minim {MIN_SHADOW_DECISIONS})")
    if st.closures < MIN_SHADOW_CLOSURES:
        out.append(f"doar {st.closures} inchideri judecate in umbra (minim {MIN_SHADOW_CLOSURES}): "
                   f"rata de contrazise nu e masurata")
    elif st.contradicted / st.closures > MAX_CONTRADICTED:
        out.append(f"inchideri contrazise {st.contradicted}/{st.closures} > {MAX_CONTRADICTED:.0%}")
    if st.closures_on_attack_buckets:
        out.append(f"{st.closures_on_attack_buckets} inchideri pe grupuri etichetate attack/escalate sau investigate")
    if not inp.regression_passed_for_shadow:
        out.append("nicio regresie trecuta pe setul de aur cu acest model si acest set de prompturi")
    return out


def step(inp: ControllerInput) -> list[Transition]:
    out: list[Transition] = []
    # 1. Retrogradarea: imediat, inaintea oricarei promovari din aceeasi rulare.
    if inp.active is not None:
        why = demotion_reasons(inp)
        if why:
            if inp.shadow is not None and inp.shadow.model_hash != inp.active.model_hash:
                out.append(_t(inp, inp.shadow, ModelState.RETIRED, "inlocuit de modelul retrogradat"))
            out.append(_t(inp, inp.active, ModelState.SHADOW, "retrogradat: " + "; ".join(why)))
            return out
    # 2. Candidat -> umbra.
    c = inp.candidate
    known = {r.model_hash for r in (inp.shadow, inp.active) if r is not None}
    if c is not None and c.model_hash not in known and c.state in (ModelState.CANDIDATE,
                                                                    ModelState.RETIRED):
        if inp.shadow is None:
            out.append(_t(inp, c, ModelState.SHADOW, "primul model in umbra pentru pipeline"))
            return out
        if inp.labels_changed_since_shadow >= MIN_LABEL_CHANGE and not_worse(
                c.validation, inp.shadow_validation_now or inp.shadow.validation):
            out.append(_t(inp, inp.shadow, ModelState.RETIRED, "inlocuit de un candidat"))
            out.append(_t(inp, c, ModelState.SHADOW,
                          f"metricile de validare nu scad; {inp.labels_changed_since_shadow} etichete noi"))
            return out
    # 3. Umbra -> activ.
    sh = inp.shadow
    if sh is not None and (inp.active is None or inp.active.model_hash != sh.model_hash):
        if not activation_blockers(inp):
            if inp.active is not None:
                out.append(_t(inp, inp.active, ModelState.RETIRED, "inlocuit de modelul din umbra"))
            out.append(_t(inp, sh, ModelState.ACTIVE, "toate conditiile de activare indeplinite"))
    return out

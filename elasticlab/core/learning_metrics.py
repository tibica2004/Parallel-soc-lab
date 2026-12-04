"""Metricile deciziei invatate (faza 24), per pipeline si per clasa. Functii pure.

Adevarul vine DOAR din etichete umane (consensul grupului sau ground_truth-ul cazului). Predictia:
"inchis" (benign) daca cascada a inchis sau ar fi inchis cazul, altfel "attack" (escaladat).

Faza 29 (etichete): eticheta umana e o decizie (escalate | drop | investigate; vechi attack | benign).
In matricea binara de aici, pozitiv = orice NU e Drop (escalate SAU investigate: nu trebuia inchis),
negativ = Drop. Matricea pe trei clase e core/feedback_stats.confusion3.
"""
from __future__ import annotations

from collections import Counter
from collections.abc import Iterable

from elasticlab.contracts.learning import decision_value
from elasticlab.core import stats


def _r(a: int, b: int) -> float | None:
    return round(a / b, 4) if b else None


def _f1(p: float | None, r: float | None) -> float | None:
    if p is None or r is None:
        return None
    return round(2 * p * r / (p + r), 4) if p + r > 0 else 0.0


def confusion(rows: Iterable[tuple[str, bool]]) -> dict:
    """rows: (eticheta umana, inchis?). Matricea de confuzie si P/R/F1 pe fiecare clasa: "attack"
    (= nu Drop: escalate sau investigate; pozitiv = escaladat) si "benign" (= Drop; pozitiv = inchis).
    Cheile raman cele vechi (le citesc paginile si soc-metrics)."""
    tp = fp = fn = tn = 0
    for label, closed in rows:
        d = decision_value(label)
        if d in ("escalate", "investigate"):
            fn += int(closed)
            tp += int(not closed)
        elif d == "drop":
            tn += int(closed)
            fp += int(not closed)
    pa, ra = _r(tp, tp + fp), _r(tp, tp + fn)
    pb, rb = _r(tn, tn + fn), _r(tn, tn + fp)
    return {"matrix": {"tp": tp, "fp": fp, "fn": fn, "tn": tn},
            # f_beta3: F-beta cu beta = 3 (un atac inchis costa mai mult decat un benign escaladat).
            "attack": {"precision": pa, "recall": ra, "f1": _f1(pa, ra), "support": tp + fn,
                       "f_beta3": stats.fbeta(tp, fp, fn, 3.0)},
            "benign": {"precision": pb, "recall": rb, "f1": _f1(pb, rb), "support": tn + fp},
            "n": tp + fp + fn + tn}


def step_counts(steps: Iterable[str]) -> dict[str, int]:
    """Cate cazuri a decis fiecare pas al cascadei."""
    return dict(sorted(Counter(steps).items()))


def rate(part: int, total: int) -> float | None:
    return _r(part, total)

"""Statistica mica, comuna (functii pure, fara dependinte): intervalul Wilson, F-beta si tabelul
de fiabilitate al increderii.

Sta in `core` ca s-o poata folosi si controlorul / metricile, nu doar evaluarea: `core` importa
doar din `contracts`, iar `eval/regression.py` reexporta `wilson` (numele vechi ramane valabil).

Nimic de aici nu decide un verdict: sunt cifre de RAPORT (soc-metrics, portile harness-ului,
motivele controlorului).
"""
from __future__ import annotations

from collections.abc import Iterable, Sequence

WILSON_Z = 1.959964   # 95%

# Marginile cosurilor de incredere (0-100). Ultimul cos e inchis la dreapta: [95, 100].
RELIABILITY_EDGES: tuple[int, ...] = (0, 50, 70, 80, 90, 95, 100)
# Sub atatea cazuri intr-un cos, proportia observata nu se afiseaza (zgomot); numaratorile raman.
RELIABILITY_MIN_COUNT = 5


def wilson(k: int, n: int, z: float = WILSON_Z) -> tuple[float, float] | None:
    """Intervalul Wilson (95%) pentru proportia k/n. None cand n = 0 (nimic de estimat).
    Ramane in [0, 1] si la k = 0 sau k = n, unde intervalul normal ar degenera. Pur."""
    if n <= 0:
        return None
    if not 0 <= k <= n:
        raise ValueError(f"k={k} in afara [0, {n}]")
    p = k / n
    den = 1 + z * z / n
    mid = (p + z * z / (2 * n)) / den
    half = z * ((p * (1 - p) / n + z * z / (4 * n * n)) ** 0.5) / den
    return (round(max(0.0, mid - half), 4), round(min(1.0, mid + half), 4))


def wilson_lower(k: int, n: int, z: float = WILSON_Z) -> float | None:
    w = wilson(k, n, z)
    return None if w is None else w[0]


def wilson_upper(k: int, n: int, z: float = WILSON_Z) -> float | None:
    """Limita superioara: "0 erori din 5" inseamna cel mult 0.43, nu 0."""
    w = wilson(k, n, z)
    return None if w is None else w[1]


def fbeta(tp: int, fp: int, fn: int, beta: float = 3.0) -> float | None:
    """F-beta pe clasa pozitiva (attack). beta = 3: recall-ul cantareste de 9 ori cat precizia
    (un atac ratat costa mai mult decat o alarma falsa). None cand nu exista niciun pozitiv
    (nici adevarat, nici prezis): nimic de masurat. Pur."""
    if beta <= 0:
        raise ValueError("beta trebuie sa fie pozitiv")
    b2 = beta * beta
    den = (1 + b2) * tp + b2 * fn + fp
    if den <= 0:
        return None
    return round((1 + b2) * tp / den, 4)


def _bin_label(lo: int, hi: int) -> str:
    return f"{lo}-{hi}"


def reliability_table(pairs: Iterable[tuple[object, bool]],
                      edges: Sequence[int] = RELIABILITY_EDGES,
                      min_count: int = RELIABILITY_MIN_COUNT) -> list[dict]:
    """Tabelul de fiabilitate: increderea declarata (0-100), pe cosuri, fata de ce a spus OMUL.

    pairs: (incredere, corect?) pentru verdictele cu eticheta umana. Un rand per cos, mereu toate
    cosurile (si cele goale), in ordine:
      bin            "90-95" (inchis la stanga; ultimul cos include 100)
      n, correct     numaratori
      conf_mean      increderea medie din cos (0-100)
      observed       correct / n, sau None sub `min_count` (prea putine cazuri ca sa insemne ceva)
      ci95_low/high  intervalul Wilson al lui `observed` (None cand n = 0)
    Un sistem bine calibrat are observed ~ conf_mean / 100. Increderile care nu sunt numere sau
    ies din [0, 100] sunt sarite (numarate de apelant, daca vrea). Pur."""
    if len(edges) < 2 or list(edges) != sorted(set(edges)):
        raise ValueError("marginile cosurilor trebuie sa fie strict crescatoare")
    bins = [{"n": 0, "correct": 0, "sum": 0.0} for _ in range(len(edges) - 1)]
    for conf, ok in pairs:
        if isinstance(conf, bool) or not isinstance(conf, (int, float)):
            continue
        if not edges[0] <= conf <= edges[-1]:
            continue
        i = len(bins) - 1
        for j in range(len(bins)):
            if conf < edges[j + 1]:
                i = j
                break
        b = bins[i]
        b["n"] += 1
        b["correct"] += int(bool(ok))
        b["sum"] += float(conf)
    out = []
    for j, b in enumerate(bins):
        n, k = b["n"], b["correct"]
        w = wilson(k, n)
        out.append({"bin": _bin_label(edges[j], edges[j + 1]), "n": n, "correct": k,
                    "conf_mean": round(b["sum"] / n, 1) if n else None,
                    "observed": round(k / n, 4) if n >= max(1, min_count) else None,
                    "ci95_low": w[0] if w else None, "ci95_high": w[1] if w else None})
    return out


def reliability_flat(table: list[dict], prefix: str = "rel") -> dict:
    """Acelasi tabel, ca un singur nivel de chei (documentele din soc-metrics sunt plate, pentru
    Kibana): rel_90_95_n, rel_90_95_correct, rel_90_95_conf_mean, rel_90_95_observed,
    rel_90_95_ci95_low, rel_90_95_ci95_high. Pur."""
    out: dict = {}
    for row in table:
        base = f"{prefix}_{row['bin'].replace('-', '_')}"
        for k in ("n", "correct", "conf_mean", "observed", "ci95_low", "ci95_high"):
            out[f"{base}_{k}"] = row[k]
    return out

"""Cheia grupului si consensul uman (faza 24). Functii pure.

Grupul = pipeline + versiunea punctelor de decizie + valorile lor. Cheia e un sha256 pe forma
canonica (sortata), deci nu depinde de ordinea din configurare sau din dictionar; alta versiune a
punctelor de decizie da alt grup (etichetele vechi nu se aplica pe definitii noi).
"""
from __future__ import annotations

import hashlib
from collections.abc import Iterable

from elasticlab.contracts.learning import DECISIONS, BucketKey, Consensus, Decision, Vote, to_decision


def canonical(pipeline: str, dp_version: int, values: dict[str, str]) -> str:
    body = ";".join(f"{k}={values[k]}" for k in sorted(values))
    return f"{pipeline}|v{dp_version}|{body}"


def bucket_key(pipeline: str, dp_version: int, values: dict[str, str]) -> BucketKey:
    h = hashlib.sha256(canonical(pipeline, dp_version, values).encode("utf-8")).hexdigest()
    return BucketKey(pipeline=pipeline, dp_version=dp_version, values=dict(values),
                     bucket_id="b" + h[:24])


def latest_votes(votes: Iterable[Vote], *, counted_only: bool = True) -> dict[str, Vote]:
    """Ultimul vot al fiecarui om (o reetichetare il inlocuieste; istoricul ramane in document).

    Faza 29: implicit doar voturile care CONTEAZA (aprobate sau fara aprobare ceruta). Un vot nou in
    asteptare sau respins nu inlocuieste votul aprobat anterior al aceluiasi om."""
    out: dict[str, Vote] = {}
    for v in sorted(votes, key=lambda x: (x.at, x.user)):
        if counted_only and not v.counts:
            continue
        out[v.user] = v
    return out


def decision_counts(votes: Iterable[Vote]) -> dict[str, int]:
    """Cate voturi (ultimul vot care conteaza al fiecarui om) are fiecare decizie."""
    out = {d: 0 for d in DECISIONS}
    for v in latest_votes(votes).values():
        out[v.label.value] += 1
    return out


def consensus_of_counts(counts: dict[str, int]) -> Consensus:
    """Regula de consens pe 3 decizii (determinista, testata):

      - niciun vot                                   -> NONE
      - o singura decizie cu cele mai multe voturi    -> acea decizie
      - egalitate in varf FARA Drop (escalate = investigate) -> INVESTIGATE: toti cei din varf
        vor un om pe caz, dar nu sunt de acord cat de grav e, deci "neclar" (niciodata inchis)
      - egalitate in varf CU Drop                     -> TIE (nedecis, ca inainte: nu intra la
        antrenare, nu inchide; cascada trece la pasul 3)
    """
    top = max(counts.values()) if counts else 0
    if top <= 0:
        return Consensus.NONE
    winners = [d for d in DECISIONS if counts.get(d, 0) == top]
    if len(winners) == 1:
        return Consensus(winners[0])
    if Decision.DROP.value not in winners:
        return Consensus.INVESTIGATE
    return Consensus.TIE


def consensus(votes: Iterable[Vote]) -> tuple[Consensus, int, int]:
    """Vot majoritar pe ultimul vot (care conteaza) al fiecarui om. Intoarce (consens, voturi
    escalate, voturi drop) — forma veche; numaratoarea completa e in `consensus_counts`."""
    c = decision_counts(list(votes))
    return consensus_of_counts(c), c["escalate"], c["drop"]


def consensus_counts(votes: Iterable[Vote]) -> tuple[Consensus, dict[str, int]]:
    c = decision_counts(list(votes))
    return consensus_of_counts(c), c


def effective_label(majority: str, override_label) -> str:
    """Decizia finala: decizia asteptata a unui administrator (daca exista), altfel votul majoritar."""
    ov = to_decision(override_label)
    return ov.value if ov is not None else majority


def consensus_fields(votes: Iterable[Vote], override_label=None) -> dict:
    """Campurile de consens ale documentului de grup (scrise de store/writer.py la vot, la decizia
    asteptata si la aprobare). `consensus` = decizia FINALA (cu decizia asteptata), in valori noi;
    `votes_attack` / `votes_benign` raman (= escalate / drop) pentru cititorii vechi."""
    votes = list(votes)
    c, n = consensus_counts(votes)
    pending = sum(1 for v in votes if v.approval is not None and v.approval.value == "pending")
    return {"consensus": effective_label(c.value, override_label), "consensus_votes": c.value,
            "votes_escalate": n["escalate"], "votes_drop": n["drop"],
            "votes_investigate": n["investigate"], "votes_attack": n["escalate"],
            "votes_benign": n["drop"], "pending_votes": pending}


def label_priority(count: int, p_attack: float | None, outlier: bool = False) -> float:
    """Ordinea cozii de etichetare: incertitudine x volum. Fara model (sau outlier) incertitudinea
    e maxima (1). Volumul intra logaritmic, ca un grup urias sa nu le ingroape pe celelalte."""
    import math
    unc = 1.0 if (p_attack is None or outlier) else 1.0 - abs(2.0 * p_attack - 1.0)
    return round(unc * math.log1p(max(0, count)), 6)

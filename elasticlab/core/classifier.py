"""Clasificatorul pe punctele de decizie (faza 24). Functii pure, fara dependente noi.

Algoritmul: Bayes naiv categorial cu netezire Laplace, plus vecinii cei mai apropiati (distanta
Hamming pe punctele de decizie) pentru semnalul de outlier si pentru explicatie. Ales pentru ca:

  - e DETERMINIST: numaratori intregi, iteratie sortata, aceeasi intrare -> acelasi artefact si
    acelasi hash (test);
  - e EXPLICABIL pe punct de decizie: log-raportul se descompune exact in contributii
    log P(v|attack) - log P(v|benign), una pe punct;
  - se SALVEAZA CA DATE: artefactul e JSON (numaratori, liste), fara cod executabil (nu pickle);
  - merge cu putine exemple (zeci de grupuri), fara biblioteci noi in venv-ul de productie.

Alternative respinse (docs/pasi/pas-24.md): arbore de decizie / regresie logistica (cer scikit-learn
sau o implementare de optimizare; logistica nu e determinista fara grija la solver), kNN pur (fara
contributii pe punct).

Exemplele de antrenare sunt GRUPURI cu consens uman (L3), un exemplu per grup: volumul unui grup nu
cumpara greutate in model (un zgomot frecvent nu inghite clasa rara).

Faza 29 (etichete): clasele sunt deciziile escalate | drop | investigate (format nb-categorical-v2).
Clasa investigate intra in model doar daca exista exemple cu ea; pe etichete doar escalate / drop,
modelul v2 da EXACT aceleasi probabilitati ca un v1 pe attack / benign (test). Modelele vechi
(nb-categorical-v1, attack / benign) se incarca si prezic ca inainte; numele claselor lor se traduc
(attack = escalate, benign = drop). Regula de decizie (singura care poate inchide e Drop):

  p_drop >= benign_close si nu e outlier         -> BENIGN (Drop): poate inchide
  altfel, 1 - p_drop >= attack_likely            -> ATTACK (Escalate) daca p_escalate >= p_investigate,
                                                    altfel INVESTIGATE; ambele = motiv + pasul 4
  altfel                                         -> UNCERTAIN: pasul 4, fara motiv
"""
from __future__ import annotations

import hashlib
import json
import math
from collections.abc import Sequence

from elasticlab.contracts.learning import (Contribution, LabeledBucket, ModelDecision, Neighbor,
                                           Prediction, Thresholds, ValidationMetrics, decision_value)

ALGORITHM = "nb-categorical-v2"
ALGORITHM_V1 = "nb-categorical-v1"            # modelele de dinainte de faza 29 (attack / benign)
FORMATS = (ALGORITHM, ALGORITHM_V1)
CLASSES = ("escalate", "drop", "investigate")
CLASSES_V1 = ("attack", "benign")
BASE_CLASSES = ("escalate", "drop")           # mereu in modelul v2; investigate doar daca are exemple
ALPHA = 1.0
MAX_NEIGHBORS = 3
OUTLIER_UNSEEN = 2          # atatea valori nevazute la antrenare -> outlier


def _classes_of(samples: Sequence[LabeledBucket]) -> tuple[str, ...]:
    present = {decision_value(s.label) for s in samples}
    return BASE_CLASSES + (("investigate",) if "investigate" in present else ())


def train(pipeline: str, dp_version: int, decision_points: Sequence[str],
          samples: Sequence[LabeledBucket], thresholds: Thresholds, alpha: float = ALPHA) -> dict:
    """Artefactul modelului, ca date. Fara momentul antrenarii (intra in manifest), ca hash-ul sa
    depinda doar de intrare."""
    dps = list(decision_points)
    classes = _classes_of(samples)
    class_counts = {c: 0 for c in classes}
    feat: dict[str, dict[str, list[int]]] = {d: {} for d in dps}
    labeled = []
    for s in sorted(samples, key=lambda x: x.bucket_id):
        lab = decision_value(s.label)
        ci = classes.index(lab)
        class_counts[lab] += 1
        row = []
        for d in dps:
            v = s.values.get(d, "none")
            cell = feat[d].setdefault(v, [0] * len(classes))
            cell[ci] += 1
            row.append(v)
        labeled.append([s.bucket_id, row, lab])
    return {
        "format": ALGORITHM,
        "pipeline": pipeline,
        "dp_version": dp_version,
        "decision_points": dps,
        "alpha": alpha,
        "classes": list(classes),
        "class_counts": class_counts,
        "feature_counts": {d: {v: feat[d][v] for v in sorted(feat[d])} for d in dps},
        "labeled": labeled,
        "thresholds": thresholds.model_dump(),
    }


def canonical_json(artifact: dict) -> str:
    return json.dumps(artifact, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def artifact_hash(artifact: dict) -> str:
    return hashlib.sha256(canonical_json(artifact).encode("utf-8")).hexdigest()


def _expected_classes(fmt) -> tuple[tuple[str, ...], ...]:
    if fmt == ALGORITHM_V1:
        return (CLASSES_V1,)
    if fmt == ALGORITHM:
        return (BASE_CLASSES, CLASSES)
    return ()


def validate_artifact(artifact: dict) -> None:
    """Forma artefactului, verificata la incarcare si inainte de salvare. Un artefact strain sau
    stricat nu se foloseste (L6): mai bine o eroare aici decat o predictie pe numaratori falsi.
    Accepta formatul curent (v2, 2 sau 3 decizii) si pe cel vechi (v1, attack / benign)."""
    if not isinstance(artifact, dict) or artifact.get("format") not in FORMATS:
        raise ValueError("format de model necunoscut")
    for k in ("pipeline", "dp_version", "decision_points", "class_counts", "feature_counts",
              "labeled", "thresholds", "alpha"):
        if k not in artifact:
            raise ValueError(f"camp lipsa in model: {k}")
    classes = tuple(artifact.get("classes") or [])
    if classes not in _expected_classes(artifact["format"]):
        raise ValueError("clase neasteptate in model")
    a = artifact["alpha"]
    if isinstance(a, bool) or not isinstance(a, (int, float)) or not (0.0 < float(a) <= 100.0):
        raise ValueError("alpha invalid in model")            # alpha <= 0 -> log(0) sau probabilitati negative
    dps = artifact["decision_points"]
    if not isinstance(dps, list) or not dps or not all(isinstance(d, str) for d in dps) \
            or len(set(dps)) != len(dps):
        raise ValueError("puncte de decizie invalide in model")
    cc = artifact["class_counts"]
    if not isinstance(cc, dict) or set(cc) != set(classes) or not all(_count(cc[c]) for c in classes):
        raise ValueError("numaratori de clasa invalizi in model")
    fc = artifact["feature_counts"]
    if not isinstance(fc, dict) or set(fc) != set(dps):
        raise ValueError("numaratori de valori invalizi in model")
    for d in dps:
        if not isinstance(fc[d], dict):
            raise ValueError(f"numaratori invalizi pentru {d}")
        for v, cell in fc[d].items():
            if not isinstance(v, str) or not isinstance(cell, list) or len(cell) != len(classes) \
                    or not all(_count(x) for x in cell):
                raise ValueError(f"numarator invalid pentru {d}")
        for ci, c in enumerate(classes):
            if sum(cell[ci] for cell in fc[d].values()) != cc[c]:
                raise ValueError(f"numaratorii lui {d} nu se aduna la clasa {c}")
    lab = artifact["labeled"]
    if not isinstance(lab, list) or len(lab) != sum(cc.values()):
        raise ValueError("exemplele din model nu corespund numaratorilor")
    for row in lab:
        if not (isinstance(row, list) and len(row) == 3 and isinstance(row[0], str)
                and isinstance(row[1], list) and len(row[1]) == len(dps) and row[2] in classes):
            raise ValueError("exemplu invalid in model")
    Thresholds(**artifact["thresholds"])


def _count(x) -> bool:
    return isinstance(x, int) and not isinstance(x, bool) and x >= 0


def _classes(artifact: dict) -> list[str]:
    """Clasele artefactului ca decizii (v1: attack -> escalate, benign -> drop), in ordinea lui."""
    return [decision_value(c) or c for c in artifact.get("classes") or CLASSES_V1]


def _lik(artifact: dict, d: str, v: str, idx: Sequence[int]) -> float:
    """P(v | clasele idx puse la un loc), cu netezire Laplace. Pentru o singura clasa = formula de
    dinainte: (n(v, c) + a) / (n_c + a * k)."""
    a = float(artifact["alpha"])
    counts = artifact["feature_counts"].get(d, {})
    raw = artifact.get("classes") or list(CLASSES_V1)
    n_c = sum(artifact["class_counts"][raw[i]] for i in idx)
    k = len(counts) + 1                    # +1: locul valorilor nevazute
    cell = counts.get(v)
    n_v = sum(cell[i] for i in idx) if cell else 0
    return (n_v + a) / (n_c + a * k)


def _log_lik(artifact: dict, d: str, v: str, ci: int) -> float:
    return math.log(_lik(artifact, d, v, (ci,)))


def predict(artifact: dict, values: dict[str, str], model_hash: str | None = None) -> Prediction:
    th = Thresholds(**artifact["thresholds"])
    a = float(artifact["alpha"])
    raw = list(artifact.get("classes") or CLASSES_V1)
    cls = _classes(artifact)
    counts = [artifact["class_counts"][c] for c in raw]
    n, k_cls = sum(counts), len(raw)
    di = cls.index("drop")
    nd = [i for i in range(k_cls) if i != di]          # clasele care NU inchid
    logpost = [math.log((counts[i] + a) / (n + k_cls * a)) for i in range(k_cls)]
    contribs, unseen = [], 0
    for d in artifact["decision_points"]:
        v = values.get(d, "none")
        if v not in artifact["feature_counts"].get(d, {}):
            unseen += 1
        for i in range(k_cls):
            logpost[i] += _log_lik(artifact, d, v, i)
        # Explicatia: log P(v | nu drop) - log P(v | drop). Pe doua clase = exact termenul din
        # log-raportul modelului; pe trei, clasele care nu inchid se aduna (aproximare de afisare).
        w = math.log(_lik(artifact, d, v, nd)) - math.log(_lik(artifact, d, v, (di,)))
        contribs.append(Contribution(decision_point=d, value=v, weight=round(w, 6)))
    # Posteriorul normalizat, stabil numeric; log-raportul drop / restul e plafonat la +-50 ca inainte.
    mx = max(logpost)
    ex = [math.exp(x - mx) for x in logpost]
    tot = sum(ex)
    probs = [x / tot for x in ex]
    p_drop = probs[di]
    if k_cls == 2:
        # Exact formula de dinainte (v1 si v2 pe doua clase): sigmoida log-raportului, plafonata.
        lo = max(-50.0, min(50.0, logpost[nd[0]] - logpost[di]))
        p_not_drop = 1.0 / (1.0 + math.exp(-lo))
    else:
        p_not_drop = 1.0 - p_drop
    p_attack = round(min(1.0, max(0.0, p_not_drop)), 6)
    p_classes = {cls[i]: round(probs[i], 6) for i in range(k_cls)}

    row = [values.get(d, "none") for d in artifact["decision_points"]]
    dist = sorted(((sum(1 for x, y in zip(row, r) if x != y), bid, lab)
                   for bid, r, lab in artifact["labeled"]), key=lambda t: (t[0], t[1]))
    neighbors = [Neighbor(bucket_id=b, distance=dd, label=lab) for dd, b, lab in dist[:MAX_NEIGHBORS]]
    nearest = dist[0][0] if dist else None
    # Un model fara exemple Drop sau fara niciun exemplu care nu e Drop (sau pe nimic) nu are cu ce
    # compara: Bayes naiv ar da atunci "drop" cu incredere mare doar din prior. Il tratam ca outlier:
    # nu inchide niciodata.
    degenerate = counts[di] <= 0 or sum(counts[i] for i in nd) <= 0
    outlier = (nearest is None or nearest > th.outlier_distance or unseen >= OUTLIER_UNSEEN
               or degenerate)

    benign_conf = (1.0 - p_attack) * 100.0
    if benign_conf >= th.benign_close and not outlier:
        decision, conf = ModelDecision.BENIGN, int(math.floor(benign_conf))
    elif p_attack * 100.0 >= th.attack_likely:
        p_inv = p_classes.get("investigate", 0.0)
        decision = (ModelDecision.INVESTIGATE if p_inv > p_classes.get("escalate", 0.0)
                    else ModelDecision.ATTACK)
        conf = int(math.floor(p_attack * 100.0))
    else:
        decision, conf = ModelDecision.UNCERTAIN, int(math.floor(max(p_attack, 1 - p_attack) * 100.0))
    contribs.sort(key=lambda c: (-abs(c.weight), c.decision_point))
    return Prediction(source="own_model", model_hash=model_hash, decision=decision,
                      confidence=max(0, min(100, conf)), p_attack=p_attack, outlier=outlier,
                      unseen_values=unseen, contributions=contribs[:20], neighbors=neighbors,
                      p_classes=p_classes)


def split_by_bucket(samples: Sequence[LabeledBucket], validation_fraction: float = 0.2,
                    min_validation: int = 1) -> tuple[list[LabeledBucket], list[LabeledBucket]]:
    """Impartire train/validare PE GRUP (un grup e intr-o singura parte, deci alertele aceluiasi
    grup nu se scurg din antrenare in validare). Validarea = cele mai noi grupuri (dupa ultima
    aparitie, apoi identificator), ca sa masoare ce vine, nu ce a fost."""
    ordered = sorted(samples, key=lambda s: (s.last_seen, s.bucket_id))
    if len(ordered) < 2:
        return list(ordered), []
    k = max(min_validation, int(round(len(ordered) * validation_fraction)))
    k = min(k, len(ordered) - 1)
    return ordered[:-k], ordered[-k:]


def _ratio(a: int, b: int) -> float | None:
    return round(a / b, 4) if b else None


_SYS = {ModelDecision.BENIGN: "drop", ModelDecision.ATTACK: "escalate",
        ModelDecision.INVESTIGATE: "investigate", ModelDecision.UNCERTAIN: "none"}


def evaluate(artifact: dict, samples: Sequence[LabeledBucket]) -> ValidationMetrics:
    """Metricile modelului pe un set etichetat. Pozitiv = NU Drop (escalate sau investigate) = orice
    nu trebuie inchis; o inchidere pe un investigate e la fel de gresita ca pe un escalate."""
    tp = fp = fn = tn = 0
    n_e = n_d = n_i = closed_e = closed_i = 0
    conf = {h: {s: 0 for s in ("escalate", "drop", "investigate", "none")}
            for h in ("escalate", "drop", "investigate")}
    for s in samples:
        p = predict(artifact, s.values)
        closes = p.decision is ModelDecision.BENIGN
        lab = decision_value(s.label)
        conf[lab][_SYS[p.decision]] += 1
        if lab == "drop":
            n_d += 1
            tn += int(closes)
            fp += int(not closes)
            continue
        fn += int(closes)
        tp += int(not closes)
        if lab == "escalate":
            n_e += 1
            closed_e += int(closes)
        else:
            n_i += 1
            closed_i += int(closes)
    prec, rec = _ratio(tp, tp + fp), _ratio(tp, tp + fn)
    f1 = (None if prec is None or rec is None
          else (round(2 * prec * rec / (prec + rec), 4) if prec + rec > 0 else 0.0))
    return ValidationMetrics(n=len(samples), n_attack=n_e, n_benign=n_d, n_investigate=n_i,
                             closures=tn + fn, closures_correct=tn, closed_attacks=closed_e,
                             closed_investigate=closed_i, tp=tp, fp=fp, fn=fn, tn=tn,
                             precision=prec, recall=rec, f1=f1, confusion=conf)

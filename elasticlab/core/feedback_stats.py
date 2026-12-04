"""Statisticile de feedback si indicatorii pipeline-ului (faza 27, apropierea de Arcanna). Functii pure.

Ce aduce din Arcanna (docs.arcanna.ai, v1.96), cu numele de acolo intre paranteze:

  starea grupului (bucket_state)      new | analyzed | in_kb | analyzed_with_updates
  acordul analistilor (AGS)           pe grup: cat din ultimele voturi sustin majoritatea
  consecventa analistului (ACS)       pe om: cat din voturile lui coincid cu decizia finala a grupului
  decizia asteptata (overwrite)       un administrator fixeaza decizia finala peste votul majoritar
  confirmat / schimbat                oamenii au confirmat sau au schimbat decizia sistemului
  timp economisit (time_saved)        inchiderile cascadei x minutele unei alerte la om
  baza de cunostinte (KB)             grupurile pe care e antrenat modelul curent

Documentatia Arcanna nu da formulele pentru AGS si ACS; cele de aici sunt ale noastre, scrise in
clar langa fiecare functie. Nimic de aici nu decide un caz: sunt cifre pentru om.

Faza 29 (etichete): trei decizii, escalate | drop | investigate. Documentele si voturile vechi
(attack | benign) se citesc prin `contracts.learning.to_decision` (attack = escalate, benign = drop).
Cu aprobarea feedback-ului pornita, doar voturile aprobate conteaza (AGS, ACS, consens). In plus:
`system_decision` (decizia sistemului pe un caz, determinista), `confusion3` (matricea 3x3 si
precizie/recall/F1 pe clasa) si `class_precision` (precizia unei decizii cu limita Wilson; agentul de
autoinchidere o foloseste pentru Drop).
"""
from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Mapping
from datetime import datetime, timezone

from elasticlab.contracts.learning import DECISIONS, decision_value, model_decision_label
from elasticlab.core import stats

LABELS = DECISIONS                       # escalate, drop, investigate
DECIDED = DECISIONS
BUCKET_STATES = ("new", "analyzed", "in_kb", "analyzed_with_updates")
# Praguri de afisare ca in Arcanna: incredere 0-59 = scazuta, 60-100 = ridicata.
CONFIDENCE_HIGH = 60


def _when(v) -> float:
    """Momentul unui vot ca numar (UTC). Ordinea e pe MOMENT, nu pe text: sirurile ISO cu "Z",
    "+00:00" sau alt decalaj nu se ordoneaza corect lexicografic. Necitibil = cel mai vechi."""
    try:
        d = datetime.fromisoformat(str(v).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return float("-inf")
    return (d.replace(tzinfo=timezone.utc) if d.tzinfo is None else d).timestamp()


def vote_counts(v: Mapping) -> bool:
    """Votul conteaza: fara aprobare ceruta (camp lipsa) sau aprobat. Pending / rejected: nu."""
    return v.get("approval") in (None, "approved")


def _latest(votes: Iterable[Mapping] | None) -> dict[str, str]:
    """Ultimul vot CARE CONTEAZA al fiecarui om, ca decizie (aceeasi regula ca
    core.buckets.latest_votes, pe dictionare)."""
    out: dict[str, str] = {}
    for v in sorted(votes or [], key=lambda x: (_when(x.get("at")), str(x.get("user") or ""))):
        lab = decision_value(v.get("label"))
        if v.get("user") and lab is not None and vote_counts(v):
            out[str(v["user"])] = lab
    return out


def consensus_label(doc: Mapping) -> str:
    """Decizia finala a unui grup, in valori noi: escalate | drop | investigate | tie | none
    (attack / benign din documentele vechi se traduc)."""
    c = doc.get("consensus")
    d = decision_value(c)
    if d is not None:
        return d
    return c if c in ("tie", "none") else "none"


def effective_consensus(majority: str, override_label: str | None) -> str:
    """Decizia finala a grupului: decizia asteptata (daca un administrator a pus-o), altfel votul
    majoritar. Doar eticheta finala intra la antrenare."""
    ov = decision_value(override_label)
    return ov if ov is not None else majority


def agreement_score(votes: Iterable[Mapping] | None) -> float | None:
    """AGS pe grup = voturile majoritatii / toate voturile (ultimul vot al fiecarui om).
    1.0 = toti de acord, 0.5 = egalitate. Fara voturi: None."""
    last = _latest(votes)
    if not last:
        return None
    c = Counter(last.values())
    return round(max(c.values()) / len(last), 4)


def bucket_state(doc: Mapping, kb: Mapping[str, str] | None) -> str:
    """Starea grupului fata de baza de cunostinte (kb: bucket_id -> eticheta din modelul curent).

      new                     nicio decizie finala a omului (nevotat sau egalitate)
      analyzed                are decizie finala, dar modelul curent nu a fost antrenat pe el
      in_kb                   modelul curent e antrenat pe el, cu aceeasi eticheta
      analyzed_with_updates   e in baza de cunostinte, dar decizia omului s-a schimbat de atunci
    """
    cons = consensus_label(doc)
    trained = decision_value((kb or {}).get(str(doc.get("bucket_id"))))
    if cons not in DECIDED:
        return "analyzed_with_updates" if trained else "new"
    if trained is None:
        return "analyzed"
    return "in_kb" if trained == cons else "analyzed_with_updates"


def kb_of(artifact: Mapping | None) -> dict[str, str]:
    """Baza de cunostinte a unui model: grupurile pe care a fost antrenat, cu eticheta lor (ca
    decizie; modelele vechi au attack / benign)."""
    if not artifact:
        return {}
    return {str(b): decision_value(lab) or str(lab) for b, _row, lab in artifact.get("labeled") or []}


def system_label(doc: Mapping) -> str | None:
    """Decizia sistemului pe grup, in cuvintele omului: escalate | drop | investigate | None
    (nedecis). Consensul uman anterior (pasul 2) nu e decizia sistemului, deci nu se numara."""
    s = doc.get("system") or {}
    return model_decision_label(s.get("decision"))


def changed_confirmed(docs: Iterable[Mapping]) -> dict:
    """Pe grupurile cu decizie finala a omului SI cu decizie a sistemului: cate au fost confirmate
    si cate schimbate. `undecided` = omul a decis, sistemul nu avea o decizie."""
    confirmed = changed = undecided = 0
    for d in docs:
        cons = consensus_label(d)
        if cons not in DECIDED:
            continue
        s = system_label(d)
        if s is None:
            undecided += 1
        elif s == cons:
            confirmed += 1
        else:
            changed += 1
    n = confirmed + changed
    return {"confirmed": confirmed, "changed": changed, "undecided": undecided,
            "confirmed_rate": round(confirmed / n, 4) if n else None}


def accuracy(matrix: Mapping | None) -> float | None:
    m = matrix or {}
    n = sum(int(m.get(k) or 0) for k in ("tp", "fp", "fn", "tn"))
    return round((int(m.get("tp") or 0) + int(m.get("tn") or 0)) / n, 4) if n else None


def time_saved_minutes(closed_alerts: int, minutes_per_alert: float) -> int:
    """Timpul economisit = alertele inchise de cascada x minutele pe care le-ar fi cerut omului."""
    return int(round(max(0, closed_alerts) * max(0.0, minutes_per_alert)))


def coverage(docs: Iterable[Mapping], kb: Mapping[str, str] | None = None) -> dict:
    """Acoperirea cu feedback: cate grupuri (si cate alerte) au decizie finala, pe stari si clase."""
    states = Counter({s: 0 for s in BUCKET_STATES})
    labels = Counter({**{k: 0 for k in DECISIONS}, "tie": 0, "none": 0})
    buckets = alerts = decided = decided_alerts = closed = overridden = outliers = low = pending = 0
    for d in docs:
        buckets += 1
        n = int(d.get("count") or 0)
        alerts += n
        cons = consensus_label(d)
        labels[cons] += 1
        pending += sum(1 for v in (d.get("votes") or []) if isinstance(v, Mapping)
                       and v.get("approval") == "pending")
        states[bucket_state(d, kb)] += 1
        if cons in DECIDED:
            decided += 1
            decided_alerts += n
        closed += int(d.get("cascade_closed") or 0)
        overridden += int(bool(d.get("override")))
        s = d.get("system") or {}
        outliers += int(bool(s.get("outlier")))
        conf = s.get("confidence")
        low += int(conf is not None and int(conf) < CONFIDENCE_HIGH)
    return {"buckets": buckets, "alerts": alerts, "decided": decided, "decided_alerts": decided_alerts,
            "coverage": round(decided / buckets, 4) if buckets else None,
            "alert_coverage": round(decided_alerts / alerts, 4) if alerts else None,
            "labels": dict(labels), "states": dict(states), "cascade_closed": closed,
            "overridden": overridden, "outliers": outliers, "low_confidence": low,
            "pending_votes": pending}


def agreement_distribution(docs: Iterable[Mapping]) -> dict:
    """Distributia AGS pe grupurile cu cel putin doi votanti (cu unul singur acordul e mereu 1)."""
    bins = {"1.00": 0, "0.75-0.99": 0, "0.51-0.74": 0, "0.50": 0}
    vals = []
    for d in docs:
        if len(_latest(d.get("votes"))) < 2:
            continue
        a = agreement_score(d.get("votes"))
        vals.append(a)
        key = "1.00" if a >= 1 else "0.75-0.99" if a >= 0.75 else "0.51-0.74" if a > 0.5 else "0.50"
        bins[key] += 1
    return {"bins": bins, "n": len(vals), "mean": round(sum(vals) / len(vals), 4) if vals else None}


def analysts(docs: Iterable[Mapping]) -> list[dict]:
    """Tabelul analistilor. ACS = voturile omului care coincid cu decizia finala a grupului /
    voturile lui pe grupuri decise de CEL PUTIN doi oameni sau printr-o decizie asteptata (pe un
    grup votat doar de el, omul ar fi de acord cu sine). Fara astfel de grupuri: None."""
    rows: dict[str, dict] = {}
    for d in docs:
        last = _latest(d.get("votes"))
        cons = consensus_label(d)
        judged = cons in DECIDED and (len(last) >= 2 or bool(d.get("override")))
        for user, label in last.items():
            r = rows.setdefault(user, {"user": user, "votes": 0, **{k: 0 for k in DECISIONS},
                                       "judged": 0, "agree": 0, "last_vote": ""})
            r["votes"] += 1
            r[label] += 1
            if judged:
                r["judged"] += 1
                r["agree"] += int(label == cons)
        for v in d.get("votes") or []:
            u = str(v.get("user") or "")
            if u in rows and _when(v.get("at")) > _when(rows[u]["last_vote"] or None):
                rows[u]["last_vote"] = str(v.get("at") or "")
    out = []
    for r in rows.values():
        r["acs"] = round(r["agree"] / r["judged"], 4) if r["judged"] else None
        out.append(r)
    return sorted(out, key=lambda r: (-r["votes"], r["user"]))


def retrain_blockers(docs: Iterable[Mapping], kb: Mapping[str, str] | None,
                     min_change: int = 5, min_agreement: float = 0.67) -> list[str]:
    """De ce o reantrenare acum n-ar aduce nimic sau ar fi riscanta ("automatic train blockers" in
    Arcanna). Informativ: antrenarea orara si controlorul raman cele care decid."""
    docs = list(docs)
    kb = {k: decision_value(v) for k, v in (kb or {}).items()}
    cons = {id(d): consensus_label(d) for d in docs}
    changed = sum(1 for d in docs if cons[id(d)] in DECIDED
                  and kb.get(str(d.get("bucket_id"))) != cons[id(d)])
    flipped = sum(1 for d in docs if cons[id(d)] in DECIDED
                  and kb.get(str(d.get("bucket_id"))) not in (None, cons[id(d)]))
    ties = sum(1 for d in docs if cons[id(d)] == "tie")
    weak = sum(1 for d in docs if cons[id(d)] in DECIDED and not d.get("override")
               and (agreement_score(d.get("votes")) or 1.0) < min_agreement)
    pending = sum(1 for d in docs for v in (d.get("votes") or [])
                  if isinstance(v, Mapping) and v.get("approval") == "pending")
    out = []
    if changed < min_change:
        out.append(f"doar {changed} decizii noi sau schimbate fata de modelul curent (minim {min_change})")
    if flipped:
        out.append(f"{flipped} grupuri din baza de cunostinte si-au schimbat decizia")
    if ties:
        out.append(f"{ties} grupuri la egalitate (nu intra la antrenare)")
    if weak:
        out.append(f"{weak} grupuri cu acord slab intre analisti (sub {min_agreement:.0%})")
    if pending:
        out.append(f"{pending} voturi asteapta aprobarea (nu intra la antrenare pana nu sunt aprobate)")
    return out


# ------------------------------------------------------------------------------------------------
# Faza 29 (etichete): decizia sistemului pe un caz, matricea 3x3, precizia unei decizii
# ------------------------------------------------------------------------------------------------

INVESTIGATE_REASONS = frozenset({"bucket_labeled_investigate", "model_investigate_likely"})
ESCALATE_REASONS = frozenset({"bucket_labeled_attack", "model_attack_likely"})
# Aceleasi multimi ca eval/labeling.FLAGGED_CLASSES / NON_CLOSE_ACTIONS (testat).
FLAGGED_CLASSES = frozenset({"malicious", "suspicious"})
NON_CLOSE_ACTIONS = frozenset({"escalate_human", "block_ip_ttl", "freeze_process",
                               "quarantine_file", "isolate_host", "kill_process"})


def system_decision(cascade: Mapping | None, classification: str | None = None,
                    proposed_action: str | None = None, *, cascade_only: bool = False) -> str | None:
    """Decizia SISTEMULUI pe un caz, in cuvintele omului (determinist, fara model):

      1. cascada a inchis sau ar fi inchis cazul (applied / would_close)        -> drop
      2. cascada a dat un motiv de investigatie (grup / model investigate)       -> investigate
         cascada a dat un motiv de escaladare (grup / model escalate)            -> escalate
      3. altfel, verdictul scris (pasul 4):  suspicious / malicious              -> escalate
                                             undetermined                        -> investigate
                                             benign cu actiune care escaladeaza  -> investigate
                                             benign care se inchide              -> drop
      4. nimic citibil                                                            -> None

    `cascade_only=True`: doar ce a decis cascada (pasii 1-2), altfel None — precizia inchiderilor
    cascadei, fara inchiderile caii rapide."""
    c = cascade if isinstance(cascade, Mapping) else {}
    if c.get("applied") or c.get("would_close"):
        return "drop"
    reasons = {str(r) for r in (c.get("reasons") or []) if isinstance(r, str)}
    if reasons & INVESTIGATE_REASONS:
        return "investigate"
    if reasons & ESCALATE_REASONS:
        return "escalate"
    if cascade_only:
        return None
    if classification in FLAGGED_CLASSES:
        return "escalate"
    if classification == "undetermined":
        return "investigate"
    if classification == "benign":
        return "investigate" if proposed_action in NON_CLOSE_ACTIONS else "drop"
    return None


def _ratio(a: int, b: int) -> float | None:
    return round(a / b, 4) if b else None


def _f1(p: float | None, r: float | None) -> float | None:
    if p is None or r is None:
        return None
    return round(2 * p * r / (p + r), 4) if p + r > 0 else 0.0


def confusion3(pairs: Iterable[tuple[object, object]]) -> dict:
    """Matricea de confuzie pe cele trei decizii: pairs = (decizia omului, decizia sistemului).
    Perechile fara eticheta umana citibila sau fara decizie a sistemului nu intra. Intoarce
    `matrix[om][sistem]`, `per_class[d]` = precizie / recall / F1 / support (om) / predicted
    (sistem), `n` si `accuracy`."""
    m = {h: {s: 0 for s in DECISIONS} for h in DECISIONS}
    for h, s in pairs:
        h, s = decision_value(h), decision_value(s)
        if h is None or s is None:
            continue
        m[h][s] += 1
    n = sum(sum(r.values()) for r in m.values())
    per = {}
    for d in DECISIONS:
        tp = m[d][d]
        predicted = sum(m[h][d] for h in DECISIONS)
        support = sum(m[d].values())
        p, r = _ratio(tp, predicted), _ratio(tp, support)
        per[d] = {"precision": p, "recall": r, "f1": _f1(p, r), "support": support, "predicted": predicted}
    acc = _ratio(sum(m[d][d] for d in DECISIONS), n)
    return {"matrix": m, "per_class": per, "n": n, "accuracy": acc}


def class_precision(pairs: Iterable[tuple[object, object]], decision: str = "drop",
                    z: float = stats.WILSON_Z) -> dict:
    """Precizia unei decizii a sistemului fata de etichetele umane, cu limita inferioara Wilson.

      n             cazuri pe care sistemul le-a decis `decision` SI care au eticheta umana
      correct       dintre ele, cele pe care omul le-a etichetat tot `decision`
      precision     correct / n (None daca n = 0)
      wilson_lower  limita inferioara Wilson a preciziei (None daca n = 0): "autonomie castigata"
                    se judeca pe ea, nu pe precizia punctuala
      wrong         {decizia omului: cate} pentru cazurile gresite (ex. drop pe un escalate)

    Pentru Drop, o eticheta Investigate conteaza ca GRESEALA (sistemul ar fi inchis ce omul vrea
    sa investigheze). ValueError pentru o decizie necunoscuta."""
    want = decision_value(decision)
    if want is None:
        raise ValueError("decizie necunoscuta")
    n = correct = 0
    wrong = {d: 0 for d in DECISIONS if d != want}
    for h, s in pairs:
        h, s = decision_value(h), decision_value(s)
        if h is None or s != want:
            continue
        n += 1
        if h == want:
            correct += 1
        else:
            wrong[h] += 1
    return {"decision": want, "n": n, "correct": correct, "precision": _ratio(correct, n),
            "wilson_lower": stats.wilson_lower(correct, n, z), "wrong": wrong}

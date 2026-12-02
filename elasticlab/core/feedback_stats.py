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
"""
from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Mapping
from datetime import datetime, timezone

LABELS = ("attack", "benign")
DECIDED = ("attack", "benign")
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


def _latest(votes: Iterable[Mapping] | None) -> dict[str, str]:
    """Ultimul vot al fiecarui om (aceeasi regula ca core.buckets.latest_votes, pe dictionare)."""
    out: dict[str, str] = {}
    for v in sorted(votes or [], key=lambda x: (_when(x.get("at")), str(x.get("user") or ""))):
        if v.get("user") and v.get("label") in LABELS:
            out[str(v["user"])] = str(v["label"])
    return out


def effective_consensus(majority: str, override_label: str | None) -> str:
    """Decizia finala a grupului: decizia asteptata (daca un administrator a pus-o), altfel votul
    majoritar. Doar eticheta finala intra la antrenare."""
    return override_label if override_label in LABELS else majority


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
    cons = doc.get("consensus")
    trained = (kb or {}).get(str(doc.get("bucket_id")))
    if cons not in DECIDED:
        return "analyzed_with_updates" if trained else "new"
    if trained is None:
        return "analyzed"
    return "in_kb" if trained == cons else "analyzed_with_updates"


def kb_of(artifact: Mapping | None) -> dict[str, str]:
    """Baza de cunostinte a unui model: grupurile pe care a fost antrenat, cu eticheta lor."""
    if not artifact:
        return {}
    return {str(b): str(lab) for b, _row, lab in artifact.get("labeled") or []}


def system_label(doc: Mapping) -> str | None:
    """Decizia sistemului pe grup, in cuvintele omului: attack | benign | None (nedecis).
    Consensul uman anterior (pasul 2) nu e decizia sistemului, deci nu se numara."""
    s = doc.get("system") or {}
    d = s.get("decision")
    return d if d in LABELS else None


def changed_confirmed(docs: Iterable[Mapping]) -> dict:
    """Pe grupurile cu decizie finala a omului SI cu decizie a sistemului: cate au fost confirmate
    si cate schimbate. `undecided` = omul a decis, sistemul nu avea o decizie."""
    confirmed = changed = undecided = 0
    for d in docs:
        cons = d.get("consensus")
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
    labels = Counter({"attack": 0, "benign": 0, "tie": 0, "none": 0})
    buckets = alerts = decided = decided_alerts = closed = overridden = outliers = low = 0
    for d in docs:
        buckets += 1
        n = int(d.get("count") or 0)
        alerts += n
        cons = d.get("consensus") if d.get("consensus") in labels else "none"
        labels[cons] += 1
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
            "overridden": overridden, "outliers": outliers, "low_confidence": low}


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
        cons = d.get("consensus")
        judged = cons in DECIDED and (len(last) >= 2 or bool(d.get("override")))
        for user, label in last.items():
            r = rows.setdefault(user, {"user": user, "votes": 0, "attack": 0, "benign": 0,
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
    kb = kb or {}
    changed = sum(1 for d in docs if d.get("consensus") in DECIDED
                  and kb.get(str(d.get("bucket_id"))) != d.get("consensus"))
    flipped = sum(1 for d in docs if d.get("consensus") in DECIDED
                  and kb.get(str(d.get("bucket_id"))) not in (None, d.get("consensus")))
    ties = sum(1 for d in docs if d.get("consensus") == "tie")
    weak = sum(1 for d in docs if d.get("consensus") in DECIDED and not d.get("override")
               and (agreement_score(d.get("votes")) or 1.0) < min_agreement)
    out = []
    if changed < min_change:
        out.append(f"doar {changed} decizii noi sau schimbate fata de modelul curent (minim {min_change})")
    if flipped:
        out.append(f"{flipped} grupuri din baza de cunostinte si-au schimbat decizia")
    if ties:
        out.append(f"{ties} grupuri la egalitate (nu intra la antrenare)")
    if weak:
        out.append(f"{weak} grupuri cu acord slab intre analisti (sub {min_agreement:.0%})")
    return out

"""TIER 3 — bucla de invatare (faza 24): antrenare, controlorul de activare, drift, metrici.

Rulat de COD, programat (nu de om si nu de agent):
  soc-learn.timer        orar:     tier3.py --once --invatare --scrie
                                   (candidat per pipeline, controlor complet, metrici)
  soc-learn-guard.timer  la 5 min: tier3.py --once --invatare-garda --scrie
                                   (doar retrogradarile: control, drift, hash, grup inchis etichetat attack)
  soc-learn-gold.timer   zilnic:   tier3.py --once --regresie-aur --scrie
                                   (setul de aur, doar cand sonda LLM e sanatoasa)

Linii rosii aplicate aici:
  - L3: exemplele de antrenare sunt DOAR grupuri cu consens uman (store/buckets.labeled). Nici
    verdictele sistemului, nici deciziile cascadei nu intra in antrenare;
  - fiecare tranzitie: notificare, document in soc-metrics (type=cascade_transition), audit
    (soc-learning-audit + data/models/audit.jsonl);
  - fara --scrie: calculeaza si raporteaza, nu schimba manifestul si nu scrie nimic.

Concurenta: rularea orara, garda, regresia, votul din interfata si comenzile omului pot scrie
manifestul in acelasi timp. Calculul (antrenare, interogari) se face pe o copie citita la inceput;
schimbarile se aplica la sfarsit, sub lacat, pe manifestul RECITIT (store/models.update_manifest),
iar o tranzitie care nu mai corespunde starii de pe disc nu se aplica (raportul spune `conflict`;
rularea urmatoare o recalculeaza). Efectele (notificare, metrici, audit) pleaca doar pentru ce s-a
aplicat, dupa eliberarea lacatului.

Faza 29 (etichete): etichetele sunt decizii (escalate | drop | investigate; vechi attack | benign,
traduse la citire). Peste tot aici "nu Drop" (escalate SAU investigate) e partea care nu are voie sa
fie inchisa: inchiderea pe un grup investigate e numarata la fel ca pe unul escalate, iar o decizie
investigate pe un grup inchis retrogradeaza modelul ca un escalate. `pipeline_class_precision` da
precizia unei decizii (cu limita Wilson) pe un pipeline, pentru autonomia castigata.

Citirile din Elasticsearch au limita (FETCH). Cand o limita e atinsa, raportul are `truncated`
(numele interogarii, cate potriviri, cate citite) — statisticile sunt atunci pe cele mai NOI
documente, nu pe toate; antrenarea nu porneste pe un set de etichete trunchiat.
"""
from __future__ import annotations

import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable

from elasticlab.contracts.learning import (DECIDED_STORED, DECISIONS, ActiveStats, ControllerInput,
                                           LabeledBucket, ModelRecord, ModelState, PipelineConfig,
                                           ShadowStats, Transition, ValidationMetrics, as_utc,
                                           decision_value)
from elasticlab.core import classifier, controller, pipelines, stats
from elasticlab.core import feedback_stats as FS
from elasticlab.core import learning_metrics as LM
from elasticlab.store import buckets as B
from elasticlab.store import models as M
from elasticlab.store import writer

MIN_TRAIN = 10                  # sub atatea grupuri etichetate nu se antreneaza nimic
VERDICTS_IDX = "verdicts-history"
METRICS_IDX = "soc-metrics"
PROBE_MAX_AGE_MIN = 10
DRIFT_MIN_CASES = 20            # sub atatea cazuri in 24 h, rata de drift nu se calculeaza
FETCH = 10000                   # = index.max_result_window implicit; peste el ES refuza cererea
TERMS_CHUNK = 1000
STATS_DAYS = 30                 # fereastra verdictelor citite pentru statisticile umbrei/activului
PROBE_MAX_SKEW_MIN = 5          # o sonda "din viitor" cu mai mult de atat = ceas stricat, nu sanatate


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _ts(s) -> datetime:
    """Moment ISO -> datetime UTC constient ("Z", orice decalaj; naiv = UTC)."""
    return as_utc(datetime.fromisoformat(str(s).replace("Z", "+00:00")))


def _ts_or_none(s) -> datetime | None:
    try:
        return _ts(s)
    except (TypeError, ValueError):
        return None


def _search(es, index: str, *, query: dict, what: str, trunc: dict | None, size: int = FETCH,
            **kw) -> list[dict]:
    """O cautare cu limita, care NU trunchiaza in liniste: daca sunt mai multe potriviri decat s-au
    citit, `trunc[what]` spune cate (ajunge in raport si in soc-metrics)."""
    r = es.search(index=index, size=size, query=query, track_total_hits=True, **kw)
    hits = r["hits"]["hits"]
    total = B.total_hits(r, len(hits))
    known = isinstance((r.get("hits") or {}).get("total"), (dict, int))
    if trunc is not None and (total > len(hits) or (not known and len(hits) >= size)):
        trunc[what] = {"total": total if known else None, "fetched": len(hits)}
    return [h["_source"] for h in hits]


# ---------------- antrenare ----------------

def _both_sides(samples) -> bool:
    """Exista si Drop, si cel putin o decizie care nu e Drop (altfel modelul nu are cu ce compara)."""
    labs = {decision_value(s.label) for s in samples}
    return "drop" in labs and bool(labs & {"escalate", "investigate"})


def label_counts(samples) -> dict[str, int]:
    """Etichetele pe decizii (vechile attack / benign traduse)."""
    out = {d: 0 for d in DECISIONS}
    for s in samples:
        d = decision_value(s.label)
        if d is not None:
            out[d] += 1
    return out


def train_candidate(p: PipelineConfig, samples: list[LabeledBucket], now: datetime, root: Path,
                    manifest: dict, write: bool) -> tuple[ModelRecord | None, list[LabeledBucket]]:
    """Candidatul pipeline-ului din etichetele umane. Intoarce (record, setul de validare)."""
    if p.decision_source != "own_model":
        return None, []
    if len(samples) < MIN_TRAIN or not _both_sides(samples):
        return None, []
    train, val = classifier.split_by_bucket(samples)
    if not _both_sides(train):
        # Validarea = cele mai noi grupuri; daca a luat toata clasa rara, antrenarea ar ramane pe o
        # singura clasa (model care spune "benign" doar din prior). Nu se antreneaza nimic.
        return None, []
    art = classifier.train(p.id, p.decision_points_version, p.decision_points, train, p.thresholds)
    h = classifier.artifact_hash(art)
    if write:
        # Mereu (scrierea e idempotenta, numele = hash-ul): o inregistrare ramasa fara fisier pe disc
        # ar bloca modelul in umbra cu "artefact lipsa" pana la urmatoarea schimbare de etichete.
        M.save_artifact(root, art)
    existing = M.find(manifest, p.id, h)
    if existing is not None:
        return existing, val
    lc = label_counts(samples)
    rec = ModelRecord(pipeline=p.id, model_hash=h, algorithm=classifier.ALGORITHM,
                      dp_version=p.decision_points_version, trained_at=now, n_train=len(train),
                      n_validation=len(val), labels_attack=lc["escalate"], labels_benign=lc["drop"],
                      labels_investigate=lc["investigate"],
                      validation=classifier.evaluate(art, val), state=ModelState.CANDIDATE,
                      state_since=now)
    M.upsert(manifest, rec)
    return rec, val


def external_metrics(docs: list[dict], p: PipelineConfig) -> ValidationMetrics:
    """Pur. Sursa externa nu se antreneaza: "validarea" ei = deciziile pe care le-a scris pe grupurile
    etichetate (system.decision, din umbra), fata de consensul uman."""
    tp = fp = fn = tn = 0
    n_e = n_i = closed_e = closed_i = 0
    for d in docs:
        lab, s = decision_value(d.get("consensus")), d.get("system") or {}
        if lab is None or s.get("decision") is None:
            continue
        closes = (s.get("decision") == "benign" and not s.get("outlier")
                  and int(s.get("confidence") or 0) >= p.thresholds.benign_close)
        if lab == "drop":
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
    prec = round(tp / (tp + fp), 4) if tp + fp else None
    rec = round(tp / (tp + fn), 4) if tp + fn else None
    f1 = None if prec is None or rec is None else (round(2 * prec * rec / (prec + rec), 4) if prec + rec else 0.0)
    return ValidationMetrics(n=tp + fp + fn + tn, n_attack=n_e, n_benign=fp + tn, n_investigate=n_i,
                             closures=tn + fn, closures_correct=tn, closed_attacks=closed_e,
                             closed_investigate=closed_i, tp=tp, fp=fp, fn=fn, tn=tn,
                             precision=prec, recall=rec, f1=f1)


def external_candidate(es, p: PipelineConfig, now: datetime, manifest: dict,
                       trunc: dict | None = None) -> ModelRecord | None:
    """Inregistrarea sursei externe in registru (hash = configurarea ei), ca sa treaca prin ACELASI
    controlor (umbra, conditii, regresie) ca modelul propriu."""
    from elasticlab.tier1.decision_source import external_hash
    if p.decision_source != "external" or p.external is None:
        return None
    h = external_hash(p.external)
    # Doar grupurile versiunii curente a punctelor de decizie (etichetele vechi nu se aplica).
    docs = _search(es, writer.BUCKETS_IDX, what="external_labeled", trunc=trunc, query={"bool": {"filter": [
        {"term": {"pipeline": p.id}}, {"term": {"dp_version": p.decision_points_version}},
        {"terms": {"consensus": list(DECIDED_STORED)}}]}}, sort=[{"bucket_id": "asc"}])
    docs = [d for d in docs if d.get("dp_version") in (None, p.decision_points_version)]
    lc = {k: sum(1 for d in docs if decision_value(d.get("consensus")) == k) for k in DECISIONS}
    val = external_metrics(docs, p)
    old = M.find(manifest, p.id, h)
    if old is not None:
        old.validation = val
        M.upsert(manifest, old)
        return old
    rec = ModelRecord(pipeline=p.id, model_hash=h, algorithm="external-field",
                      dp_version=p.decision_points_version, trained_at=now, n_train=0, n_validation=val.n,
                      labels_attack=lc["escalate"], labels_benign=lc["drop"],
                      labels_investigate=lc["investigate"],
                      validation=val, state=ModelState.CANDIDATE, state_since=now)
    M.upsert(manifest, rec)
    return rec


def unseen_validation(art: dict | None, val: list[LabeledBucket]) -> list[LabeledBucket]:
    """Grupurile de validare pe care modelul `art` NU s-a antrenat (artefactul isi listeaza
    exemplele in `labeled`). Pur. Artefact fara lista citibila -> nimic nu se poate garanta
    nevazut -> lista goala (conservator)."""
    if not isinstance(art, dict) or not isinstance(art.get("labeled"), list):
        return []
    try:
        trained = {row[0] for row in art["labeled"]}
    except (TypeError, IndexError, KeyError):
        return []
    return [s for s in val if s.bucket_id not in trained]


def labels_changed(art: dict | None, samples: list[LabeledBucket]) -> int:
    """Cate etichete difera fata de cele pe care s-a antrenat modelul (noi, schimbate, disparute)."""
    if art is None:
        return len(samples)
    # Modelele vechi au attack / benign: aceeasi decizie nu e o schimbare.
    old = {bid: decision_value(lab) for bid, _row, lab in art.get("labeled", [])}
    now = {s.bucket_id: decision_value(s.label) for s in samples}
    return sum(1 for b in set(old) | set(now) if old.get(b) != now.get(b))


# ---------------- statistici din Elasticsearch ----------------

def _verdicts(es, pipeline: str, since: datetime, extra: list[dict] | None = None,
              fields=("cascade", "classification", "ground_truth", "bucket_id", "@timestamp",
                      "proposed_action"),
              trunc: dict | None = None) -> list[dict]:
    """Verdictele pipeline-ului, cele mai NOI primele (daca limita se atinge, se pierd cele vechi,
    iar `trunc` o spune)."""
    return _search(es, VERDICTS_IDX, what="verdicts", trunc=trunc, source=list(fields),
                   sort=[{"@timestamp": "desc"}], query={"bool": {"filter": [
                       {"term": {"cascade.pipeline": pipeline}},
                       {"range": {"@timestamp": {"gte": since.isoformat()}}}] + (extra or [])}})


def _bucket_docs(es, ids: set[str]) -> dict[str, dict]:
    """Grupurile cerute, pe bucati (o singura cerere cu mii de id-uri ar depasi limitele ES si ar
    face sa cada tot pipeline-ul)."""
    todo = sorted(i for i in ids if isinstance(i, str) and B.valid_id(i))
    out: dict[str, dict] = {}
    for k in range(0, len(todo), TERMS_CHUNK):
        chunk = todo[k:k + TERMS_CHUNK]
        r = es.search(index=writer.BUCKETS_IDX, size=len(chunk), query={"terms": {"bucket_id": chunk}})
        out.update({h["_source"]["bucket_id"]: h["_source"] for h in r["hits"]["hits"]})
    return out


def shadow_stats(rows: list[dict], bucket_docs: dict[str, dict], model_hash: str) -> ShadowStats:
    """Pur. Deciziile modelului din umbra = randurile in care EL a dat predictia. "Contrazisa" =
    inchidere pe care calea completa (pasul 4, verdictul scris) a gasit-o suspicious/malicious.

    Doua corectii fata de numaratoarea simpla:
      - o inchidere EFECTIVA (cascade.applied, facuta de modelul activ) nu a trecut prin calea
        completa: verdictul ei e "benign" pentru ca asa l-a scris cascada. Nu poate confirma nimic,
        deci nu intra nici la inchideri judecate, nici la contrazise (`unjudged`);
      - inchiderile pasului 2 (grup cu consens uman benign) capata efect odata cu activarea
        pipeline-ului, deci se judeca la fel: intra la inchideri si la contrazise, nu la `decisions`
        (care numara doar deciziile modelului)."""
    dec = clo = contra = on_attack = unjudged = 0
    for r in rows:
        c = r.get("cascade") or {}
        if c.get("model_hash") == model_hash:
            would = bool(c.get("would_close"))
            dec += 1
        elif c.get("shadow_model_hash") == model_hash:      # umbra langa un model activ
            would = bool(c.get("shadow_would_close"))
            dec += 1
        elif c.get("step") == "human_label" and c.get("would_close"):
            would = True
        else:
            continue
        if not would:
            continue
        on_attack += int(decision_value((bucket_docs.get(c.get("bucket_id")) or {}).get("consensus"))
                         in ("escalate", "investigate"))
        if c.get("applied"):
            unjudged += 1
            continue
        clo += 1
        contra += int(r.get("classification") in ("suspicious", "malicious"))
    return ShadowStats(decisions=dec, closures=clo, contradicted=contra,
                       closures_on_attack_buckets=on_attack, unjudged=unjudged)


def _gt(row: dict) -> str | None:
    gt = row.get("ground_truth")
    return decision_value(gt) if gt in ("attack", "benign") else None


def case_label(row: dict, bucket_docs: dict[str, dict]) -> str | None:
    """Eticheta umana a unui caz, ca decizie: ground_truth-ul lui (pus de om; attack = escalate,
    benign = drop), altfel decizia finala a grupului (escalate | drop | investigate)."""
    gt = _gt(row)
    if gt is not None:
        return gt
    return decision_value((bucket_docs.get((row.get("cascade") or {}).get("bucket_id")) or {}).get("consensus"))


def control_label(row: dict, bucket_docs: dict[str, dict]) -> str | None:
    """Eticheta unui caz din ESANTIONUL DE CONTROL, fara masuratoarea circulara. Pur.

    O inchidere a pasului 2 (`cascade.step == "human_label"`) a fost provocata chiar de consensul
    benign al grupului: judecata fata de ACELASI consens nu poate iesi niciodata "dezacord", deci nu
    masoara nimic. Acolo conteaza doar ground_truth-ul CAZULUI (pus de om pe acel caz) sau un consens
    care intre timp a devenit attack (s-a schimbat dupa inchidere: semnal real). Restul = nejudecat
    (None). Inchiderile modelului (pasul 3) au aparut fara consens, deci consensul de acum e
    independent de ele si ramane valabil."""
    gt = _gt(row)
    if gt is not None:
        return gt
    c = row.get("cascade") or {}
    cons = decision_value((bucket_docs.get(c.get("bucket_id")) or {}).get("consensus"))
    if c.get("step") == "human_label":
        return cons if cons in ("escalate", "investigate") else None
    return cons


def control_report(rows_since_active: list[dict], bucket_docs: dict[str, dict]) -> dict:
    """Esantionul de control in cifre (pentru cascade_metrics si raport). Pur.

      cases          cazuri din esantion (ar fi fost inchise, au mers la om)
      labeled        cu eticheta care masoara ceva (control_label)
      unlabeled      fara nicio eticheta: nu masoara nimic pana nu le priveste un om
      circular       inchideri ale pasului 2 cu doar consensul care le-a provocat: NEJUDECATE
      disagreements  etichetate escalate SAU investigate (orice nu e Drop)
      disagreement_rate / disagreement_upper95
                     proportia si limita superioara Wilson 95%: "0 din 5" inseamna cel mult 0.43"""
    ctrl = [r for r in rows_since_active if (r.get("cascade") or {}).get("control_sample")]
    labels = [control_label(r, bucket_docs) for r in ctrl]
    circular = sum(1 for r, lab in zip(ctrl, labels)
                   if lab is None and case_label(r, bucket_docs) is not None)
    labeled = [x for x in labels if x is not None]
    dis = sum(1 for x in labeled if x != "drop")
    return {"cases": len(ctrl), "labeled": len(labeled),
            "unlabeled": len(ctrl) - len(labeled) - circular, "circular": circular,
            "disagreements": dis, "disagreement_rate": LM.rate(dis, len(labeled)),
            "disagreement_upper95": stats.wilson_upper(dis, len(labeled))}


def attack_on_closed(doc: dict, since: datetime) -> bool:
    """Pur. Un om a spus "attack" pe un grup pe care cascada l-a inchis de la `since` incoace:
    un vot attack (chiar fara majoritate), decizia finala attack, sau decizia asteptata attack a
    unui administrator (faza 27; poate exista fara niciun vot). Un moment de inchidere necitibil
    nu scuteste grupul (conservator)."""
    lc = doc.get("last_closed_at")
    if not lc:
        return False
    t = _ts_or_none(lc)
    if t is not None and t < since:
        return False
    votes = 0
    for k in ("votes_attack", "votes_escalate", "votes_investigate"):
        try:
            votes += int(doc.get(k) or 0)
        except (TypeError, ValueError):
            votes += 1
    # Faza 29: si un vot escalate / investigate IN ASTEPTAREA aprobarii (retrogradarea e directia
    # sigura; nu e consens si nu intra la antrenare). Un vot respins nu mai conteaza.
    pending = any(isinstance(v, dict) and v.get("approval") == "pending"
                  and decision_value(v.get("label")) in ("escalate", "investigate")
                  for v in doc.get("votes") or [])
    ov = doc.get("override")
    return (votes > 0 or pending or decision_value(doc.get("consensus")) in ("escalate", "investigate")
            or (isinstance(ov, dict) and decision_value(ov.get("label")) in ("escalate", "investigate")))


def active_stats(rows_since_active: list[dict], rows_24h: list[dict], bucket_docs: dict[str, dict],
                 active: ModelRecord, new_buckets_24h: int, hash_ok: bool) -> ActiveStats:
    """Pur. Declansatorii de retrogradare pentru modelul activ."""
    since = active.state_since
    hit = any(attack_on_closed(d, since) for d in bucket_docs.values())
    # Fara masuratoarea circulara (control_label): o inchidere a pasului 2 judecata fata de
    # consensul care a provocat-o nu numara ca "etichetata de acord".
    ctrl = control_report(rows_since_active, bucket_docs)
    n = len(rows_24h)
    preds = [r for r in rows_24h if (r.get("cascade") or {}).get("model_hash")]
    outl = sum(1 for r in preds if (r.get("cascade") or {}).get("outlier"))
    return ActiveStats(human_attack_on_closed_bucket=hit, control_labeled=ctrl["labeled"],
                       control_disagreements=ctrl["disagreements"],
                       new_bucket_rate=(min(1.0, LM.rate(new_buckets_24h, n) or 0.0)
                                        if n >= DRIFT_MIN_CASES else None),
                       outlier_rate=LM.rate(outl, len(preds)) if len(preds) >= DRIFT_MIN_CASES else None,
                       hash_mismatch=not hash_ok)


def pipeline_metrics(rows: list[dict], bucket_docs: dict[str, dict]) -> dict:
    """Precizie/recall/F1/matrice pe cazurile cu eticheta umana + cati a decis fiecare pas."""
    pairs = []
    for r in rows:
        lab = case_label(r, bucket_docs)
        if lab is None:
            continue
        c = r.get("cascade") or {}
        pairs.append((lab, bool(c.get("applied") or c.get("would_close"))))
    # Increderea modelului invatat ca probabilitate: pe cosuri, cat din deciziile lui "benign" au
    # eticheta umana benign (per caz, deci un grup des intalnit cantareste mai mult). Doar raport;
    # pragul benign_close ramane cel din configurare.
    rel = []
    for r in rows:
        c = r.get("cascade") or {}
        if c.get("model_hash") and c.get("decision") == "benign":
            lab = case_label(r, bucket_docs)
            if lab is not None:
                rel.append((c.get("confidence"), lab == "drop"))
    # Faza 29: trei decizii. `decisions` = matricea 3x3 pe decizia SISTEMULUI (cascada + verdictul
    # scris); `decision_precision` = precizia fiecarei decizii cu limita Wilson, pe tot drumul
    # (`all`) si doar pe cascada (`cascade`).
    full = decision_pairs(rows, bucket_docs)
    casc = decision_pairs(rows, bucket_docs, cascade_only=True)
    return {"cascade": LM.confusion(pairs), "reliability_benign": stats.reliability_table(rel),
            "decisions": FS.confusion3(full),
            "decision_precision": {"all": {d: FS.class_precision(full, d) for d in DECISIONS},
                                   "cascade": {d: FS.class_precision(casc, d) for d in DECISIONS}},
            "steps": LM.step_counts((r.get("cascade") or {}).get("step") or "?" for r in rows),
            "cases": len(rows)}


def decision_pairs(rows: list[dict], bucket_docs: dict[str, dict], *, cascade_only: bool = False
                   ) -> list[tuple[str, str]]:
    """Pur. (decizia omului, decizia sistemului) pe cazurile care le au pe amandoua."""
    out = []
    for r in rows:
        h = case_label(r, bucket_docs)
        s = FS.system_decision(r.get("cascade"), r.get("classification"), r.get("proposed_action"),
                               cascade_only=cascade_only)
        if h is not None and s is not None:
            out.append((h, s))
    return out


def pipeline_class_precision(es, pipeline: str, decision: str = "drop", *, days: int = STATS_DAYS,
                             cascade_only: bool = False, now: datetime | None = None) -> dict:
    """Precizia deciziei `decision` a sistemului pe pipeline-ul `pipeline`, fata de etichetele umane
    (ground_truth pe caz sau decizia finala a grupului), pe verdictele din ultimele `days` zile.

    Intoarce dictionarul din core.feedback_stats.class_precision — `decision`, `n` (cazuri decise
    `decision` de sistem si etichetate de om), `correct`, `precision`, `wilson_lower` (95%), `wrong`
    (pe decizia omului) — plus `pipeline`, `days`, `cascade_only`, `cases` (verdicte citite) si
    `truncated` (limita de citire atinsa: cifra e pe cele mai noi verdicte). `es` = clientul de
    invatare (ES_LEARNING_WRITER_API_KEY: citeste verdicts-history si soc-buckets). Ridica exceptiile
    Elasticsearch (apelantul decide: fara masuratoare = fara autonomie)."""
    now = as_utc(now or _now())
    trunc: dict = {}
    rows = _verdicts(es, pipeline, now - timedelta(days=days), trunc=trunc)
    bdocs = _bucket_docs(es, {(r.get("cascade") or {}).get("bucket_id") for r in rows} - {None})
    out = FS.class_precision(decision_pairs(rows, bdocs, cascade_only=cascade_only), decision)
    return {**out, "pipeline": pipeline, "days": days, "cascade_only": cascade_only, "cases": len(rows),
            "truncated": bool(trunc)}


# ---------------- efectele unei tranzitii ----------------

class Effects:
    """Notificare + soc-metrics + audit. Injectabil (teste fara retea)."""

    def __init__(self, root: Path, write: bool, notify: Callable | None = None,
                 metrics_es=None, audit_es=None):
        self.root, self.write = root, write
        self.notify = notify
        self.metrics_es, self.audit_es = metrics_es, audit_es
        self.sent: list[dict] = []
        self.failed = 0              # efecte cazute (notificare / metrici / audit), pentru raport

    def transition(self, t: Transition) -> None:
        doc = {"@timestamp": t.at.isoformat(), "type": "cascade_transition", **t.model_dump(mode="json")}
        self.sent.append(doc)
        if not self.write:
            return
        def local_audit():
            self.root.mkdir(parents=True, exist_ok=True)
            with open(self.root / "audit.jsonl", "a", encoding="utf-8") as f:
                f.write(json.dumps(doc, sort_keys=True) + "\n")

        # Tranzitia e deja in manifest (cu istoric): niciun efect cazut nu o opreste pe urmatoarea.
        for fn in (local_audit,
                   lambda: self.metrics_es and self.metrics_es.index(index=METRICS_IDX, document=doc),
                   lambda: self.audit_es and writer.index_learning_audit(self.audit_es, doc),
                   lambda: self.notify and self.notify(
                       f"Model {t.pipeline}: {t.from_state.value} -> {t.to_state.value}",
                       f"model {t.model_hash[:12]} · {t.reason} · actor={t.actor}",
                       severity="high" if t.to_state is not ModelState.ACTIVE else "critical",
                       dedup_key=f"model:{t.pipeline}:{t.model_hash[:12]}:{t.to_state.value}",
                       dedup_minutes=5, host="es-node-1")):
            try:
                fn()
            except Exception:  # noqa: BLE001 — efectele nu opresc controlorul; istoricul e in manifest
                self.failed += 1

    def metric(self, doc: dict) -> None:
        self.sent.append(doc)
        if self.write and self.metrics_es is not None:
            try:
                self.metrics_es.index(index=METRICS_IDX, document=doc)
            except Exception:  # noqa: BLE001
                self.failed += 1


def default_effects(root: Path, write: bool) -> Effects:
    from elasticlab.ops import notify
    return Effects(root, write, notify=notify.notify_human,
                   metrics_es=writer._client("ES_METRICS_WRITER_API_KEY"), audit_es=writer.learning_client())


# ---------------- un pipeline ----------------

def _artifact(root: Path, rec: ModelRecord | None, p: PipelineConfig | None = None
              ) -> tuple[dict | None, bool]:
    """Artefactul unui model si daca e FOLOSIBIL: exista, are hash-ul din manifest si (cu `p`) e
    pe definitia curenta a punctelor de decizie. Orchestratorul refuza la fel un artefact care nu
    trece (tier1/cascade.load_runtime), deci un model activ nefolosibil nu are de ce ramane activ."""
    if rec is None:
        return None, True
    try:
        art = M.load_artifact(root, rec.pipeline, rec.model_hash)
    except Exception:  # noqa: BLE001 — hash nepotrivit, fisier lipsa sau stricat: nu se foloseste
        return None, False
    if p is not None and (art.get("dp_version") != p.decision_points_version
                          or list(art.get("decision_points") or []) != list(p.decision_points)):
        return None, False
    return art, True


def _prompt_set() -> str | None:
    try:
        from elasticlab.core import prompts
        return prompts.prompt_set(prompts.current())
    except Exception:  # noqa: BLE001
        return None


def run_pipeline(es, p: PipelineConfig, *, now: datetime, root: Path, manifest: dict,
                 effects: Effects, train: bool = True, prompt_set: str | None = None,
                 plan: dict | None = None) -> dict:
    """Un pipeline: candidat, statistici, controlor. Lucreaza pe `manifest` (copia apelantului).
    Cu `plan` (rularea reala, `run`): doar NOTEAZA ce trebuie scris (inregistrari noi + tranzitii),
    iar `run` le aplica sub lacat si trimite efectele. Fara `plan` (apel direct, teste): aplica pe
    manifestul dat si trimite efectele imediat."""
    now = as_utc(now)
    report: dict = {"pipeline": p.id, "transitions": []}
    trunc: dict = {}
    external = p.decision_source == "external"
    samples, info = B.labeled_info(es, p.id, p.decision_points_version)
    lc = label_counts(samples)
    # Cheile vechi (attack = escalate, benign = drop) raman: le citesc paginile si soc-metrics.
    report["labels"] = {"attack": lc["escalate"], "benign": lc["drop"], **lc}
    if info.get("skipped"):
        report["labels_skipped"] = info["skipped"]
    if info.get("truncated"):
        trunc["labeled"] = {"total": info.get("total"), "fetched": info.get("fetched")}
    cand, val = None, []
    if train and not external:
        if info.get("truncated"):
            # O parte arbitrara din etichete nu e setul de antrenare: mai bine niciun candidat.
            report["train_skipped"] = "etichetele citite sunt trunchiate (limita de citire)"
        else:
            cand, val = train_candidate(p, samples, now, root, manifest, effects.write)
    if train and external:
        cand = external_candidate(es, p, now, manifest, trunc)
    upserts: list[ModelRecord] = []
    if cand is not None:
        report["candidate"] = cand.model_hash
        upserts.append(cand)
    shadow = M.in_state(manifest, p.id, ModelState.SHADOW)
    active = M.in_state(manifest, p.id, ModelState.ACTIVE)
    if external:
        from elasticlab.tier1.decision_source import external_hash
        cur = external_hash(p.external) if p.external is not None else None
        sh_art, sh_ok = None, shadow is None or shadow.model_hash == cur
        act_ok = active is None or active.model_hash == cur
    else:
        sh_art, sh_ok = _artifact(root, shadow, p)
        _act_art, act_ok = _artifact(root, active, p)
    # "Validarea de acum" a umbrei: DOAR pe grupurile pe care umbra nu s-a antrenat. Validarea =
    # cele mai noi grupuri dupa last_seen, iar last_seen se muta la fiecare alerta noua, deci un grup
    # din antrenarea umbrei poate ajunge intre cele mai noi; masurata si pe el, poarta de activare
    # (si comparatia cu un candidat) ar fi optimista. Fara niciun grup nevazut nu exista masuratoare
    # de acum (None): ramane validarea de la antrenare, cu minimele ei.
    sh_val: ValidationMetrics | None = None
    if sh_art and val:
        unseen = unseen_validation(sh_art, val)
        report["shadow_validation_now"] = {"validation": len(val), "unseen": len(unseen),
                                           "excluded_trained": len(val) - len(unseen)}
        if unseen:
            sh_val = classifier.evaluate(sh_art, unseen)
    if external and shadow is not None and cand is not None and cand.model_hash == shadow.model_hash:
        sh_val = cand.validation

    rows = [r for r in _verdicts(es, p.id, now - timedelta(days=STATS_DAYS), trunc=trunc)
            if _ts_or_none(r.get("@timestamp")) is not None]       # fara moment: nu se poate folosi
    rows_24h = [r for r in rows if _ts(r["@timestamp"]) >= now - timedelta(hours=24)]
    bdocs = _bucket_docs(es, {(r.get("cascade") or {}).get("bucket_id") for r in rows} - {None})
    sh_stats = ShadowStats()
    if shadow is not None:
        sh_stats = shadow_stats([r for r in rows if _ts(r["@timestamp"]) >= shadow.state_since],
                                bdocs, shadow.model_hash)
    act_stats = ActiveStats()
    if active is not None:
        nb = es.count(index=writer.BUCKETS_IDX, query={"bool": {"filter": [
            {"term": {"pipeline": p.id}},
            {"range": {"first_seen": {"gte": (now - timedelta(hours=24)).isoformat()}}}]}})["count"]
        closed = _search(es, writer.BUCKETS_IDX, what="closed_buckets", trunc=trunc,
                         sort=[{"last_closed_at": "desc"}], query={"bool": {"filter": [
                             {"term": {"pipeline": p.id}}, {"exists": {"field": "last_closed_at"}}]}})
        bdocs_all = {**bdocs, **{d["bucket_id"]: d for d in closed if d.get("bucket_id")}}
        rows_act = [r for r in rows if _ts(r["@timestamp"]) >= active.state_since]
        act_stats = active_stats(rows_act, rows_24h, bdocs_all, active, nb, act_ok)
        report["control_sample"] = control_report(rows_act, bdocs_all)
    reg = M.last_regression(manifest, p.id, shadow.model_hash, prompt_set) if shadow else None
    if not shadow:
        changed = len(samples)
    elif external:
        # Sursa externa nu se antreneaza; "s-a schimbat destul" = s-a schimbat configurarea ei.
        changed = controller.MIN_LABEL_CHANGE if (cand is not None and cand.model_hash != shadow.model_hash) else 0
    else:
        changed = labels_changed(sh_art, samples)
    inp = ControllerInput(
        pipeline=p.id, now=now, labels_attack=lc["escalate"], labels_benign=lc["drop"],
        labels_investigate=lc["investigate"], candidate=cand, shadow=shadow, active=active,
        shadow_stats=sh_stats, active_stats=act_stats, shadow_validation_now=sh_val,
        regression_passed_for_shadow=bool(reg and reg.get("passed")),
        labels_changed_since_shadow=changed, shadow_hash_ok=sh_ok, thresholds=p.thresholds)
    ts = controller.step(inp)
    if not train and not (active is not None and controller.demotion_reasons(inp)):
        # Garda (rularea fara antrenare, la 5 minute) doar RETROGRADEAZA. Fara antrenare nu exista
        # set de validare, deci `shadow_validation_now` e None si poarta "validarea de acum" nu se
        # poate evalua: o activare blocata de rularea orara ar fi trecut la garda urmatoare.
        # Promovarile (candidat -> umbra, umbra -> activ) raman ale rularii orare.
        if ts:
            report["guard_skipped_promotions"] = len(ts)
        ts = []
    if plan is not None:
        plan.update(pipeline=p.id, upserts=upserts, transitions=ts,
                    keep_candidate=cand.model_hash if cand is not None else None, report=report)
    M.apply_transitions(manifest, ts)
    for t in ts:
        if plan is None:
            effects.transition(t)
        report["transitions"].append(t.model_dump(mode="json"))
    report["activation_blockers"] = controller.activation_blockers(inp) if shadow else ["niciun model in umbra"]
    report["metrics"] = pipeline_metrics(rows, bdocs)
    if trunc:
        report["truncated"] = trunc
    # Garda (la 5 min, fara antrenare) nu scrie metrici: doar rularea orara.
    if train:
        effects.metric({"@timestamp": now.isoformat(), "type": "cascade_metrics", "pipeline": p.id,
                        "labels": report["labels"], "shadow_stats": sh_stats.model_dump(),
                        "active_stats": act_stats.model_dump(), "blockers": report["activation_blockers"],
                        **({"control_sample": report["control_sample"]} if "control_sample" in report else {}),
                        **({"shadow_validation_now": report["shadow_validation_now"]}
                           if "shadow_validation_now" in report else {}),
                        "active_hash": active.model_hash if active else None,
                        "shadow_hash": shadow.model_hash if shadow else None,
                        "truncated_queries": sorted(trunc), **report["metrics"]})
    return report


def _commit(m: dict, plans: list[dict], root: Path) -> list[Transition]:
    """Sub lacat, pe manifestul proaspat: inregistrarile noi, apoi lotul de tranzitii al fiecarui
    pipeline (tot sau nimic). Un lot care nu mai corespunde starii de pe disc e sarit si marcat in
    raport; restul pipeline-urilor nu sunt afectate. Intoarce tranzitiile aplicate."""
    applied: list[Transition] = []
    for plan in plans:
        rep = plan["report"]
        for rec in plan["upserts"]:
            old = M.find(m, rec.pipeline, rec.model_hash)
            if old is None:
                M.upsert(m, rec)
            elif rec.algorithm == "external-field":
                # Sursa externa isi reimprospateaza doar validarea; starea ramane cea de pe disc.
                M.upsert(m, old.model_copy(update={"validation": rec.validation,
                                                   "n_validation": rec.n_validation,
                                                   "labels_attack": rec.labels_attack,
                                                   "labels_benign": rec.labels_benign,
                                                   "labels_investigate": rec.labels_investigate}))
        try:
            M.apply_transitions(m, plan["transitions"])
            applied += plan["transitions"]
        except (M.ManifestConflict, KeyError) as e:
            rep["conflict"] = f"manifest schimbat intre timp, nimic aplicat: {str(e)[:200]}"
            rep["transitions"] = []
        pruned = M.prune(m, root, plan["pipeline"], keep_candidate=plan["keep_candidate"])
        if pruned:
            rep["pruned_models"] = len(pruned)
    return applied


def run(*, write: bool, train: bool = True, only: str | None = None, es=None, root: Path | None = None,
        effects: Effects | None = None, now: datetime | None = None) -> list[dict]:
    es = es or writer.learning_client()
    if es is None:
        raise RuntimeError("ES_LEARNING_WRITER_API_KEY lipseste (citire soc-buckets + verdicts-history)")
    root = root or M.models_dir()
    now = as_utc(now or _now())
    cfg = pipelines.load()
    snapshot = M.load_manifest(root)
    warnings = M.invariant_violations(snapshot)
    effects = effects or default_effects(root, write)
    pset = _prompt_set()
    out, plans = [], []
    for p in cfg.pipelines:
        if only and p.id != only:
            continue
        plan: dict = {}
        # Fiecare pipeline pe copia lui: unul cazut la jumatate nu lasa urme in ce se scrie.
        work = json.loads(json.dumps(snapshot, default=str))
        try:
            rep = run_pipeline(es, p, now=now, root=root, manifest=work, effects=effects,
                               train=train, prompt_set=pset, plan=plan)
            if warnings:
                rep["manifest_warnings"] = warnings
            out.append(rep)
            plans.append(plan)
        except Exception as e:  # noqa: BLE001 — un pipeline cazut nu le opreste pe celelalte
            out.append({"pipeline": p.id, "error": f"{type(e).__name__}: {str(e)[:200]}"})
    if write and plans:
        applied = M.update_manifest(root, lambda m: _commit(m, plans, root))
    else:
        applied = [t for plan in plans for t in plan["transitions"]]
    for t in applied:
        effects.transition(t)
    if effects.failed:
        for rep in out:
            rep["effects_failed"] = effects.failed
    return out


def on_human_label(pipeline: str, bucket_doc: dict, label: str, *, now: datetime | None = None,
                   root: Path | None = None, effects: Effects | None = None) -> list[Transition]:
    """Retrogradarea IMEDIATA, la votul omului (sau la decizia asteptata a unui administrator):
    escalate SAU investigate (vechi: attack) pe un grup pe care cascada l-a inchis cat timp modelul
    curent era activ -> activ -> umbra. Si pentru un vot in asteptarea aprobarii (directia sigura).
    Chemata din label_ui; nu ridica exceptii. Citirea, decizia si scrierea se fac sub lacatul
    manifestului, deci nu se pierde in fata rularii orare; garda de la 5 minute verifica oricum
    acelasi declansator (active_stats), daca apelul de aici esueaza."""
    try:
        if decision_value(label) not in ("escalate", "investigate") or not bucket_doc.get("last_closed_at"):
            return []
        root = root or M.models_dir()
        if not (root / "MANIFEST.json").exists():
            return []                        # niciun model: nimic de retrogradat (si nimic de creat pe disc)
        now = as_utc(now or _now())

        def change(manifest: dict) -> list[Transition]:
            active = M.in_state(manifest, pipeline, ModelState.ACTIVE)
            if active is None or not attack_on_closed({**bucket_doc, "votes_attack": 1}, active.state_since):
                return []
            inp = ControllerInput(pipeline=pipeline, now=now, active=active,
                                  shadow=M.in_state(manifest, pipeline, ModelState.SHADOW),
                                  active_stats=ActiveStats(human_attack_on_closed_bucket=True))
            ts = controller.step(inp)
            M.apply_transitions(manifest, ts)
            return ts

        ts = M.update_manifest(root, change)
        if ts:
            effects = effects or default_effects(root, True)
            for t in ts:
                effects.transition(t)
        return ts
    except Exception:  # noqa: BLE001 — votul omului nu are voie sa crape din cauza controlorului
        return []


# ---------------- regresia pe setul de aur ----------------

def probe_healthy(es_metrics, now: datetime | None = None) -> tuple[bool, str]:
    """Ultima sonda LLM (soc-metrics type=llm_probe) e ok, fara esecuri consecutive, recenta.
    Orice nu se poate citi sau intelege = nesanatoasa (regresia nu ruleaza pe presupuneri)."""
    now = as_utc(now or _now())
    try:
        r = es_metrics.search(index=METRICS_IDX, size=1, sort=[{"@timestamp": "desc"}],
                              query={"term": {"type.keyword": "llm_probe"}})
        hits = r["hits"]["hits"]
    except Exception as e:  # noqa: BLE001
        return False, f"sonda necitita: {type(e).__name__}"
    if not hits:
        return False, "nicio sonda"
    d = hits[0].get("_source") or {}
    at = _ts_or_none(d.get("@timestamp"))
    if at is None:
        return False, "sonda fara moment valid"
    age = (now - at).total_seconds() / 60
    if age > PROBE_MAX_AGE_MIN:
        return False, f"sonda veche ({age:.0f} min)"
    if age < -PROBE_MAX_SKEW_MIN:
        return False, f"sonda din viitor ({-age:.0f} min): ceas nesincronizat"
    try:
        failures = int(d.get("consecutive_failures") or 0)
    except (TypeError, ValueError):
        failures = 1
    if d.get("ok") is not True or failures > 0:
        return False, f"sonda esuata: {str(d.get('error'))[:120]}"
    return True, "ok"


def gold_verdict(llm_rows: list[dict], cascade_rows: list[dict]) -> tuple[bool, dict]:
    """Pur. Regresia trece cand: setul nu e gol, Tier 1 semnaleaza toate atacurile din setul de aur
    (niciun FN) si modelul nu ar inchide niciun atac din setul de aur.

    Doua lucruri care NU sunt dovezi si deci pica regresia:
      - o alerta pe care Tier 1 a cazut (model oprit in mijlocul rularii): regression._run_set o
        marcheaza "semnalata", deci un model cazut complet ar da "niciun atac ratat";
      - niciun atac din setul de aur pe regulile acestui pipeline: "nu inchide niciun atac" ar fi
        adevarat fara sa fi fost incercat vreunul."""
    fn = sum(1 for r in llm_rows if r["ground_truth"] == "attack" and not r["flagged"])
    errors = sum(1 for r in llm_rows if r.get("error"))
    attacks = sum(1 for r in cascade_rows if r["ground_truth"] == "attack")
    closed_attacks = sum(1 for r in cascade_rows if r["ground_truth"] == "attack" and r["would_close"])
    closed_benign = sum(1 for r in cascade_rows if r["ground_truth"] == "benign" and r["would_close"])
    details = {"n": len(llm_rows), "llm_fn": fn, "llm_errors": errors, "cascade_n": len(cascade_rows),
               "cascade_attacks": attacks, "cascade_closed_attacks": closed_attacks,
               "cascade_closed_benign": closed_benign,
               "cascade_errors": sum(1 for r in cascade_rows if r.get("error"))}
    return (bool(llm_rows) and fn == 0 and errors == 0 and attacks > 0 and closed_attacks == 0), details


def _gold_items(path: Path) -> list[dict]:
    """Setul de aur, validat: fiecare linie are verdict_id, alerta si eticheta umana. O linie
    stricata opreste regresia (un set citit pe jumatate nu e setul de aur)."""
    items = []
    for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        it = json.loads(line)
        if not isinstance(it, dict) or not isinstance(it.get("alert"), dict) \
                or it.get("ground_truth") not in ("attack", "benign") or not it.get("verdict_id"):
            raise ValueError(f"linia {n} din setul de aur e invalida")
        it["key"] = str(it["verdict_id"])
        items.append(it)
    return items


def _rule_of(alert: dict):
    r = alert.get("kibana.alert.rule.name")
    if r is None:
        k = alert.get("kibana")
        r = (((k if isinstance(k, dict) else {}).get("alert") or {}).get("rule") or {}).get("name")
    return r if isinstance(r, str) else None


def regression_gold(*, write: bool, root: Path | None = None, now: datetime | None = None) -> list[dict]:
    """Setul de aur (data/golden, regression.py export) prin Tier 1 (setul de prompturi curent) si
    prin modelul din umbra/activ al fiecarui pipeline. Ruleaza DOAR cu sonda LLM sanatoasa. Ce nu
    se poate rula apare in raport ca `skipped` sau `error` (iesirea comenzii e atunci 1); nimic nu
    se inregistreaza ca "trecut" fara sa fi rulat."""
    from elasticlab.contracts.learning import ModelDecision
    from elasticlab.core import decision_points as DP
    from elasticlab.eval import regression as RG
    from elasticlab.tier1.fast_path import build_context
    root = root or M.models_dir()
    now = as_utc(now or _now())
    try:
        cfg = pipelines.load()
        manifest = M.load_manifest(root)
    except Exception as e:  # noqa: BLE001
        return [{"error": f"configurare/manifest: {type(e).__name__}: {str(e)[:200]}"}]
    todo = [(p, st, rec) for p in cfg.pipelines for st in (ModelState.SHADOW, ModelState.ACTIVE)
            if (rec := M.in_state(manifest, p.id, st)) is not None]
    if not todo:
        return [{"skipped": "niciun model in umbra sau activ: nimic de verificat"}]
    met = writer._client("ES_READER_API_KEY")
    ok, why = probe_healthy(met, now) if met is not None else (False, "fara ES_READER_API_KEY")
    if not ok:
        return [{"skipped": f"sonda LLM nesanatoasa: {why}"}]
    if not RG.GOLDEN.exists():
        return [{"skipped": "setul de aur lipseste (python regression.py export)"}]
    try:
        items = _gold_items(RG.GOLDEN)
    except Exception as e:  # noqa: BLE001
        return [{"error": f"setul de aur nu se poate citi: {type(e).__name__}: {str(e)[:200]}"}]
    if not items:
        return [{"skipped": "setul de aur e gol"}]
    t1 = RG._run_set(items)
    llm_rows = [{"ground_truth": it["ground_truth"], "flagged": bool((t1.get(it["key"]) or {}).get("flagged")),
                 "error": it["key"] not in t1 or bool(t1[it["key"]].get("error"))} for it in items]
    # Sonda era sanatoasa la inceput; rularea dureaza minute. Daca a cazut intre timp, rezultatul nu
    # se inregistreaza deloc (nici ca trecut, nici ca picat).
    ok, why = probe_healthy(met, _now())
    if not ok:
        return [{"skipped": f"sonda LLM a devenit nesanatoasa in timpul rularii: {why}"}]
    pset = _prompt_set()
    out, records = [], []
    for p, st, rec in todo:
        ext = None
        if p.decision_source == "external" and p.external is not None:
            from elasticlab.tier1.decision_source import ExternalFieldSource
            ext = ExternalFieldSource(p.external, st)
            art, hok = None, ext.model_hash == rec.model_hash
        else:
            art, hok = _artifact(root, rec, p)
        if not hok or (art is None and ext is None):
            out.append({"pipeline": p.id, "model_hash": rec.model_hash, "state": st.value,
                        "skipped": "artefact lipsa, cu alt hash sau pe alta versiune a punctelor de decizie"})
            continue
        rows = []
        for it in items:
            if _rule_of(it["alert"]) not in p.rules:
                continue
            err = False
            try:
                if ext is not None:
                    pr = ext.predict({}, it["alert"])
                else:
                    vals = DP.derive(build_context(it["alert"]), it["alert"], p, list(cfg.network_zones))
                    pr = classifier.predict(art, vals, rec.model_hash)
                would = bool(pr is not None and pr.decision is ModelDecision.BENIGN and not pr.outlier
                             and pr.confidence >= p.thresholds.benign_close)
            except Exception:  # noqa: BLE001 — fara fapte cascada merge la pasul 4 (L6): nu inchide
                would, err = False, True
            rows.append({"ground_truth": it["ground_truth"], "would_close": would, "error": err})
        passed, details = gold_verdict(llm_rows, rows)
        records.append(dict(pipeline=p.id, model_hash=rec.model_hash, prompt_set=pset, passed=passed,
                            at=now, details=details))
        out.append({"pipeline": p.id, "model_hash": rec.model_hash, "state": st.value,
                    "prompt_set": pset, "passed": passed, **details})
    if write and records:
        M.update_manifest(root, lambda m: [M.record_regression(m, **r) for r in records] and None)
        eff = default_effects(root, True)
        for r in out:
            if "passed" in r:
                eff.metric({"@timestamp": now.isoformat(), "type": "cascade_regression", **r})
    return out


def history(pipeline: str, root: Path | None = None) -> list[dict]:
    m = M.load_manifest(root or M.models_dir())
    return [r.model_dump(mode="json") for r in M.records(m, pipeline)]


def rollback_cmd(pipeline: str, model_hash: str, root: Path | None = None, cfg=None,
                 effects: Effects | None = None) -> list[dict]:
    """Comanda omului: revenire la un model anterior (care a mai fost activ, cu hash verificat si pe
    definitia CURENTA a punctelor de decizie — altfel orchestratorul l-ar refuza si manifestul ar
    arata un model "activ" care nu decide nimic). Citire, verificare si scriere sub lacat."""
    root = root or M.models_dir()
    cfg = cfg or pipelines.load()
    p = pipelines.by_id(cfg, pipeline)
    if p is None:
        raise KeyError(f"pipeline necunoscut: {pipeline}")

    def change(m: dict) -> list[Transition]:
        target = M.find(m, pipeline, model_hash)
        if target is not None and target.dp_version != p.decision_points_version:
            raise ValueError(f"modelul e pe versiunea {target.dp_version} a punctelor de decizie, "
                             f"pipeline-ul e la {p.decision_points_version}")
        if target is not None and _artifact(root, target, p)[1] is False:
            raise ValueError("artefactul modelului lipseste, are alt hash sau alte puncte de decizie")
        return M.rollback(root, m, pipeline, model_hash, _now())

    ts = M.update_manifest(root, change)
    eff = effects or default_effects(root, True)
    for t in ts:
        eff.transition(t)
    return [t.model_dump(mode="json") for t in ts]

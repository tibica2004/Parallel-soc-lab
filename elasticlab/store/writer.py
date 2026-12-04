"""SCRIITORUL (faza 24): singurul modul care scrie in Elasticsearch verdicte, audit, urme, cazuri si
grupuri. Restul codului ii da documentul si clientul; un test (tests/test_scriitor_unic.py) verifica
ca nimeni altcineva nu cheama .index/.update/.create pe acesti indici.

Clientul il alege apelantul (cheile sunt scoped si raman cele de azi):
  verdicte, audit, urme   ES_WRITER_API_KEY            (orchestratorul)
  eticheta pe verdict     ES_WRITER_API_KEY            (label_ui, la actiunea omului)
  cazuri                  ES_CASES_WRITER_API_KEY      (store/cases.py)
  grupuri, audit invatare ES_LEARNING_WRITER_API_KEY   (nou: orchestrator, label_ui, tier3)

Nimic de aici nu completeaza ground_truth sau label_source: voturile umane vin gata construite din
eval/labeling.py (singurul loc care le construieste), la actiunea unui om autentificat (L2).
"""
from __future__ import annotations

import os
import random
import time
from datetime import datetime
from typing import Callable

from elasticlab.contracts.learning import BucketKey, CascadeDecision, Consensus, Vote, as_utc
from elasticlab.core.buckets import consensus_fields   # faza 29 (etichete): 3 decizii + aprobare

VERDICTS_IDX = "verdicts-history"
AUDIT_IDX = "soc-audit"
TRACES_IDX = "soc-traces"
CASES_IDX = "soc-cases"
BUCKETS_IDX = "soc-buckets"
LEARNING_AUDIT_IDX = "soc-learning-audit"

MAX_EXAMPLES = 10
MAX_VOTES = 50                # istoricul de voturi pastrat pe grup (ultimul vot al fiecarui om ramane mereu)
MAX_VOTERS = 200              # plasa: atatia oameni diferiti pe un grup nu exista; peste, votul e refuzat
MAX_EXAMPLE_FIELDS = 8
MAX_EXAMPLE_VALUE = 300
RMW_RETRIES = 6
RMW_BACKOFF_S = 0.05


# ---------------- clientii ----------------

def _client(var: str, timeout: int = 30):
    key = os.environ.get(var)
    if not key:
        return None
    from elasticsearch import Elasticsearch
    return Elasticsearch(os.environ.get("ES_URL", "http://localhost:9200"), api_key=key,
                         request_timeout=timeout)


def verdict_client():
    return _client("ES_WRITER_API_KEY")


def learning_client():
    return _client("ES_LEARNING_WRITER_API_KEY", 20)


# ---------------- verdicte, audit, urme, cazuri ----------------

def index_verdict(es, doc: dict, doc_id: str | None = None) -> str:
    """Fara doc_id: document nou (ca inainte). Cu doc_id (faza 29): o singura data per caz, vezi
    _put_once; un verdict deja etichetat de om NU se suprascrie."""
    if doc_id is None:
        es.index(index=VERDICTS_IDX, document=doc)
        return "created"
    return _put_once(es, VERDICTS_IDX, doc_id, doc,
                     keep=lambda cur: cur.get("ground_truth") is not None or bool(cur.get("label_source")))


def index_audit(es, doc: dict, doc_id: str | None = None) -> str:
    if doc_id is None:
        es.index(index=AUDIT_IDX, document=doc)
        return "created"
    return _put_once(es, AUDIT_IDX, doc_id, doc, keep=lambda cur: False)


# faza 29 (llm-fiabil): verdict dublat cand cadea scrierea auditului (pas-28, "Gasit si NEREPARAT").
# Orchestratorul da acum un identificator DETERMINIST per caz (cheia cazului + prima alerta):
# reluarea unui caz al carui audit a cazut scrie PESTE verdictul orfan (acelasi _id), nu alaturi.
# Prima scriere: op_type=create; documentul exista deja -> recitit si inlocuit conditionat
# (if_seq_no), afara de cazul in care `keep` il protejeaza (eticheta umana: principiul 5).
def _put_once(es, index: str, doc_id: str, doc: dict, keep: Callable[[dict], bool]) -> str:
    from elasticsearch import ConflictError
    try:
        es.index(index=index, id=doc_id, document=doc, op_type="create")
        return "created"
    except ConflictError:
        pass
    cur = es.get(index=index, id=doc_id)
    if keep(cur.get("_source") or {}):
        return "kept"
    es.index(index=index, id=doc_id, document=doc, if_seq_no=cur["_seq_no"],
             if_primary_term=cur["_primary_term"])
    return "replaced"


def index_trace(es, doc: dict) -> None:
    es.index(index=TRACES_IDX, document=doc)


def write_case(es, case_id: str, doc: dict, *, seq_no: int | None = None,
               primary_term: int | None = None, refresh: str | None = None) -> None:
    """Scrierea unui caz, NICIODATA oarba: cu (seq_no, primary_term) ale documentului citit (scrie
    doar daca nimeni nu l-a schimbat intre timp) sau, fara ele, doar ca document NOU
    (op_type=create). In ambele cazuri o scriere concurenta da ConflictError, pe care
    store/cases._rmw o reia pe documentul proaspat. Inainte era un `index` simplu: omul care
    inchidea cazul si orchestratorul care ii adauga un verdict isi stergeau unul altuia scrierea.
    `refresh="wait_for"` doar pe calea omului (inchiderea se vede imediat in lista)."""
    kw: dict = {"refresh": refresh} if refresh else {}
    if seq_no is None or primary_term is None:
        es.index(index=CASES_IDX, id=case_id, document=doc, op_type="create", **kw)
    else:
        es.index(index=CASES_IDX, id=case_id, document=doc, if_seq_no=seq_no,
                 if_primary_term=primary_term, **kw)


def update_verdict_label(es, doc_id: str, fields: dict, *, seq_no: int, primary_term: int) -> None:
    """Eticheta omului pe un verdict (campurile vin din labeling.build_label_update). Control de
    concurenta: doua etichetari simultane nu se calca (ConflictError urca la interfata)."""
    es.update(index=VERDICTS_IDX, id=doc_id, doc=fields, if_seq_no=seq_no,
              if_primary_term=primary_term)


def index_learning_audit(es, doc: dict) -> None:
    es.index(index=LEARNING_AUDIT_IDX, document=doc)


# ---------------- grupuri (soc-buckets) ----------------

def _rmw(es, bucket_id: str, change: Callable[[dict | None], dict | None],
         refresh: str | None = None) -> dict | None:
    """Citeste-modifica-scrie cu control de concurenta (orchestratorul numara, omul voteaza, in
    acelasi timp). `change(None)` = documentul nu exista; intoarce None = nu scrie nimic.
    `refresh="wait_for"`: apelul se intoarce abia cand scrierea e vizibila la cautare (caile
    omului: vot, decizie asteptata). Calea de volum a orchestratorului (observe_bucket) ramane
    fara: ar astepta pana la o secunda pe fiecare caz."""
    kw: dict = {"refresh": refresh} if refresh else {}
    from elasticsearch import ConflictError, NotFoundError
    for attempt in range(RMW_RETRIES):
        if attempt:
            # Pauza scurta cu zgomot: orchestratorul si omul care se calca pe acelasi grup nu
            # reincearca in acelasi ritm (altfel votul omului poate pierde toate incercarile).
            time.sleep(RMW_BACKOFF_S * attempt * (0.5 + random.random()))
        try:
            got = es.get(index=BUCKETS_IDX, id=bucket_id)
            cur, seq = got["_source"], (got["_seq_no"], got["_primary_term"])
        except NotFoundError:
            cur, seq = None, None
        new = change(None if cur is None else dict(cur))
        if new is None:
            return cur
        try:
            if seq is None:
                es.index(index=BUCKETS_IDX, id=bucket_id, document=new, op_type="create", **kw)
            else:
                es.index(index=BUCKETS_IDX, id=bucket_id, document=new,
                         if_seq_no=seq[0], if_primary_term=seq[1], **kw)
            return new
        except ConflictError:
            continue
    raise RuntimeError(f"grupul {bucket_id}: prea multe conflicte de scriere")


def _parse_ts(v) -> datetime | None:
    """Un moment din document (ISO, cu Z sau cu decalaj, sau naiv = UTC) ca datetime UTC."""
    try:
        return as_utc(datetime.fromisoformat(str(v).replace("Z", "+00:00")))
    except (TypeError, ValueError):
        return None


def _vote_obj(x: dict) -> Vote:
    at = _parse_ts(x.get("at"))
    if at is None:
        raise ValueError("vot fara moment valid")
    return Vote(user=x["user"], label=x["label"], at=at, notes=(x.get("notes") or "")[:500],
                approval=x.get("approval"))        # faza 29 (etichete): None = conteaza


def _valid_votes(raw) -> list[tuple[dict, Vote]]:
    """Voturile din document care se pot citi. Un vot stricat (scris de alta versiune sau de mana)
    nu blocheaza pentru totdeauna votul pe acel grup: e sarit, restul conteaza."""
    out = []
    for x in raw or []:
        try:
            out.append((x, _vote_obj(x)))
        except Exception:  # noqa: BLE001
            continue
    return out


def _compact_votes(pairs: list[tuple[dict, Vote]]) -> list[dict]:
    """Limiteaza istoricul FARA sa piarda votul curent al cuiva: ultimul vot al fiecarui om ramane
    mereu; din voturile inlocuite se pastreaza cele mai noi, cat incape in MAX_VOTES. (Taierea
    simpla a celor mai vechi voturi ar scoate din consens un om care a votat demult o singura data.)"""
    order = sorted(range(len(pairs)), key=lambda i: (pairs[i][1].at, pairs[i][1].user, i))
    latest: dict[str, int] = {}
    counted: dict[str, int] = {}          # faza 29 (etichete): si ultimul vot care CONTEAZA al fiecarui om
    for i in order:
        latest[pairs[i][1].user] = i
        if pairs[i][1].counts:
            counted[pairs[i][1].user] = i
    keep = set(latest.values()) | set(counted.values())
    room = max(0, MAX_VOTES - len(keep))
    old = [i for i in order if i not in keep]
    keep |= set(old[len(old) - room:] if room else [])
    return [pairs[i][0] for i in order if i in keep]


def _system_view(d: CascadeDecision, at: datetime) -> dict:
    p = d.prediction
    return {"step": d.step.value, "would_close": d.would_close, "applied": d.applied,
            "control_sample": d.control_sample, "mode": d.mode.value,
            "decision": p.decision.value if p else None, "confidence": p.confidence if p else None,
            "p_attack": p.p_attack if p else None, "outlier": p.outlier if p else None,
            "model_hash": p.model_hash if p else None,
            "model_state": d.model_state.value if d.model_state else None, "at": at.isoformat()}


def observe_bucket(es, key: BucketKey, decision: CascadeDecision, *, at: datetime, alert_count: int,
                   examples: list[dict], chain_id: str | None,
                   final_classification: str | None) -> dict | None:
    """Un caz nou a cazut in grup: contor, prima/ultima aparitie, exemple (doar referinte), ce a
    decis sistemul (ascuns in interfata pana la etichetare). NU atinge voturile: o alerta care cade
    intr-un grup etichetat nu primeste eticheta (L2)."""
    at = as_utc(at)
    iso = at.isoformat()

    def change(cur: dict | None) -> dict:
        doc = cur or {"bucket_id": key.bucket_id, "pipeline": key.pipeline,
                      "dp_version": key.dp_version, "values": key.values, "count": 0,
                      "first_seen": iso, "votes": [], "consensus": Consensus.NONE.value,
                      "votes_attack": 0, "votes_benign": 0, "cascade_closed": 0,
                      "control_samples": 0, "examples": []}
        doc["count"] = int(doc.get("count", 0)) + max(1, alert_count)
        # Comparatie pe MOMENTE, nu pe siruri: "…Z", "…+00:00", "…+02:00" si fractiunile de secunda
        # nu se ordoneaza corect ca text. Un moment necitibil in document e inlocuit cu cel de acum.
        last, first = _parse_ts(doc.get("last_seen")), _parse_ts(doc.get("first_seen"))
        doc["last_seen"] = max(at, last or at).isoformat()
        doc["first_seen"] = min(at, first or at).isoformat()
        ex = [{**{str(k)[:40]: (v if isinstance(v, (int, float, bool, type(None))) else str(v)[:MAX_EXAMPLE_VALUE])
                  for k, v in list(e.items())[:MAX_EXAMPLE_FIELDS]},
               "chain_id": chain_id, "final_classification": final_classification, "at": iso}
              for e in examples[:3] if isinstance(e, dict)]
        doc["examples"] = (ex + list(doc.get("examples") or []))[:MAX_EXAMPLES]
        doc["system"] = _system_view(decision, at)
        if decision.applied:
            doc["cascade_closed"] = int(doc.get("cascade_closed", 0)) + 1
            doc["last_closed_at"] = iso
        if decision.control_sample:
            doc["control_samples"] = int(doc.get("control_samples", 0)) + 1
        return doc

    return _rmw(es, key.bucket_id, change)


HUMAN_REFRESH = "wait_for"    # scrierile omului se vad la cautarea urmatoare (liste, cifre, antrenare)


def add_bucket_vote(es, bucket_id: str, vote: dict, *, refresh: str | None = HUMAN_REFRESH) -> dict | None:
    """Votul unui om (dictionarul din labeling.build_bucket_vote). Recalculeaza consensul din
    ultimul vot al fiecarui om. Grupul trebuie sa existe (se voteaza ce s-a vazut).
    `refresh=None` doar cand apelantul voteaza mai multe grupuri la rand si asteapta o singura
    data, la ultimul (un refresh le face vizibile pe toate cele dinainte)."""
    v = _vote_obj(vote)                    # votul nou trebuie sa fie valid; altfel eroarea urca

    def change(cur: dict | None) -> dict | None:
        if cur is None:
            return None
        pairs = _valid_votes(cur.get("votes")) + [(vote, v)]
        if len({p[1].user for p in pairs}) > MAX_VOTERS:
            raise ValueError("prea multi votanti pe un grup")
        # Faza 27: decizia asteptata (pusa de un administrator) ramane decizia finala; votul
        # majoritar se pastreaza separat, ca sa se vada cand oamenii nu sunt de acord cu ea.
        cur.update(votes=_compact_votes(pairs),
                   **consensus_fields([p[1] for p in pairs], (cur.get("override") or {}).get("label")),
                   labeled_at=v.at.isoformat())
        return cur

    return _rmw(es, bucket_id, change, refresh)


def set_bucket_override(es, bucket_id: str, override: dict | None, *, at: datetime,
                        refresh: str | None = HUMAN_REFRESH) -> dict | None:
    """Decizia asteptata pe grup (faza 27; "overwrite" in Arcanna): dictionarul construit de
    labeling.build_bucket_override, la actiunea unui administrator autentificat, sau None = se
    scoate si decizia finala revine la votul majoritar. Voturile nu se ating; istoricul ramane.

    Ce inseamna pentru restul sistemului (campul `consensus` e decizia FINALA peste tot):
      - antrenarea (store/buckets.labeled) si pasul 2 al cascadei citesc `consensus`, deci vad
        decizia asteptata, nu votul majoritar (pastrat in `consensus_votes`);
      - o decizie asteptata "attack" pe un grup inchis de cascada retrogradeaza modelul activ, la
        fel ca un vot attack (tier3/learning.attack_on_closed), chiar daca nu exista niciun vot;
      - un vot attack ramane declansator de retrogradare si sub o decizie asteptata "benign"."""
    if override is not None:
        _vote_obj(override)                # acelasi contract ca votul: om valid, attack|benign, moment
    at = as_utc(at)

    def change(cur: dict | None) -> dict | None:
        if cur is None:
            return None
        fields = consensus_fields([p[1] for p in _valid_votes(cur.get("votes"))],
                                  (override or {}).get("label"))
        hist = list(cur.get("override_history") or [])
        if cur.get("override"):
            hist.append({**cur["override"], "replaced_at": at.isoformat()})
        cur["override_history"] = hist[-MAX_VOTES:]
        if override is None:
            cur.pop("override", None)
        else:
            cur["override"] = override
        cur.update(**fields, labeled_at=at.isoformat())
        return cur

    return _rmw(es, bucket_id, change, refresh)


def set_bucket_tier2(es, bucket_id: str, *, summary: str, chain_id: str | None, at: datetime) -> dict | None:
    """Rezumatul Tier 2 in pagina grupului. Nu devine eticheta (nu atinge voturile)."""
    def change(cur: dict | None) -> dict | None:
        if cur is None:
            return None
        cur["tier2_summary"] = {"text": summary[:2000], "chain_id": chain_id, "at": at.isoformat()}
        return cur

    return _rmw(es, bucket_id, change)


# ---------------- faza 29 (etichete): aprobarea feedback-ului ----------------

MAX_APPROVAL_LOG = 100


def review_bucket_vote(es, bucket_id: str, vote_id: str, review: dict, *,
                       refresh: str | None = HUMAN_REFRESH) -> tuple[dict | None, str]:
    """Aprobarea / respingerea unui vot in asteptare (FEEDBACK_APPROVAL=on). `review` vine gata
    construit din eval/labeling.build_vote_review, la actiunea unui ADMINISTRATOR autentificat (alt
    om decat votantul). Recalculeaza consensul: doar voturile aprobate conteaza. Urma: campurile
    `approval`, `reviewed_by`, `reviewed_at` pe vot si o intrare in `approval_log` pe grup.

    Intoarce (document, rezultat): rezultat = "ok" | "missing" (grupul nu exista) | "no_vote"
    (niciun vot cu acest identificator) | "not_pending" (deja aprobat/respins, sau acelasi om a votat
    din nou intre timp: votul nou il inlocuieste) | "self" (votul administratorului insusi: patru ochi)."""
    state = review.get("approval")
    if state not in ("approved", "rejected") or not review.get("reviewed_by") or not review.get("reviewed_at"):
        raise ValueError("revizuire invalida")
    out = {"result": "missing"}

    def change(cur: dict | None) -> dict | None:
        if cur is None:
            out["result"] = "missing"
            return None
        votes = [dict(x) for x in (cur.get("votes") or []) if isinstance(x, dict)]
        hit = next((x for x in votes if x.get("vote_id") == vote_id), None)
        if hit is None:
            out["result"] = "no_vote"
            return None
        mine = _parse_ts(hit.get("at"))
        newer = any(x is not hit and x.get("user") == hit.get("user") and mine is not None
                    and (_parse_ts(x.get("at")) or mine) > mine for x in votes)
        if hit.get("approval") != "pending" or newer:
            out["result"] = "not_pending"
            return None
        if hit.get("user") == review["reviewed_by"]:
            out["result"] = "self"
            return None
        hit.update(approval=state, reviewed_by=review["reviewed_by"], reviewed_at=review["reviewed_at"],
                   review_notes=(review.get("notes") or "")[:500])
        pairs = _valid_votes(votes)
        log = list(cur.get("approval_log") or [])
        log.append({"vote_id": vote_id, "user": hit.get("user"), "label": hit.get("label"),
                    "approval": state, "reviewed_by": review["reviewed_by"],
                    "reviewed_at": review["reviewed_at"]})
        cur.update(votes=votes, approval_log=log[-MAX_APPROVAL_LOG:],
                   **consensus_fields([p[1] for p in pairs], (cur.get("override") or {}).get("label")),
                   labeled_at=review["reviewed_at"])
        out["result"] = "ok"
        return cur

    doc = _rmw(es, bucket_id, change, refresh)
    return (doc if out["result"] == "ok" else None), out["result"]

# ---------------- faza 29 (waf-generare): regulile WAF (soc-waf-rules) ----------------
# Un document per regula (_id = proposal_id) + un contor al id-urilor (_id = WAF_COUNTER_ID).
# Scrieri DOAR conditionate, ca la soc-cases: create pentru documente noi, if_seq_no/if_primary_term
# pentru schimbari (omul care aproba si Tier 3 care masoara nu isi sterg unul altuia scrierea).
# Cheia: ES_WAF_WRITER_API_KEY (pasul admin; scris in docs/pasi/pas-29-waf-generare.md).
WAF_RULES_IDX = "soc-waf-rules"
WAF_COUNTER_ID = "rule-id-counter"
WAF_METRICS_IDX = "soc-metrics"
# Ultimul id pe care il da alocarea: 9299989 e canarul testului de livrare, 9299990..9299999 sunt ale
# tintei (preambulul never_block, senzorul). = tier3/waf_render.RULE_ID_ALLOC_MAX.
WAF_RULE_ID_ALLOC_MAX = 9_299_988


def waf_client():
    key = os.environ.get("ES_WAF_WRITER_API_KEY") or ""
    if not key or key.startswith("CHANGE_ME"):
        return None
    return _client("ES_WAF_WRITER_API_KEY")


def create_waf_rule(es, proposal_id: str, doc: dict, *, refresh: str | None = None) -> None:
    """Regula noua: doar ca document NOU (op_type=create). Acelasi proposal_id de doua ori = ConflictError."""
    kw: dict = {"refresh": refresh} if refresh else {}
    es.index(index=WAF_RULES_IDX, id=proposal_id, document=doc, op_type="create", **kw)


def update_waf_rule(es, proposal_id: str, doc: dict, *, seq_no: int, primary_term: int,
                    refresh: str | None = None) -> None:
    """Schimbarea unei reguli citite: scrie doar daca nimeni n-a schimbat-o intre timp
    (altfel ConflictError, pe care apelantul o reia pe documentul proaspat sau o arata omului)."""
    kw: dict = {"refresh": refresh} if refresh else {}
    es.index(index=WAF_RULES_IDX, id=proposal_id, document=doc, if_seq_no=seq_no,
             if_primary_term=primary_term, **kw)


def allocate_waf_rule_id(es, floor: int, *, now: datetime) -> int:
    """Urmatorul id de regula, MONOTON si niciodata refolosit: max(contor, floor) + 1, scris
    conditionat in documentul contor (doua alocari simultane nu pot primi acelasi id). `floor` =
    cel mai mare rule_id din index (store/waf_rules.max_rule_id), deci un contor pierdut nu
    reintroduce id-uri deja date (regulile expirate/respinse raman in index)."""
    from elasticsearch import ConflictError, NotFoundError

    from elasticlab.contracts.waf import WAF_RULE_ID_MIN
    for attempt in range(RMW_RETRIES):
        if attempt:
            time.sleep(RMW_BACKOFF_S * attempt * (0.5 + random.random()))
        try:
            got = es.get(index=WAF_RULES_IDX, id=WAF_COUNTER_ID)
            cur, seq = int(got["_source"].get("last_id") or 0), (got["_seq_no"], got["_primary_term"])
        except NotFoundError:
            cur, seq = 0, None
        nxt = max(cur, int(floor), WAF_RULE_ID_MIN - 1) + 1
        if nxt > WAF_RULE_ID_ALLOC_MAX:
            raise RuntimeError("intervalul de id-uri WAF s-a epuizat")
        doc = {"kind": "counter", "last_id": nxt, "updated_at": as_utc(now).isoformat()}
        try:
            if seq is None:
                es.index(index=WAF_RULES_IDX, id=WAF_COUNTER_ID, document=doc, op_type="create")
            else:
                es.index(index=WAF_RULES_IDX, id=WAF_COUNTER_ID, document=doc,
                         if_seq_no=seq[0], if_primary_term=seq[1])
            return nxt
        except ConflictError:
            continue
    raise RuntimeError("contorul id-urilor WAF: prea multe conflicte de scriere")


def index_waf_metrics(es, doc: dict) -> None:
    """Rezumatul unei rulari WAF (type=waf_cycle) in soc-metrics."""
    es.index(index=WAF_METRICS_IDX, document=doc)

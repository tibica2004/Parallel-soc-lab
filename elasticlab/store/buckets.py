"""Citirea grupurilor (soc-buckets), faza 24. Scrierile trec prin store/writer.py.

Interogari Query DSL cu term/filter (principiul 3); identificatorii de grup sunt validati inainte.
"""
from __future__ import annotations

import re
from datetime import datetime

from elasticlab.contracts.learning import BUCKET_ID_RE, Consensus, LabeledBucket, as_utc
from elasticlab.core.buckets import label_priority
from elasticlab.store.writer import BUCKETS_IDX

QUEUE_FETCH = 500


def valid_id(bucket_id: str) -> bool:
    return bool(re.match(BUCKET_ID_RE, bucket_id or ""))


def load(es, bucket_id: str) -> dict | None:
    if es is None or not valid_id(bucket_id):
        return None
    from elasticsearch import NotFoundError
    try:
        return es.get(index=BUCKETS_IDX, id=bucket_id)["_source"]
    except NotFoundError:
        return None


def consensus_of(doc: dict | None, dp_version: int | None = None) -> Consensus:
    """Consensul valid: doar pe versiunea curenta a punctelor de decizie."""
    if not doc or (dp_version is not None and doc.get("dp_version") != dp_version):
        return Consensus.NONE
    try:
        return Consensus(doc.get("consensus") or "none")
    except ValueError:
        return Consensus.NONE


def _ts(s) -> datetime:
    return as_utc(datetime.fromisoformat(str(s).replace("Z", "+00:00")))


LABELED_FETCH = 5000


def total_hits(resp: dict, fetched: int) -> int:
    """Numarul total de potriviri dintr-un raspuns de cautare (cu track_total_hits), sau cate s-au
    primit cand raspunsul nu il da."""
    t = (resp.get("hits") or {}).get("total")
    if isinstance(t, dict):
        t = t.get("value")
    return int(t) if isinstance(t, int) and not isinstance(t, bool) else fetched


def labeled_info(es, pipeline: str, dp_version: int, size: int = LABELED_FETCH
                 ) -> tuple[list[LabeledBucket], dict]:
    """Grupurile cu decizie finala umana attack/benign (exemplele de antrenare, L3) si ce s-a
    pierdut pe drum: `total` potriviri, `fetched` citite, `truncated` (limita de citire atinsa:
    antrenarea ar fi pe o parte din etichete), `skipped` (documente stricate, sarite).

    `consensus` e decizia FINALA: decizia asteptata a unui administrator (faza 27) daca exista,
    altfel votul majoritar. Egalitatea si lipsa votului nu intra."""
    r = es.search(index=BUCKETS_IDX, size=size, track_total_hits=True, query={"bool": {"filter": [
        {"term": {"pipeline": pipeline}}, {"term": {"dp_version": dp_version}},
        {"terms": {"consensus": ["attack", "benign"]}}]}}, sort=[{"bucket_id": "asc"}])
    hits = r["hits"]["hits"]
    out, skipped = [], 0
    for h in hits:
        d = h["_source"]
        try:
            if d.get("pipeline") != pipeline or d.get("dp_version") != dp_version:
                raise ValueError("grup din alt pipeline / alta versiune")
            out.append(LabeledBucket(bucket_id=d["bucket_id"], values=d["values"], label=d["consensus"],
                                     first_seen=_ts(d["first_seen"]), last_seen=_ts(d["last_seen"]),
                                     count=int(d.get("count") or 0)))
        except Exception:  # noqa: BLE001 — un document stricat nu intra la antrenare (dar se numara)
            skipped += 1
    total = total_hits(r, len(hits))
    return out, {"total": total, "fetched": len(hits), "skipped": skipped,
                 "truncated": total > len(hits) or len(hits) >= size}


def labeled(es, pipeline: str, dp_version: int, size: int = LABELED_FETCH) -> list[LabeledBucket]:
    """Doar exemplele (vezi labeled_info)."""
    return labeled_info(es, pipeline, dp_version, size)[0]


def queue(es, pipeline: str | None = None, size: int = 50) -> list[dict]:
    """Coada de etichetare: grupurile fara consens (nevotate sau la egalitate), ordonate de COD
    dupa incertitudine x volum (core.buckets.label_priority)."""
    filt: list[dict] = [{"terms": {"consensus": ["none", "tie"]}}]
    if pipeline:
        filt.append({"term": {"pipeline": pipeline}})
    r = es.search(index=BUCKETS_IDX, size=QUEUE_FETCH, query={"bool": {"filter": filt}},
                  sort=[{"count": "desc"}, {"bucket_id": "asc"}])
    rows = []
    for h in r["hits"]["hits"]:
        d = h["_source"]
        sysv = d.get("system") or {}
        d["_priority"] = label_priority(int(d.get("count") or 0), sysv.get("p_attack"),
                                        bool(sysv.get("outlier")))
        rows.append(d)
    rows.sort(key=lambda d: (-d["_priority"], d.get("bucket_id", "")))
    return rows[:size]


def user_voted(doc: dict, user: str) -> bool:
    return any(v.get("user") == user for v in (doc.get("votes") or []))


VIEWS = ("queue", "decided", "all")
LIST_FETCH = 2000


# Campurile de care au nevoie cifrele de ansamblu (core/feedback_stats, pagina pipeline-ului).
# Raman pe dinafara exemplele, rezumatul Tier 2, valorile punctelor de decizie, istoricul deciziilor
# asteptate si notele voturilor: pana la LIST_FETCH documente intregi pe pipeline insemnau zeci de
# MB cititi si tinuti in memorie la fiecare recalculare.
AGGREGATE_SOURCE = {
    "includes": ["bucket_id", "pipeline", "dp_version", "count", "consensus", "consensus_votes",
                 "cascade_closed", "control_samples", "votes_attack", "votes_benign", "votes",
                 "override", "system", "first_seen", "last_seen", "labeled_at"],
    "excludes": ["votes.notes"],
}


def listing_info(es, pipeline: str | None = None, view: str = "all", size: int | None = None,
                 aggregate: bool = False) -> tuple[list[dict], dict]:
    """Faza 27: grupurile unui pipeline (sau toate), pentru pagina de feedback si pentru cifrele de
    ansamblu. view: queue = fara decizie finala, decided = cu decizie, all. Cele mai recente primele.

    `aggregate=True` cere doar campurile din AGGREGATE_SOURCE (cifrele de ansamblu). Al doilea
    element spune ce s-a pierdut: `total` potriviri, `fetched` citite, `limit` plafonul cerut si
    `truncated` (plafonul atins: cifrele sunt pe cele mai recente `fetched` grupuri, nu pe toate)."""
    size = LIST_FETCH if size is None else size
    filt: list[dict] = []
    if view == "queue":
        filt.append({"terms": {"consensus": ["none", "tie"]}})
    elif view == "decided":
        filt.append({"terms": {"consensus": ["attack", "benign"]}})
    if pipeline:
        filt.append({"term": {"pipeline": pipeline}})
    kw: dict = {"source": AGGREGATE_SOURCE} if aggregate else {}
    r = es.search(index=BUCKETS_IDX, size=size, query={"bool": {"filter": filt}},
                  sort=[{"last_seen": "desc"}, {"bucket_id": "asc"}], track_total_hits=True, **kw)
    hits = r["hits"]["hits"]
    total = total_hits(r, len(hits))
    return [h["_source"] for h in hits], {"total": total, "fetched": len(hits), "limit": size,
                                          "truncated": total > len(hits) or len(hits) >= size}


def listing(es, pipeline: str | None = None, view: str = "all", size: int | None = None) -> list[dict]:
    """Doar documentele (intregi); vezi listing_info."""
    return listing_info(es, pipeline, view, size)[0]

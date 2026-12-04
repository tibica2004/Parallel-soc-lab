"""
POZITIE PERSISTENTA a orchestratorului.

Tine minte, in Elasticsearch, momentul ultimei alerte procesate. La repornire,
ciclul continua exact de acolo — nu reproceseaza tot, nu sare peste ce a aparut
cat era oprit.

De ce in Elasticsearch, nu intr-un fisier: daca muti orchestratorul pe alta
masina, pozitia vine cu el. Scrie cu cheia de writer (indexul soc-state e in
permisiunile ei).

O SINGURA instanta. Faza 29 (llm-fiabil): cursorul, cheile vazute si coada de
amanare se scriu CONDITIONAT (if_seq_no / if_primary_term de la ultima citire sau
scriere; document nou = op_type=create). Un al doilea orchestrator care scrie
intre timp produce un conflict: scrierea NU se face, se ridica StateConflict,
ciclul e eroare si omul e paginat (orchestrator). Inainte, doua instante isi
suprascriau in tacere pozitia si judecau aceleasi alerte de doua ori.

Un mic decalaj (LAG) in urma prezentului acopera intarzierea de indexare: o
alerta poate ajunge in index cu cateva secunde dupa @timestamp-ul ei, deci nu
citim pana in "acum", ci pana in "acum - LAG".
"""

from __future__ import annotations

import os
from datetime import datetime, timedelta, timezone

from elasticsearch import ConflictError, Elasticsearch, NotFoundError

STATE_IDX = "soc-state"
CURSOR_ID = "orchestrator-cursor"
SEEN_ID = "orchestrator-seen"
DEFERRED_ID = "orchestrator-deferred"     # faza 29: coada de amanare (model cazut / bugetul ciclului)
LAG_SECONDS = 30          # marja pentru intarzierea de indexare
DEFAULT_LOOKBACK_MIN = 15  # de unde pornim la prima rulare, daca nu exista pozitie


class StateConfigError(RuntimeError):
    """Configurare lipsa (nu o pana trecatoare): asteptarea nu o rezolva."""


class StateConflict(RuntimeError):
    """Faza 29: documentul din soc-state a fost scris de altcineva intre citirea si scrierea
    noastra (alt orchestrator pornit in paralel). Scrierea NU s-a facut."""


# Versiunea (seq_no, primary_term) cunoscuta a fiecarui document, de la ultima citire/scriere.
# _MISSING = documente citite si negasite (prima scriere se face cu op_type=create).
# Un client care nu intoarce versiunea (falsuri de test vechi) lasa scrierea neconditionata, ca
# inainte; Elasticsearch real o intoarce mereu.
_VERSIONS: dict[str, tuple[int, int]] = {}
_MISSING: set[str] = set()
_STALE: set[str] = set()       # dupa un conflict: urmatoarea scriere reciteste intai versiunea


def _remember(doc_id: str, resp) -> None:
    try:
        sq, pt = resp.get("_seq_no"), resp.get("_primary_term")
    except AttributeError:
        sq = pt = None
    _MISSING.discard(doc_id)
    if isinstance(sq, int) and isinstance(pt, int):
        _VERSIONS[doc_id] = (sq, pt)
    else:
        _VERSIONS.pop(doc_id, None)


def _get(doc_id: str) -> dict | None:
    """Documentul (sau None daca lipseste); tine minte versiunea. Alte erori urca."""
    try:
        r = _writer().get(index=STATE_IDX, id=doc_id)
    except NotFoundError:
        _VERSIONS.pop(doc_id, None)
        _MISSING.add(doc_id)
        return None
    _remember(doc_id, r)
    return r["_source"]


def _put(doc_id: str, document: dict) -> None:
    """Scriere conditionata pe versiunea cunoscuta. Conflict -> StateConflict (nu se scrie)."""
    if doc_id in _STALE:
        _STALE.discard(doc_id)
        _get(doc_id)
    cond: dict = {}
    if doc_id in _VERSIONS:
        cond = {"if_seq_no": _VERSIONS[doc_id][0], "if_primary_term": _VERSIONS[doc_id][1]}
    elif doc_id in _MISSING:
        cond = {"op_type": "create"}
    try:
        r = _writer().index(index=STATE_IDX, id=doc_id, document=document, **cond)
    except ConflictError as e:
        _VERSIONS.pop(doc_id, None)
        _MISSING.discard(doc_id)
        _STALE.add(doc_id)
        raise StateConflict(f"soc-state/{doc_id} a fost scris de alta instanta intre citire si "
                            "scriere; scrierea NU s-a facut") from e
    _remember(doc_id, r)


def reset_versions() -> None:
    """Pentru teste si pentru o reincarcare completa."""
    _VERSIONS.clear()
    _MISSING.clear()
    _STALE.clear()


_CLIENT: tuple[str, str, Elasticsearch] | None = None


def _writer() -> Elasticsearch:
    """Clientul de scriere al pozitiei, construit O DATA (pe adresa + cheie). Inainte se construia
    unul nou la fiecare apel (3-4 pe ciclu, niciodata inchise): conexiune noua de fiecare data si
    pool-uri lasate in seama colectorului, saptamani la rand. Reincercarile sunt cele implicite
    ale clientului (3, la erori de conexiune si 429/502/503/504); scrierile de aici au _id fix
    (cursor, chei vazute), deci o reincercare nu dubleaza nimic."""
    global _CLIENT
    key = os.environ.get("ES_WRITER_API_KEY")
    if not key:
        raise StateConfigError("ES_WRITER_API_KEY lipseste — pozitia are nevoie de cheia de scriere")
    url = os.environ.get("ES_URL", "http://localhost:9200")
    if _CLIENT is None or _CLIENT[:2] != (url, key):
        _CLIENT = (url, key, Elasticsearch(url, api_key=key, request_timeout=30, max_retries=3))
    return _CLIENT[2]


def load_cursor() -> datetime:
    """Momentul de la care sa citim alertele. Prima data (documentul lipseste): acum - DEFAULT_LOOKBACK.

    "Lipsa" nu e "eroare": un 403 sau un timeout tranzitoriu pe soc-state ridica exceptia mai
    departe; run_positioned o prinde ca eroare de ciclu (ciclul se sare, cursorul nu se muta).
    Inainte, orice exceptie intorcea now-15min si save_cursor(until) pierdea definitiv alertele
    dintre cursorul real si now-15min."""
    doc = _get(CURSOR_ID)
    if doc is None:
        return datetime.now(timezone.utc) - timedelta(minutes=DEFAULT_LOOKBACK_MIN)
    return datetime.fromisoformat(doc["last_ts"].replace("Z", "+00:00"))


def save_cursor(ts: datetime) -> None:
    """Salveaza pozitia. `ts` = @timestamp-ul ultimei alerte procesate. Conditionat pe versiunea
    citita de load_cursor la inceputul ciclului (faza 29): alta instanta -> StateConflict."""
    _put(CURSOR_ID, {"last_ts": ts.isoformat(), "updated_at": datetime.now(timezone.utc).isoformat()})


def window_end() -> datetime:
    """Capatul de sus al ferestrei de citit: prezentul minus marja de indexare."""
    return datetime.now(timezone.utc) - timedelta(seconds=LAG_SECONDS)


# --------------------------------------------------------------------------
# Cheile de deduplicare, langa cursor. Fara ele, la fiecare repornire a
# serviciului findings-urile din ultima ora ar trece iar prin calea lenta.
# Fiecare cheie are momentul (epoch) cand a fost marcata, pentru expirare.
# Lista e ordonata: cele mai vechi primele (ordinea din BoundedSeen).
# --------------------------------------------------------------------------


def load_seen() -> list[tuple[str, float]]:
    """Cheile salvate. Documentul lipseste (prima rulare) -> lista goala.

    "Lipsa" nu e "eroare" (ca la load_cursor): un timeout sau un ES inca nepornit ridica exceptia
    mai departe, iar orchestratorul asteapta la pornire (wait_for_state). Inainte, orice esec
    intorcea lista goala; dupa un reboot (ES-ul din Docker porneste dupa serviciu) memoria de
    deduplicare pornea goala si primul save_seen o SUPRASCRIA pe cea salvata: findings-urile si
    cazurile din ultimele 24 h treceau iar prin model si prin notificari."""
    doc = _get(SEEN_ID)
    if doc is None:
        return []
    out = []
    for e in doc.get("entries") or []:
        if isinstance(e, dict) and isinstance(e.get("k"), str) and isinstance(e.get("t"), (int, float)):
            out.append((e["k"], float(e["t"])))
    return out


def save_seen(entries: list[tuple[str, float]]) -> None:
    _put(SEEN_ID, {"entries": [{"k": k, "t": t} for k, t in entries],
                   "updated_at": datetime.now(timezone.utc).isoformat()})


# --------------------------------------------------------------------------
# Faza 29: coada de amanare (core/deferral.py), langa cursor. Aceleasi reguli: lipsa = goala,
# alta eroare urca, scriere conditionata.
# --------------------------------------------------------------------------


def load_deferred() -> list[dict]:
    doc = _get(DEFERRED_ID)
    if doc is None:
        return []
    return [e for e in (doc.get("entries") or []) if isinstance(e, dict)]


def save_deferred(entries: list[dict]) -> None:
    _put(DEFERRED_ID, {"entries": list(entries), "updated_at": datetime.now(timezone.utc).isoformat()})

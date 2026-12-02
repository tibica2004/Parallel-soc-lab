"""
POZITIE PERSISTENTA a orchestratorului.

Tine minte, in Elasticsearch, momentul ultimei alerte procesate. La repornire,
ciclul continua exact de acolo — nu reproceseaza tot, nu sare peste ce a aparut
cat era oprit.

De ce in Elasticsearch, nu intr-un fisier: daca muti orchestratorul pe alta
masina, pozitia vine cu el. Scrie cu cheia de writer (indexul soc-state e in
permisiunile ei).

O SINGURA instanta: cursorul si cheile vazute se scriu fara control de
concurenta (index simplu pe _id fix). Doua orchestratoare pornite in acelasi
timp si-ar suprascrie pozitia si ar judeca aceleasi alerte de doua ori; nu e
un mod de lucru suportat (unitatea systemd porneste una singura).

Un mic decalaj (LAG) in urma prezentului acopera intarzierea de indexare: o
alerta poate ajunge in index cu cateva secunde dupa @timestamp-ul ei, deci nu
citim pana in "acum", ci pana in "acum - LAG".
"""

from __future__ import annotations

import os
from datetime import datetime, timedelta, timezone

from elasticsearch import Elasticsearch, NotFoundError

STATE_IDX = "soc-state"
CURSOR_ID = "orchestrator-cursor"
SEEN_ID = "orchestrator-seen"
LAG_SECONDS = 30          # marja pentru intarzierea de indexare
DEFAULT_LOOKBACK_MIN = 15  # de unde pornim la prima rulare, daca nu exista pozitie


class StateConfigError(RuntimeError):
    """Configurare lipsa (nu o pana trecatoare): asteptarea nu o rezolva."""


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
    try:
        doc = _writer().get(index=STATE_IDX, id=CURSOR_ID)["_source"]
    except NotFoundError:
        return datetime.now(timezone.utc) - timedelta(minutes=DEFAULT_LOOKBACK_MIN)
    return datetime.fromisoformat(doc["last_ts"].replace("Z", "+00:00"))


def save_cursor(ts: datetime) -> None:
    """Salveaza pozitia. `ts` = @timestamp-ul ultimei alerte procesate."""
    _writer().index(index=STATE_IDX, id=CURSOR_ID,
                    document={"last_ts": ts.isoformat(),
                              "updated_at": datetime.now(timezone.utc).isoformat()})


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
    try:
        doc = _writer().get(index=STATE_IDX, id=SEEN_ID)["_source"]
    except NotFoundError:
        return []
    out = []
    for e in doc.get("entries") or []:
        if isinstance(e, dict) and isinstance(e.get("k"), str) and isinstance(e.get("t"), (int, float)):
            out.append((e["k"], float(e["t"])))
    return out


def save_seen(entries: list[tuple[str, float]]) -> None:
    _writer().index(index=STATE_IDX, id=SEEN_ID,
                    document={"entries": [{"k": k, "t": t} for k, t in entries],
                              "updated_at": datetime.now(timezone.utc).isoformat()})

#!/usr/bin/env python3
"""
INTERFATA DE ETICHETARE — omul marcheaza verdictele cu adevarul (attack | benign).

Singura cale prin care ground_truth si label_source="human" ajung in
verdicts-history. Logica de etichetare sta in labeling.py; aici e doar web-ul.

Securitate, pe scurt:
  - parola din mediu (LABEL_UI_PASSWORD, minim 12 caractere), comparata in timp
    constant; limita de incercari esuate per IP si per (IP, utilizator), cu memorie marginita
  - sesiune semnata (cookie HttpOnly, SameSite=Strict; Secure cu LABEL_UI_HTTPS=1), cu durata
    maxima absoluta, verificata la fiecare cerere (utilizatorul mai exista?) si revocata la iesire;
    token CSRF pe orice POST, plus refuzul cererilor trimise de alt site (Sec-Fetch-Site / Origin)
  - tot textul afisat (naratiuni, nume de reguli, entitati) poate veni din
    telemetrie controlata de atacator: Jinja cu autoescape fortat, fara |safe,
    CSP fara scripturi
  - interogari Query DSL cu term/filter; doc_id validat inainte de orice citire
  - scrie cu ES_WRITER_API_KEY, doar campurile de eticheta, cu control de
    concurenta (if_seq_no), deci doua etichetari simultane nu se calca
  - orice eroare (Elasticsearch cazut, document stricat) da o pagina curata, fara urma de stiva;
    corpul cererilor e limitat; /healthz nu cere autentificare si nu intoarce date

Faza 24 (decizia invatata): etichetarea pe GRUP (soc-buckets), unul cate unul sau in bloc, dintr-o
coada ordonata de cod (incertitudine x volum); verdictul sistemului e ascuns pana cand omul curent a
votat. Mai multi oameni: LABEL_UI_USERS="nume:iteratii:sare:hash,..." (pbkdf2-sha256, 600 000 de
iteratii, generat cu --hash-parola; intrarile vechi "nume:sare:hash" raman valabile); fiecare vot
poarta numele din sesiune, consensul e votul majoritar. O intrare gresita in LABEL_UI_USERS opreste
pornirea (cod 2), nu se sare in tacere. Fara LABEL_UI_USERS ramane parola unica (utilizatorul "operator"). API JSON autentificat cu token
(LABEL_UI_API_TOKENS="nume:sha256(token),..."): POST /api/feedback, POST /api/train,
GET /api/decision/{bucket_id}. Votul pe grup NU pune ground_truth pe alertele din grup (L2).

Faza 27 (apropierea de Arcanna, docs/pasi/pas-27.md): pagina pipeline-urilor (/pipelines) si
ansamblul fiecaruia (/p/{id}: indicatori, matricea de confuzie, istoricul modelelor cu revenire,
statisticile echipei), starile grupurilor si acordul analistilor in pagina de feedback, explicatia
deciziei, decizia asteptata pusa de un administrator (LABEL_UI_ADMINS="nume,nume"; cu parola unica,
"operator" e administrator) si API-ul cu aceleasi cai ca al Arcanna (/api/v1/jobs..., /api/v2/metrics/job).
Antrenarea prin API cere ca numele tokenului sa fie in LABEL_UI_ADMINS; revenirea NU e expusa prin API.

Faza 29 (etichete, docs/pasi/pas-29-etichete.md): pe grup omul alege Escalate / Drop / Investigate
(attack / benign raman acceptate, si in API); FEEDBACK_APPROVAL=on|off (implicit off): cu on, votul
asteapta aprobarea unui administrator (alt om decat votantul) in /approvals (apps/label_ui_approvals.py).

    source env.sh   # LABEL_UI_PASSWORD trebuie sa existe acolo
    python3 label_ui.py                       # LABEL_UI_HOST:8088 (es-node-1)
    python3 label_ui.py --host 127.0.0.1      # doar local
    python3 label_ui.py --hash-parola NUME    # intrarea pentru LABEL_UI_USERS (parola citita ascuns)
    python3 label_ui.py --token-nou NUME      # token API nou (afisat o singura data) + intrarea lui

Ca serviciu: deploy/soc-label-ui.service. Optional in mediu: LABEL_UI_HTTPS=1 (in spatele unui
proxy TLS: cookie Secure + HSTS), LABEL_UI_FORWARDED_ALLOW_IPS="ip,ip" (adresele proxy-ului de la
care se crede X-Forwarded-For; fara ea antetul e ignorat), LABEL_UI_ORIGINS="https://nume,..."
(originile acceptate cand proxy-ul rescrie Host).
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import ipaddress
import logging
import os
import re
import secrets
import threading
import time
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlencode, urlsplit

from elasticsearch import ApiError, ConflictError, Elasticsearch, NotFoundError, TransportError
from fastapi import FastAPI, Form, Request
from fastapi.encoders import jsonable_encoder
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from fastapi.templating import Jinja2Templates
from jinja2 import Environment, FileSystemLoader, Undefined
from pydantic import ValidationError
from starlette.concurrency import run_in_threadpool
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.sessions import SessionMiddleware

from elasticlab.contracts.learning import DECISIONS, ModelState, decision_value, is_drop, model_decision_label
from elasticlab.core import classifier
from elasticlab.core import feedback_stats as FS
from elasticlab.core import pipelines as PL
from elasticlab.store import cases as C
from elasticlab.eval.labeling import (BUCKET_RE, DOC_ID_RE, BucketLabelInput, LabelInput, USER_RE,
                                     build_bucket_override, build_bucket_vote, build_label_update,
                                     clean_notes, outcome)
from elasticlab.paths import REPO_ROOT
from elasticlab.store import buckets as BK
from elasticlab.store import models as M
from elasticlab.store import writer as W

log = logging.getLogger("label_ui")

VERDICTS_IDX = "verdicts-history"
AUDIT_IDX = "soc-audit"
TRACES_IDX = "soc-traces"
PAGE_SIZE = 50
MAX_PAGE = 100
MIN_PASSWORD_LEN = 12
MAX_PASSWORD_LEN = 1024      # peste atat nu se mai calculeaza nimic (pbkdf2 pe megabytes = DoS)
MIN_SECRET_LEN = 32          # cheia care semneaza sesiunea (soc.env.example cere tot 32)
LOGIN_MAX_FAILS = 5          # incercari esuate permise per (IP, utilizator) si per IP la API...
LOGIN_MAX_FAILS_IP = 20      # ...si per IP in total, peste toti utilizatorii...
LOGIN_WINDOW_S = 300         # ...in fereastra asta
THROTTLE_MAX_KEYS = 4096     # plafonul memoriei limitatorului
SESSION_MAX_AGE_S = 8 * 3600       # varsta maxima a cookie-ului semnat
# Durata maxima de la autentificare, verificata de noi (iat din sesiune): versiunile de Starlette
# care resemneaza cookie-ul la fiecare raspuns ar fi tinut altfel sesiunea deschisa la nesfarsit.
SESSION_ABS_MAX_S = SESSION_MAX_AGE_S
MAX_BODY_BYTES = 64 * 1024         # cel mai mare formular legitim: 200 de grupuri + o nota

METRICS_IDX = "soc-metrics"
PIPELINE_RE = r"[a-z][a-z0-9_]{0,39}"
HASH_RE = r"[0-9a-f]{64}"
DEFAULT_MINUTES_PER_CASE = 10.0   # timpul unui om pe un caz inchis de cascada (SOC_MINUTES_PER_CASE)
OVERVIEW_TTL_S = 30.0        # cifrele unui pipeline (pana la 2000 de grupuri citite) se tin atat
OVERVIEW_ERR_TTL_S = 5.0     # ...iar o citire esuata doar atat, ca sa nu batem un ES cazut
RECENT_S = 10.0              # cat tinem documentul proaspat al unui grup abia votat (ES e aproape-in-timp-real)
HEALTH_TTL_S = 5.0
HEALTH_TIMEOUT_S = 2
BUCKET_PAGE = 50
CASE_QUEUE_FETCH = 500       # cate cazuri "la om" se citesc ca sa fie ordonate de cod dupa prioritate
ARTIFACT_CACHE = 16
TRAIN_LOCK_WAIT_S = 5

STATUSES = ("unlabeled", "labeled", "all")
SOURCES = ("all", "fast", "hunt")
CONSENSUS = ("escalate", "drop", "investigate", "tie", "none")          # faza 29 (etichete)
VIEW_CONSENSUS = {"queue": ("none", "tie"), "decided": ("escalate", "drop", "investigate")}
UNSAFE_METHODS = ("POST", "PUT", "PATCH", "DELETE")

SECURITY_HEADERS = {
    "Content-Security-Policy": ("default-src 'self'; style-src 'self' 'unsafe-inline'; "
                                "script-src 'none'; object-src 'none'; base-uri 'none'; "
                                "frame-ancestors 'none'; form-action 'self'"),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    # same-origin (nu no-referrer): cu no-referrer browserul trimite "Origin: null" si pe
    # formularele proprii, deci verificarea originii n-ar mai putea deosebi nimic.
    "Referrer-Policy": "same-origin",
    "Cache-Control": "no-store",
}

def _writer() -> Elasticsearch:
    key = os.environ.get("ES_WRITER_API_KEY")
    if not key:
        raise ConfigError("ES_WRITER_API_KEY lipseste")
    return Elasticsearch(os.environ.get("ES_URL", "http://localhost:9200"),
                         api_key=key, request_timeout=30)


# OWASP Password Storage Cheat Sheet: PBKDF2-HMAC-SHA256 cu 600 000 de iteratii. Numarul sta in
# intrare ("iteratii:sare:hash"), ca sa poata fi ridicat fara sa strice intrarile existente; cele
# vechi, "sare:hash", raman valabile si se verifica cu numarul de atunci (200 000). Separatorul e
# ":" (nu "$"): soc.env e incarcat si de bash (`source env.sh`), unde "$6..." s-ar expanda.
PBKDF2_ITER = 600_000
PBKDF2_LEGACY_ITER = 200_000
PBKDF2_MIN_ITER, PBKDF2_MAX_ITER = 100_000, 10_000_000     # peste maxim = DoS din configurare
LEGACY_USER = "operator"
CONFIG_EXIT = 2              # configurare invalida: unitatea nu reporneste in bucla (RestartPreventExitStatus)


class ConfigError(RuntimeError):
    """Configurare invalida a interfetei: se refuza pornirea, cu un mesaj fara secrete."""


def hash_password(password: str, salt: bytes | None = None, iterations: int | None = None) -> str:
    """`iteratii:sare:hash` (hex) pentru LABEL_UI_USERS. pbkdf2-sha256, PBKDF2_ITER iteratii."""
    salt = salt or secrets.token_bytes(16)
    n = iterations or PBKDF2_ITER      # citit la apel (nu ca valoare implicita legata la import)
    return f"{n}:{salt.hex()}:" + hashlib.pbkdf2_hmac("sha256", password.encode(), salt, n).hex()


def _split_entry(entry: str) -> tuple[int, bytes, str]:
    """(iteratii, sare, hash) dintr-o intrare "iteratii:sare:hash" sau, veche, "sare:hash".
    ValueError la orice abatere (numar in afara limitelor, sare/hash care nu sunt hex)."""
    bits = entry.split(":")
    if len(bits) == 2:
        n, salt_hex, h = PBKDF2_LEGACY_ITER, bits[0], bits[1]
    elif len(bits) == 3 and bits[0].isascii() and bits[0].isdigit() and len(bits[0]) <= 8:
        n, salt_hex, h = int(bits[0]), bits[1], bits[2]
    else:
        raise ValueError("format")
    if not PBKDF2_MIN_ITER <= n <= PBKDF2_MAX_ITER:
        raise ValueError("iteratii")
    if not re.fullmatch(r"(?:[0-9a-f]{2}){8,64}", salt_hex) or not re.fullmatch(r"[0-9a-f]{64}", h):
        raise ValueError("hex")
    return n, bytes.fromhex(salt_hex), h


def check_password(password: str, entry: str, pad_to: int = 0) -> bool:
    """Comparatia in timp constant (hmac.compare_digest). Faza 30: `pad_to` = costul de lucru
    egalizat: o intrare cu mai putine iteratii (ex. una veche, 200 000) face restul pe o sare
    falsa, ca timpul raspunsului sa nu spuna ce fel de intrare are numele (sau daca exista)."""
    try:
        n, salt, h = _split_entry(entry)
    except ValueError:
        return False
    ok = hmac.compare_digest(hashlib.pbkdf2_hmac("sha256", password.encode(), salt, n).hex(), h)
    if pad_to > n:
        hashlib.pbkdf2_hmac("sha256", password.encode(), b"\0" * 16, pad_to - n)
    return ok


def _dummy_entry(iterations: int | None = None) -> str:
    """Intrare falsa pentru utilizatorii inexistenti: acelasi pbkdf2 ca la unul real (cu numarul
    curent de iteratii), ca timpul de raspuns sa nu spuna care nume exista."""
    return f"{iterations or PBKDF2_ITER}:{'00' * 16}:{'0' * 64}"


def entry_iterations(entry: str) -> int:
    """Iteratiile unei intrari valide din LABEL_UI_USERS (cele vechi "sare:hash": 200 000)."""
    return _split_entry(entry)[0]


def weak_hash_users(users: dict[str, str]) -> list[str]:
    """Faza 30: utilizatorii cu hash vechi: formatul fara iteratii ("nume:sare:hash", 200 000) sau
    "nume:N:sare:hash" cu N sub PBKDF2_ITER. Nu se re-hash-uiesc singure: soc.env nu se rescrie
    automat; omul regenereaza intrarea cu --hash-parola. Doar numele, niciodata hash-ul."""
    return sorted(n for n, e in users.items()
                  if e.count(":") == 1 or entry_iterations(e) < PBKDF2_ITER)


def weak_hash_message(names: list[str]) -> str:
    return (f"LABEL_UI_USERS: {len(names)} utilizator(i) cu hash vechi (sub {PBKDF2_ITER} de iteratii "
            f"pbkdf2): {', '.join(names)}. Regenereaza fiecare intrare cu `python3 label_ui.py "
            "--hash-parola NUME` (omul isi tasteaza parola), inlocuieste-o in soc.env si reporneste "
            "soc-label-ui.")


def parse_users(raw: str | None) -> dict[str, str]:
    """LABEL_UI_USERS="nume:iteratii:sare:hash,..." (sau, vechi, "nume:sare:hash") -> {nume: intrare}.

    INCHIS LA GRESEALA: orice intrare care nu se poate citi, sau un nume repetat, ridica
    ConfigError (cu pozitia si numele, niciodata hash-ul). Inainte intrarile gresite erau sarite in
    tacere; daca toate erau gresite, interfata cadea pe parola comuna, cu `operator` administrator —
    o greseala de tastare in soc.env schimba modelul de autentificare fara nicio eroare."""
    out: dict[str, str] = {}
    bad: list[str] = []
    for i, part in enumerate((raw or "").split(","), 1):
        part = part.strip()
        if not part:
            continue                     # virgula in plus la capat
        name, _, entry = part.partition(":")
        shown = name if USER_RE.match(name) else "?"
        try:
            if shown == "?":
                raise ValueError("nume")
            _split_entry(entry)
            if name in out:
                raise ValueError("repetat")
        except ValueError as e:
            bad.append(f"intrarea {i} ({shown}): {e}")
            continue
        out[name] = entry
    if bad:
        raise ConfigError("LABEL_UI_USERS are intrari invalide — " + "; ".join(bad[:10])
                          + ". Formatul: nume:iteratii:sare:hash (python label_ui.py --hash-parola NUME). "
                            "Interfata NU porneste cu o lista de utilizatori pe jumatate citita.")
    if (raw or "").strip() and not out:
        raise ConfigError("LABEL_UI_USERS e setata dar nu contine niciun utilizator")
    return out


def parse_tokens(raw: str | None) -> dict[str, str]:
    """LABEL_UI_API_TOKENS="nume:sha256hex,..." -> {sha256hex: nume}. Tokenul in clar nu se tine."""
    out: dict[str, str] = {}
    for part in (raw or "").split(","):
        bits = part.strip().split(":")
        if len(bits) == 2 and USER_RE.match(bits[0]) and re.fullmatch(r"[0-9a-f]{64}", bits[1]):
            out[bits[1]] = bits[0]
    return out


def parse_admins(raw: str | None) -> set[str]:
    """LABEL_UI_ADMINS="nume,nume" -> multimea administratorilor. Intrarile invalide se ignora."""
    return {x.strip() for x in (raw or "").split(",") if USER_RE.match(x.strip())}


def parse_origins(raw: str | None) -> set[str]:
    """LABEL_UI_ORIGINS="https://soc.exemplu,..." -> originile acceptate pe langa Host-ul cererii."""
    out = set()
    for x in (raw or "").split(","):
        u = urlsplit(x.strip())
        if u.scheme in ("http", "https") and u.netloc:
            out.add(f"{u.scheme}://{u.netloc}".lower())
    return out


def _truthy(v: str | None) -> bool:
    return (v or "").strip().lower() in ("1", "true", "yes", "da", "on")


def parse_feedback_approval(raw: str | None) -> bool:
    """FEEDBACK_APPROVAL=off|on (faza 29). Lipsa sau gol = off (comportamentul de dinainte). Orice
    alta valoare opreste pornirea: o greseala de tastare nu are voie sa lase voturile sa conteze
    fara aprobare cand omul a vrut-o pornita (si nici invers)."""
    v = (raw or "").strip().lower()
    if v in ("", "off"):
        return False
    if v == "on":
        return True
    raise ConfigError("FEEDBACK_APPROVAL accepta doar off sau on")


def _minutes_per_case(env=None) -> float:
    try:
        v = float((env if env is not None else os.environ).get("SOC_MINUTES_PER_CASE") or DEFAULT_MINUTES_PER_CASE)
    except ValueError:
        return DEFAULT_MINUTES_PER_CASE
    return v if 0 <= v <= 480 else DEFAULT_MINUTES_PER_CASE


def _list_query(status: str, source: str, exclude_id: str | None = None) -> dict:
    filt: list[dict] = []
    must_not: list[dict] = []
    if status == "unlabeled":
        must_not.append({"exists": {"field": "ground_truth"}})
    elif status == "labeled":
        filt.append({"exists": {"field": "ground_truth"}})
    if source != "all":
        filt.append({"term": {"source_path.keyword": source}})
    if exclude_id:
        must_not.append({"ids": {"values": [exclude_id]}})
    return {"bool": {"filter": filt, "must_not": must_not}}


class Throttle:
    """Esecuri pe cheie, in fereastra glisanta, cu memorie MARGINITA: verificarea nu creeaza
    intrari, cele expirate se sterg, iar peste `max_keys` se arunca cele mai vechi."""

    def __init__(self, window_s: float = LOGIN_WINDOW_S, max_keys: int = THROTTLE_MAX_KEYS,
                 clock=time.monotonic) -> None:
        self.window_s, self.max_keys, self._clock = window_s, max_keys, clock
        self._q: dict[str, deque] = {}
        self._lock = threading.Lock()

    def _live(self, key: str, now: float) -> deque | None:
        q = self._q.get(key)
        if q is None:
            return None
        while q and now - q[0] > self.window_s:
            q.popleft()
        if not q:
            del self._q[key]
            return None
        return q

    def blocked(self, key: str, limit: int) -> bool:
        with self._lock:
            q = self._live(key, self._clock())
            return q is not None and len(q) >= limit

    def fail(self, key: str) -> None:
        now = self._clock()
        with self._lock:
            q = self._live(key, now)
            if q is None:
                # maxlen: o cheie nu tine mai mult decat cel mai mare prag folosit
                q = self._q[key] = deque(maxlen=max(LOGIN_MAX_FAILS, LOGIN_MAX_FAILS_IP))
            q.append(now)
            if len(self._q) > self.max_keys:
                for k in list(self._q):
                    self._live(k, now)
                while len(self._q) > self.max_keys:
                    del self._q[next(iter(self._q))]

    def reset(self, key: str) -> None:
        with self._lock:
            self._q.pop(key, None)

    def __len__(self) -> int:
        return len(self._q)


def _int(v, default: int = 0) -> int:
    try:
        return int(v) if v is not None and not isinstance(v, bool) else default
    except (TypeError, ValueError):
        return default


def _page(raw: str | None, max_page: int) -> int:
    """Numarul paginii dintr-un parametru de interogare; orice altceva decat un intreg = prima."""
    return max(0, min(_int(raw if (raw or "").isdigit() else None), max_page))


def clean_bucket(d) -> dict:
    """Un document de grup adus la tipurile pe care le asteapta sabloanele si statisticile. Un
    document vechi, scris pe jumatate sau stricat nu are voie sa darame pagina (sau toata lista)."""
    d = dict(d) if isinstance(d, dict) else {}
    d["bucket_id"] = str(d.get("bucket_id") or "")
    d["pipeline"] = str(d.get("pipeline") or "")
    d["values"] = d["values"] if isinstance(d.get("values"), dict) else {}
    for k in ("count", "cascade_closed", "control_samples", "votes_attack", "votes_benign", "pending_votes"):
        d[k] = _int(d.get(k))
    # faza 29 (etichete): numaratoarea pe decizii; documentele vechi au doar attack / benign
    d["votes_escalate"] = _int(d.get("votes_escalate", d["votes_attack"]))
    d["votes_drop"] = _int(d.get("votes_drop", d["votes_benign"]))
    d["votes_investigate"] = _int(d.get("votes_investigate"))
    for k in ("votes", "examples"):
        d[k] = [x for x in (d.get(k) if isinstance(d.get(k), list) else []) if isinstance(x, dict)]
    d["votes"] = [{**x, "label": decision_value(x.get("label")) or x.get("label")} for x in d["votes"]]
    for k in ("system", "tier2_summary", "override"):
        d[k] = dict(d[k]) if isinstance(d.get(k), dict) else None
    if d["system"] is not None:
        conf = d["system"].get("confidence")
        d["system"]["confidence"] = conf if isinstance(conf, (int, float)) and not isinstance(conf, bool) else None
    d["consensus"] = FS.consensus_label(d)            # attack / benign din documentele vechi -> decizii
    d["consensus_votes"] = FS.consensus_label({"consensus": d.get("consensus_votes")}) \
        if d.get("consensus_votes") is not None else None
    return d


def _cut(v, n: int) -> str:
    """Filtru Jinja: primele n caractere, orice ar fi valoarea (None, numar, camp lipsa)."""
    return "" if v is None or isinstance(v, Undefined) else str(v)[:n]


def _num(v) -> float:
    """Filtru Jinja: numarul ca float; orice altceva (camp lipsa, text) = 0."""
    try:
        return 0.0 if isinstance(v, (Undefined, bool)) or v is None else float(v)
    except (TypeError, ValueError):
        return 0.0


def _lst(v) -> list:
    """Filtru Jinja: lista daca e lista, altfel lista goala (camp lipsa sau de alt tip)."""
    return v if isinstance(v, (list, tuple)) else []


def create_app(password: str | None = None, es: Elasticsearch | None = None,
               session_secret: str | None = None, users: dict[str, str] | None = None,
               learning_es=None, api_tokens: dict[str, str] | None = None,
               on_attack_label=None, train=None, admins: set[str] | None = None,
               pipelines_cfg=None, models_root: Path | None = None, rollback=None,
               minutes_per_case: float | None = None, https_only: bool | None = None,
               origins: set[str] | None = None, cases_es=None,
               feedback_approval: bool | None = None) -> FastAPI:
    if users is None:
        users = parse_users(os.environ.get("LABEL_UI_USERS"))       # ConfigError la orice intrare gresita
    else:
        for name, entry in users.items():                           # acelasi contract pentru apelul direct
            try:
                if not USER_RE.match(name):
                    raise ValueError("nume")
                _split_entry(entry)
            except ValueError as e:
                raise ConfigError(f"utilizator invalid in configurare ({e})") from None
    admins = admins if admins is not None else parse_admins(os.environ.get("LABEL_UI_ADMINS"))
    if not users:
        admins = admins | {LEGACY_USER}      # parola unica = un singur om, care e si administrator
    # Faza 30: hash-urile vechi -> avertisment la pornire si pe paginile administratorilor;
    # costul login-ului egalizat la cea mai scumpa intrare (vezi check_password).
    weak_users = weak_hash_users(users)
    if weak_users:
        log.warning("%s", weak_hash_message(weak_users))
    login_cost = max([PBKDF2_ITER, *(entry_iterations(e) for e in users.values())])
    minutes_per_case = minutes_per_case if minutes_per_case is not None else _minutes_per_case()
    api_tokens = api_tokens if api_tokens is not None else parse_tokens(os.environ.get("LABEL_UI_API_TOKENS"))
    password = password if password is not None else os.environ.get("LABEL_UI_PASSWORD", "")
    if not users and len(password) < MIN_PASSWORD_LEN:
        raise ConfigError(f"LABEL_UI_PASSWORD lipseste sau are sub {MIN_PASSWORD_LEN} caractere "
                          "(si LABEL_UI_USERS nu e setata)")
    https_only = https_only if https_only is not None else _truthy(os.environ.get("LABEL_UI_HTTPS"))
    # faza 29 (etichete): aprobarea feedback-ului
    feedback_approval = (feedback_approval if feedback_approval is not None
                         else parse_feedback_approval(os.environ.get("FEEDBACK_APPROVAL")))
    origins = origins if origins is not None else parse_origins(os.environ.get("LABEL_UI_ORIGINS"))
    es = es or _writer()
    # Grupurile (soc-buckets): cheia de invatare; fara ea, paginile de grupuri arata ca lipsesc.
    les = learning_es if learning_es is not None else (W.learning_client() or es)
    if on_attack_label is None:
        def on_attack_label(pipeline, doc, label):
            from elasticlab.tier3 import learning
            return learning.on_human_label(pipeline, doc, label)
    # faza 29 (autoinchidere): eticheta umana de atac pe un grup (vot sau decizie asteptata) ->
    # pe langa retrogradare, redeschide alertele inchise automat ale grupului (rollback, in soc-audit).
    _attack_label_only = on_attack_label

    def on_attack_label(pipeline, doc, label, _first=_attack_label_only):
        try:
            return _first(pipeline, doc, label)
        finally:
            from elasticlab.ops import kibana_close
            votes = [v for v in (doc.get("votes") or []) if isinstance(v, dict)]
            who = (doc.get("override") or {}).get("user") or (votes[-1].get("user") if votes else None)
            kibana_close.reopen_after_human_label(es, label=label, actor=str(who or "system"),
                                                  bucket_id=doc.get("bucket_id"))
    if train is None:
        def train(pipeline):
            from elasticlab.tier3 import learning
            return learning.run(write=True, train=True, only=pipeline)
    if rollback is None:
        def rollback(pipeline, model_hash):
            from elasticlab.tier3 import learning
            return learning.rollback_cmd(pipeline, model_hash)
    # Fara LABEL_UI_SECRET, cheia sesiunii e noua la fiecare pornire: o repornire
    # delogheaza pe toata lumea. Acceptabil pentru un singur om in laborator.
    secret = session_secret or os.environ.get("LABEL_UI_SECRET") or secrets.token_hex(32)
    if len(secret) < MIN_SECRET_LEN:
        # o cheie scurta sau ramasa "CHANGE_ME" = sesiuni care pot fi falsificate
        raise ConfigError(f"LABEL_UI_SECRET are sub {MIN_SECRET_LEN} caractere "
                           "(genereaza una: python3 -c 'import secrets; print(secrets.token_hex(32))')")

    env = Environment(loader=FileSystemLoader(str(REPO_ROOT / "templates")),
                      autoescape=True)   # fortat: tot ce afisam poate veni din telemetrie
    env.filters["cut"] = _cut
    env.filters["lst"] = _lst
    env.filters["num"] = _num
    templates = Jinja2Templates(env=env)
    throttle = Throttle()
    revoked: dict[str, float] = {}           # sid -> momentul pana la care sesiunea ar mai fi fost valida
    state_lock = threading.Lock()            # revoked, recent, artefacte, sanatate
    overview_lock = threading.Lock()
    model_lock = threading.Lock()            # antrenare / revenire / retrogradare: una pe rand in acest proces

    # faza 29 (llm-fiabil): retrogradarea imediata dupa un vot `attack` astepta FARA LIMITA lacatul
    # de model cat rula o antrenare ceruta din interfata (pas-28, "Gasit si NEREPARAT"). Acum cel mult
    # TRAIN_LOCK_WAIT_S; ocupat -> TimeoutError, prinsa de apelant (votul e deja scris), iar
    # retrogradarea o face soc-learn-guard (la 5 min) / controlorul orar, ca la orice esec al ei.
    class _BoundedModelLock:
        def __enter__(self):
            if not model_lock.acquire(timeout=TRAIN_LOCK_WAIT_S):
                raise TimeoutError("lacatul de model e ocupat (antrenare in curs); retrogradarea "
                                   "o face soc-learn-guard")
            return self

        def __exit__(self, *exc):
            model_lock.release()
            return False

    model_lock_bounded = _BoundedModelLock()
    overviews: dict[str, tuple[float, dict]] = {}
    overview_gen = [0]                       # creste la fiecare invalidare (vezi _overview)
    recent: dict[str, tuple[float, dict]] = {}
    artifacts: dict[tuple[str, str], dict] = {}
    health = {"at": 0.0, "es": False}
    cases_client: list = [cases_es]
    case_sla = C.sla_minutes()

    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    app.add_middleware(SessionMiddleware, secret_key=secret, session_cookie="soc_label",
                       max_age=SESSION_MAX_AGE_S, same_site="strict", https_only=https_only)

    def _is_api(request: Request) -> bool:
        return request.url.path.startswith("/api/") or request.url.path == "/healthz"

    def _plain(request: Request, status: int, text: str) -> Response:
        """Raspuns de eroare din afara sesiunii (garda de mai jos ruleaza inaintea ei)."""
        if _is_api(request):
            return JSONResponse({"error": text}, status_code=status)
        html = env.get_template("label_ui.html").render(view="fatal", status_code=status, message=text)
        return HTMLResponse(html, status_code=status)

    def _precheck(request: Request) -> Response | None:
        if request.method not in UNSAFE_METHODS:
            return None
        h = request.headers
        # Corpul: lungime declarata si mica. Fara asta, un POST neautentificat putea umple memoria.
        if h.get("transfer-encoding"):
            return _plain(request, 411, "Cererea trebuie sa aiba Content-Length.")
        cl = h.get("content-length") or "0"
        if not cl.isdigit() or int(cl) > MAX_BODY_BYTES:
            return _plain(request, 413, "Cerere prea mare.")
        if _is_api(request):
            return None      # API-ul nu foloseste cookie, deci nu are ce CSRF sa sufere
        # Formularele: doar de pe paginile noastre. Browserele actuale spun singure de unde vine
        # cererea (Sec-Fetch-Site); pentru cele vechi ramane compararea Origin cu Host.
        site = (h.get("sec-fetch-site") or "").lower()
        if site in ("same-origin", "none"):
            return None
        origin = (h.get("origin") or "").lower()
        if site or (origin and origin != "null" and origin not in origins
                    and urlsplit(origin).netloc != (h.get("host") or "").lower()):
            return _plain(request, 403, "Cerere trimisa de pe alt site: refuzata.")
        return None

    @app.middleware("http")
    async def _guard(request: Request, call_next):
        resp = _precheck(request)
        if resp is None:
            try:
                resp = await call_next(request)
            except Exception as e:  # noqa: BLE001 — nicio urma de stiva spre browser; detaliile in jurnal
                log.exception("eroare neprevazuta la %s %s", request.method, request.url.path)
                if isinstance(e, (ApiError, TransportError)):
                    resp = _plain(request, 503, "Elasticsearch nu raspunde sau a refuzat cererea. Reincearca.")
                else:
                    resp = _plain(request, 500, "Eroare interna. Detaliile sunt in jurnalul serviciului.")
        for k, v in SECURITY_HEADERS.items():
            resp.headers[k] = v
        if https_only:
            resp.headers["Strict-Transport-Security"] = "max-age=31536000"
        return resp

    @app.exception_handler(StarletteHTTPException)
    async def _http_error(request: Request, exc: StarletteHTTPException):
        # Adresa inexistenta sau metoda gresita: pagina (sau JSON pe API), nu {"detail": ...} in browser.
        text = {404: "Pagina nu exista.", 405: "Metoda nepermisa pe aceasta adresa."}.get(exc.status_code, "Cerere respinsa.")
        return _plain(request, exc.status_code, text)

    def _authed(request: Request) -> bool:
        s = request.session
        if s.get("auth") is not True:
            return False
        user, iat, sid = s.get("user"), s.get("iat"), s.get("sid")
        # Utilizatorul trebuie sa existe si ACUM: cu LABEL_UI_SECRET pastrat, sesiunea unui om scos
        # din LABEL_UI_USERS (sau a "operator"-ului, dupa trecerea la mai multi oameni) ramanea valida.
        if (user not in users) if users else (user != LEGACY_USER):
            return False
        now = time.time()
        if not isinstance(iat, (int, float)) or not (now - SESSION_ABS_MAX_S <= iat <= now + 60):
            return False
        with state_lock:
            return not (isinstance(sid, str) and sid in revoked)

    def _csrf_ok(request: Request, token: str) -> bool:
        expected = request.session.get("csrf") or ""
        return bool(expected) and hmac.compare_digest(expected.encode(), (token or "").encode())

    def _render(request: Request, view: str, status_code: int = 200, **ctx) -> HTMLResponse:
        authed = _authed(request)
        ctx.update(view=view, csrf=request.session.get("csrf", "") if authed else "",
                   user=request.session.get("user") if authed else None,
                   is_admin=authed and request.session.get("user") in admins,
                   approval_on=feedback_approval,       # faza 29 (etichete)
                   weak_hash_users=weak_users)          # faza 30: afisat doar administratorilor
        return templates.TemplateResponse(request, "label_ui.html", ctx, status_code=status_code)

    def _to_login() -> RedirectResponse:
        return RedirectResponse("/login", status_code=303)

    def _error(request: Request, status_code: int, message: str) -> HTMLResponse:
        return _render(request, "error", status_code=status_code, message=message)

    def _bad_csrf(request: Request) -> HTMLResponse:
        return _error(request, 403, "CSRF invalid: formularul e vechi sau sesiunea s-a schimbat. "
                                    "Reincarca pagina si trimite din nou.")

    def _notfound(request: Request, what: str = "Verdictul") -> HTMLResponse:
        return _render(request, "notfound", status_code=404, what=what)

    # ---------------- sanatate (fara autentificare, fara date) ----------------

    def _es_reachable() -> bool:
        try:
            es.options(request_timeout=HEALTH_TIMEOUT_S, max_retries=0).info()
            return True
        except ApiError:
            return True      # a raspuns (401/403 = cheia nu are cluster:monitor): e accesibil
        except Exception:  # noqa: BLE001 — conexiune refuzata, timeout, DNS
            return False

    @app.get("/healthz")
    def healthz():
        now = time.monotonic()
        with state_lock:
            fresh = now - health["at"] < HEALTH_TTL_S and health["at"] > 0
        if not fresh:      # cel mult o interogare la cateva secunde, oricate cereri ar veni
            ok = _es_reachable()
            with state_lock:
                health.update(at=time.monotonic(), es=ok)
        return JSONResponse({"status": "ok", "es": health["es"]})

    # ---------------- autentificare ----------------

    @app.get("/login", response_class=HTMLResponse)
    def login_form(request: Request):
        return _render(request, "login", multi=bool(users))

    def _ip(request: Request) -> str:
        return request.client.host if request.client else "?"

    @app.post("/login")
    def login(request: Request, password_in: str = Form("", alias="password"),
              username: str = Form("")):
        who = username.strip() if users else LEGACY_USER
        ip_key = f"l:{_ip(request)}"
        user_key = f"{ip_key}:{who if USER_RE.match(who) else '-'}"
        if throttle.blocked(ip_key, LOGIN_MAX_FAILS_IP) or throttle.blocked(user_key, LOGIN_MAX_FAILS):
            return _render(request, "login", status_code=429, multi=bool(users),
                           error="Prea multe incercari. Reincearca peste cateva minute.")
        if len(password_in) > MAX_PASSWORD_LEN:
            ok = False
        elif users:
            entry = users.get(who)
            ok = check_password(password_in, entry if entry is not None else _dummy_entry(login_cost),
                                pad_to=login_cost) and entry is not None
        else:
            ok = hmac.compare_digest(password_in.encode(), password.encode())
        if not ok:
            throttle.fail(ip_key)
            throttle.fail(user_key)
            return _render(request, "login", status_code=401, multi=bool(users),
                           error="Utilizator sau parola gresita." if users else "Parola gresita.")
        # Doar contorul acestui om se sterge: altfel un cont valid ar fi resetat limita IP-ului si
        # ar fi putut ghici la nesfarsit parolele celorlalti.
        throttle.reset(user_key)
        request.session.clear()
        request.session.update(auth=True, user=who, csrf=secrets.token_urlsafe(32),
                               sid=secrets.token_urlsafe(16), iat=int(time.time()))
        return RedirectResponse("/", status_code=303)

    @app.post("/logout")
    def logout(request: Request, csrf: str = Form("")):
        if not _authed(request):
            return _to_login()
        if not _csrf_ok(request, csrf):
            return _bad_csrf(request)     # inainte: redirect spre /login cu sesiunea inca valida
        sid, iat = request.session.get("sid"), request.session.get("iat")
        now = time.time()
        with state_lock:
            # Cookie-ul e semnat, nu tinut pe server: fara lista asta, o copie a lui ar fi ramas
            # valida dupa iesire. Lista se goleste singura (durata maxima a sesiunii).
            for k in [k for k, until in revoked.items() if until < now]:
                del revoked[k]
            if isinstance(sid, str) and isinstance(iat, (int, float)):
                revoked[sid] = iat + SESSION_ABS_MAX_S + 60
        request.session.clear()
        return _to_login()

    # ---------------- lista ----------------

    @app.get("/", response_class=HTMLResponse)
    def index(request: Request, status: str = "unlabeled", source: str = "all", page: str = "0"):
        if not _authed(request):
            return _to_login()
        status = status if status in STATUSES else "unlabeled"
        source = source if source in SOURCES else "all"
        pg = _page(page, MAX_PAGE)
        try:
            r = es.search(index=VERDICTS_IDX, size=PAGE_SIZE, from_=pg * PAGE_SIZE,
                          query=_list_query(status, source), sort=[{"@timestamp": "desc"}],
                          # global: contorul de etichete nu depinde de filtrul listei
                          aggs={"g": {"global": {}, "aggs": {"labeled": {
                              "filter": {"exists": {"field": "ground_truth"}},
                              "aggs": {"out": {"terms": {"field": "label_outcome.keyword"}}}}}}},
                          track_total_hits=True)
            rows = [dict(h.get("_source") or {}, _id=h["_id"]) for h in r["hits"]["hits"]
                    if DOC_ID_RE.match(str(h.get("_id") or ""))]
            total = _int((r["hits"].get("total") or {}).get("value"))
            agg = (r.get("aggregations") or {}).get("g", {}).get("labeled", {})
            outcomes = {b["key"]: b["doc_count"] for b in agg.get("out", {}).get("buckets", [])}
            error = None
        except Exception:  # noqa: BLE001 — index lipsa, ES cazut, raspuns neasteptat: pagina goala cu mesaj
            log.exception("lista verdictelor nu a putut fi citita")
            rows, total, agg, outcomes = [], 0, {}, {}
            error = "Verdictele nu pot fi citite (Elasticsearch nu raspunde sau indexul verdicts-history lipseste)."
        return _render(request, "list", rows=rows, total=total,
                       status=status, source=source, page=pg, page_size=PAGE_SIZE, max_page=MAX_PAGE,
                       labeled_count=_int(agg.get("doc_count")), outcomes=outcomes, error=error)

    # ---------------- detaliu + etichetare ----------------

    def _load(doc_id: str):
        if not DOC_ID_RE.match(doc_id):
            return None
        try:
            return es.get(index=VERDICTS_IDX, id=doc_id)
        except NotFoundError:
            return None

    def _audit_for(src: dict) -> dict | None:
        inv = src.get("investigation_id")
        if not inv:
            return None
        try:
            r = es.search(index=AUDIT_IDX, size=1, sort=[{"@timestamp": "desc"}],
                          query={"bool": {"filter": [{"term": {"investigation_id.keyword": inv}}]}})
        except Exception:  # noqa: BLE001 — ca la urma: verdictul se poate eticheta si fara audit
            return None
        hits = r["hits"]["hits"]
        return hits[0]["_source"] if hits else None

    def _trace_for(src: dict) -> dict | None:
        inv = src.get("investigation_id")
        if not inv:
            return None
        try:
            r = es.search(index=TRACES_IDX, size=1, sort=[{"@timestamp": "desc"}],
                          query={"bool": {"filter": [{"term": {"investigation_id.keyword": inv}}]}})
        except Exception:
            return None   # indexul lipseste sau cheia n-are drept: pagina merge si fara urma
        hits = r["hits"]["hits"]
        return hits[0]["_source"] if hits else None

    @app.get("/v/{doc_id}", response_class=HTMLResponse)
    def detail(request: Request, doc_id: str, error: str | None = None, source: str = "all"):
        if not _authed(request):
            return _to_login()
        doc = _load(doc_id)
        if doc is None:
            return _notfound(request)
        src = doc.get("_source") or {}
        audit, trace = _audit_for(src), _trace_for(src)
        return _render(request, "detail", doc_id=doc_id, v=src,
                       audit=audit if isinstance(audit, dict) else None,
                       trace=trace if isinstance(trace, dict) else None,
                       if_attack=outcome(src, "attack"), if_benign=outcome(src, "benign"),
                       error=error, source=source if source in SOURCES else "all")

    @app.post("/v/{doc_id}/label")
    def label(request: Request, doc_id: str, ground_truth: str = Form(""),
              notes: str = Form(""), csrf: str = Form(""), source: str = Form("all")):
        if not _authed(request):
            return _to_login()
        if not _csrf_ok(request, csrf):
            return _bad_csrf(request)
        try:
            lab = LabelInput(doc_id=doc_id, ground_truth=ground_truth, notes=notes)
        except ValidationError:
            return _error(request, 400, "Eticheta invalida (attack sau benign; nota de cel mult 500 de "
                                        "caractere, fara caractere de control).")
        doc = _load(lab.doc_id)
        if doc is None:
            return _notfound(request)
        fields = build_label_update(doc["_source"], lab, datetime.now(timezone.utc))
        source = source if source in SOURCES else "all"
        suffix = "" if source == "all" else f"?source={source}"
        try:
            W.update_verdict_label(es, lab.doc_id, fields, seq_no=doc["_seq_no"],
                                   primary_term=doc["_primary_term"])
        except ConflictError:
            return RedirectResponse(f"/v/{lab.doc_id}?error=conflict" + suffix.replace("?", "&"), status_code=303)
        # faza 29 (autoinchidere): atac pe un verdict ale carui alerte au fost inchise automat -> rollback
        from elasticlab.ops import kibana_close
        kibana_close.reopen_after_human_label(es, label=str(lab.ground_truth.value if hasattr(
            lab.ground_truth, "value") else lab.ground_truth), actor=_user(request),
            chain_id=doc["_source"].get("chain_id"))
        # Urmatorul neetichetat din aceeasi sursa, ca omul sa lucreze in sir. Cel abia etichetat e
        # exclus explicit: cautarea e aproape-in-timp-real si l-ar fi putut intoarce tot pe el.
        try:
            nxt = es.search(index=VERDICTS_IDX, size=1, sort=[{"@timestamp": "desc"}],
                            query=_list_query("unlabeled", source, exclude_id=lab.doc_id))["hits"]["hits"]
            nid = str(nxt[0]["_id"]) if nxt else ""
        except Exception:  # noqa: BLE001 — eticheta e scrisa; doar saltul la urmatorul lipseste
            nid = ""
        if nid and nid != lab.doc_id and DOC_ID_RE.match(nid):
            return RedirectResponse(f"/v/{nid}{suffix}", status_code=303)
        return RedirectResponse("/" + suffix, status_code=303)

    # ---------------- cazuri (plann.md A1): coada omului; inchiderea doar de aici ----------------

    def _cases_es():
        # Un singur client pe toata durata procesului (inainte: unul nou, neinchis, la fiecare cerere).
        with state_lock:
            if cases_client[0] is None:
                cases_client[0] = C.client() or es
            return cases_client[0]

    @app.get("/cases", response_class=HTMLResponse)
    def case_list(request: Request, state: str = "escalated", page: str = "0", msg: str = ""):
        if not _authed(request):
            return _to_login()
        state = state if state in {s.value for s in C.CaseState} | {"all"} else "escalated"
        pg = _page(page, MAX_PAGE)
        q = {"match_all": {}} if state == "all" else {"term": {"state": state}}
        ctx = dict(state=state, page=pg, page_size=PAGE_SIZE, max_page=MAX_PAGE,
                   reasons=[x.value for x in C.CloseReason],
                   msg=msg if msg in ("inchis", "deja", "conflict") else "",
                   queue_truncated=False, queue_fetch=CASE_QUEUE_FETCH, sla=case_sla)
        # Coada "la om" o ordoneaza CODUL (severitate, motive critice, nivel, varsta), nu ultima
        # atingere: un caz critic vechi nu se mai scufunda sub cele noi de severitate mica. Pentru
        # asta se citeste toata coada (pana la CASE_QUEUE_FETCH) si se pagineaza aici.
        queue = state == C.CaseState.escalated.value
        now = datetime.now(timezone.utc)
        try:
            r = _cases_es().search(index=C.INDEX, size=CASE_QUEUE_FETCH if queue else PAGE_SIZE,
                                   from_=0 if queue else pg * PAGE_SIZE, query=q,
                                   sort=[{"updated_at": "desc"}], track_total_hits=True)
            rows = [dict(h.get("_source") or {}, _id=h["_id"]) for h in r["hits"]["hits"]]
            fetched = len(rows)
            rows = [x for x in rows if re.fullmatch(C.CHAIN_ID_RE, str(x.get("case_id") or ""))]
            total = _int((r["hits"].get("total") or {}).get("value"))
            if queue:
                ctx["queue_truncated"] = total > fetched
                rows = C.sort_queue(rows, now, case_sla)[pg * PAGE_SIZE:(pg + 1) * PAGE_SIZE]
            else:
                rows = [dict(x, _prio=C.queue_priority(x, now, case_sla)) for x in rows]
            for x in rows:
                x["_prio"] = {k: v for k, v in x["_prio"].items() if k != "sort_key"}
        except Exception:  # noqa: BLE001
            log.exception("lista cazurilor nu a putut fi citita")
            return _render(request, "cases", rows=[], total=0,
                           error="Cazurile nu pot fi citite (Elasticsearch nu raspunde sau indexul soc-cases lipseste).",
                           **ctx)
        return _render(request, "cases", rows=rows, total=total, error=None, **ctx)

    @app.post("/cases/{case_id}/close")
    def case_close(request: Request, case_id: str, reason: str = Form(""), notes: str = Form(""),
                   csrf: str = Form("")):
        if not _authed(request):
            return _to_login()
        if not _csrf_ok(request, csrf):
            return _bad_csrf(request)
        if not re.fullmatch(C.CHAIN_ID_RE, case_id):
            return _error(request, 400, "Caz invalid.")
        try:
            why = C.CloseReason(reason)
            notes = clean_notes(notes)
        except ValueError:
            return _error(request, 400, "Motiv sau nota invalida.")
        # Scriere conditionata (if_seq_no), reluata pe documentul proaspat: un verdict adaugat de
        # orchestrator in acelasi moment nu sterge inchiderea si nici inchiderea verdictul.
        try:
            rec, closed_now = C.close(_cases_es(), case_id, why, notes, datetime.now(timezone.utc))
        except RuntimeError:      # conflicte repetate: nimic scris, omul reincearca
            log.exception("inchiderea cazului %s nu a putut fi scrisa", case_id)
            return RedirectResponse("/cases?msg=conflict", status_code=303)
        if rec is None:
            return _notfound(request, "Cazul")
        if not closed_now:
            # doua file deschise sau dublu-clic: prima inchidere (motiv, moment) ramane neatinsa
            return RedirectResponse("/cases?msg=deja", status_code=303)
        return RedirectResponse("/cases?msg=inchis", status_code=303)

    # ---------------- faza 24: grupuri (soc-buckets) ----------------

    def _user(request: Request) -> str:
        return request.session.get("user") or LEGACY_USER

    def _bid_ok(bucket_id: str) -> bool:
        return bool(BUCKET_RE.match(bucket_id or "")) and BK.valid_id(bucket_id)

    def _touch(pipeline: str | None) -> None:
        """Cifrele tinute ale pipeline-ului nu mai sunt bune (vot, decizie asteptata, model nou)."""
        with overview_lock:
            overview_gen[0] += 1
            if pipeline is None:
                overviews.clear()
            else:
                overviews.pop(pipeline, None)

    def _remember(doc: dict) -> None:
        """Documentul abia scris al unui grup: cautarile din secundele urmatoare inca il vad pe cel
        vechi (ES e aproape-in-timp-real), asa ca listele si cifrele il iau de aici."""
        now = time.monotonic()
        with state_lock:
            for k in [k for k, (t, _d) in recent.items() if now - t > RECENT_S]:
                del recent[k]
            recent[str(doc.get("bucket_id"))] = (now, dict(doc))
        _touch(str(doc.get("pipeline") or "") or None)

    def _fresh(rows: list[dict]) -> list[dict]:
        now = time.monotonic()
        with state_lock:
            snap = {k: d for k, (t, d) in recent.items() if now - t <= RECENT_S}
        if not snap:
            return rows
        return [dict(snap[r["bucket_id"]]) if r.get("bucket_id") in snap else r for r in rows]

    def _vote(user: str, lab: BucketLabelInput) -> tuple[list[str], list[str], list[str]]:
        """Votul unui om autentificat pe grupuri. Intoarce (votate, negasite, esuate)."""
        now = datetime.now(timezone.utc)
        done, missing, failed = [], [], []
        for i, bid in enumerate(lab.bucket_ids):
            try:
                # refresh="wait_for" doar la ultimul grup: un refresh le face vizibile pe toate
                # (200 de grupuri votate odata nu asteapta 200 de secunde)
                doc = W.add_bucket_vote(les, bid, build_bucket_vote(user, lab.label, lab.notes, now,
                                                                    pending=feedback_approval),
                                        refresh=W.HUMAN_REFRESH if i == len(lab.bucket_ids) - 1 else None)
            except Exception:  # noqa: BLE001 — ES cazut, prea multe conflicte, document stricat
                log.exception("votul pe grupul %s nu a putut fi scris", bid)
                failed.append(bid)
                continue
            if doc is None:
                missing.append(bid)
                continue
            done.append(bid)
            _remember(doc)
            if not is_drop(lab.label):
                try:   # retrogradarea imediata: escalate/investigate pe un grup inchis de cascada (si in asteptare)
                    with model_lock_bounded:     # faza 29 (llm-fiabil): asteptare marginita
                        on_attack_label(doc.get("pipeline"), doc, lab.label.value)
                    _touch(None)
                except Exception:  # noqa: BLE001 — votul e scris; controlorul il prinde si la ora
                    log.exception("retrogradarea imediata a esuat pe grupul %s", bid)
        return done, missing, failed

    # ---- faza 27: configurarea, modelele si cifrele unui pipeline (doar citire) ----

    def _cfg():
        if pipelines_cfg is not None:
            return pipelines_cfg
        try:
            return PL.load()
        except Exception:  # noqa: BLE001 — configurare lipsa/invalida: paginile arata ca nu exista pipeline-uri
            return None

    def _root() -> Path:
        return models_root if models_root is not None else M.models_dir()

    def _manifest() -> dict:
        """Registrul modelelor, VALIDAT intreg (JSON, forma, fiecare intrare). Stricat = fara modele
        in pagina si un mesaj, nu eroare 500 pe toate paginile de grupuri."""
        try:
            m = M.load_manifest(_root())
            M.records(m)
            if not all(isinstance(t, dict) for t in m.get("transitions") or []):
                raise ValueError("tranzitii invalide")
            return m
        except Exception:  # noqa: BLE001
            log.exception("registrul modelelor (MANIFEST.json) nu poate fi citit")
            return {**M.empty_manifest(), "_error": "Registrul modelelor (MANIFEST.json) e stricat sau nu "
                                                    "poate fi citit: paginile arata ca si cum n-ar exista modele."}

    def _artifact(pid: str, model_hash: str) -> dict | None:
        """Artefactul verificat al unui model. Numele e hash-ul continutului, deci odata verificat
        nu se mai schimba: se tine in memorie in loc sa fie recitit si rehash-uit la fiecare cerere."""
        with state_lock:
            if (pid, model_hash) in artifacts:
                return artifacts[(pid, model_hash)]
        try:
            art = M.load_artifact(_root(), pid, model_hash)
        except Exception:  # noqa: BLE001 — artefact lipsa sau cu hash gresit: nu se foloseste
            return None
        with state_lock:
            while len(artifacts) >= ARTIFACT_CACHE:
                del artifacts[next(iter(artifacts))]
            artifacts[(pid, model_hash)] = art
        return art

    def _current_model(manifest: dict, pid: str):
        """Modelul curent al pipeline-ului (activ, altfel cel din umbra) si artefactul lui verificat."""
        rec = M.in_state(manifest, pid, ModelState.ACTIVE) or M.in_state(manifest, pid, ModelState.SHADOW)
        if rec is None:
            return None, None
        return rec, _artifact(pid, rec.model_hash)

    def _kb_cached(cache: dict, manifest: dict, pid: str) -> dict[str, str]:
        if pid not in cache:
            cache[pid] = FS.kb_of(_current_model(manifest, pid)[1])
        return cache[pid]

    def _decorate(rows: list[dict], user: str) -> list[dict]:
        """Starea, acordul analistilor si (doar pe grupurile votate de omul curent) decizia sistemului."""
        manifest, cache = _manifest(), {}
        for d in rows:
            d["_state"] = FS.bucket_state(d, _kb_cached(cache, manifest, str(d.get("pipeline"))))
            d["_ags"] = FS.agreement_score(d.get("votes"))
            d["_voted"] = BK.user_voted(d, user)
        return rows

    def _last_metrics(pid: str) -> dict | None:
        try:
            r = les.search(index=METRICS_IDX, size=1, sort=[{"@timestamp": "desc"}],
                           query={"bool": {"filter": [{"term": {"type.keyword": "cascade_metrics"}},
                                                      {"term": {"pipeline": pid}}]}})
            hits = r["hits"]["hits"]
            src = hits[0]["_source"] if hits else None
            return src if isinstance(src, dict) else None
        except Exception:  # noqa: BLE001 — fara drept sau fara index: pagina merge fara aceste cifre
            return None

    def _saved_cases(pid: str, cascade_closed: int) -> int:
        # faza 29 (autoinchidere): cazurile care n-au mai ajuns la om (core/autonomy.time_saved_cases)
        from elasticlab.core import autonomy as AU
        from elasticlab.ops import kibana_close
        c = kibana_close.autoclose_counts(es, pid)
        return AU.time_saved_cases(cascade_closed, c["tier1_closed"], c["reopened"])

    def _compute_overview(p) -> dict:
        manifest = _manifest()
        error, truncated, total, limit = manifest.get("_error"), False, None, BK.LIST_FETCH
        try:
            # doar campurile cifrelor (fara exemple si rezumate), cu plafonul spus pe fata
            raw, info = BK.listing_info(les, p.id, "all", aggregate=True)
            truncated, total, limit = bool(info["truncated"]), info["total"], info["limit"]
            docs = [clean_bucket(d) for d in raw]
        except Exception:  # noqa: BLE001
            log.exception("grupurile pipeline-ului %s nu au putut fi citite", p.id)
            docs = []
            error = "Grupurile nu pot fi citite (Elasticsearch nu raspunde sau indexul soc-buckets lipseste)."
        docs = [d for d in _fresh(docs) if d.get("bucket_id")]
        docs = [clean_bucket(d) for d in docs if d.get("dp_version") == p.decision_points_version]
        rec, art = _current_model(manifest, p.id)
        kb = FS.kb_of(art)
        cov = FS.coverage(docs, kb)
        m = _last_metrics(p.id) or {}
        casc = m.get("cascade") if isinstance(m.get("cascade"), dict) else {}
        matrix = casc.get("matrix") if isinstance(casc.get("matrix"), dict) else None
        try:
            acc = FS.accuracy(matrix)
        except (TypeError, ValueError):
            matrix, acc = None, None
        modes = [d["system"].get("mode") for d in docs if d["system"] and d["system"].get("mode")]
        active = M.in_state(manifest, p.id, ModelState.ACTIVE)
        shadow = M.in_state(manifest, p.id, ModelState.SHADOW)
        models = sorted(M.records(manifest, p.id), key=lambda r: (r.trained_at, r.model_hash), reverse=True)
        # faza 29 (etichete): 3 decizii; documentele cascade_metrics vechi au doar attack / benign
        dec = casc.get("decisions") if isinstance(casc.get("decisions"), dict) else (
            m.get("decisions") if isinstance(m.get("decisions"), dict) else None)
        dprec = m.get("decision_precision") if isinstance(m.get("decision_precision"), dict) else {}
        dprec = dprec.get("all") if isinstance(dprec.get("all"), dict) else None
        if dec and isinstance(dec.get("per_class"), dict):
            per_class = {k: dec["per_class"].get(k) if isinstance(dec["per_class"].get(k), dict) else {} for k in DECISIONS}
            pc_keys = list(DECISIONS)
        else:
            per_class = {k: casc.get(k) if isinstance(casc.get(k), dict) else {} for k in ("attack", "benign")}
            pc_keys = ["attack", "benign"]
        return {"p": p, "error": error, "truncated": truncated, "list_fetch": limit, "total_buckets": total,
                "cov": cov, "cc": FS.changed_confirmed(docs),
                "agreement": FS.agreement_distribution(docs), "analysts": FS.analysts(docs),
                "metrics": m or None, "matrix": matrix,
                "per_class": per_class, "per_class_keys": pc_keys, "decisions": dec,
                "drop_precision": dprec if pc_keys == list(DECISIONS) else None,
                "accuracy": acc, "steps": m.get("steps") if isinstance(m.get("steps"), dict) else {},
                "blockers": m.get("blockers") if isinstance(m.get("blockers"), list) else None,
                "retrain_blockers": FS.retrain_blockers(docs, kb),
                # faza 29 (autoinchidere): + inchiderile automate reale pe calea Tier 1 - cele redeschise
                "time_saved": FS.time_saved_minutes(_saved_cases(p.id, cov["cascade_closed"]), minutes_per_case),
                "minutes_per_case": minutes_per_case, "models": models, "current": rec,
                "active": active, "shadow": shadow, "kb_size": len(kb),
                "mode": modes[0] if modes else None,
                "status": "activ" if active else "in umbra" if shadow else "neantrenat",
                "transitions": [t for t in manifest.get("transitions", []) if t.get("pipeline") == p.id][-10:][::-1]}

    def _overview(p) -> dict:
        """Cifrele unui pipeline, tinute OVERVIEW_TTL_S: fiecare calcul citeste pana la 2000 de
        grupuri si soc-metrics, iar /pipelines il face pentru toate. Un vot, o decizie asteptata,
        o antrenare sau o revenire facute AICI le invalideaza pe loc (_touch); ce scrie
        orchestratorul (contoare) apare cu cel mult OVERVIEW_TTL_S intarziere."""
        with overview_lock:
            hit = overviews.get(p.id)
            if hit and hit[0] > time.monotonic():
                return hit[1]
            gen = overview_gen[0]
        data = _compute_overview(p)
        with overview_lock:
            # Un vot sosit CAT TIMP se calcula: rezultatul e deja vechi, se arata dar nu se tine.
            if gen == overview_gen[0]:
                overviews[p.id] = (time.monotonic() + (OVERVIEW_ERR_TTL_S if data["error"] else OVERVIEW_TTL_S), data)
        return data

    def _is_admin(request: Request) -> bool:
        return _user(request) in admins

    def _run_model_op(fn, *args):
        """Antrenarea si revenirea scriu registrul modelelor: una pe rand in acest proces."""
        if not model_lock.acquire(timeout=TRAIN_LOCK_WAIT_S):
            raise RuntimeError("alta operatie pe modele e in curs")
        try:
            return fn(*args)
        finally:
            model_lock.release()
            _touch(None)

    def _report_failed(rep) -> bool:
        """learning.run nu ridica exceptii pe un pipeline cazut: pune "error" in raportul lui."""
        return any(isinstance(x, dict) and x.get("error") for x in (rep if isinstance(rep, list) else [rep]))

    @app.get("/pipelines", response_class=HTMLResponse)
    def pipeline_list(request: Request):
        if not _authed(request):
            return _to_login()
        cfg = _cfg()
        rows = [_overview(p) for p in cfg.pipelines] if cfg else []
        errors = sorted({o["error"] for o in rows if o["error"]})
        return _render(request, "pipelines", rows=rows,
                       error=" ".join(errors) if cfg else "config/pipelines.yml lipseste sau e invalid")

    @app.get("/p/{pid}", response_class=HTMLResponse)
    def pipeline_overview(request: Request, pid: str, msg: str = ""):
        if not _authed(request):
            return _to_login()
        cfg = _cfg()
        p = PL.by_id(cfg, pid) if cfg and re.fullmatch(PIPELINE_RE, pid) else None
        if p is None:
            return _notfound(request, "Pipeline-ul")
        return _render(request, "pipeline", o=_overview(p),
                       msg=msg if msg in ("antrenat", "revenit", "esuat", "neconfirmat") else "")

    @app.post("/p/{pid}/train")
    def pipeline_train(request: Request, pid: str, csrf: str = Form("")):
        if not _authed(request):
            return _to_login()
        if not _csrf_ok(request, csrf):
            return _bad_csrf(request)
        if not _is_admin(request):
            return _error(request, 403, "Doar administratorii pot antrena.")
        cfg = _cfg()
        if not (cfg and re.fullmatch(PIPELINE_RE, pid) and PL.by_id(cfg, pid)):
            return _notfound(request, "Pipeline-ul")
        try:
            msg = "esuat" if _report_failed(_run_model_op(train, pid)) else "antrenat"
        except Exception:  # noqa: BLE001
            log.exception("antrenarea la cerere a esuat pe %s", pid)
            msg = "esuat"
        return RedirectResponse(f"/p/{pid}?msg={msg}", status_code=303)

    @app.post("/p/{pid}/rollback")
    def pipeline_rollback(request: Request, pid: str, model_hash: str = Form(""), csrf: str = Form(""),
                          confirm: str = Form("")):
        """Revenirea la un model care a mai fost activ (aceeasi comanda ca tier3.py --model-revenire).
        Nu ocoleste controlorul: acesta retrogradeaza modelul la urmatoarea rulare daca e cazul."""
        if not _authed(request):
            return _to_login()
        if not _csrf_ok(request, csrf):
            return _bad_csrf(request)
        if not _is_admin(request):
            return _error(request, 403, "Doar administratorii pot reveni la un model.")
        cfg = _cfg()
        if not (cfg and re.fullmatch(PIPELINE_RE, pid) and PL.by_id(cfg, pid)):
            return _notfound(request, "Pipeline-ul")
        if not re.fullmatch(HASH_RE, model_hash):
            return _error(request, 400, "Model invalid.")
        if confirm != "da":
            # Fara scripturi nu exista "esti sigur?": bifa e confirmarea, verificata si aici.
            return RedirectResponse(f"/p/{pid}?msg=neconfirmat", status_code=303)
        try:
            _run_model_op(rollback, pid, model_hash)
            msg = "revenit"
        except Exception:  # noqa: BLE001 — model necunoscut, niciodata activ sau hash nepotrivit
            log.exception("revenirea a esuat pe %s", pid)
            msg = "esuat"
        return RedirectResponse(f"/p/{pid}?msg={msg}", status_code=303)

    def _buckets_url(view: str, pipeline: str, page: int = 0, **extra) -> str:
        q = {"view": view} | ({"pipeline": pipeline} if pipeline else {}) | ({"page": page} if page else {})
        return "/buckets?" + urlencode(q | {k: v for k, v in extra.items() if v})

    def _bucket_filters(pipeline: str | None, view: str | None, page: str | None) -> tuple[str, str, int]:
        view = view if view in BK.VIEWS else "queue"
        fetch = BK.QUEUE_FETCH if view == "queue" else BK.LIST_FETCH
        return (pipeline if re.fullmatch(PIPELINE_RE, pipeline or "") else "", view,
                _page(page, max(0, fetch // BUCKET_PAGE - 1)))

    @app.get("/buckets", response_class=HTMLResponse)
    def bucket_queue(request: Request, pipeline: str = "", view: str = "queue", page: str = "0",
                     done: str = "", missing: str = "", failed: str = "", err: str = ""):
        if not _authed(request):
            return _to_login()
        pipeline, view, pg = _bucket_filters(pipeline, view, page)
        flash = {k: min(_page(v, BK.LIST_FETCH), 9999) for k, v in (("done", done), ("missing", missing), ("failed", failed))}
        ctx = dict(pipeline=pipeline, view_name=view, page=pg, flash=flash if any(flash.values()) else None,
                   err=err if err in ("nimic", "invalid") else "", has_next=False)
        want = (pg + 1) * BUCKET_PAGE + 1
        try:
            # coada = ordinea data de cod (incertitudine x volum); celelalte vederi = cele mai recente
            rows = (BK.queue(les, pipeline or None, size=want) if view == "queue"
                    else BK.listing(les, pipeline or None, view, size=want))
        except Exception:  # noqa: BLE001
            log.exception("grupurile nu au putut fi citite")
            return _render(request, "buckets", rows=[], model_error=None, **ctx,
                           error="Grupurile nu pot fi citite (Elasticsearch nu raspunde sau indexul soc-buckets lipseste).")
        ctx["has_next"] = len(rows) >= want
        rows = [clean_bucket(d) for d in _fresh(rows[pg * BUCKET_PAGE:(pg + 1) * BUCKET_PAGE])]
        allowed = VIEW_CONSENSUS.get(view)      # un grup abia votat poate sa nu mai tina de vederea asta
        rows = [d for d in rows if _bid_ok(d["bucket_id"]) and (allowed is None or d["consensus"] in allowed)]
        return _render(request, "buckets", rows=_decorate(rows, _user(request)), error=None,
                       model_error=_manifest().get("_error"), **ctx)

    @app.get("/b/{bucket_id}", response_class=HTMLResponse)
    def bucket_detail(request: Request, bucket_id: str, prev: str = ""):
        if not _authed(request):
            return _to_login()
        raw = BK.load(les, bucket_id) if _bid_ok(bucket_id) else None
        if raw is None:
            return _notfound(request, "Grupul")
        doc = clean_bucket(raw)
        doc["bucket_id"] = bucket_id          # identificatorul din adresa (validat), nu cel din document
        voted = BK.user_voted(doc, _user(request))
        manifest = _manifest()
        rec, art = _current_model(manifest, doc["pipeline"])
        explain = None
        if voted and art is not None and art.get("dp_version") == doc.get("dp_version"):
            try:   # explicatia: contributia fiecarui punct de decizie + cele mai apropiate grupuri invatate
                explain = classifier.predict(art, doc["values"], rec.model_hash)
            except Exception:  # noqa: BLE001
                explain = None
        return _render(request, "bucket", b=doc, voted=voted,
                       # verdictul sistemului si voturile celorlalti: ascunse pana la votul omului curent
                       system=doc.get("system") if voted else None,
                       votes=doc.get("votes") if voted else None,
                       state=FS.bucket_state(doc, FS.kb_of(art)), ags=FS.agreement_score(doc.get("votes")),
                       explain=explain, model=rec, model_error=manifest.get("_error"),
                       known_pipeline=bool(re.fullmatch(PIPELINE_RE, doc["pipeline"])),
                       prev=prev if _bid_ok(prev) and prev != bucket_id else "")

    @app.post("/b/{bucket_id}/override")
    def bucket_override(request: Request, bucket_id: str, label: str = Form(""), notes: str = Form(""),
                        csrf: str = Form("")):
        """Decizia asteptata: un administrator fixeaza (sau scoate, label=clear) decizia finala a
        grupului peste votul majoritar. E tot eticheta umana; se vede cine si cand a pus-o."""
        if not _authed(request):
            return _to_login()
        if not _csrf_ok(request, csrf):
            return _bad_csrf(request)
        if not _is_admin(request):
            return _error(request, 403, "Doar administratorii pot pune decizia asteptata.")
        if not _bid_ok(bucket_id) or (label != "clear" and decision_value(label) is None):
            return _error(request, 400, "Eticheta invalida.")
        now = datetime.now(timezone.utc)
        try:
            ov = None if label == "clear" else build_bucket_override(
                _user(request), label, BucketLabelInput(bucket_ids=[bucket_id], label=label, notes=notes).notes, now)
        except (ValidationError, ValueError):
            return _error(request, 400, "Eticheta invalida.")
        try:
            doc = W.set_bucket_override(les, bucket_id, ov, at=now)
        except Exception:  # noqa: BLE001
            log.exception("decizia asteptata pe grupul %s nu a putut fi scrisa", bucket_id)
            return _error(request, 503, "Decizia asteptata NU a fost scrisa (Elasticsearch nu raspunde sau "
                                        "grupul se schimba prea des). Reincearca.")
        if doc is None:
            return _notfound(request, "Grupul")
        _remember(doc)
        if label != "clear" and not is_drop(label):
            try:   # aceeasi retrogradare imediata ca la vot
                with model_lock_bounded:         # faza 29 (llm-fiabil): asteptare marginita
                    on_attack_label(doc.get("pipeline"), doc, decision_value(label))
                _touch(None)
            except Exception:  # noqa: BLE001
                log.exception("retrogradarea imediata a esuat pe grupul %s", bucket_id)
        return RedirectResponse(f"/b/{bucket_id}", status_code=303)

    def _next_in_queue(after: str) -> str:
        try:
            rows = [str(r.get("bucket_id") or "") for r in BK.queue(les, None, size=5)]
        except Exception:
            rows = []
        rows = [b for b in rows if b != after and _bid_ok(b)]
        return f"/b/{rows[0]}?prev={after}" if rows else _buckets_url("queue", "", done=1)

    @app.post("/b/{bucket_id}/label")
    def bucket_label(request: Request, bucket_id: str, label: str = Form(""), notes: str = Form(""),
                     csrf: str = Form("")):
        if not _authed(request):
            return _to_login()
        if not _csrf_ok(request, csrf):
            return _bad_csrf(request)
        try:
            lab = BucketLabelInput(bucket_ids=[bucket_id], label=label, notes=notes)
        except ValidationError:
            return _error(request, 400, "Eticheta invalida (escalate, drop sau investigate; nota de cel mult 500 de "
                                        "caractere, fara caractere de control).")
        done, _missing, failed = _vote(_user(request), lab)
        if failed:
            return _error(request, 503, "Votul NU a fost scris (Elasticsearch nu raspunde sau grupul se "
                                        "schimba prea des). Reincearca.")
        if not done:
            return _notfound(request, "Grupul")
        return RedirectResponse(_next_in_queue(bucket_id), status_code=303)

    @app.post("/buckets/label")
    async def bucket_bulk(request: Request):
        if not _authed(request):
            return _to_login()
        form = await request.form()
        if not _csrf_ok(request, str(form.get("csrf") or "")):
            return _bad_csrf(request)
        pipeline, view, pg = _bucket_filters(str(form.get("pipeline") or ""), str(form.get("view") or ""),
                                             str(form.get("page") or ""))
        ids = [str(x) for x in form.getlist("bucket_ids")]
        if not ids:      # nimic bifat: inapoi in lista cu un mesaj, nu o pagina de eroare
            return RedirectResponse(_buckets_url(view, pipeline, pg, err="nimic"), status_code=303)
        try:
            lab = BucketLabelInput(bucket_ids=ids, label=str(form.get("label") or ""),
                                   notes=str(form.get("notes") or ""))
        except ValidationError:
            return _error(request, 400, "Eticheta invalida (escalate, drop sau investigate; cel mult 200 de grupuri; nota "
                                        "de cel mult 500 de caractere, fara caractere de control).")
        user = _user(request)
        # Votul e sincron si poate dura (200 de grupuri = 400 de apeluri ES): in firul de lucru,
        # nu in bucla de evenimente, ca restul cererilor sa nu astepte dupa el.
        done, missing, failed = await run_in_threadpool(_vote, user, lab)
        return RedirectResponse(_buckets_url(view, pipeline, pg, done=len(done), missing=len(missing),
                                             failed=len(failed)), status_code=303)

    # ---------------- API JSON (token; fara cookie, deci fara CSRF) ----------------

    def _api_key(request: Request) -> str:
        return f"a:{_ip(request)}"       # separat de autentificarea oamenilor: un client stricat nu ii blocheaza

    def _api_user(request: Request) -> str | None:
        auth = request.headers.get("authorization") or ""
        # Faza 27: si antetul folosit de clientii Arcanna (acelasi token, acelasi hash in soc.env).
        alt = (request.headers.get("x-arcanna-api-key") or "").strip()
        bearer = auth.lower().startswith("bearer ")
        if not (bearer or alt):
            return None
        if throttle.blocked(_api_key(request), LOGIN_MAX_FAILS):
            request.state.api_throttled = True
            return None
        tok = auth[7:].strip() if bearer else alt
        user = None
        if tok and len(tok) <= 256:
            # Faza 30: comparatie in timp constant cu FIECARE token (fara cautare in dict si fara
            # iesire la prima potrivire), ca la parole si CSRF.
            h = hashlib.sha256(tok.encode()).hexdigest()
            for k, name in api_tokens.items():
                if hmac.compare_digest(k, h):
                    user = name
        if user is None:
            throttle.fail(_api_key(request))
        return user

    def _denied(request: Request) -> JSONResponse:
        if getattr(request.state, "api_throttled", False):
            return JSONResponse({"error": "prea multe incercari"}, status_code=429)
        return JSONResponse({"error": "neautentificat"}, status_code=401)

    def _api_train(user: str, pid: str | None) -> JSONResponse:
        # Antrenarea schimba ce model poate ajunge in umbra: ca in interfata, doar administratorii.
        if user not in admins:
            return JSONResponse({"error": "doar administratorii (numele tokenului in LABEL_UI_ADMINS)"},
                                status_code=403)
        try:
            rep = _run_model_op(train, pid)
        except Exception as e:  # noqa: BLE001
            log.exception("antrenarea prin API a esuat")
            return JSONResponse({"error": f"antrenare esuata: {type(e).__name__}"}, status_code=500)
        return JSONResponse(jsonable_encoder({"requested_by": user, "report": rep}))

    @app.post("/api/feedback")
    async def api_feedback(request: Request):
        user = _api_user(request)
        if user is None:
            return _denied(request)
        try:
            body = await request.json()
            lab = BucketLabelInput.model_validate(body if isinstance(body, dict) else {})
        except Exception:
            return JSONResponse({"error": "cerere invalida"}, status_code=400)
        done, missing, failed = await run_in_threadpool(_vote, user, lab)
        return JSONResponse({"voted": done, "missing": missing, "failed": failed, "user": user,
                             "label": lab.label.value, "approval": "pending" if feedback_approval else None},
                            status_code=503 if failed and not done else 200)

    @app.post("/api/train")
    async def api_train(request: Request):
        user = _api_user(request)
        if user is None:
            return _denied(request)
        try:
            body = await request.json()
        except Exception:
            body = {}
        pid = (body or {}).get("pipeline") if isinstance(body, dict) else None
        if pid is not None and not (isinstance(pid, str) and re.fullmatch(PIPELINE_RE, pid)):
            return JSONResponse({"error": "pipeline invalid"}, status_code=400)
        return await run_in_threadpool(_api_train, user, pid)

    @app.get("/api/decision/{bucket_id}")
    def api_decision(request: Request, bucket_id: str):
        if _api_user(request) is None:
            return _denied(request)
        doc = BK.load(les, bucket_id) if _bid_ok(bucket_id) else None
        if doc is None:
            return JSONResponse({"error": "grup inexistent"}, status_code=404)
        return JSONResponse(jsonable_encoder({k: doc.get(k) for k in (
            "bucket_id", "pipeline", "dp_version", "values", "count", "first_seen", "last_seen",
            "consensus", "votes_attack", "votes_benign", "system", "cascade_closed", "control_samples")}
            # faza 29 (etichete): decizia finala si numaratoarea pe decizii, si pentru documentele vechi
            | {k: clean_bucket(doc)[k] for k in ("consensus", "votes_escalate", "votes_drop",
                                                 "votes_investigate", "pending_votes")}))

    # ---------------- faza 27: API cu aceleasi cai ca al Arcanna (job = pipeline) ----------------
    # Feedback-ul e pe GRUP (unitatea de decizie), iar omul e cel al tokenului, nu un camp din cerere.

    def _job(pid: str):
        cfg = _cfg()
        return PL.by_id(cfg, pid) if cfg and re.fullmatch(PIPELINE_RE, pid or "") else None

    def _job_view(p) -> dict:
        o = _overview(p)
        return {"job_id": p.id, "title": p.id, "description": p.description, "type": "decision_intelligence",
                "status": o["status"], "cascade_mode": o["mode"], "labels": list(FS.LABELS),
                "rules": list(p.rules), "decision_points": list(p.decision_points),
                "decision_points_version": p.decision_points_version, "decision_source": p.decision_source,
                "active_model_id": o["active"].model_hash if o["active"] else None,
                "shadow_model_id": o["shadow"].model_hash if o["shadow"] else None,
                "total_buckets": o["cov"]["buckets"], "total_events": o["cov"]["alerts"]}

    @app.get("/api/v1/jobs")
    @app.get("/api/v1/jobs/")
    def api_jobs(request: Request):
        if _api_user(request) is None:
            return _denied(request)
        cfg = _cfg()
        return JSONResponse([_job_view(p) for p in cfg.pipelines] if cfg else [])

    @app.get("/api/v1/jobs/{job_id}")
    def api_job(request: Request, job_id: str):
        if _api_user(request) is None:
            return _denied(request)
        p = _job(job_id)
        return JSONResponse(_job_view(p)) if p else JSONResponse({"error": "pipeline inexistent"}, status_code=404)

    @app.get("/api/v1/jobs/{job_id}/labels")
    def api_job_labels(request: Request, job_id: str):
        if _api_user(request) is None:
            return _denied(request)
        return (JSONResponse(list(FS.LABELS)) if _job(job_id)
                else JSONResponse({"error": "pipeline inexistent"}, status_code=404))

    @app.post("/api/v1/jobs/{job_id}/train")
    def api_job_train(request: Request, job_id: str):
        user = _api_user(request)
        if user is None:
            return _denied(request)
        if _job(job_id) is None:
            return JSONResponse({"error": "pipeline inexistent"}, status_code=404)
        return _api_train(user, job_id)

    def _bucket_for(job_id: str, bucket_id: str) -> dict | None:
        doc = BK.load(les, bucket_id) if (_job(job_id) and _bid_ok(bucket_id)) else None
        return doc if doc and doc.get("pipeline") == job_id else None

    def _bucket_view(raw: dict) -> dict:
        doc = clean_bucket(raw)
        sysv = doc["system"] or {}
        _rec, art = _current_model(_manifest(), doc["pipeline"])
        return jsonable_encoder({
            "job_id": doc["pipeline"], "bucket_id": doc["bucket_id"],
            # faza 29 (etichete): decizia sistemului in cuvintele omului (escalate | drop | investigate)
            "result": model_decision_label(sysv.get("decision")),
            "result_label": model_decision_label(sysv.get("decision")),
            "confidence_score": sysv.get("confidence"), "outlier": sysv.get("outlier"),
            "bucket_state": FS.bucket_state(doc, FS.kb_of(art)), "consensus": doc["consensus"],
            "agreement_score": FS.agreement_score(doc["votes"]),
            "overwritten": bool(doc["override"]), "events": doc["count"],
            "cascade_step": sysv.get("step"), "model_id": sysv.get("model_hash")})

    @app.get("/api/v1/buckets/{job_id}/{bucket_id}")
    def api_bucket(request: Request, job_id: str, bucket_id: str):
        if _api_user(request) is None:
            return _denied(request)
        doc = _bucket_for(job_id, bucket_id)
        return JSONResponse(_bucket_view(doc)) if doc else JSONResponse({"error": "grup inexistent"}, status_code=404)

    @app.put("/api/v1/buckets/{job_id}/{bucket_id}/feedback")
    async def api_bucket_feedback(request: Request, job_id: str, bucket_id: str):
        user = _api_user(request)
        if user is None:
            return _denied(request)
        try:
            body = await request.json()
            body = body if isinstance(body, dict) else {}
            lab = BucketLabelInput(bucket_ids=[bucket_id], label=body.get("feedback"),
                                   notes=str(body.get("notes") or ""))
        except Exception:
            return JSONResponse({"error": "cerere invalida"}, status_code=400)
        if await run_in_threadpool(_bucket_for, job_id, bucket_id) is None:
            return JSONResponse({"error": "grup inexistent"}, status_code=404)
        done, _missing, failed = await run_in_threadpool(_vote, user, lab)
        return JSONResponse({"status": "ok" if done else "error" if failed else "missing", "user": user,
                             "bucket_id": bucket_id, "feedback": lab.label.value,
                             "approval": "pending" if feedback_approval else None},
                            status_code=503 if failed else 200)

    @app.post("/api/v2/metrics/job")
    async def api_metrics_job(request: Request):
        if _api_user(request) is None:
            return _denied(request)
        try:
            body = await request.json()
            p = _job(str(body.get("job_id") or "")) if isinstance(body, dict) else None
        except Exception:
            p = None
        if p is None:
            return JSONResponse({"error": "pipeline inexistent"}, status_code=404)
        o = await run_in_threadpool(_overview, p)
        pc = o["per_class"]
        return JSONResponse(jsonable_encoder({
            "job_id": p.id, "confusion_matrix": o["matrix"], "overall_accuracy": o["accuracy"],
            "metrics_per_decision": pc, "time_saved_minutes": o["time_saved"],
            "decision_precision": o["drop_precision"],          # faza 29: precizie + limita Wilson pe decizie
            "active_model_id": o["active"].model_hash if o["active"] else None,
            "all_model_ids": [r.model_hash for r in o["models"]],
            "total_events": o["cov"]["alerts"], "total_buckets": o["cov"]["buckets"],
            "total_buckets_in_knowledge_base": o["kb_size"],
            "total_buckets_with_consensus": o["cov"]["decided"],
            "total_events_with_consensus": o["cov"]["decided_alerts"],
            "changed_consensus_after_training": o["cov"]["states"]["analyzed_with_updates"],
            "confirmed_decisions": o["cc"]["confirmed"], "changed_decisions": o["cc"]["changed"],
            "bucket_states": o["cov"]["states"], "agreement_score_mean": o["agreement"]["mean"],
            "metrics_at": (o["metrics"] or {}).get("@timestamp")}))

    # faza 29 (etichete): coada de aprobare a feedback-ului, in modulul ei
    from types import SimpleNamespace

    from elasticlab.apps import label_ui_approvals
    label_ui_approvals.register(app, SimpleNamespace(
        authed=_authed, csrf_ok=_csrf_ok, render=_render, error=_error, bad_csrf=_bad_csrf,
        to_login=_to_login, notfound=_notfound, user=_user, is_admin=_is_admin, bid_ok=_bid_ok,
        remember=_remember, les=lambda: les, approval_on=feedback_approval, log=log))

    # faza 29 (waf-generare): pagina /waf, in modulul apps/waf_ui.py (aceleasi reguli de sesiune/CSRF/admin).
    from elasticlab.apps import waf_ui
    waf_ui.register(app, env=env, authed=_authed, csrf_ok=_csrf_ok, is_admin=_is_admin, user=_user,
                    error=_error, bad_csrf=_bad_csrf, to_login=_to_login)
    app.state.throttle = throttle        # pentru teste: memoria limitatorului e marginita
    return app


class _NoHealthz(logging.Filter):
    """Sondele /healthz reusite nu umplu jurnalul de acces (restul cererilor raman)."""

    def filter(self, record: logging.LogRecord) -> bool:
        a = record.args
        return not (isinstance(a, tuple) and len(a) >= 5 and a[2] == "/healthz" and a[4] == 200)


def uvicorn_options(host: str, port: int, env=None) -> dict:
    """Optiunile serverului. Jurnalul de acces contine IP-ul, metoda, calea cu parametrii si codul;
    parolele, tokenurile si CSRF-ul calatoresc doar in corp sau in antete, deci nu ajung in el."""
    env = os.environ if env is None else env
    if not (host or "").strip():
        raise ConfigError("adresa de ascultare e goala (LABEL_UI_HOST / --host)")
    fwd = [x.strip() for x in (env.get("LABEL_UI_FORWARDED_ALLOW_IPS") or "").split(",") if x.strip()]
    for x in fwd:
        # "*" ar lasa pe oricine sa-si aleaga IP-ul vazut de limitatorul de incercari.
        ipaddress.ip_network(x, strict=False)     # ValueError la orice altceva decat IP / retea
    return {
        "host": host.strip(), "port": port, "server_header": False, "access_log": True, "log_level": "info",
        # X-Forwarded-For se crede DOAR de la proxy-urile numite explicit; legat direct pe LAN sau
        # printr-un tunel SSH antetul e ignorat (altfel oricine ar ocoli limita de incercari).
        "proxy_headers": bool(fwd), "forwarded_allow_ips": ",".join(fwd) if fwd else None,
        "timeout_keep_alive": 5,             # conexiunile inactive nu tin sloturi
        "timeout_graceful_shutdown": 20,     # la oprire: cererile in curs au 20 s, apoi se inchide
        "limit_concurrency": 64,             # peste atat raspunde 503 in loc sa adune fire si memorie
        "backlog": 128,
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default=os.environ.get("LABEL_UI_HOST", "192.168.10.121"))
    ap.add_argument("--port", type=int, default=8088)
    ap.add_argument("--hash-parola", metavar="NUME", help="intrarea LABEL_UI_USERS pentru NUME")
    ap.add_argument("--token-nou", metavar="NUME", help="token API nou pentru NUME")
    args = ap.parse_args()
    if args.hash_parola or args.token_nou:
        name = args.hash_parola or args.token_nou
        if not USER_RE.match(name):
            print("nume invalid (litere mici, cifre, . _ -)")
            return 1
        if args.hash_parola:
            import getpass
            pw = getpass.getpass("parola: ")
            if len(pw) < MIN_PASSWORD_LEN or pw != getpass.getpass("din nou: "):
                print(f"parolele difera sau au sub {MIN_PASSWORD_LEN} caractere")
                return 1
            print(f"{name}:{hash_password(pw)}")
            return 0
        tok = secrets.token_urlsafe(32)
        # Tokenul se afiseaza O SINGURA DATA, omului care l-a cerut; in soc.env intra doar hash-ul.
        print(f"token (pastreaza-l, nu se mai afiseaza): {tok}")
        print(f"intrare LABEL_UI_API_TOKENS: {name}:{hashlib.sha256(tok.encode()).hexdigest()}")
        return 0
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    # Configurarea se valideaza INAINTE de a porni serverul: o greseala in soc.env opreste procesul
    # cu un mesaj clar si cu un cod pe care unitatea nu il reia in bucla.
    try:
        app = create_app()
        opts = uvicorn_options(args.host, args.port)
    except ConfigError as e:
        # Mesajul nu contine secrete (doar nume de variabile, pozitii si nume de utilizator).
        log.error("configurare invalida, interfata NU porneste: %s", e)
        return CONFIG_EXIT
    import uvicorn
    if not os.environ.get("LABEL_UI_SECRET"):
        log.warning("LABEL_UI_SECRET lipseste: sesiunile se pierd la fiecare repornire")
    if not opts["proxy_headers"] and not _truthy(os.environ.get("LABEL_UI_HTTPS")) \
            and opts["host"] not in ("127.0.0.1", "::1", "localhost"):
        log.warning("ascult pe %s fara TLS: parola si cookie-ul trec in clar prin retea; "
                    "foloseste un tunel SSH (--host 127.0.0.1) sau un proxy TLS", opts["host"])
    logging.getLogger("uvicorn.access").addFilter(_NoHealthz())
    uvicorn.run(app, **opts)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

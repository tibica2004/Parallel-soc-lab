"""Faza 33: transportul deciziilor spre WAF Manager (POST /v1/decisions), HTTPS cu mTLS + cheie API.

Configurare (doar NUMELE in exemple si in documentatie; valorile raman pe gazda):
  WAFM_URL          https://wafm.licenta.dev:8443 (doar https)
  WAFM_KEY_FILE     fisierul cu cheia API a rolului `soc` (o singura linie; 0600 / 0400, sau 0640 / 0440
                    cu grupul serviciului); cheia nu se pune in soc.env ca valoare, nu apare in argv,
                    in jurnal sau in coada
  WAFM_CA_FILE      root CA-ul laboratorului (verifica certificatul Manager-ului)
  WAFM_CLIENT_CERT  certificatul de client cu CN / SAN DNS = soc (EKU clientAuth), de la step-ca
  WAFM_CLIENT_KEY   cheia lui privata (aceleasi drepturi ca WAFM_KEY_FILE)

Raspunsurile Manager-ului (docs/format.md) si ce face emitatorul:
  201 accepted / 202          -> trimisa
  200 duplicate               -> trimisa (era deja: reincercare sigura)
  400 / 409 / 413 / 415 / 422 -> refuzata DEFINITIV (dead): reincercarea n-ar schimba nimic; motivul
                                 (codul + campurile, Manager-ul nu reflecta valori) ajunge in jurnal
  401 / 403                   -> problema de autentificare / configurare: nimic nu se mai trimite in
                                 rularea asta, decizia ramane in coada (nu e vina ei)
  408 / 429 / 5xx / retea / TLS -> trecatoare: reincercare cu asteptare crescatoare
  altceva (3xx, 404, 405...)  -> configurare (URL gresit): ca 401 / 403

Nicio exceptie si niciun mesaj nu contine cheia: ea sta doar in antetul cererii.
"""
from __future__ import annotations

import json
import math
import os
import random
import ssl
import stat
import time
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Callable
from urllib.parse import urlsplit

from elasticlab.contracts.waf_decision import MAX_BODY_BYTES

DECISIONS_PATH = "/v1/decisions"
HEALTH_PATH = "/v1/health"
CONNECT_TIMEOUT_S = 5.0
KEY_MIN, KEY_MAX = 32, 256              # ca la Manager (auth.rs)
IN_RUN_ATTEMPTS = 3                     # incercari ale aceleiasi cereri intr-o rulare
IN_RUN_BACKOFF_S = (0.5, 1.5)           # asteptarea dintre ele (+ zgomot)
RETRY_BASE_S = 60                       # intre rulari: 1, 2, 4, ... min
RETRY_MAX_S = 3600                      # ... cel mult o ora
SECRET_MODES = (0o600, 0o400, 0o640, 0o440)
ENV_VARS = ("WAFM_URL", "WAFM_KEY_FILE", "WAFM_CA_FILE", "WAFM_CLIENT_CERT", "WAFM_CLIENT_KEY")


class ConfigError(ValueError):
    """Configurarea transportului e invalida (mesajul numeste variabila, nu valori secrete)."""


class Outcome(str, Enum):
    SENT = "sent"                       # 201 / 202
    DUPLICATE = "duplicate"             # 200 duplicate
    DEAD = "dead"                       # 4xx definitiv
    RETRY = "retry"                     # trecator
    AUTH = "auth"                       # 401 / 403
    CONFIG = "config"                   # alt cod neasteptat


@dataclass(frozen=True)
class Result:
    outcome: Outcome
    status: int | None = None
    manager_id: str | None = None
    detail: str = ""


DEAD_CODES = frozenset({400, 409, 413, 415, 422})
RETRY_CODES = frozenset({408, 429})


def classify(status: int, body: bytes) -> Result:
    """Codul HTTP + corpul (JSON al Manager-ului) -> ce face emitatorul. Pura."""
    try:
        doc = json.loads(body[:16384].decode("utf-8", "replace")) if body else {}
    except ValueError:
        doc = {}
    doc = doc if isinstance(doc, dict) else {}
    mid = doc.get("id") if isinstance(doc.get("id"), str) and len(doc["id"]) <= 128 else None
    err = doc.get("error") if isinstance(doc.get("error"), str) else None
    detail = f"HTTP {status}" + (f" {err[:64]}" if err else "")
    fields = doc.get("fields")
    if isinstance(fields, list):
        fs = [f[:120] for f in fields if isinstance(f, str)][:5]
        if fs:
            detail += ": " + "; ".join(fs)
    if status in (201, 202):
        return Result(Outcome.SENT, status, mid, detail)
    if status == 200:
        return Result(Outcome.DUPLICATE if doc.get("status") == "duplicate" else Outcome.SENT, status, mid, detail)
    if status in DEAD_CODES:
        return Result(Outcome.DEAD, status, mid, detail)
    if status in (401, 403):
        return Result(Outcome.AUTH, status, None, detail)
    if status in RETRY_CODES or 500 <= status <= 599:
        return Result(Outcome.RETRY, status, None, detail)
    return Result(Outcome.CONFIG, status, None, detail)


def retry_delay_s(attempts: int) -> int:
    """Asteptarea pana la urmatoarea rulare care reincearca, dupa `attempts` esecuri trecatoare."""
    return int(min(RETRY_BASE_S * 2 ** max(attempts - 1, 0), RETRY_MAX_S))


def _secret_mode_ok(p: Path) -> bool:
    st = p.stat()
    return stat.S_ISREG(st.st_mode) and stat.S_IMODE(st.st_mode) in SECRET_MODES


def read_key(path: Path) -> str:
    """Cheia API din fisier (o linie, fara spatii). ConfigError fara valoarea cheii."""
    try:
        if not _secret_mode_ok(path):
            raise ConfigError("WAFM_KEY_FILE: drepturi prea largi (permise 0600 / 0400 / 0640 / 0440) sau nu e fisier")
        raw = path.read_text(encoding="ascii").strip()
    except (OSError, UnicodeDecodeError) as e:
        raise ConfigError(f"WAFM_KEY_FILE: nu se poate citi ({type(e).__name__})") from None
    if not (KEY_MIN <= len(raw) <= KEY_MAX) or any(c.isspace() for c in raw) or not raw.isprintable():
        raise ConfigError(f"WAFM_KEY_FILE: cheia trebuie sa fie o singura linie de {KEY_MIN}-{KEY_MAX} caractere")
    return raw


@dataclass(frozen=True)
class ClientConfig:
    url: str
    key_file: Path
    ca_file: Path
    client_cert: Path
    client_key: Path
    timeout_s: float = 10.0

    @staticmethod
    def from_env(env) -> "ClientConfig":
        missing = [v for v in ENV_VARS if not (env.get(v) or "").strip()]
        if missing:
            raise ConfigError(f"lipsesc: {', '.join(missing)}")
        url = env["WAFM_URL"].strip().rstrip("/")
        u = urlsplit(url)
        if u.scheme != "https" or not u.hostname or u.username or u.password or u.query or u.fragment \
                or u.path not in ("", "/"):
            raise ConfigError("WAFM_URL trebuie sa fie https://<gazda>[:port], fara cale, utilizator sau parametri")
        try:
            t = float(env.get("WAFM_TIMEOUT_S") or 10)
        except ValueError:
            raise ConfigError("WAFM_TIMEOUT_S nu e un numar") from None
        if not math.isfinite(t):            # nan / inf ar trece de min / max (nan nu se compara)
            raise ConfigError("WAFM_TIMEOUT_S nu e un numar finit")
        return ClientConfig(url=url, key_file=Path(env["WAFM_KEY_FILE"].strip()),
                            ca_file=Path(env["WAFM_CA_FILE"].strip()),
                            client_cert=Path(env["WAFM_CLIENT_CERT"].strip()),
                            client_key=Path(env["WAFM_CLIENT_KEY"].strip()),
                            timeout_s=min(max(t, 1.0), 60.0))

    def problems(self) -> list[str]:
        """Verificarea fara retea: fisierele exista, drepturile secretelor, perechea certificat/cheie
        si CA-ul se incarca. Mesajele numesc variabila, nu continutul."""
        out: list[str] = []
        try:
            read_key(self.key_file)
        except ConfigError as e:
            out.append(str(e))
        for var, p in (("WAFM_CA_FILE", self.ca_file), ("WAFM_CLIENT_CERT", self.client_cert)):
            if not os.access(p, os.R_OK):
                out.append(f"{var}: fisierul lipseste sau nu se poate citi")
        try:
            if not _secret_mode_ok(self.client_key):
                out.append("WAFM_CLIENT_KEY: drepturi prea largi (permise 0600 / 0400 / 0640 / 0440) sau nu e fisier")
        except OSError as e:
            out.append(f"WAFM_CLIENT_KEY: nu se poate citi ({type(e).__name__})")
        if not out:
            try:
                ctx = ssl.create_default_context(cafile=str(self.ca_file))
                ctx.load_cert_chain(str(self.client_cert), str(self.client_key))
            except (ssl.SSLError, OSError) as e:
                out.append(f"certificatul de client / CA-ul nu se incarca ({type(e).__name__}: "
                           f"{getattr(e, 'reason', None) or 'vezi fisierele'})")
        return out


class Sender:
    """Trimiterea unei decizii (un apel = o cerere, fara reincercari; le face `post_with_retry`)."""

    def __init__(self, cfg: ClientConfig, session=None):
        import requests
        from requests.adapters import HTTPAdapter
        self.cfg = cfg
        self._key = read_key(cfg.key_file)
        s = session or requests.Session()
        s.trust_env = False                       # fara proxy / netrc din mediu
        s.verify = str(cfg.ca_file)
        s.cert = (str(cfg.client_cert), str(cfg.client_key))
        s.mount("https://", HTTPAdapter(max_retries=0))
        self.session = s

    def __repr__(self) -> str:                   # cheia nu apare nici in repr
        return f"Sender({self.cfg.url})"

    def post(self, body: dict) -> Result:
        import requests
        data = json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        if len(data) > MAX_BODY_BYTES:
            return Result(Outcome.DEAD, None, None, f"corp prea mare ({len(data)} octeti > {MAX_BODY_BYTES})")
        try:
            r = self.session.post(self.cfg.url + DECISIONS_PATH, data=data, allow_redirects=False,
                                  timeout=(CONNECT_TIMEOUT_S, self.cfg.timeout_s),
                                  headers={"Authorization": f"Bearer {self._key}",
                                           "Content-Type": "application/json",
                                           "Accept": "application/json"})
        except requests.exceptions.SSLError as e:
            return Result(Outcome.RETRY, None, None, f"TLS: {_tls_reason(e)}")
        except (requests.exceptions.ConnectionError, requests.exceptions.Timeout) as e:
            return Result(Outcome.RETRY, None, None, f"retea: {type(e).__name__}")
        except requests.exceptions.RequestException as e:
            return Result(Outcome.RETRY, None, None, f"cerere: {type(e).__name__}")
        except OSError as e:                 # dupa RequestException (care e si ea OSError)
            # Fisierele TLS (CA, certificatul / cheia de client) lipsa sau necitibile la incarcare
            # (requests ridica OSError, nu RequestException): de ex. in clipa reinnoirii. Trecatoare;
            # o configurare gresita permanent o opreste inainte `problems()` (wafm_emit.default_deps).
            return Result(Outcome.RETRY, None, None, f"fisierele TLS: {type(e).__name__}")
        return classify(r.status_code, r.content or b"")

    def health(self) -> Result:
        """GET /v1/health (fara cheie): proba retelei, a TLS-ului si a certificatului de client."""
        import requests
        try:
            r = self.session.get(self.cfg.url + HEALTH_PATH, allow_redirects=False,
                                 timeout=(CONNECT_TIMEOUT_S, self.cfg.timeout_s))
        except requests.exceptions.SSLError as e:
            return Result(Outcome.RETRY, None, None, f"TLS: {_tls_reason(e)}")
        except requests.exceptions.RequestException as e:
            return Result(Outcome.RETRY, None, None, f"retea: {type(e).__name__}")
        except OSError as e:                 # dupa RequestException (care e si ea OSError)
            return Result(Outcome.RETRY, None, None, f"fisierele TLS: {type(e).__name__}")
        ok = r.status_code == 200
        return Result(Outcome.SENT if ok else Outcome.RETRY, r.status_code, None, f"HTTP {r.status_code}")


def _tls_reason(e: Exception) -> str:
    """Motivul scurt al unei erori TLS (ex. CERTIFICATE_VERIFY_FAILED), fara alte detalii."""
    s = str(e)
    for tag in ("CERTIFICATE_VERIFY_FAILED", "TLSV13_ALERT_CERTIFICATE_REQUIRED", "SSLV3_ALERT_BAD_CERTIFICATE",
                "TLSV1_ALERT_UNKNOWN_CA", "WRONG_VERSION_NUMBER", "HANDSHAKE_FAILURE", "UNEXPECTED_EOF"):
        if tag in s:
            return tag
    return type(e).__name__


def post_with_retry(post: Callable[[dict], Result], body: dict, *, attempts: int = IN_RUN_ATTEMPTS,
                    sleep: Callable[[float], None] = time.sleep, rnd: Callable[[], float] = random.random) -> Result:
    """Reincearca DOAR erorile trecatoare, de cel mult `attempts` ori in aceeasi rulare."""
    res = post(body)
    for i in range(1, attempts):
        if res.outcome is not Outcome.RETRY:
            break
        base = IN_RUN_BACKOFF_S[min(i - 1, len(IN_RUN_BACKOFF_S) - 1)]
        sleep(base * (0.5 + rnd()))
        res = post(body)
    return res

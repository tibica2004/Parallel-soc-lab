"""Faza 33: formatul comun `waf-decision/1` (SOC -> WAF Manager), ca granita Pydantic.

Decizia SOC-ului despre o alerta (Escalate / Drop / Investigate + increderea + momentul) si faptele
alertei in campuri ECS. NU contine reguli WAF: regulile le face doar WAF Manager-ul, din catalogul lui
inchis (block_src_ip, block_arg_sqli/xss, block_path_sqli, block_user_agent), in modul shadow; trecerea
in enforce o face omul, in Manager. Acelasi format il trimite si puntea Arcanna.

Sursa de adevar: schema JSON din depozitul WAF Manager (`schema/waf-decision-v1.json`, documentata in
`docs/format.md`). Copia din acest director (`waf-decision-v1.json`) e identica, luata la commitul
SCHEMA_SOURCE; testele valideaza fiecare decizie construita aici si cu schema (jsonschema), iar un test
compara copia cu depozitul Manager-ului cand acesta exista pe masina (deriva = test picat).

Modelele de mai jos sunt mai stricte sau egale cu schema (extra="forbid" la orice nivel, enumerari
inchise, aceleasi tipare si lungimi, null refuzat prin omiterea campului). Un camp care nu trece e
problema constructorului (ops/wafm_map.py), care il OMITE inainte (sau renunta la decizie); aici nu
se "repara" nimic. Nu importa din restul pachetului (doar elasticlab.paths, pentru calea schemei).
"""
from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timezone
from enum import Enum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from elasticlab.paths import REPO_ROOT

FORMAT = "waf-decision/1"
SCHEMA_FILE = REPO_ROOT / "elasticlab" / "contracts" / "waf-decision-v1.json"
# Copia schemei: waf-manager @ 205d670 (ultima schimbare a fisierului: 35700dc, 2026-12-08).
SCHEMA_SOURCE = "waf-manager@205d670:schema/waf-decision-v1.json"
SCHEMA_SHA256 = "8f952376a81952a57ff5904a657c24de635fb5b2ac840a87c1b9a3c7062487f4"

SOURCE = "soc"
MAX_BODY_BYTES = 64 * 1024              # [api] max_body_bytes al Manager-ului
MAX_TECHNIQUES = 20
MAX_WAF_RULE_IDS = 50

# Tiparele (ancorate ^...$) servesc si Pydantic (motorul Rust) si codul Python, care le aplica DOAR cu
# fullmatch (in Python `$` ar accepta un \n final).
IDENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
RESULT_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
INDEX_RE = re.compile(r"^[a-z0-9._-]{1,128}$")
METHOD_RE = re.compile(r"^[A-Z]{1,16}$")
TECHNIQUE_RE = re.compile(r"^T[0-9]{4}(\.[0-9]{3})?$")
ARG_RE = re.compile(r"^[A-Za-z0-9_.\[\]-]{1,64}$")
HOST_LABEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,62}$")
# RFC 3339 strict (ca in schema): fara spatiu, fara secunda 60, decalaj cu ':'.
DATE_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}[Tt][0-9]{2}:[0-9]{2}:[0-5][0-9](\.[0-9]{1,9})?([Zz]|[+-][0-9]{2}:[0-9]{2})$")

# Caracterele Unicode de format (Cf) refuzate de Manager in text (decision.rs: is_format_char):
# bidi, zero-width, soft hyphen, BOM, tag-uri. Plus caracterele de control (Cc).
_FORMAT_RANGES = ((0x00AD, 0x00AD), (0x0600, 0x0605), (0x061C, 0x061C), (0x06DD, 0x06DD),
                  (0x070F, 0x070F), (0x0890, 0x0891), (0x08E2, 0x08E2), (0x180E, 0x180E),
                  (0x200B, 0x200F), (0x202A, 0x202E), (0x2060, 0x2064), (0x2066, 0x206F),
                  (0xFEFF, 0xFEFF), (0xFFF9, 0xFFFB), (0x110BD, 0x110BD), (0x110CD, 0x110CD),
                  (0x13430, 0x1343F), (0x1BCA0, 0x1BCA3), (0x1D173, 0x1D17A), (0xE0001, 0xE0001),
                  (0xE0020, 0xE007F))


def is_format_char(c: str) -> bool:
    o = ord(c)
    return any(lo <= o <= hi for lo, hi in _FORMAT_RANGES)


def text_ok(s: object, max_len: int, *, min_len: int = 0, allow_newlines: bool = False) -> bool:
    """Text liber marginit (in caractere), fara control (Cc) si fara caractere de format (Cf)."""
    if not isinstance(s, str) or not (min_len <= len(s) <= max_len):
        return False
    for c in s:
        o = ord(c)
        if is_format_char(c):
            return False
        if (o < 0x20 or 0x7F <= o <= 0x9F) and not (allow_newlines and c in "\n\t"):
            return False
    return True


def ident_ok(s: object) -> bool:
    return isinstance(s, str) and bool(IDENT_RE.fullmatch(s))


def hostname_ok(s: object) -> bool:
    return (isinstance(s, str) and 0 < len(s) <= 253
            and all(HOST_LABEL_RE.fullmatch(label) for label in s.split(".")))


def canonical_ip(v: object) -> str | None:
    """O adresa IP (nu retea) in forma canonica; IPv4 mapat in IPv6 -> IPv4. Altfel None."""
    if not isinstance(v, str) or not v or len(v) > 45:
        return None
    try:
        a = ipaddress.ip_address(v.strip())
    except ValueError:
        return None
    if isinstance(a, ipaddress.IPv6Address) and a.ipv4_mapped is not None:
        a = a.ipv4_mapped
    return str(a)


def format_date(dt: datetime) -> str:
    """Momentul in forma stabila trimisa Manager-ului: UTC, trunchiat la milisecunda (ca Manager-ul),
    `2026-12-08T10:15:03.123Z`. Aceeasi intrare da mereu acelasi text (cheia de idempotenta)."""
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    dt = dt.astimezone(timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"


def parse_date(v: object) -> datetime | None:
    """Un moment din Elasticsearch (ISO 8601, cu Z / decalaj, sau naiv = UTC) sau None."""
    if not isinstance(v, str) or not v or len(v) > 64:
        return None
    s = v.strip()
    if s.endswith(("Z", "z")):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return None
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


class ResultLabel(str, Enum):
    ESCALATE = "Escalate"
    DROP = "Drop"
    INVESTIGATE = "Investigate"


class AttackType(str, Enum):
    SQLI = "sqli"
    XSS = "xss"
    LFI = "lfi"
    RCE = "rce"
    SCANNER = "scanner"
    BRUTEFORCE = "bruteforce"
    OTHER = "other"


class WafEngine(str, Enum):
    MODSECURITY2 = "modsecurity2"
    MODSECURITY3 = "modsecurity3"
    CORAZA = "coraza"


def _date(v: str) -> str:
    if not isinstance(v, str) or not DATE_RE.fullmatch(v):
        raise ValueError("data nu e RFC 3339 strict")
    return v


def _text(max_len: int, min_len: int = 0):
    def check(v: str) -> str:
        if not text_ok(v, max_len, min_len=min_len):
            raise ValueError(f"text invalid (lungime {min_len}-{max_len}, fara control / format)")
        return v
    return check


class _M(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Decision(_M):
    source: Literal["soc"] = SOURCE
    job_id: str = Field(pattern=IDENT_RE.pattern)
    event_id: str = Field(pattern=IDENT_RE.pattern)
    result: str | None = Field(default=None, pattern=RESULT_RE.pattern)
    result_label: ResultLabel
    confidence_score: float = Field(ge=0.0, le=1.0, allow_inf_nan=False)
    bucket_id: str | None = Field(default=None, pattern=IDENT_RE.pattern)
    bucket_state: str | None = None
    outlier: bool | None = None
    decided_at: str

    _d = field_validator("decided_at")(lambda v: _date(v))
    _bs = field_validator("bucket_state")(lambda v: v if v is None else _text(32, 1)(v))


class EventAlert(_M):
    id: str = Field(pattern=IDENT_RE.pattern)
    index: str | None = Field(default=None, pattern=INDEX_RE.pattern)


class EventRule(_M):
    name: str

    _n = field_validator("name")(lambda v: _text(256, 1)(v))


class Technique(_M):
    id: list[str] = Field(min_length=1, max_length=MAX_TECHNIQUES)

    @field_validator("id")
    @classmethod
    def _ids(cls, v: list[str]) -> list[str]:
        if len(set(v)) != len(v) or not all(TECHNIQUE_RE.fullmatch(x) for x in v):
            raise ValueError("tehnici ATT&CK invalide sau duplicate")
        return v


class Threat(_M):
    technique: Technique


class Host(_M):
    name: str

    @field_validator("name")
    @classmethod
    def _h(cls, v: str) -> str:
        if not hostname_ok(v):
            raise ValueError("nume de gazda invalid")
        return v


class Source(_M):
    ip: str

    @field_validator("ip")
    @classmethod
    def _ip(cls, v: str) -> str:
        if canonical_ip(v) != v:
            raise ValueError("source.ip trebuie sa fie o adresa IP in forma canonica")
        return v


class Url(_M):
    domain: str | None = None
    path: str | None = None
    query: str | None = None

    @field_validator("domain")
    @classmethod
    def _dom(cls, v: str | None) -> str | None:
        if v is not None and not hostname_ok(v):
            raise ValueError("url.domain invalid")
        return v

    _p = field_validator("path")(lambda v: v if v is None else _text(2048)(v))
    _q = field_validator("query")(lambda v: v if v is None else _text(4096)(v))


class HttpRequest(_M):
    method: str | None = Field(default=None, pattern=METHOD_RE.pattern)


class HttpResponse(_M):
    status_code: int | None = Field(default=None, ge=100, le=599, strict=True)


class Http(_M):
    request: HttpRequest | None = None
    response: HttpResponse | None = None


class UserAgent(_M):
    original: str | None = None

    _o = field_validator("original")(lambda v: v if v is None else _text(1024)(v))


class Waf(_M):
    engine: WafEngine | None = None
    rule_ids: list[int] | None = Field(default=None, max_length=MAX_WAF_RULE_IDS)
    blocked: bool | None = None

    @field_validator("rule_ids")
    @classmethod
    def _ids(cls, v: list[int] | None) -> list[int] | None:
        if v is None:
            return v
        if len(set(v)) != len(v) or not all(isinstance(x, int) and not isinstance(x, bool)
                                            and 1 <= x <= 99_999_999 for x in v):
            raise ValueError("waf.rule_ids: intregi unici in [1, 99999999]")
        return v


class Attack(_M):
    type: AttackType
    arg: str | None = Field(default=None, pattern=ARG_RE.pattern)


class Event(_M):
    timestamp: str = Field(alias="@timestamp")
    alert: EventAlert | None = None
    rule: EventRule | None = None
    threat: Threat | None = None
    host: Host
    source: Source | None = None
    url: Url | None = None
    http: Http | None = None
    user_agent: UserAgent | None = None
    waf: Waf | None = None
    attack: Attack | None = None

    model_config = ConfigDict(extra="forbid", frozen=True, populate_by_name=True)

    _t = field_validator("timestamp")(lambda v: _date(v))


class WafDecision(_M):
    format: Literal["waf-decision/1"] = FORMAT
    decision: Decision
    event: Event
    summary: str | None = None

    @field_validator("summary")
    @classmethod
    def _s(cls, v: str | None) -> str | None:
        if v is not None and not text_ok(v, 2000, allow_newlines=True):
            raise ValueError("summary invalid")
        return v

    def body(self) -> dict:
        """Documentul JSON trimis: campurile lipsa sunt OMISE (Manager-ul refuza null)."""
        return self.model_dump(mode="json", by_alias=True, exclude_none=True)

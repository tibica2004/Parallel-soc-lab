"""Faza 29: contractul regulilor WAF (ModSecurity 2) propuse de SOC pentru tintele monitorizate.

Granita dintre GENERARE (tier3: propuneri, ciclul de viata, aprobarea omului) si LIVRARE (ops:
pachetul trimis pe tinte, aplicarea pe tinta, masurarea loviturilor). Nu importa din restul
pachetului (regula de importuri). Toate modelele au `extra="forbid"`.

Principii (CLAUDE.md, aplicate la WAF):
- regula se construieste DOAR din sabloane din catalog inchis (WafTemplate) + parametri validati;
  niciun text din telemetrie sau din model nu ajunge nevalidat in textul regulii (principiile 2, 3);
- ciclul de viata: proposed -> approved (OM) -> shadow (pass,log: doar masoara) -> enforce (deny)
  -> expired / rolled_back / rejected. Promovarea shadow -> enforce e automata DOAR daca
  autonomia WAF e pornita si regula a trecut fereastra de umbra fara lovituri pe trafic benign;
  altfel o face omul;
- id-urile regulilor SOC sunt in intervalul rezervat [WAF_RULE_ID_MIN, WAF_RULE_ID_MAX];
- un IP din never_block / privat / rezervat nu poate fi tinta unei reguli de blocare pe IP;
- orice regula de blocare pe IP are expirare (ttl), cel mult WAF_IP_TTL_MAX_H ore.
"""
from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timezone
from enum import Enum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

WAF_SCHEMA_VERSION = 1

WAF_RULE_ID_MIN = 9_290_000
WAF_RULE_ID_MAX = 9_299_999
WAF_IP_TTL_MAX_H = 168          # o saptamana; peste atat decide omul printr-o regula noua

TARGET_RE = r"^[a-z][a-z0-9\-]{0,39}$"          # numele logic al tintei (ex. srv-web1)
WAF_PROPOSAL_ID_RE = r"^w[0-9a-f]{24}$"
SHA256_RE = r"^[0-9a-f]{64}$"
USER_RE = r"^[a-z][a-z0-9_.\-]{0,31}$"
# Cale URL: fara spatii, ghilimele, backslash sau caractere de control; fara wildcard-uri.
URL_PATH_RE = r"^/[A-Za-z0-9._~!$&'()*+,;=:@%/\-]{0,199}$"
ARG_NAME_RE = r"^[A-Za-z0-9_\-\[\]]{1,64}$"
USER_AGENT_TOKEN_RE = r"^[A-Za-z0-9._\-/]{3,64}$"


def _utc(v: datetime) -> datetime:
    return v.replace(tzinfo=timezone.utc) if v.tzinfo is None else v.astimezone(timezone.utc)


class WafTemplate(str, Enum):
    """Catalogul INCHIS de sabloane. Fiecare sablon are un randator determinist (tier3) si
    parametrii lui obligatorii (WafParams); un sablon nou = cod revizuit, in git."""
    BLOCK_SRC_IP = "block_src_ip"                  # params: src_ip (+ ttl obligatoriu)
    BLOCK_PATH = "block_path"                      # params: path (egalitate exacta, @streq)
    BLOCK_PATH_PREFIX = "block_path_prefix"        # params: path (@beginsWith)
    BLOCK_ARG_SQLI = "block_arg_sqli"              # params: path, arg (libinjection @detectSQLi)
    BLOCK_ARG_XSS = "block_arg_xss"                # params: path, arg (libinjection @detectXSS)
    BLOCK_USER_AGENT = "block_user_agent"          # params: user_agent_token (@contains, token sigur)
    RATE_LIMIT_PATH = "rate_limit_path"            # params: path, limit_per_min
    PROTECT_WP_LOGIN = "protect_wp_login"          # params: limit_per_min (xmlrpc + wp-login)


class WafState(str, Enum):
    PROPOSED = "proposed"
    APPROVED = "approved"
    SHADOW = "shadow"
    ENFORCE = "enforce"
    EXPIRED = "expired"
    ROLLED_BACK = "rolled_back"
    REJECTED = "rejected"


ACTIVE_STATES = frozenset({WafState.SHADOW, WafState.ENFORCE})


class WafParams(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    src_ip: str | None = None
    path: str | None = Field(default=None, pattern=URL_PATH_RE)
    arg: str | None = Field(default=None, pattern=ARG_NAME_RE)
    user_agent_token: str | None = Field(default=None, pattern=USER_AGENT_TOKEN_RE)
    limit_per_min: int | None = Field(default=None, ge=1, le=10_000)

    @field_validator("src_ip")
    @classmethod
    def _ip(cls, v: str | None) -> str | None:
        if v is None:
            return v
        ip = ipaddress.ip_address(v)        # ValueError -> respins de Pydantic
        if ip.is_private or ip.is_loopback or ip.is_reserved or ip.is_multicast \
                or ip.is_link_local or ip.is_unspecified:
            raise ValueError("src_ip privat/rezervat nu se blocheaza")
        return str(ip)


_REQUIRED: dict[WafTemplate, tuple[str, ...]] = {
    WafTemplate.BLOCK_SRC_IP: ("src_ip",),
    WafTemplate.BLOCK_PATH: ("path",),
    WafTemplate.BLOCK_PATH_PREFIX: ("path",),
    WafTemplate.BLOCK_ARG_SQLI: ("path", "arg"),
    WafTemplate.BLOCK_ARG_XSS: ("path", "arg"),
    WafTemplate.BLOCK_USER_AGENT: ("user_agent_token",),
    WafTemplate.RATE_LIMIT_PATH: ("path", "limit_per_min"),
    WafTemplate.PROTECT_WP_LOGIN: ("limit_per_min",),
}


def required_params(t: WafTemplate) -> tuple[str, ...]:
    return _REQUIRED[t]


class WafEvidence(BaseModel):
    """De unde vine propunerea: doar identificatori, nu text liber."""
    model_config = ConfigDict(extra="forbid", frozen=True)

    verdict_ids: tuple[str, ...] = Field(default=(), max_length=50)
    incident_ids: tuple[str, ...] = Field(default=(), max_length=20)
    attack_techniques: tuple[str, ...] = Field(default=(), max_length=10)
    hits_observed: int = Field(default=0, ge=0)


class WafRule(BaseModel):
    """O regula propusa / aprobata. `rule_text` il produce DOAR randatorul din tier3 din
    (template, params, rule_id, mode); livrarea il verifica prin `rule_sha256`."""
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal[1] = WAF_SCHEMA_VERSION
    proposal_id: str = Field(pattern=WAF_PROPOSAL_ID_RE)
    rule_id: int = Field(ge=WAF_RULE_ID_MIN, le=WAF_RULE_ID_MAX)
    target: str = Field(pattern=TARGET_RE)          # tinta sau "all"
    template: WafTemplate
    params: WafParams
    state: WafState = WafState.PROPOSED
    evidence: WafEvidence = WafEvidence()
    created_at: datetime
    expires_at: datetime | None = None
    approved_by: str | None = Field(default=None, pattern=USER_RE)
    approved_at: datetime | None = None
    shadow_since: datetime | None = None
    enforce_since: datetime | None = None
    benign_hits_shadow: int = Field(default=0, ge=0)   # lovituri pe trafic benign in umbra
    attack_hits_shadow: int = Field(default=0, ge=0)
    rule_text: str | None = Field(default=None, max_length=4000)
    rule_sha256: str | None = Field(default=None, pattern=SHA256_RE)

    _u = field_validator("created_at", "expires_at", "approved_at", "shadow_since",
                         "enforce_since", mode="after")(lambda v: _utc(v) if v else v)

    @model_validator(mode="after")
    def _check(self) -> "WafRule":
        for name in required_params(self.template):
            if getattr(self.params, name) is None:
                raise ValueError(f"sablonul {self.template.value} cere {name}")
        if self.template is WafTemplate.BLOCK_SRC_IP and self.expires_at is None:
            raise ValueError("blocarea pe IP cere expires_at")
        if self.state in (WafState.APPROVED, WafState.ENFORCE) and self.approved_by is None:
            # shadow poate fi pornit automat (doar masoara); approved/enforce cer omul
            # SAU promovarea automata, care completeaza approved_by="soc-auto".
            raise ValueError("starea cere approved_by")
        return self


class WafBundle(BaseModel):
    """Pachetul livrat pe O tinta: toate regulile active (shadow + enforce) ale ei, randate.
    Tinta aplica pachetul intreg (inlocuieste fisierul SOC), verifica `bundle_sha256`, face
    configtest si revine automat la pachetul anterior daca configtest sau reload esueaza."""
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal[1] = WAF_SCHEMA_VERSION
    target: str = Field(pattern=TARGET_RE)
    generated_at: datetime
    serial: int = Field(ge=1)                       # creste monoton per tinta
    rules: tuple[WafRule, ...] = Field(max_length=500)
    conf_text: str = Field(max_length=2_000_000)    # concatenarea rule_text, in ordinea rule_id
    bundle_sha256: str = Field(pattern=SHA256_RE)   # sha256(conf_text)

    _u = field_validator("generated_at", mode="after")(lambda v: _utc(v))

    @model_validator(mode="after")
    def _check(self) -> "WafBundle":
        for r in self.rules:
            if r.state not in ACTIVE_STATES:
                raise ValueError(f"regula {r.rule_id} nu e activa ({r.state.value})")
            if r.target not in (self.target, "all"):
                raise ValueError(f"regula {r.rule_id} e pentru alta tinta")
            if r.rule_text is None or r.rule_sha256 is None:
                raise ValueError(f"regula {r.rule_id} nu e randata")
        ids = [r.rule_id for r in self.rules]
        if len(ids) != len(set(ids)):
            raise ValueError("rule_id duplicat in pachet")
        return self


class WafApplyResult(BaseModel):
    """Raportul tintei dupa aplicare (scris ca NDJSON in /var/log/soc/waf-apply.ndjson -> Fleet)."""
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal[1] = WAF_SCHEMA_VERSION
    target: str = Field(pattern=TARGET_RE)
    # faza 29 (waf-livrare): 0 = serial necunoscut (pachet necitibil, respins inainte de schema).
    serial: int = Field(ge=0)
    bundle_sha256: str = Field(pattern=SHA256_RE)
    # faza 29 (waf-livrare): + rejected_invalid (schema / directive / id-uri / actiuni nepermise),
    # rejected_serial (serial <= ultimul aplicat, alt continut), rejected_target (pachet pentru alta tinta).
    outcome: Literal["applied", "unchanged", "rejected_hash", "configtest_failed",
                     "reload_failed_rolled_back", "kill_switch",
                     "rejected_invalid", "rejected_serial", "rejected_target"]
    at: datetime
    rules_count: int = Field(ge=0)
    # faza 29 (waf-livrare): motivul scurt, scris de scriptul tintei (cod, nu text din telemetrie).
    detail: str | None = Field(default=None, max_length=300)

    _u = field_validator("at", mode="after")(lambda v: _utc(v))


_RULE_ID_IN_TEXT = re.compile(r"\bid:(\d+)\b")


def rule_ids_in_conf(conf_text: str) -> list[int]:
    """Id-urile `id:N` din textul unui pachet; livrarea refuza pachetul daca vreunul e in afara
    intervalului rezervat SOC."""
    return [int(m) for m in _RULE_ID_IN_TEXT.findall(conf_text)]

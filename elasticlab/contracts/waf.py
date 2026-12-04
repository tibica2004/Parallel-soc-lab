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
  faza 30 (waf-retele): exceptie doar retelele private declarate blocabile (WAF_BLOCKABLE_NETS,
  implicit nicio retea), date validatorului prin contextul Pydantic (`waf_context`); loopback,
  link-local, multicast, nespecificat si rezervat raman refuzate mereu;
- orice regula de blocare pe IP are expirare (ttl), cel mult WAF_IP_TTL_MAX_H ore.
"""
from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timezone
from enum import Enum
from typing import Iterable, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationInfo, field_validator, model_validator
from pydantic_core import PydanticCustomError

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
    def _ip(cls, v: str | None, info: ValidationInfo) -> str | None:
        if v is None:
            return v
        ip = ipaddress.ip_address(v)        # ValueError -> respins de Pydantic
        ctx = info.context if isinstance(info.context, dict) else {}
        why = _always_refused(ip)
        if why is None and ctx.get(WAF_CTX_IP_POLICY) != WAF_IP_POLICY_DEFERRED:
            why = ip_block_refusal(ip, ctx.get(WAF_CTX_BLOCKABLE_NETS) or ())
        if why:
            # tip propriu: livrarea / ciclul de viata deosebesc "IP neblocabil" de un document stricat
            raise PydanticCustomError(WAF_IP_ERROR, "src_ip nu se blocheaza: {why}", {"why": why})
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


# ------------------------------------------------------------------ faza 30 (waf-retele)
# Retele PRIVATE blocabile pe IP (WAF_BLOCKABLE_NETS; implicit niciuna = comportamentul fazei 29: orice
# IP privat e refuzat). Contractul nu citeste mediul si nu cunoaste tintele: lista ii vine prin
# contextul validarii Pydantic (`WafRule.model_validate(doc, context=waf_context(nets))`), construita
# si verificata de cod (ops/targets.waf_ip_policy: retelele proprii SOC/tinte sunt refuzate la
# incarcare). Fara context = nicio retea privata blocabila. never_block (NEVER_BLOCK_IPS,
# config/targets.yml) castiga mereu, dar e verificat de apelanti (generare, livrare), nu aici.
WAF_CTX_BLOCKABLE_NETS = "waf_blockable_nets"
# Citirea documentelor existente (pentru retragere, masurare, livrare): forma se valideaza, dar politica
# retelelor private se aplica explicit de apelant (o regula activa al carei IP nu mai e blocabil trebuie
# sa poata fi RETRASA, nu sa blocheze citirea). Loopback / link-local / multicast / rezervat: refuzate
# si asa.
WAF_CTX_IP_POLICY = "waf_ip_policy"
WAF_IP_POLICY_DEFERRED = "deferred"
WAF_IP_ERROR = "waf_ip_not_blockable"
WAF_BLOCKABLE_MIN_PREFIX_V4 = 16        # mai larg de /16 = refuzat (ex. tot 10.0.0.0/8)
WAF_BLOCKABLE_MIN_PREFIX_V6 = 48
WAF_BLOCKABLE_MAX_NETS = 20

IpNet = ipaddress.IPv4Network | ipaddress.IPv6Network
# Retelele care nu se blocheaza niciodata, oricum ar fi declarate (o retea care le atinge e refuzata).
_NEVER_NETS: tuple[IpNet, ...] = tuple(ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "240.0.0.0/4", "255.255.255.255/32",
    "::/128", "::1/128", "fe80::/10", "ff00::/8"))


def _always_refused(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str | None:
    if ip.is_unspecified:
        return "nespecificat"
    if ip.is_loopback:
        return "loopback"
    if ip.is_link_local:
        return "link-local"
    if ip.is_multicast:
        return "multicast"
    if ip.is_reserved:
        return "rezervat"
    return None


def check_blockable_net(net: str | IpNet) -> IpNet:
    """O retea declarata blocabila, in forma canonica; ValueError cu motivul. Nu stie de retelele
    proprii SOC / tinte (le verifica ops/targets.waf_ip_policy, care le cunoaste)."""
    try:
        n = net if isinstance(net, (ipaddress.IPv4Network, ipaddress.IPv6Network)) \
            else ipaddress.ip_network(str(net).strip(), strict=True)
    except ValueError:
        raise ValueError(f"{str(net)[:60]!r} nu e o retea valida (CIDR fara biti de host, ex. 10.10.0.0/24)") from None
    minp = WAF_BLOCKABLE_MIN_PREFIX_V4 if n.version == 4 else WAF_BLOCKABLE_MIN_PREFIX_V6
    if n.prefixlen < minp:
        raise ValueError(f"{n} e prea larga (prefix /{n.prefixlen}; minim /{minp})")
    bad = next((x for x in _NEVER_NETS if x.version == n.version and n.overlaps(x)), None)
    if bad is not None:
        raise ValueError(f"{n} atinge {bad} (loopback / link-local / multicast / nespecificat / rezervat)")
    if not n.is_private:
        raise ValueError(f"{n} nu e privata (IP-urile publice se blocheaza si fara lista)")
    return n


def parse_blockable_nets(raw: str | Iterable[str] | None,
                         own: Iterable[str] = ()) -> tuple[IpNet, ...]:
    """WAF_BLOCKABLE_NETS (virgula sau spatiu) -> retelele validate. ValueError cu motivul pentru: retea
    invalida / prea larga / nu privata / care atinge loopback etc. si pentru orice retea care se
    suprapune cu o adresa sau retea PROPRIE (`own`: IP-uri sau CIDR-uri ale SOC-ului si ale tintelor).
    Gol / None = nicio retea (comportamentul implicit)."""
    items = raw.replace(",", " ").split() if isinstance(raw, str) else [str(x) for x in (raw or ())]
    if len(items) > WAF_BLOCKABLE_MAX_NETS:
        raise ValueError(f"prea multe retele ({len(items)}; maxim {WAF_BLOCKABLE_MAX_NETS})")
    owns: list[IpNet] = []
    for o in own:
        try:
            owns.append(ipaddress.ip_network(str(o).strip(), strict=False))
        except ValueError:
            raise ValueError(f"adresa proprie invalida: {str(o)[:60]!r}") from None
    out: list[IpNet] = []
    for x in items:
        n = check_blockable_net(x)
        hit = next((o for o in owns if o.version == n.version and n.overlaps(o)), None)
        if hit is not None:
            raise ValueError(f"{n} se suprapune cu reteaua / adresa proprie {hit} (SOC sau tinta): "
                             "nu se poate declara blocabila")
        if n not in out:
            out.append(n)
    return tuple(out)


def ip_block_refusal(ip: str | ipaddress.IPv4Address | ipaddress.IPv6Address,
                     nets: Iterable[str | IpNet] = ()) -> str | None:
    """De ce IP-ul NU poate fi tinta unei reguli block_src_ip (None = se poate). Fara `nets` = regula
    fazei 29: privat / loopback / link-local / multicast / nespecificat / rezervat -> refuzat. Un IP
    privat trece doar daca e intr-o retea din `nets` (fiecare reverificata cu check_blockable_net).
    NU verifica never_block (o fac apelantii, care il cunosc)."""
    try:
        a = ip if isinstance(ip, (ipaddress.IPv4Address, ipaddress.IPv6Address)) \
            else ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return "IP invalid"
    why = _always_refused(a)
    if why:
        return why
    if not a.is_private:
        return None
    for n in nets:
        net = check_blockable_net(n)
        if net.version == a.version and a in net:
            return None
    return "privat (in afara retelelor declarate blocabile, WAF_BLOCKABLE_NETS)"


def waf_context(nets: Iterable[str | IpNet] = ()) -> dict:
    """Contextul de validare cu retelele private blocabile (deja verificate de ops/targets)."""
    return {WAF_CTX_BLOCKABLE_NETS: tuple(check_blockable_net(n) for n in nets)}


def waf_read_context() -> dict:
    """Contextul pentru CITIREA documentelor existente: politica retelelor private o aplica apelantul."""
    return {WAF_CTX_IP_POLICY: WAF_IP_POLICY_DEFERRED}


def only_ip_policy_errors(e) -> bool:
    """O ValidationError cauzata DOAR de politica IP-ului (regula buna, IP-ul nu mai e blocabil)."""
    errs = e.errors() if hasattr(e, "errors") else []
    return bool(errs) and all(x.get("type") == WAF_IP_ERROR for x in errs)

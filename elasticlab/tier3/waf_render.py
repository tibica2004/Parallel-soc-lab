"""Faza 29 (waf-generare): randatorul DETERMINIST al regulilor WAF (ModSecurity 2).

(sablon, parametri, rule_id, mod, proposal_id[, expires_at]) -> textul SecRule. Aceeasi intrare da
mereu acelasi text, deci acelasi rule_sha256 (livrarea il verifica). Nimic din telemetrie sau din
model nu ajunge aici nevalidat: parametrii sunt deja validati de contract (WafParams), iar
randatorul verifica INCA o data, mai strict, fiecare valoare inainte s-o puna in text.

Reguli de constructie (principiile 2 si 3, aplicate la ModSecurity):
- doar operatori care primesc un SIR LITERAL: @ipMatch, @streq, @beginsWith, @contains, @gt, @lt;
  libinjection (@detectSQLi / @detectXSS) nu primeste argument. Niciun @rx construit din date: singura
  expresie regulata e o CONSTANTA a sablonului protect_wp_login;
- valorile nu pot contine ghilimele, backslash, spatii, caractere de control, `%` (deci nici macro-uri
  `%{...}`) si nici virgule sau apostrofuri acolo unde ar putea iesi din argumentul operatorului;
- mod `shadow` = `pass,log` (doar masoara); mod `enforce` = `deny,status:403,log`;
- fiecare regula: `id` din intervalul rezervat, `phase` corect, `tag:'soc-waf'`, `msg:'soc-waf <proposal_id>'`
  (loviturile se atribuie din jurnal), `ver`, `severity`;
- limitarea de rata: colectia `ip` (initcol pe REMOTE_ADDR) + `expirevar`;
- blocarea pe IP poarta si expirarea in text (TIME_EPOCH @lt): daca livrarea nu scoate la timp o
  regula expirata, ea nu mai potriveste oricum.
"""
from __future__ import annotations

import hashlib
import ipaddress
import re
from datetime import datetime, timezone
from enum import Enum

from elasticlab.contracts.waf import WAF_PROPOSAL_ID_RE, WAF_RULE_ID_MIN, WafParams, WafTemplate

# Id-urile pe care le aloca generarea: [WAF_RULE_ID_MIN, 9299989]. 9299989 = canarul testului de
# livrare; 9299990..9299999 sunt ale tintei (9299999 preambulul never_block, 9299998 senzorul) —
# acelasi interval ca validarea livrarii (ops/waf_conf.BUNDLE_ID_MAX, agentul waf-livrare).
RULE_ID_ALLOC_MAX = 9_299_988
RULE_ID_RENDER_MAX = 9_299_989
RENDER_VERSION = "soc-waf/1"
TAG = "soc-waf"
MSG_PREFIX = "soc-waf"


class Mode(str, Enum):
    SHADOW = "shadow"
    ENFORCE = "enforce"


DISRUPTIVE = {Mode.SHADOW: "pass,log", Mode.ENFORCE: "deny,status:403,log"}

# Faza, severitate si transformari per sablon (constante revizuite, in git).
PHASE = {
    WafTemplate.BLOCK_SRC_IP: 1,
    WafTemplate.BLOCK_PATH: 1,
    WafTemplate.BLOCK_PATH_PREFIX: 1,
    WafTemplate.BLOCK_ARG_SQLI: 2,          # ARGS din corpul POST exista abia in faza 2
    WafTemplate.BLOCK_ARG_XSS: 2,
    WafTemplate.BLOCK_USER_AGENT: 1,
    WafTemplate.RATE_LIMIT_PATH: 1,
    WafTemplate.PROTECT_WP_LOGIN: 1,
}
SEVERITY = {
    WafTemplate.BLOCK_SRC_IP: "CRITICAL",
    WafTemplate.BLOCK_PATH: "ERROR",
    WafTemplate.BLOCK_PATH_PREFIX: "ERROR",
    WafTemplate.BLOCK_ARG_SQLI: "CRITICAL",
    WafTemplate.BLOCK_ARG_XSS: "CRITICAL",
    WafTemplate.BLOCK_USER_AGENT: "WARNING",
    WafTemplate.RATE_LIMIT_PATH: "WARNING",
    WafTemplate.PROTECT_WP_LOGIN: "WARNING",
}
# REQUEST_FILENAME e calea BRUTA (inainte de decodare). Comparam forma decodata si normalizata,
# altfel /wp-login%2ephp sau //wp-login.php ar ocoli regula.
T_PATH = "t:none,t:urlDecodeUni,t:normalisePath"
# Aceleasi transformari ca regulile CRS 942100 / 941100 (libinjection).
T_SQLI = "t:none,t:utf8toUnicode,t:urlDecodeUni,t:removeNulls"
T_XSS = "t:none,t:utf8toUnicode,t:urlDecodeUni,t:htmlEntityDecode,t:jsDecode,t:cssDecode,t:removeNulls"
# Constanta sablonului protect_wp_login (NU vine din date): login-ul si xmlrpc, si in subdirector.
WP_LOGIN_RX = r"(?:^|/)(?:wp-login|xmlrpc)\.php$"

# Verificarea stricta a randatorului (pe langa contract): ce poate intra in argumentul unui operator.
_SAFE_PATH = re.compile(r"^/[A-Za-z0-9._~!$&()*+;=:@/\-]{0,199}$")    # fara % ' , " \ spatiu
_SAFE_ARG = re.compile(r"^[A-Za-z0-9_\-]{1,64}(?:\[\])?$")
_SAFE_UA = re.compile(r"^[a-z0-9._\-/]{3,64}$")
_PID = re.compile(WAF_PROPOSAL_ID_RE)


class RenderError(ValueError):
    """Parametrii nu se pot randa in siguranta: nicio regula (nu se "repara" valoarea)."""


def _path(p: str | None) -> str:
    if not p or not _SAFE_PATH.match(p) or "//" in p or "/./" in p or "/../" in p \
            or p.endswith("/..") or p.endswith("/."):
        raise RenderError("cale nesigura sau necanonica")
    return p


def _arg(a: str | None) -> str:
    if not a or not _SAFE_ARG.match(a):
        raise RenderError("nume de argument nesigur")
    return a


def _ip(v: str | None) -> str:
    try:
        return str(ipaddress.ip_address(v or ""))
    except ValueError:
        raise RenderError("IP invalid") from None


def _ua(t: str | None) -> str:
    t = (t or "").lower()
    if not _SAFE_UA.match(t):
        raise RenderError("token de user-agent nesigur")
    return t


def _limit(n: int | None) -> int:
    if not isinstance(n, int) or isinstance(n, bool) or not 1 <= n <= 10_000:
        raise RenderError("limita invalida")
    return n


def _meta(template: WafTemplate, rule_id: int, mode: Mode, proposal_id: str) -> str:
    return (f"id:{rule_id},phase:{PHASE[template]},{DISRUPTIVE[mode]},"
            f"msg:'{MSG_PREFIX} {proposal_id}',tag:'{TAG}',tag:'{TAG}/{template.value}',"
            f"ver:'{RENDER_VERSION}',severity:'{SEVERITY[template]}'")


def render(template: WafTemplate, params: WafParams, rule_id: int, mode: Mode | str,
           proposal_id: str, expires_at: datetime | None = None) -> str:
    """Textul regulii (una sau mai multe linii SecRule inlantuite, terminat cu newline)."""
    template, mode = WafTemplate(template), Mode(mode)
    if not (WAF_RULE_ID_MIN <= rule_id <= RULE_ID_RENDER_MAX) or isinstance(rule_id, bool):
        raise RenderError("rule_id in afara intervalului rezervat")
    if not _PID.match(proposal_id or ""):
        raise RenderError("proposal_id invalid")
    m = _meta(template, rule_id, mode, proposal_id)
    var = f"soc_waf_{rule_id}"            # numele contorului din colectia ip (doar cifre din id)

    if template is WafTemplate.BLOCK_SRC_IP:
        if expires_at is None:
            raise RenderError("blocarea pe IP cere expires_at")
        exp = expires_at if expires_at.tzinfo else expires_at.replace(tzinfo=timezone.utc)
        epoch = int(exp.timestamp())
        lines = [f'SecRule REMOTE_ADDR "@ipMatch {_ip(params.src_ip)}" "{m},t:none,chain"',
                 f'    SecRule TIME_EPOCH "@lt {epoch}" "t:none"']
    elif template is WafTemplate.BLOCK_PATH:
        lines = [f'SecRule REQUEST_FILENAME "@streq {_path(params.path)}" "{m},{T_PATH}"']
    elif template is WafTemplate.BLOCK_PATH_PREFIX:
        lines = [f'SecRule REQUEST_FILENAME "@beginsWith {_path(params.path)}" "{m},{T_PATH}"']
    elif template in (WafTemplate.BLOCK_ARG_SQLI, WafTemplate.BLOCK_ARG_XSS):
        op, tr = (("@detectSQLi", T_SQLI) if template is WafTemplate.BLOCK_ARG_SQLI
                  else ("@detectXSS", T_XSS))
        lines = [f'SecRule REQUEST_FILENAME "@streq {_path(params.path)}" "{m},{T_PATH},chain"',
                 f'    SecRule ARGS:{_arg(params.arg)} "{op}" "{tr}"']
    elif template is WafTemplate.BLOCK_USER_AGENT:
        lines = [f'SecRule REQUEST_HEADERS:User-Agent "@contains {_ua(params.user_agent_token)}" '
                 f'"{m},t:none,t:lowercase"']
    elif template is WafTemplate.RATE_LIMIT_PATH:
        # Fiecare cerere spre cale numara in ip.<var> (expira la 60 s dupa ultima); peste limita,
        # lantul potriveste. Actiunile nedisruptive ale primei reguli ruleaza la potrivirea ei.
        lines = [f'SecRule REQUEST_FILENAME "@streq {_path(params.path)}" "{m},{T_PATH},'
                 f"initcol:ip=%{{REMOTE_ADDR}},setvar:ip.{var}=+1,expirevar:ip.{var}=60,chain\"",
                 f'    SecRule IP:{var.upper()} "@gt {_limit(params.limit_per_min)}" "t:none"']
    elif template is WafTemplate.PROTECT_WP_LOGIN:
        # Doar POST spre wp-login.php / xmlrpc.php numara; expresia e constanta (WP_LOGIN_RX).
        lines = [f'SecRule REQUEST_FILENAME "@rx {WP_LOGIN_RX}" "{m},{T_PATH},chain"',
                 f'    SecRule REQUEST_METHOD "@streq POST" '
                 f'"t:none,initcol:ip=%{{REMOTE_ADDR}},setvar:ip.{var}=+1,expirevar:ip.{var}=60,chain"',
                 f'    SecRule IP:{var.upper()} "@gt {_limit(params.limit_per_min)}" "t:none"']
    else:  # pragma: no cover - catalog inchis
        raise RenderError("sablon necunoscut")
    text = "\n".join(lines) + "\n"
    if len(text) > 4000 or any(ord(c) < 32 and c != "\n" for c in text):
        raise RenderError("text neasteptat")
    return text


def sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def mode_for_state(state: str) -> Mode:
    """Textul pus in pachet: `enforce` doar in starea enforce; orice alta stare se randeaza (si se
    previzualizeaza) ca shadow."""
    return Mode.ENFORCE if str(getattr(state, "value", state)) == "enforce" else Mode.SHADOW


def bundle_text(rule_texts: list[tuple[int, str]]) -> str:
    """Concatenarea pachetului, in ordinea rule_id (cum cere WafBundle.conf_text)."""
    return "".join(t for _, t in sorted(rule_texts, key=lambda x: x[0]))

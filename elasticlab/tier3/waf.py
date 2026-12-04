"""Faza 29 (waf-generare): reguli WAF (ModSecurity 2 + CRS) propuse de Tier 3 si ciclul lor de viata.

    python3 tier3.py --once --waf                 # dry-run: ce ar propune / ce tranzitii ar face
    python3 tier3.py --once --waf --scrie         # scrie in soc-waf-rules + soc-audit + soc-metrics

Generare (CODUL decide, modelul nu e implicat):
  verdicte malicious / etichetate attack de om + incidente Tier 3 malicious (soc-incidents)
  -> alertele din dovezi (.alerts-security.alerts-*) -> fapte web STRUCTURATE (source.ip, url.path,
  url.query, user_agent.original, faptele ModSecurity / YARA extrase de cod) -> sabloane din
  catalogul inchis (contracts/waf.py) -> WafParams validat -> randare determinista (waf_render).
  Fara o valoare curata (cale necanonica, argument ambiguu, IP protejat) -> nicio propunere.
  Textul liber (naratiuni, rule_name, mesaje) nu intra niciodata in parametri.

Ciclul de viata (o rulare = un pas pentru fiecare regula):
  proposed -> approved (OM, label_ui /waf) -> shadow (pass,log) -> enforce (deny) ->
  expired / rolled_back / rejected. Automat: expirarea, retragerea (lovituri benigne in enforce sau
  eticheta Drop/benign a omului pe grupul/verdictul din dovezi), proposed -> shadow doar cu
  AUTONOMY_WAF_SHADOW=on, shadow -> enforce doar cu poarta waf_enforce (waf_autonomy.py).
  Fiecare tranzitie -> istoricul regulii + soc-audit (type=waf_transition).

Loviturile: din jurnalul de erori Apache (logs-apache.error-*, acelasi camp `message` pe care il
citeste senzorul, sensor_rules.modsec_facts), dupa `[id "929xxxx"]` si `[msg "soc-waf <proposal_id>"]`;
clasificate benign / attack / necunoscut din ce stie deja sistemul (benign-ground-truth, etichete
umane, verdicte pe acelasi IP).
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qsl, unquote

from pydantic import ValidationError

from elasticlab.contracts.schemas import MITRE_RE
from elasticlab.contracts.waf import (ACTIVE_STATES, TARGET_RE, WAF_IP_TTL_MAX_H, WAF_RULE_ID_MIN,
                                      WafEvidence, WafParams, WafRule, WafState,
                                      WafTemplate, waf_context, waf_read_context)
from elasticlab.core import policy
from elasticlab.ops import targets as T
from elasticlab.store import waf_rules as WR
from elasticlab.store import writer as W
from elasticlab.tier3 import waf_autonomy as A
from elasticlab.tier3 import waf_render as R

VERDICTS_IDX = "verdicts-history"
INCIDENTS_IDX = "soc-incidents"
ALERTS_IDX = ".alerts-security.alerts-*"
APACHE_ERROR_IDX = "logs-apache.error-*"
BENIGN_GT_IDX = "benign-ground-truth"
BUCKETS_IDX = "soc-buckets"

AUTO = A.AUTO_ACTOR
HISTORY_MAX = 50
VERDICTS_MAX = 1000
HITS_MAX = 5000
DROP_CONSENSUS = frozenset({"benign", "drop"})     # "drop" = eticheta noua a omului (faza 29, etichete)

# Detectiile care aduc dovezi web si ce sabloane pot da (catalog inchis, cod revizuit).
RULE_TEMPLATES: dict[str, tuple[WafTemplate, ...]] = {
    "soc-web-sqli-attempt": (WafTemplate.BLOCK_ARG_SQLI, WafTemplate.BLOCK_SRC_IP),
    "soc-web-xss-attempt": (WafTemplate.BLOCK_ARG_XSS, WafTemplate.BLOCK_SRC_IP),
    "soc-http-auth-bruteforce": (WafTemplate.PROTECT_WP_LOGIN, WafTemplate.BLOCK_SRC_IP),
    "soc-web-content-enum": (WafTemplate.BLOCK_USER_AGENT, WafTemplate.BLOCK_SRC_IP),
    "soc-web-traversal-attempt": (WafTemplate.BLOCK_SRC_IP,),
    "soc-suricata-webattack": (WafTemplate.BLOCK_USER_AGENT, WafTemplate.BLOCK_SRC_IP),
    "soc-modsec-anomaly": (WafTemplate.BLOCK_ARG_SQLI, WafTemplate.BLOCK_ARG_XSS,
                           WafTemplate.BLOCK_USER_AGENT, WafTemplate.BLOCK_SRC_IP),
    "soc-yara-webshell": (WafTemplate.BLOCK_PATH,),
}
# BLOCK_PATH_PREFIX si RATE_LIMIT_PATH (in afara de brute-force pe alta cale decat login-ul WP) nu
# se propun automat: un prefix blocheaza si resursele legitime de sub el.

# Uneltele de scanare recunoscute in User-Agent (multime inchisa; tokenul din regula vine de AICI,
# nu din telemetrie). CRS_SCANNER_TOKENS: cele din scanners-user-agents.data al CRS 3.3.5 (913100),
# verificat in faza 30 pe pachetul Ubuntu 24.04 (deploy/targets/waf/proba-docker.sh). 913100 doar
# ADUNA scorul critic (5): CRS blocheaza singur un scanner doar cu pragul de anomalie <= 5, deci
# tokenul se considera acoperit (nedublat) doar atunci (WAF_CRS_ANOMALY_THRESHOLD, ca la libinjection).
SCANNER_TOKENS = ("nikto", "sqlmap", "wpscan", "nuclei", "gobuster", "feroxbuster", "ffuf",
                  "dirbuster", "dirsearch", "wfuzz", "masscan", "zgrab", "nmap", "whatweb",
                  "dalfox", "commix", "arachni", "dotdotpwn", "hydra", "katana", "jaeles")
CRS_SCANNER_TOKENS = frozenset({"nikto", "sqlmap", "wpscan", "dirbuster", "masscan", "nmap",
                                "whatweb", "commix", "arachni", "dotdotpwn",
                                # faza 30: prezente in CRS 3.3.5, lipseau din lista
                                "gobuster", "nuclei", "wfuzz", "zgrab"})
# Cai pe care un BLOCK_PATH ar darama site-ul (WordPress): niciodata blocate exact.
PROTECTED_PATHS = frozenset({"/", "/index.php", "/wp-login.php", "/xmlrpc.php", "/wp-cron.php",
                             "/wp-admin/", "/wp-admin/admin-ajax.php", "/wp-admin/index.php",
                             "/wp-json/", "/favicon.ico", "/robots.txt"})
WP_LOGIN_PATHS = frozenset({"/wp-login.php", "/xmlrpc.php"})
# Tokenii (decodati, litere mici) care arata argumentul atacat cand cererea are mai multe argumente.
SQLI_MARKERS = ("union select", "union all select", "order by", "sleep(", "benchmark(",
                "information_schema", "extractvalue", "updatexml", " or 1=1", " and 1=1",
                "' or '", "\" or \"", "' or 1", "'--", "/**/")
XSS_MARKERS = ("<script", "<svg", "<img", "<iframe", "javascript:", "onerror=", "onload=",
               "onmouseover=", "onfocus=", "alert(", "prompt(", "document.cookie")
PRIORITY = {WafTemplate.BLOCK_ARG_SQLI: 0, WafTemplate.BLOCK_ARG_XSS: 0,
            WafTemplate.PROTECT_WP_LOGIN: 1, WafTemplate.RATE_LIMIT_PATH: 1,
            WafTemplate.BLOCK_PATH: 2, WafTemplate.BLOCK_PATH_PREFIX: 2,
            WafTemplate.BLOCK_SRC_IP: 3, WafTemplate.BLOCK_USER_AGENT: 4}

_ARGS_IN_MODSEC = re.compile(r"\bARGS:([A-Za-z0-9_\-]{1,64}(?:\[\])?)")
_CANON_ARG = re.compile(r"^[A-Za-z0-9_\-]{1,64}(?:\[\])?$")
_DOC_ID = re.compile(r"^[A-Za-z0-9_\-]{8,128}$")
_HIT_ID = re.compile(r'\[id "(\d{7})"\]')
_HIT_MSG = re.compile(r'\[msg "soc-waf (w[0-9a-f]{24})"\]')
_HIT_CLIENT = re.compile(r"\[client ([0-9a-fA-F:.]{3,52})\]")


# ==============================================================================
# Configurare (mediu; toate optionale, implicitele in soc.env.example si pas-29)
# ==============================================================================

@dataclass(frozen=True)
class WafConfig:
    shadow_window_h: int = 24
    ip_ttl_h: int = 24
    max_per_run: int = 10
    max_per_day: int = 30
    wp_login_limit: int = 10
    rate_limit: int = 30
    proposal_ttl_h: int = 168
    reject_cooldown_h: int = 168
    max_unknown_hits: int = 0
    crs_threshold: int = 20
    hits_lookback_h: int = 168
    webroot: str = "/var/www/html"
    targets: frozenset[str] = frozenset()
    # faza 30 (waf-retele): retelele private blocabile (WAF_BLOCKABLE_NETS, implicit niciuna) si
    # never_block din config/targets.yml (citit doar cand lista nu e goala). O lista refuzata la
    # incarcare -> ip_policy_error: rularea --waf nu schimba nimic si iese cu 1; /waf o arata.
    ip_policy: T.WafIpPolicy = T.WafIpPolicy()
    ip_policy_error: str | None = None

    def ctx(self) -> dict:
        """Contextul de validare al contractului pentru reguli NOI / activate."""
        return waf_context(self.ip_policy.nets)

    @staticmethod
    def from_env(env=None) -> "WafConfig":
        env = os.environ if env is None else env

        def i(name: str, default: int, lo: int, hi: int) -> int:
            try:
                v = int(env.get(name) or default)
            except ValueError:
                v = default
            return min(max(v, lo), hi)
        tg = frozenset(t.strip().lower() for t in (env.get("WAF_TARGETS") or "").split(",")
                       if re.match(TARGET_RE, t.strip().lower()))
        root = (env.get("WAF_WEBROOT") or "/var/www/html").rstrip("/") or "/var/www/html"
        pol, perr = T.WafIpPolicy(), None
        try:
            pol = T.waf_ip_policy(env)
        except ValueError as e:      # refuzat: nicio retea privata blocabila + eroare vizibila
            perr = str(e)[:300]
        return WafConfig(
            shadow_window_h=i("WAF_SHADOW_WINDOW_H", 24, 1, 24 * 30),
            ip_ttl_h=i("WAF_IP_TTL_H", 24, 1, WAF_IP_TTL_MAX_H),
            max_per_run=i("WAF_MAX_PROPOSALS_PER_RUN", 10, 0, 100),
            max_per_day=i("WAF_MAX_PROPOSALS_PER_DAY", 30, 0, 500),
            wp_login_limit=i("WAF_WP_LOGIN_LIMIT_PER_MIN", 10, 1, 10_000),
            rate_limit=i("WAF_RATE_LIMIT_PER_MIN", 30, 1, 10_000),
            proposal_ttl_h=i("WAF_PROPOSAL_TTL_H", 168, 1, 24 * 90),
            reject_cooldown_h=i("WAF_REJECT_COOLDOWN_H", 168, 0, 24 * 365),
            max_unknown_hits=i("WAF_SHADOW_MAX_UNKNOWN_HITS", 0, 0, 1_000_000),
            crs_threshold=i("WAF_CRS_ANOMALY_THRESHOLD", 20, 1, 1000),
            hits_lookback_h=i("WAF_HITS_LOOKBACK_H", 168, 1, 24 * 30),
            webroot=root, targets=tg, ip_policy=pol, ip_policy_error=perr)


# ==============================================================================
# Functii pure: fapte web din alerte
# ==============================================================================

def _g(d: dict, path: str):
    """Camp plat ('a.b') sau imbricat."""
    if not isinstance(d, dict):
        return None
    if path in d:
        return d[path]
    cur = d
    for part in path.split("."):
        if not isinstance(cur, dict):
            return None
        cur = cur.get(part)
    return cur


def _first(v):
    return v[0] if isinstance(v, list) and v else v


def _str(v) -> str | None:
    v = _first(v)
    return v if isinstance(v, str) and v else None


def clean_path(raw) -> str | None:
    """Calea URL CANONICA (fara interogare, decodata o data, fara // . ..) sau None. Valoarea care
    trece aici e si cea pe care o compara regula (dupa t:urlDecodeUni,t:normalisePath)."""
    p = _str(raw)
    if not p or len(p) > 400:
        return None
    p = p.split("?", 1)[0].split("#", 1)[0]
    if "%" in p:
        p = unquote(p)
        if "%" in p:                  # dublu encodat: necanonic
            return None
    if not p.startswith("/") or "//" in p or "/./" in p or "/../" in p or p.endswith(("/..", "/.")):
        return None
    try:
        R._path(p)
        WafParams(path=p)
    except (ValueError, ValidationError):
        return None
    return p


def clean_arg(raw) -> str | None:
    a = _str(raw)
    if not a or not _CANON_ARG.match(a):
        return None
    try:
        WafParams(arg=a)
    except ValidationError:
        return None
    return a


def _query_of(alert: dict) -> str | None:
    q = _str(_g(alert, "url.query"))
    if q is None:
        orig = _str(_g(alert, "url.original"))
        if orig and "?" in orig:
            q = orig.split("?", 1)[1]
    return q


def attacked_arg(query: str | None, kind: str, modsec_args: list[str] | None = None) -> str | None:
    """Argumentul atacat, doar daca e NEAMBIGUU: ModSecurity a numit un singur ARGS:x, sau un singur
    argument din interogare poarta tokeni de injectie (decodati), sau interogarea are un singur
    argument. Altfel None (nicio propunere)."""
    names = sorted({a for a in (modsec_args or []) if clean_arg(a)})
    if len(names) == 1:
        return names[0]
    if len(names) > 1:
        return None
    if not query or len(query) > 4000:
        return None
    try:
        pairs = parse_qsl(query, keep_blank_values=True)
    except ValueError:
        return None
    keys = {k for k, _ in pairs}
    marks = SQLI_MARKERS if kind == "sqli" else XSS_MARKERS
    hit = {k for k, v in pairs if any(m in v.lower() for m in marks)}
    pick = hit if hit else keys
    if len(pick) != 1:
        return None
    return clean_arg(next(iter(pick)))


def scanner_token(ua) -> str | None:
    """Primul token din SCANNER_TOKENS prezent in User-Agent (litere mici). Traficul benign
    marcat (soc-benign) nu da niciodata token."""
    s = (_str(ua) or "").lower()
    if not s or "soc-benign" in s:
        return None
    return next((t for t in SCANNER_TOKENS if t in s), None)


def _ip_of(alert: dict, modsec: dict | None) -> str | None:
    cands = [_str(_g(alert, "source.ip"))]
    for t in _g(alert, "kibana.alert.threshold_result.terms") or []:
        if isinstance(t, dict) and t.get("field") == "source.ip":
            cands.append(_str(t.get("value")))
    if modsec:
        cands.append(modsec.get("client_ip"))
    for c in cands:
        try:
            if c:
                return str(ipaddress.ip_address(c))
        except ValueError:
            continue
    return None


def target_for(host, cfg: WafConfig) -> str | None:
    h = (_str(host) or "").strip().lower()
    if not re.match(TARGET_RE, h) or h == "all":
        return None
    if cfg.targets and h not in cfg.targets:
        return None
    return h


@dataclass(frozen=True)
class WebFact:
    """Faptele unei alerte, extrase si validate de cod."""
    verdict_id: str
    rule_id: str
    host: str | None
    src_ip: str | None = None
    path: str | None = None
    sqli_arg: str | None = None
    xss_arg: str | None = None
    ua_token: str | None = None
    crs_kinds: frozenset[str] = frozenset()     # sqli / xss / scanner (din id-urile CRS)
    techniques: tuple[str, ...] = ()
    incident_ids: tuple[str, ...] = ()
    bucket_id: str | None = None


def fact_from_alert(verdict: dict, alert: dict, cfg: WafConfig,
                    incident_ids: tuple[str, ...] = ()) -> WebFact | None:
    from elasticlab.core import honeytokens
    from elasticlab.tier1 import sensor_rules as SR
    rid = honeytokens.rule_id_of(alert)
    if rid not in RULE_TEMPLATES:
        return None
    modsec = SR.modsec_facts(alert) if rid == SR.MODSEC_RULE_ID else None
    path = clean_path(_g(alert, "url.path") or (modsec or {}).get("uri") or _g(alert, "url.original"))
    if rid == "soc-yara-webshell":
        y = SR.yara_facts(alert) or {}
        fs = y.get("path") or ""
        root = cfg.webroot + "/"
        path = clean_path(fs[len(cfg.webroot):]) if isinstance(fs, str) and fs.startswith(root) else None
    crs = set()
    msg_args: list[str] = []
    if modsec:
        for i in modsec.get("rule_ids") or []:
            crs |= {"942": {"sqli"}, "941": {"xss"}, "913": {"scanner"}}.get(str(i)[:3], set())
        msg = _g(alert, "message")
        msg = " ".join(m for m in msg if isinstance(m, str)) if isinstance(msg, list) else msg
        msg_args = _ARGS_IN_MODSEC.findall(msg or "")[:20]
    q = _query_of(alert)
    sqli = rid == "soc-web-sqli-attempt" or "sqli" in crs
    xss = rid == "soc-web-xss-attempt" or "xss" in crs
    host = _str(_g(alert, "host.name")) or (verdict.get("entity_id") if verdict.get("entity_type") == "host" else None)
    techs = tuple(t for t in (verdict.get("mitre_techniques") or []) if isinstance(t, str) and MITRE_RE.match(t))
    return WebFact(
        verdict_id=str(verdict.get("_id") or ""), rule_id=rid, host=host,
        src_ip=_ip_of(alert, modsec), path=path,
        sqli_arg=attacked_arg(q, "sqli", msg_args) if sqli else None,
        xss_arg=attacked_arg(q, "xss", msg_args) if xss else None,
        ua_token=scanner_token(_g(alert, "user_agent.original")),
        crs_kinds=frozenset(crs), techniques=techs[:10], incident_ids=incident_ids,
        bucket_id=_str(verdict.get("bucket_id")))


# ==============================================================================
# Functii pure: candidati (sablon + parametri), refuzuri, deduplicare
# ==============================================================================

@dataclass
class Candidate:
    template: WafTemplate
    params: WafParams
    target: str
    verdict_ids: list[str] = field(default_factory=list)
    incident_ids: list[str] = field(default_factory=list)
    techniques: list[str] = field(default_factory=list)
    src_ips: list[str] = field(default_factory=list)
    bucket_ids: list[str] = field(default_factory=list)
    count: int = 0

    @property
    def key(self) -> str:
        return dedup_key(self.target, self.template, self.params)


def dedup_key(target: str, template: WafTemplate | str, params: WafParams) -> str:
    body = json.dumps({"t": target, "s": WafTemplate(template).value,
                       "p": params.model_dump(mode="json", exclude_none=True)}, sort_keys=True)
    return hashlib.sha256(body.encode()).hexdigest()


def ip_protection(ip: str | None, cfg: WafConfig, extra: frozenset[str] = frozenset()) -> str | None:
    """Motivul pentru care IP-ul NU se blocheaza ACUM, sau None. Faza 30: in loc de policy.is_protected
    (care refuza orice IP privat), aceeasi regula plus retelele declarate blocabile: never_block
    (`extra`, NEVER_BLOCK_IPS citit la fiecare apel, listele din targets.yml) castiga mereu; apoi
    contractul (privat in afara WAF_BLOCKABLE_NETS, loopback, rezervat...). Fara lista = ca in faza 29."""
    if not ip:
        return "fara IP"
    t = ip.strip()
    if t in extra:
        return "IP protejat (benign cunoscut)"
    if t in policy.never_block_ips():
        return "IP protejat (never_block)"
    why = cfg.ip_policy.refusal(t)
    return f"IP protejat ({why})" if why else None


def ip_refusal(ip: str | None, protected: frozenset[str], cfg: WafConfig | None = None) -> str | None:
    """Motivul pentru care IP-ul NU poate fi blocat, sau None (generarea). never_block (NEVER_BLOCK_IPS +
    `protected`: IP-urile benign cunoscute + targets.yml), privat in afara WAF_BLOCKABLE_NETS / rezervat
    (ip_protection + contractul, cu acelasi context)."""
    cfg = cfg or WafConfig()
    why = ip_protection(ip, cfg, protected)
    if why:
        return why
    try:
        WafParams.model_validate({"src_ip": ip}, context=cfg.ctx())
    except ValidationError:
        return "IP refuzat de contract"
    return None


def candidates_from(facts: list[WebFact], cfg: WafConfig, protected: frozenset[str]
                    ) -> tuple[list[Candidate], list[dict]]:
    """Faptele -> candidati unici (dupa cheia de deduplicare), cu dovezile adunate; plus refuzurile
    (motiv, fara valori din telemetrie)."""
    out: dict[str, Candidate] = {}
    refused: list[dict] = []

    def add(t: WafTemplate, target: str | None, f: WebFact, **params) -> None:
        if target is None:
            refused.append({"verdict_id": f.verdict_id, "template": t.value, "reason": "tinta necunoscuta"})
            return
        try:
            p = WafParams.model_validate(params, context=cfg.ctx())
            R.render(t, p, WAF_RULE_ID_MIN, R.Mode.SHADOW, "w" + "0" * 24,
                     expires_at=datetime(2100, 1, 1, tzinfo=timezone.utc))      # se poate randa?
        except (ValidationError, ValueError) as e:
            refused.append({"verdict_id": f.verdict_id, "template": t.value,
                            "reason": f"parametri invalizi ({type(e).__name__})"})
            return
        c = out.setdefault(dedup_key(target, t, p), Candidate(t, p, target))
        c.count += 1
        for lst, v in ((c.verdict_ids, f.verdict_id), (c.src_ips, f.src_ip), (c.bucket_ids, f.bucket_id)):
            if v and v not in lst:
                lst.append(v)
        for i in f.incident_ids:
            if i not in c.incident_ids:
                c.incident_ids.append(i)
        for x in f.techniques:
            if x not in c.techniques:
                c.techniques.append(x)

    # 942100/941100 (libinjection) si 913100 (scanner) au scorul 5 (critical): CRS le blocheaza singur
    # doar cu pragul <= 5. Peste prag (senzorul: 20, tranzitia soc-crs-enforce.conf: 10000) doar le
    # jurnalizeaza, deci regula SOC nu e o dublura.
    crs_blocks_libinjection = cfg.crs_threshold <= 5
    for f in facts:
        allowed = RULE_TEMPLATES.get(f.rule_id, ())
        tgt = target_for(f.host, cfg)
        if WafTemplate.BLOCK_SRC_IP in allowed:
            why = ip_refusal(f.src_ip, protected, cfg)
            if why:
                refused.append({"verdict_id": f.verdict_id, "template": "block_src_ip", "reason": why})
            else:
                add(WafTemplate.BLOCK_SRC_IP, "all", f, src_ip=f.src_ip)
        for t, arg in ((WafTemplate.BLOCK_ARG_SQLI, f.sqli_arg), (WafTemplate.BLOCK_ARG_XSS, f.xss_arg)):
            kind = "sqli" if t is WafTemplate.BLOCK_ARG_SQLI else "xss"
            if t not in allowed or (f.rule_id == "soc-modsec-anomaly" and kind not in f.crs_kinds):
                continue
            if crs_blocks_libinjection:
                refused.append({"verdict_id": f.verdict_id, "template": t.value,
                                "reason": "acoperit de CRS (prag de anomalie <= 5)"})
            elif not (f.path and arg):
                refused.append({"verdict_id": f.verdict_id, "template": t.value,
                                "reason": "cale sau argument fara valoare curata / ambiguu"})
            else:
                add(t, tgt, f, path=f.path, arg=arg)
        if WafTemplate.PROTECT_WP_LOGIN in allowed:
            if f.path is None or f.path in WP_LOGIN_PATHS:
                add(WafTemplate.PROTECT_WP_LOGIN, tgt, f, limit_per_min=cfg.wp_login_limit)
            else:      # brute-force pe alta cale de login (cale curata): limita pe calea ei
                add(WafTemplate.RATE_LIMIT_PATH, tgt, f, path=f.path, limit_per_min=cfg.rate_limit)
        if WafTemplate.BLOCK_USER_AGENT in allowed and f.ua_token:
            if f.ua_token in CRS_SCANNER_TOKENS and crs_blocks_libinjection:
                refused.append({"verdict_id": f.verdict_id, "template": "block_user_agent",
                                "reason": "acoperit de CRS (913100)"})
            else:
                add(WafTemplate.BLOCK_USER_AGENT, "all", f, user_agent_token=f.ua_token)
        if WafTemplate.BLOCK_PATH in allowed:
            if not f.path:
                refused.append({"verdict_id": f.verdict_id, "template": "block_path",
                                "reason": "cale fara valoare curata"})
            elif f.path in PROTECTED_PATHS or f.path.endswith("/"):
                refused.append({"verdict_id": f.verdict_id, "template": "block_path",
                                "reason": "cale protejata (ar darama site-ul)"})
            else:
                add(WafTemplate.BLOCK_PATH, tgt, f, path=f.path)
    cands = sorted(out.values(), key=lambda c: (PRIORITY[c.template], -c.count, c.key))
    return cands, refused


def blocked_keys(existing: list[dict], now: datetime, cfg: WafConfig) -> set[str]:
    """Cheile care NU se mai propun: o regula deschisa (proposed/approved/shadow/enforce) sau una
    respinsa / retrasa de curand (WAF_REJECT_COOLDOWN_H)."""
    out = set()
    cool = now - timedelta(hours=cfg.reject_cooldown_h)
    for d in existing:
        k, st = d.get("dedup_key"), d.get("state")
        if not k:
            continue
        if st in ("proposed", "approved", "shadow", "enforce"):
            out.add(k)
        elif st in ("rejected", "rolled_back") and (_ts(d.get("updated_at")) or now) >= cool:
            out.add(k)
    return out


def select(cands: list[Candidate], blocked: set[str], created_today: int, cfg: WafConfig
           ) -> tuple[list[Candidate], list[dict]]:
    """Deduplicare + plafoane (pe rulare si pe zi). Intoarce (alese, sarite cu motiv)."""
    room = max(0, min(cfg.max_per_run, cfg.max_per_day - created_today))
    chosen, skipped = [], []
    for c in cands:
        if c.key in blocked:
            skipped.append({"template": c.template.value, "target": c.target, "reason": "deja propusa / activa / respinsa recent"})
        elif len(chosen) >= room:
            skipped.append({"template": c.template.value, "target": c.target, "reason": "plafon de propuneri atins"})
        else:
            chosen.append(c)
    return chosen, skipped


def proposal_id(key: str, now: datetime) -> str:
    return "w" + hashlib.sha256(f"{key}|{now.isoformat()}".encode()).hexdigest()[:24]


def render_rule(rule: WafRule) -> WafRule:
    """Textul si hash-ul regulii, in modul starii ei (enforce doar in enforce)."""
    text = R.render(rule.template, rule.params, rule.rule_id, R.mode_for_state(rule.state),
                    rule.proposal_id, rule.expires_at)
    return rule.model_copy(update={"rule_text": text, "rule_sha256": R.sha256(text)})


def build_rule(c: Candidate, rule_id: int, now: datetime, cfg: WafConfig) -> tuple[WafRule, dict]:
    """(WafRule validat si randat, documentul complet pentru index)."""
    pid = proposal_id(c.key, now)
    rule = WafRule(
        proposal_id=pid, rule_id=rule_id, target=c.target, template=c.template, params=c.params,
        state=WafState.PROPOSED, created_at=now,
        expires_at=now + timedelta(hours=cfg.ip_ttl_h) if c.template is WafTemplate.BLOCK_SRC_IP else None,
        evidence=WafEvidence(verdict_ids=tuple(c.verdict_ids[:50]), incident_ids=tuple(c.incident_ids[:20]),
                             attack_techniques=tuple(c.techniques[:10]), hits_observed=c.count))
    rule = WafRule.model_validate(render_rule(rule).model_dump(), context=cfg.ctx())
    doc = rule_doc(rule, dedup=c.key, now=now, meta={
        "src_ips": c.src_ips[:50], "bucket_ids": c.bucket_ids[:50],
        "ttl_h": cfg.ip_ttl_h if c.template is WafTemplate.BLOCK_SRC_IP else None})
    doc["history"] = [{"at": now.isoformat(), "from": None, "to": "proposed", "actor": AUTO,
                       "reason": "propunere din dovezi"}]
    return rule, doc


def rule_doc(rule: WafRule, *, dedup: str, now: datetime, meta: dict | None = None,
             base: dict | None = None) -> dict:
    doc = dict(base or {})
    doc.update(rule.model_dump(mode="json"))
    doc.update(kind="rule", dedup_key=dedup, updated_at=now.isoformat())
    doc.setdefault("unknown_hits_shadow", 0)
    doc["meta"] = {**(doc.get("meta") or {}), **(meta or {})}
    doc.setdefault("history", [])
    return doc


# ==============================================================================
# Functii pure: lovituri
# ==============================================================================

@dataclass(frozen=True)
class Hit:
    rule_id: int
    proposal_id: str | None
    ip: str | None
    at: datetime | None


def _ts(v) -> datetime | None:
    try:
        t = datetime.fromisoformat(str(v).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None
    return t.replace(tzinfo=timezone.utc) if t.tzinfo is None else t.astimezone(timezone.utc)


def parse_hit(doc: dict) -> Hit | None:
    """O linie ModSecurity din logs-apache.error -> Hit, doar pentru regulile SOC (id rezervat)."""
    msg = _g(doc, "message")
    if isinstance(msg, list):
        msg = " ".join(m for m in msg if isinstance(m, str))
    if not isinstance(msg, str) or "ModSecurity" not in msg:
        return None
    ids = [int(x) for x in _HIT_ID.findall(msg) if WAF_RULE_ID_MIN <= int(x) <= R.RULE_ID_ALLOC_MAX]
    if len(ids) != 1:
        return None
    pm = _HIT_MSG.search(msg)
    ip = None
    for c in [_str(_g(doc, "source.ip")), _str(_g(doc, "source.address"))] + _HIT_CLIENT.findall(msg):
        for cand in (c, (c or "").rsplit(":", 1)[0]):
            try:
                ip = str(ipaddress.ip_address(cand))
                break
            except ValueError:
                continue
        if ip:
            break
    return Hit(ids[0], pm.group(1) if pm else None, ip, _ts(_g(doc, "@timestamp")))


@dataclass(frozen=True)
class IpKnowledge:
    benign: frozenset[str] = frozenset()
    attack: frozenset[str] = frozenset()


def ip_knowledge(verdicts: list[dict], gt_ips: set[str]) -> IpKnowledge:
    """Ce stie sistemul despre IP-uri: benign = benign-ground-truth + eticheta umana benign;
    attack = verdict malicious sau eticheta umana attack. (IP-ul verdictului: action_target sau
    entity_id cand entitatea e source_ip.)"""
    benign, attack = set(gt_ips), set()
    for v in verdicts:
        ips = set()
        for x in (v.get("action_target"), v.get("entity_id") if v.get("entity_type") == "source_ip" else None):
            try:
                ips.add(str(ipaddress.ip_address(x)))
            except (TypeError, ValueError):
                pass
        human = v.get("label_source") == "human"
        if human and v.get("ground_truth") == "benign":
            benign |= ips
        elif (human and v.get("ground_truth") == "attack") or v.get("classification") == "malicious":
            attack |= ips
    return IpKnowledge(frozenset(benign), frozenset(attack))


def classify(ip: str | None, rule_ips: set[str], k: IpKnowledge, never_block: frozenset[str]) -> str:
    """benign / attack / unknown. Benign castiga (o lovitura benigna opreste promovarea)."""
    if ip and (ip in k.benign or ip in never_block):
        return "benign"
    if ip and (ip in k.attack or ip in rule_ips):
        return "attack"
    return "unknown"


def count_hits(doc: dict, hits: list[Hit], k: IpKnowledge, never_block: frozenset[str],
               now: datetime) -> dict:
    """Loviturile unei reguli, pe ferestre: umbra [shadow_since, enforce_since) si enforce
    [enforce_since, acum]. Doar loviturile cu id-ul ei (si, cand apare, proposal_id-ul ei)."""
    rid, pid = doc.get("rule_id"), doc.get("proposal_id")
    sh, en = _ts(doc.get("shadow_since")), _ts(doc.get("enforce_since"))
    rule_ips = set((doc.get("meta") or {}).get("src_ips") or [])
    out = {"shadow": {"benign": 0, "attack": 0, "unknown": 0},
           "enforce": {"benign": 0, "attack": 0, "unknown": 0}}
    for h in hits:
        if h.rule_id != rid or (h.proposal_id and h.proposal_id != pid) or h.at is None or h.at > now:
            continue
        if en and h.at >= en:
            win = "enforce"
        elif sh and h.at >= sh:
            win = "shadow"
        else:
            continue
        out[win][classify(h.ip, rule_ips, k, never_block)] += 1
    return out


# ==============================================================================
# Functii pure: ciclul de viata
# ==============================================================================

@dataclass(frozen=True)
class Step:
    to: WafState
    actor: str
    reason: str
    applied: bool = True       # False = doar "ar fi facut" (audit), starea nu se schimba
    kind: str | None = None    # tipul de autonomie, pentru tranzitiile automate


@dataclass(frozen=True)
class Ctx:
    now: datetime
    cfg: WafConfig
    shadow_gate: A.Gate
    enforce_gate: A.Gate
    dropped: frozenset[str] = frozenset()     # proposal_id-uri cu dovezi etichetate Drop/benign de om
    hits_truncated: bool = False


HUMAN_ACTIONS = {
    "approve": ({WafState.PROPOSED}, WafState.SHADOW),
    "reject": ({WafState.PROPOSED, WafState.APPROVED}, WafState.REJECTED),
    "promote": ({WafState.SHADOW}, WafState.ENFORCE),
    "rollback": ({WafState.SHADOW, WafState.ENFORCE}, WafState.ROLLED_BACK),
}
TERMINAL = frozenset({WafState.EXPIRED, WafState.ROLLED_BACK, WafState.REJECTED})


def decide(doc: dict, ctx: Ctx) -> Step | None:
    """Pasul automat al unei reguli la aceasta rulare (cel mult unul). Pur."""
    try:
        st = WafState(doc.get("state"))
    except ValueError:
        return None
    if st in TERMINAL:
        return None
    now = ctx.now
    exp = _ts(doc.get("expires_at"))
    if exp is not None and exp <= now:
        return Step(WafState.EXPIRED, AUTO, "expires_at a trecut")
    created = _ts(doc.get("created_at")) or now
    if st is WafState.PROPOSED and created + timedelta(hours=ctx.cfg.proposal_ttl_h) <= now:
        return Step(WafState.EXPIRED, AUTO, f"propunere neaprobata in {ctx.cfg.proposal_ttl_h} h")
    ip = (doc.get("params") or {}).get("src_ip")
    # NEVER_BLOCK_IPS / targets.yml schimbate dupa propunere sau reteaua scoasa din WAF_BLOCKABLE_NETS
    why = ip_protection(ip, ctx.cfg) if ip else None
    if why:
        to = WafState.ROLLED_BACK if st in ACTIVE_STATES else WafState.REJECTED
        return Step(to, AUTO, f"IP-ul e acum protejat (never_block / neblocabil: {why})")
    if doc.get("proposal_id") in ctx.dropped:
        to = WafState.ROLLED_BACK if st in ACTIVE_STATES else WafState.REJECTED
        return Step(to, AUTO, "dovezile au fost etichetate Drop/benign de om")
    meta = doc.get("meta") or {}
    if st is WafState.ENFORCE and int(meta.get("enforce_benign_hits") or 0) > 0:
        return Step(WafState.ROLLED_BACK, AUTO, "lovituri pe trafic benign in enforce")
    if st is WafState.APPROVED:          # aprobarea omului trece direct in umbra
        return Step(WafState.SHADOW, doc.get("approved_by") or AUTO, "aprobata: incepe umbra")
    if st is WafState.PROPOSED:
        g = ctx.shadow_gate
        if g.mode == "off":
            return None
        return Step(WafState.SHADOW, AUTO, f"umbra automata ({g.reason})", applied=g.allowed, kind=g.kind)
    if st is WafState.SHADOW:
        since = _ts(doc.get("shadow_since")) or now
        if since + timedelta(hours=ctx.cfg.shadow_window_h) > now:
            return None
        if int(doc.get("benign_hits_shadow") or 0) > 0:
            return None
        if int(doc.get("unknown_hits_shadow") or 0) > ctx.cfg.max_unknown_hits or ctx.hits_truncated:
            return None
        g = ctx.enforce_gate
        if g.mode == "off":
            return None
        return Step(WafState.ENFORCE, AUTO,
                    f"umbra de {ctx.cfg.shadow_window_h} h fara lovituri benigne; {g.reason}",
                    applied=g.allowed, kind=g.kind)
    return None


def apply_step(doc: dict, step: Step, now: datetime, cfg: WafConfig) -> dict:
    """Documentul dupa tranzitie (validat prin WafRule si re-randat). Pur."""
    # Faza 30: retragerea (stare terminala) nu blocheaza nimic: documentul se citeste fara politica
    # retelelor private, ca o regula al carei IP nu mai e blocabil sa poata iesi din starea activa.
    vctx = waf_read_context() if step.to in TERMINAL else cfg.ctx()
    try:
        rule = WR.to_rule(doc, vctx)
    except ValidationError as e:
        raise ValueError(f"document nevalid: {e.errors()[0].get('msg', '')[:200]}") from None
    frm = rule.state
    if (step.to in ACTIVE_STATES or step.to is WafState.APPROVED) and rule.params.src_ip \
            and ip_protection(rule.params.src_ip, cfg):
        raise ValueError("IP protejat (never_block / neblocabil): regula nu se activeaza")
    upd: dict = {"state": step.to}
    meta = dict(doc.get("meta") or {})
    if step.to is WafState.APPROVED:
        upd.update(approved_by=step.actor, approved_at=now)
    elif step.to is WafState.SHADOW:
        upd.update(shadow_since=now, approved_at=rule.approved_at or now,
                   approved_by=rule.approved_by or step.actor)
        if rule.template is WafTemplate.BLOCK_SRC_IP:      # TTL-ul curge de la activare
            upd["expires_at"] = now + timedelta(hours=int(meta.get("ttl_h") or cfg.ip_ttl_h))
        upd.update(benign_hits_shadow=0, attack_hits_shadow=0)
    elif step.to is WafState.ENFORCE:
        upd.update(enforce_since=now, approved_by=step.actor)
        if step.actor != AUTO:
            meta["promoted_by"] = step.actor
        elif rule.approved_by and rule.approved_by != AUTO:
            meta["approved_by_human"] = rule.approved_by
    new = render_rule(WafRule.model_validate({**rule.model_dump(), **upd}, context=vctx))
    WafRule.model_validate(new.model_dump(), context=vctx)   # contractul: approved_by pe enforce etc.
    out = rule_doc(new, dedup=doc.get("dedup_key") or dedup_key(new.target, new.template, new.params),
                   now=now, base=doc, meta=meta)
    if step.to is WafState.SHADOW:
        out["unknown_hits_shadow"] = 0
    out["history"] = (list(doc.get("history") or []) + [
        {"at": now.isoformat(), "from": frm.value, "to": step.to.value, "actor": step.actor,
         "reason": step.reason[:300]}])[-HISTORY_MAX:]
    return out


def audit_doc(before: dict, after: dict | None, step: Step, now: datetime) -> dict:
    """Inregistrarea din soc-audit: cine, ce, de ce, dovezile (doar identificatori)."""
    ev = before.get("evidence") or {}
    return {"@timestamp": now.isoformat(), "type": "waf_transition",
            "proposal_id": before.get("proposal_id"), "rule_id": before.get("rule_id"),
            "target": before.get("target"), "template": before.get("template"),
            "from_state": before.get("state"), "to_state": step.to.value, "actor": step.actor,
            "applied": step.applied, "autonomy_kind": step.kind, "reason": step.reason[:300],
            "shadow_mode": policy.shadow_mode(),
            "rule_sha256": (after or before).get("rule_sha256"),
            "evidence": {"verdict_ids": list(ev.get("verdict_ids") or [])[:50],
                         "incident_ids": list(ev.get("incident_ids") or [])[:20],
                         "attack_techniques": list(ev.get("attack_techniques") or [])[:10],
                         "benign_hits_shadow": before.get("benign_hits_shadow"),
                         "attack_hits_shadow": before.get("attack_hits_shadow"),
                         "unknown_hits_shadow": before.get("unknown_hits_shadow")}}


def dropped_ids(rules: list[dict], verdict_gt: dict[str, str], bucket_consensus: dict[str, str]
                ) -> frozenset[str]:
    """Regulile ale caror dovezi au fost etichetate Drop/benign de om: un verdict din dovezi cu
    ground_truth benign (doar eticheta umana) sau un grup din dovezi cu consensul Drop/benign."""
    out = set()
    for d in rules:
        vids = (d.get("evidence") or {}).get("verdict_ids") or []
        bids = (d.get("meta") or {}).get("bucket_ids") or []
        if any(verdict_gt.get(v) in DROP_CONSENSUS for v in vids) or \
                any(bucket_consensus.get(b) in DROP_CONSENSUS for b in bids):
            out.add(d.get("proposal_id"))
    return frozenset(out)


def bundle_preview(rules: list[dict], target: str, cfg: WafConfig | None = None) -> tuple[str, str, int]:
    """(conf_text, sha256, numar) pentru o tinta: regulile active ale ei si cele "all", in ordinea
    rule_id. Doar previzualizare (serialul si livrarea sunt ale ops/waf_push). Faza 30: fara regulile
    pe IP-uri care nu (mai) sunt blocabile (livrarea le exclude la fel)."""
    cfg = cfg or WafConfig.from_env()
    picked = []
    for d in rules:
        try:
            r = WR.to_rule(d, cfg.ctx())
        except ValidationError:
            continue
        if r.params.src_ip and ip_protection(r.params.src_ip, cfg):
            continue
        if r.state in ACTIVE_STATES and r.target in (target, "all") and r.rule_text:
            picked.append((r.rule_id, r.rule_text))
    text = R.bundle_text(picked)
    return text, R.sha256(text), len(picked)


# ==============================================================================
# Elasticsearch (citiri parametrizate)
# ==============================================================================

def fetch_candidate_verdicts(es, since: datetime, until: datetime) -> list[dict]:
    r = es.search(index=VERDICTS_IDX, size=VERDICTS_MAX, sort=[{"@timestamp": "desc"}], query={"bool": {
        "filter": [{"range": {"@timestamp": {"gte": since.isoformat(), "lte": until.isoformat()}}}],
        "should": [{"term": {"classification.keyword": "malicious"}},
                   {"bool": {"filter": [{"term": {"label_source.keyword": "human"}},
                                        {"term": {"ground_truth.keyword": "attack"}}]}}],
        "minimum_should_match": 1,
        "must_not": [{"term": {"ground_truth.keyword": "benign"}}]}})
    return [{**h["_source"], "_id": h["_id"]} for h in r["hits"]["hits"]]


def fetch_incident_verdicts(es, since: datetime) -> tuple[list[dict], dict[str, list[str]]]:
    """Incidentele Tier 3 malicious atinse in fereastra -> verdictele lor + verdict -> incidente."""
    r = es.search(index=INCIDENTS_IDX, size=200, query={"bool": {"filter": [
        {"exists": {"field": "chain_ids"}}, {"term": {"max_classification.keyword": "malicious"}},
        {"range": {"last_seen": {"gte": since.isoformat()}}}],
        "must_not": [{"exists": {"field": "type"}}]}})
    by_v: dict[str, list[str]] = {}
    for h in r["hits"]["hits"]:
        iid = h["_source"].get("incident_id") or h["_id"]
        for v in (h["_source"].get("verdict_ids") or [])[:400]:
            if isinstance(v, str) and _DOC_ID.match(v):
                by_v.setdefault(v, []).append(str(iid))
    vs = fetch_by_ids(es, VERDICTS_IDX, sorted(by_v))
    return [v for v in vs if v.get("ground_truth") != "benign"], by_v


def fetch_by_ids(es, index: str, ids: list[str], source: list[str] | None = None) -> list[dict]:
    ids = sorted({i for i in ids if isinstance(i, str) and _DOC_ID.match(i)})
    out: list[dict] = []
    for i in range(0, len(ids), 500):
        chunk = ids[i:i + 500]
        kw = {"source": source} if source else {}
        r = es.search(index=index, size=len(chunk), query={"ids": {"values": chunk}}, **kw)
        out += [{**h["_source"], "_id": h["_id"]} for h in r["hits"]["hits"]]
    return out


ALERT_FIELDS = ["kibana.alert.rule.rule_id", "kibana.alert.threshold_result.terms", "source.ip",
                "url.path", "url.query", "url.original", "user_agent.original", "host.name", "message"]


def collect_facts(es, since: datetime, until: datetime, cfg: WafConfig) -> tuple[list[WebFact], dict]:
    """Verdictele (directe + din incidente) -> alertele lor -> faptele web."""
    vs = fetch_candidate_verdicts(es, since, until)
    stats = {"verdicts": len(vs), "incident_verdicts": 0, "incident_error": None}
    inc_map: dict[str, list[str]] = {}
    try:
        ivs, inc_map = fetch_incident_verdicts(es, since)
        known = {v["_id"] for v in vs}
        extra = [v for v in ivs if v["_id"] not in known]
        stats["incident_verdicts"] = len(extra)
        vs += extra
    except Exception as e:  # noqa: BLE001 — fara soc-incidents (cheie sau index): doar verdictele directe
        stats["incident_error"] = f"{type(e).__name__}"
    refs = {v["_id"]: [r.get("doc_id") for r in (v.get("evidence_refs") or [])
                       if isinstance(r, dict) and str(r.get("index") or "").startswith((".alerts", ".internal.alerts"))]
            for v in vs}
    alerts = {a["_id"]: a for a in fetch_by_ids(es, ALERTS_IDX, [x for xs in refs.values() for x in xs],
                                                source=ALERT_FIELDS)}
    facts = []
    for v in vs:
        incs = tuple(inc_map.get(v["_id"], ()))[:20]
        for aid in refs[v["_id"]][:50]:
            a = alerts.get(aid)
            f = fact_from_alert(v, a, cfg, incs) if a else None
            if f:
                facts.append(f)
    stats["facts"] = len(facts)
    return facts, stats


def fetch_hits(es, since: datetime, until: datetime, size: int = HITS_MAX) -> tuple[list[Hit], bool]:
    """Liniile ModSecurity ale regulilor SOC din jurnalul de erori Apache. Interogare constanta
    (match_phrase pe eticheta "soc-waf", nimic din telemetrie). (lovituri, trunchiat)."""
    r = es.search(index=APACHE_ERROR_IDX, size=size, sort=[{"@timestamp": "desc"}],
                  source=["@timestamp", "message", "source.ip", "source.address", "host.name"],
                  query={"bool": {"filter": [
                      {"range": {"@timestamp": {"gte": since.isoformat(), "lte": until.isoformat()}}},
                      {"match_phrase": {"message": "soc-waf"}}]}}, track_total_hits=True)
    hits = [h for h in (parse_hit(x["_source"]) for x in r["hits"]["hits"]) if h]
    total = ((r.get("hits") or {}).get("total") or {}).get("value")
    return hits, isinstance(total, int) and total > len(r["hits"]["hits"])


def fetch_ip_knowledge(es, ips: set[str], since: datetime) -> IpKnowledge:
    ips = sorted({i for i in ips if i})[:1000]
    if not ips:
        return IpKnowledge()
    gt: set[str] = set()
    try:
        r = es.search(index=BENIGN_GT_IDX, size=0, query={"bool": {"filter": [
            {"terms": {"src_ip": ips}}, {"range": {"@timestamp": {"gte": (since - timedelta(days=1)).isoformat()}}}]}},
            aggs={"ip": {"terms": {"field": "src_ip", "size": len(ips)}}})
        gt = {str(b["key"]) for b in r["aggregations"]["ip"]["buckets"]}
    except Exception:  # noqa: BLE001 — fara benign-ground-truth: raman etichetele si verdictele
        pass
    r = es.search(index=VERDICTS_IDX, size=2000, source=["action_target", "entity_id", "entity_type",
                                                         "classification", "ground_truth", "label_source"],
                  query={"bool": {"should": [{"terms": {"action_target.keyword": ips}},
                                             {"terms": {"entity_id.keyword": ips}}],
                                  "minimum_should_match": 1}})
    return ip_knowledge([h["_source"] for h in r["hits"]["hits"]], gt)


def fetch_drop_labels(es, rules: list[dict]) -> tuple[dict[str, str], dict[str, str]]:
    """(verdict_id -> ground_truth uman, bucket_id -> consens) pentru dovezile regulilor deschise."""
    vids = [v for d in rules for v in (d.get("evidence") or {}).get("verdict_ids") or []]
    bids = [b for d in rules for b in (d.get("meta") or {}).get("bucket_ids") or []]
    vgt = {v["_id"]: v.get("ground_truth") for v in fetch_by_ids(
        es, VERDICTS_IDX, vids, source=["ground_truth", "label_source"]) if v.get("label_source") == "human"}
    bc: dict[str, str] = {}
    if bids:
        try:
            bc = {b["_id"]: b.get("consensus") for b in fetch_by_ids(
                es, BUCKETS_IDX, [b for b in bids if re.fullmatch(r"b[0-9a-f]{24}", b or "")],
                source=["consensus"])}
        except Exception:  # noqa: BLE001 — soc-buckets lipsa: raman etichetele pe verdicte
            pass
    return vgt, bc


# ==============================================================================
# Scrieri (prin store/writer) + rularea
# ==============================================================================

def transition(es, proposal_id: str, step: Step, now: datetime, cfg: WafConfig,
               expect: set[WafState] | None = None) -> tuple[str, dict | None]:
    """O tranzitie scrisa conditionat + auditul ei.
    ("ok"|"missing"|"state"|"conflict"|"protejat", doc nou)."""
    from elasticsearch import ConflictError
    got = WR.load(es, proposal_id)
    if got is None:
        return "missing", None
    doc, seq, pt = got
    if expect is not None and doc.get("state") not in {s.value for s in expect}:
        return "state", doc
    try:
        new = apply_step(doc, step, now, cfg)
    except ValueError:
        return "protejat", doc               # IP intrat in never_block dupa propunere: nimic scris
    try:
        W.update_waf_rule(es, proposal_id, new, seq_no=seq, primary_term=pt, refresh="wait_for")
    except ConflictError:
        return "conflict", None
    W.index_audit(es, audit_doc(doc, new, step, now))
    return "ok", new


def human_action(es, proposal_id: str, action: str, user: str, now: datetime,
                 cfg: WafConfig | None = None) -> tuple[str, dict | None]:
    """Actiunea unui OM (label_ui, administrator): approve / reject / promote / rollback. Aprobarea
    trece regula prin `approved` direct in `shadow` (doua tranzitii in istoric si in audit)."""
    cfg = cfg or WafConfig.from_env()
    if action not in HUMAN_ACTIONS:
        return "action", None
    frm, to = HUMAN_ACTIONS[action]
    if cfg.ip_policy_error and action in ("approve", "promote"):
        return "configurare", None      # faza 30: WAF_BLOCKABLE_NETS refuzat; retragerea merge oricum
    if action == "approve":
        res, doc = transition(es, proposal_id, Step(WafState.APPROVED, user, "aprobata de om"), now, cfg, frm)
        if res != "ok":
            return res, doc
        return transition(es, proposal_id, Step(WafState.SHADOW, user, "aprobata: incepe umbra"), now, cfg,
                          {WafState.APPROVED})
    reason = {"reject": "respinsa de om", "promote": "promovata de om", "rollback": "retrasa de om"}[action]
    return transition(es, proposal_id, Step(to, user, reason), now, cfg, frm)


@dataclass
class Report:
    mode: str
    proposals: list[dict] = field(default_factory=list)
    refused: list[dict] = field(default_factory=list)
    skipped: list[dict] = field(default_factory=list)
    transitions: list[dict] = field(default_factory=list)
    hits: dict = field(default_factory=dict)
    stats: dict = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {k: getattr(self, k) for k in ("mode", "proposals", "refused", "skipped", "transitions",
                                              "hits", "stats", "errors")}


def _err(where: str, e: Exception) -> str:
    return f"{where}: {type(e).__name__}: {str(e)[:200]}"


def measure(es, rules: list[tuple[dict, int, int]], now: datetime, cfg: WafConfig, write: bool,
            rep: Report) -> tuple[list[tuple[dict, int, int]], bool]:
    """Loviturile regulilor active -> contoarele din document (scrise conditionat)."""
    active = [(d, s, p) for d, s, p in rules if d.get("state") in ("shadow", "enforce")]
    if not active:
        return rules, False
    starts = [t for d, _, _ in active if (t := _ts(d.get("shadow_since")) or _ts(d.get("enforce_since")))]
    since = max(min(starts or [now]), now - timedelta(hours=cfg.hits_lookback_h))
    hits, truncated = fetch_hits(es, since, now)
    k = fetch_ip_knowledge(es, {h.ip for h in hits if h.ip}, since)
    nb = policy.never_block_ips()
    rep.hits = {"lines": len(hits), "truncated": truncated, "since": since.isoformat()}
    out = []
    from elasticsearch import ConflictError
    for d, s, p in rules:
        if d.get("state") not in ("shadow", "enforce"):
            out.append((d, s, p))
            continue
        c = count_hits(d, hits, k, nb, now)
        new = dict(d)
        # Fereastra se reciteste la fiecare rulare: contoarele nu scad daca o parte a iesit din ea.
        new["benign_hits_shadow"] = max(int(d.get("benign_hits_shadow") or 0), c["shadow"]["benign"])
        new["attack_hits_shadow"] = max(int(d.get("attack_hits_shadow") or 0), c["shadow"]["attack"])
        new["unknown_hits_shadow"] = max(int(d.get("unknown_hits_shadow") or 0), c["shadow"]["unknown"])
        meta = dict(d.get("meta") or {})
        for kk in ("benign", "attack", "unknown"):
            meta[f"enforce_{kk}_hits"] = max(int(meta.get(f"enforce_{kk}_hits") or 0), c["enforce"][kk])
        meta["hits_checked_at"] = now.isoformat()
        new["meta"] = meta
        rep.hits[d.get("proposal_id")] = c
        if write and new != d:
            try:
                WR.to_rule(new, waf_read_context())      # forma; politica IP o aplica ciclul de viata
                W.update_waf_rule(es, d["proposal_id"], new, seq_no=s, primary_term=p)
                g = WR.load(es, d["proposal_id"])
                out.append(g if g else (new, s, p))
                continue
            except ConflictError:
                rep.errors.append(f"lovituri {d.get('proposal_id')}: conflict de scriere (se reia la rularea urmatoare)")
        out.append((new, s, p))
    return out, truncated


def lifecycle(es, rules: list[tuple[dict, int, int]], now: datetime, cfg: WafConfig, write: bool,
              truncated: bool, rep: Report, env=None) -> None:
    docs = [d for d, _, _ in rules]
    open_docs = [d for d in docs if d.get("state") in ("proposed", "approved", "shadow", "enforce")]
    try:
        vgt, bc = fetch_drop_labels(es, open_docs)
    except Exception as e:  # noqa: BLE001
        rep.errors.append(_err("etichete Drop", e))
        vgt, bc = {}, {}
    ctx = Ctx(now=now, cfg=cfg, shadow_gate=A.gate(A.KIND_SHADOW, docs, env, now),
              enforce_gate=A.gate(A.KIND_ENFORCE, docs, env, now), dropped=dropped_ids(open_docs, vgt, bc),
              hits_truncated=truncated)
    rep.stats["gates"] = {g.kind: {"mode": g.mode, "allowed": g.allowed, "reason": g.reason,
                                   "successes": g.successes, "trials": g.trials, "wilson_low": g.wilson_low}
                          for g in (ctx.shadow_gate, ctx.enforce_gate)}
    from elasticsearch import ConflictError
    for d, s, p in rules:
        step = decide(d, ctx)
        if step is None:
            continue
        row = {"proposal_id": d.get("proposal_id"), "rule_id": d.get("rule_id"), "from": d.get("state"),
               "to": step.to.value, "actor": step.actor, "applied": step.applied, "reason": step.reason}
        rep.transitions.append(row)
        if not write:
            continue
        try:
            if step.applied:
                new = apply_step(d, step, now, cfg)
                W.update_waf_rule(es, d["proposal_id"], new, seq_no=s, primary_term=p)
                W.index_audit(es, audit_doc(d, new, step, now))
            else:
                # "Ar fi facut": o singura inregistrare per regula si tip (nu la fiecare ora).
                would = dict((d.get("meta") or {}).get("would") or {})
                if would.get(step.kind or "auto"):
                    row["audit"] = "deja inregistrat"
                    continue
                would[step.kind or "auto"] = now.isoformat()
                new = {**d, "meta": {**(d.get("meta") or {}), "would": would}, "updated_at": now.isoformat()}
                W.update_waf_rule(es, d["proposal_id"], new, seq_no=s, primary_term=p)
                W.index_audit(es, audit_doc(d, None, step, now))
        except ConflictError:
            rep.errors.append(f"tranzitie {d.get('proposal_id')}: conflict de scriere")
        except Exception as e:  # noqa: BLE001
            rep.errors.append(_err(f"tranzitie {d.get('proposal_id')}", e))


def generate(es, rules: list[tuple[dict, int, int]], now: datetime, hours: int, cfg: WafConfig,
             write: bool, rep: Report) -> None:
    facts, stats = collect_facts(es, now - timedelta(hours=hours), now, cfg)
    rep.stats.update(stats)
    protected = frozenset(fetch_ip_knowledge(es, {f.src_ip for f in facts if f.src_ip},
                                             now - timedelta(hours=hours)).benign)
    cands, refused = candidates_from(facts, cfg, protected)
    rep.refused = refused[:200]
    keys = [c.key for c in cands]
    existing = [d for d, _, _ in rules] + (WR.by_dedup(es, keys) if keys else [])
    today = WR.created_since(es, now - timedelta(days=1))
    chosen, skipped = select(cands, blocked_keys(existing, now, cfg), today, cfg)
    rep.skipped = skipped[:200]
    floor = WR.max_rule_id(es)
    for i, c in enumerate(chosen):
        rid = W.allocate_waf_rule_id(es, floor, now=now) if write else max(floor, WAF_RULE_ID_MIN - 1) + 1 + i
        rule, doc = build_rule(c, rid, now, cfg)
        row = {"proposal_id": rule.proposal_id, "rule_id": rule.rule_id, "target": rule.target,
               "template": rule.template.value, "params": rule.params.model_dump(mode="json", exclude_none=True),
               "evidence": len(c.verdict_ids), "rule_text": rule.rule_text,
               "status": "dry-run (id provizoriu)" if not write else "propusa"}
        if write:
            W.create_waf_rule(es, rule.proposal_id, doc)
            W.index_audit(es, audit_doc({**doc, "state": None}, doc, Step(WafState.PROPOSED, AUTO,
                                                                         "propunere din dovezi"), now))
        rep.proposals.append(row)


def run(write: bool, hours: int = 24, es=None, now: datetime | None = None, env=None) -> Report:
    """O rulare --waf. Fiecare parte (lovituri, ciclu, generare) e independenta: esecul uneia se
    vede in `errors` (si iesirea e 1), dar nu le opreste pe celelalte."""
    now = now or datetime.now(timezone.utc)
    cfg = WafConfig.from_env(env)
    rep = Report(mode="scriere" if write else "dry-run")
    if cfg.ip_policy_error:
        # faza 30: lista refuzata la incarcare -> nimic nu se schimba (nici retrageri in masa din cauza
        # unei greseli de configurare); iesirea 1 o face vizibila (soc-tier3 -> OnFailure).
        rep.errors.append(f"configurare refuzata: {cfg.ip_policy_error}")
        return rep
    if es is None:
        es = W.waf_client()
    if es is None:
        rep.stats["disabled"] = "ES_WAF_WRITER_API_KEY lipseste (pasul admin): nimic de facut"
        return rep
    try:
        rules = WR.list_rules(es, with_meta=True)
    except Exception as e:  # noqa: BLE001 — fara index: nu se poate deduplica, deci nu se propune
        rep.errors.append(_err("citirea soc-waf-rules", e))
        return rep
    truncated = False
    try:
        rules, truncated = measure(es, rules, now, cfg, write, rep)
    except Exception as e:  # noqa: BLE001
        rep.errors.append(_err("lovituri", e))
        truncated = True          # fara masuratoare nu se promoveaza nimic
    try:
        lifecycle(es, rules, now, cfg, write, truncated, rep, env)
    except Exception as e:  # noqa: BLE001
        rep.errors.append(_err("ciclul de viata", e))
    try:
        generate(es, rules, now, hours, cfg, write, rep)
    except Exception as e:  # noqa: BLE001
        rep.errors.append(_err("generare", e))
    if write:
        try:
            W.index_waf_metrics(es, {
                "@timestamp": now.isoformat(), "type": "waf_cycle", "proposals": len(rep.proposals),
                "refused": len(rep.refused), "skipped": len(rep.skipped),
                "transitions": len([t for t in rep.transitions if t["applied"]]),
                "would_transitions": len([t for t in rep.transitions if not t["applied"]]),
                "hit_lines": rep.hits.get("lines", 0), "hits_truncated": bool(rep.hits.get("truncated")),
                "errors": len(rep.errors), "shadow": policy.shadow_mode()})
        except Exception as e:  # noqa: BLE001
            rep.errors.append(_err("soc-metrics", e))
    return rep


def print_report(rep: Report) -> None:
    print(f"=== Tier 3 WAF ({rep.mode}) ===", flush=True)
    if rep.stats.get("disabled"):
        print(f"  {rep.stats['disabled']}")
        return
    print(f"  verdicte: {rep.stats.get('verdicts', 0)} (+{rep.stats.get('incident_verdicts', 0)} din incidente), "
          f"fapte web: {rep.stats.get('facts', 0)}, linii ModSecurity SOC: {rep.hits.get('lines', 0)}"
          + (" (TRUNCHIAT)" if rep.hits.get("truncated") else ""))
    for g, v in (rep.stats.get("gates") or {}).items():
        print(f"  poarta {g}: {v['mode']} -> {'permis' if v['allowed'] else 'nu'} ({v['reason']})")
    for t in rep.transitions:
        print(f"  [{t['proposal_id']}] {t['from']} -> {t['to']} ({t['actor']}"
              f"{'' if t['applied'] else ', AR FI FACUT'}): {t['reason']}")
    for p in rep.proposals:
        print(f"  + {p['template']} pe {p['target']} id:{p['rule_id']} [{p['status']}] dovezi={p['evidence']}")
        print("    " + (p["rule_text"] or "").rstrip().replace("\n", "\n    "))
    if rep.refused:
        print(f"  refuzate: {len(rep.refused)} (ex.: {rep.refused[0]['template']}: {rep.refused[0]['reason']})")
    if rep.skipped:
        print(f"  sarite: {len(rep.skipped)} (ex.: {rep.skipped[0]['reason']})")
    for e in rep.errors:
        print(f"  EROARE {e}")

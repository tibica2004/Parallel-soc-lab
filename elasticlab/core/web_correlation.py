"""Faza 34: corelarea Elastic Defend <-> cererea HTTP care a produs evenimentul (PURA).

Diagrama: "un eveniment Elastic Defend (ex. php-fpm -> sh) e corelat cu request-ul HTTP care l-a produs,
iar atacul care a trecut de WAF devine o regula noua". Aici e doar logica: din alerta de proces / fisier
(declansatorul) si din documentele HTTP citite de apelant (auditul WAF + logurile de acces, campuri ECS),
codul alege cererea, IP-ul atacatorului si faptele pentru decizie. Fara retea, fara ceas implicit, fara
Elasticsearch: apelantul (ops/wafm_emit.py, tier2/web_request.py) citeste documentele cu interogarea
construita de `http_query` (term / range, nicio valoare din telemetrie in text de interogare).

Principii (CLAUDE.md):
  - codul decide: scorul, pragul de dominanta si ambiguitatea sunt deterministe; modelul nu le vede ca text;
  - telemetria e DATE: calea, interogarea si User-Agent-ul (alese de atacator) se folosesc doar pentru
    potrivire si semnale enumerate; nu ajung in prompt (Tier 2 primeste doar enumerari si numere) si nu
    schimba decizia altfel decat prin semnalele de mai jos (testul de prompt injection);
  - esecul nu inventeaza: mai multe cereri plauzibile de la IP-uri diferite, fara una dominanta =
    `ambiguous` (emitatorul trimite Investigate, nu Escalate); fara loguri = `no_logs`; nimic plauzibil =
    `none`.

Declansatori:
  - `exec`: un proces pornit de serverul web (aceeasi podea ca escaladarea: core.escalation.web_exec_floor,
    WEB_SVC_USERS + WEB_EXEC_PARENTS / WEB_EXEC_PARENTS_BY_USER);
  - `file_write`: un fisier de cod (.php, .phtml, .js, .py, ...) creat / modificat de un cont web sub
    radacina unei aplicatii (webshell scris in site).

Configurarea (gazde, conturi -> domenii si radacini, numele campurilor, ferestrele) e in
config/web-correlation.yml (WEB_CORRELATION_CONFIG); lipsa fisierului = DEFAULT_CONFIG de mai jos, adica
laboratorul de pe 2026-12-10.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import unquote_plus

import yaml

from elasticlab.core.escalation import web_exec_floor
from elasticlab.core.facts import WEB_SVC_USERS

# Starile corelarii.
UNIQUE = "unique"           # o singura cerere / un singur IP plauzibil sau unul dominant
AMBIGUOUS = "ambiguous"     # mai multe IP-uri plauzibile, niciunul dominant (sau fereastra trunchiata)
NONE = "none"               # loguri HTTP exista, dar nicio cerere plauzibila (blocate, statice, alt domeniu)
NO_LOGS = "no_logs"         # niciun document HTTP al gazdei in fereastra (pipeline / agent cazut?)
STATUSES = (UNIQUE, AMBIGUOUS, NONE, NO_LOGS)

EXEC = "exec"
FILE_WRITE = "file_write"

ENGINES = ("modsecurity2", "modsecurity3", "coraza")
# Extensiile de cod pe care un webshell / o persistenta le scrie in aplicatie.
SCRIPT_EXT = frozenset({"php", "phtml", "phar", "php3", "php4", "php5", "php7", "pht", "phps", "inc",
                        "js", "mjs", "cjs", "py", "sh", "pl", "cgi", "jsp"})
FILE_ACTIONS = frozenset({"creation", "modification", "rename", "overwrite", "change", "creation_file",
                          "file_create_event", "file_modify_event", "file_rename_event"})
STATIC_EXT = frozenset({"css", "js", "mjs", "map", "png", "jpg", "jpeg", "gif", "svg", "ico", "webp",
                        "woff", "woff2", "ttf", "eot", "otf", "txt"})
# Codurile care arata ca aplicatia NU a rulat cererea (refuz de la server / limitare).
NOT_SERVED = frozenset({429, 444, 499})

# Semnale (enumerari: singurul lucru din cerere care ajunge la Tier 2 si in audit).
SIG_DURING = "during"                   # procesul a pornit in timpul cererii
SIG_BEFORE = "before"                   # cererea s-a terminat chiar inainte de proces
SIG_WRITE = "write_method"              # POST / PUT / PATCH / DELETE
SIG_UPLOAD = "upload"                   # multipart/form-data
SIG_SHELL = "shell_meta"                # metacaractere de shell in valori (decodate)
SIG_CODE = "code_inject"                # tokeni de injectie de cod / comenzi in valori
SIG_WAF_RCE = "waf_rce_hits"            # CRS 932-934 lovite, dar cererea a trecut
SIG_WAF = "waf_hits"                    # alte reguli lovite, cererea a trecut
SIG_STATUS_OK = "status_2xx"
SIG_STATUS_5XX = "status_5xx"
SIG_BURST = "ip_burst"                  # acelasi IP a mai trimis cereri de scriere / suspecte in fereastra
SIG_NO_DOMAIN = "domain_unknown"        # documentul nu are domeniul (gazda cu mai multe aplicatii)
STRONG = frozenset({SIG_SHELL, SIG_CODE, SIG_WAF_RCE})
WEIGHTS = {SIG_DURING: 3, SIG_BEFORE: 1, SIG_WRITE: 2, SIG_UPLOAD: 1, SIG_SHELL: 3, SIG_CODE: 3,
           SIG_WAF_RCE: 3, SIG_WAF: 1, SIG_STATUS_OK: 1, SIG_STATUS_5XX: 1, SIG_BURST: 1, SIG_NO_DOMAIN: -1}
UPLOAD_FILE_BONUS = 2                   # la file_write, upload-ul e semnal tare (+2 peste pondere)

_SHELL_RE = re.compile(r"(`|\$\(|\$\{IFS|;|\|\||\||&&|\n|\r|>\s*/)")
_CODE_TOKENS = ("/bin/sh", "/bin/bash", "bash -c", "sh -c", "exec(", "system(", "passthru(", "shell_exec(",
                "popen(", "proc_open(", "pcntl_exec", "assert(", "eval(", "base64_decode(",
                "child_process", "require(", "__import__", "os.system", "subprocess", "#post_render",
                "#markup", "#lazy_builder", "<?php", "wget ", "curl ", "nc -e", "/dev/tcp/", "phpinfo(")


# ------------------------------------------------------------------ configurarea

@dataclass(frozen=True)
class App:
    """O aplicatie: contul care o ruleaza, domeniile (vhost) si radacinile de cod."""
    user: str
    domains: tuple[str, ...]
    roots: tuple[str, ...] = ()


@dataclass(frozen=True)
class HostCfg:
    name: str
    engine: str
    apps: tuple[App, ...]

    def all_domains(self) -> tuple[str, ...]:
        out: list[str] = []
        for a in self.apps:
            out += [d for d in a.domains if d not in out]
        return tuple(out)

    def domains_for_user(self, user: str | None) -> tuple[str, ...]:
        """Domeniile servite de cont: ale aplicatiei lui; contul serverului (www-data pe Nginx, caddy)
        le serveste pe toate."""
        own: list[str] = []
        for a in self.apps:
            if a.user == user:
                own += [d for d in a.domains if d not in own]
        return tuple(own) or self.all_domains()

    def domains_for_path(self, path: str | None, user: str | None) -> tuple[str, ...]:
        """Domeniile aplicatiei sub a carei radacina e fisierul; altfel ale contului."""
        if path:
            for a in self.apps:
                if any(path == r.rstrip("/") or path.startswith(r.rstrip("/") + "/") for r in a.roots):
                    return a.domains
        return self.domains_for_user(user)

    def under_root(self, path: str | None) -> bool:
        return bool(path) and any(path.startswith(r.rstrip("/") + "/") for a in self.apps for r in a.roots)


@dataclass(frozen=True)
class Fields:
    """Numele campurilor din documentele HTTP (ECS; schimbabile daca pipeline-ul le pune altundeva).
    Listele = primul camp prezent castiga."""
    timestamp: str = "@timestamp"
    start: str = "event.start"
    end: str = "event.end"
    duration: str = "event.duration"                    # nanosecunde (ECS)
    host: str = "host.name"
    domain: tuple[str, ...] = ("url.domain", "destination.domain")
    path: str = "url.path"
    query: str = "url.query"
    original: str = "url.original"
    method: str = "http.request.method"
    status: str = "http.response.status_code"
    source_ip: tuple[str, ...] = ("source.ip", "client.ip")
    user_agent: str = "user_agent.original"
    mime: tuple[str, ...] = ("http.request.mime_type", "http.request.headers.content-type")
    rule_ids: str = "waf.rule_ids"
    blocked: str = "waf.blocked"
    dataset: str = "event.dataset"


@dataclass(frozen=True)
class Config:
    hosts: dict[str, HostCfg]
    fields: Fields = field(default_factory=Fields)
    index: str = "logs-*"
    before_s: float = 15.0
    after_s: float = 5.0
    skew_s: float = 2.0
    margin: int = 3
    max_docs: int = 500


def _app(user: str, domains: tuple[str, ...], roots: tuple[str, ...] = ()) -> App:
    return App(user=user, domains=domains, roots=roots)


# Laboratorul la 2026-12-10 (verificat pe gazde: sites-enabled, pool.d, unitatile systemd).
DEFAULT_CONFIG = Config(hosts={
    "srv-web1": HostCfg("srv-web1", "modsecurity2", (
        _app("www-data", ("licenta.dev",), ("/var/www/wordpress",)),)),
    "srv-web2": HostCfg("srv-web2", "modsecurity3", (
        _app("dvwa", ("dvwa.licenta.dev",), ("/var/www/dvwa",)),
        _app("drupal", ("drupal.licenta.dev",), ("/var/www/drupal",)))),
    "srv-web3": HostCfg("srv-web3", "coraza", (
        _app("dvna", ("dvna.licenta.dev",), ("/opt/dvna",)),
        _app("vampi", ("vampi.licenta.dev",), ("/opt/vampi",)))),
})

_HOST_RE = re.compile(r"^[a-z0-9][a-z0-9.-]{0,252}$")
_USER_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
_FIELD_RE = re.compile(r"^[@A-Za-z0-9_.-]{1,128}$")
_INDEX_RE = re.compile(r"^[a-z0-9.*_,-]{1,255}$")


class ConfigError(ValueError):
    pass


def _strs(v, what: str, rx: re.Pattern) -> tuple[str, ...]:
    if isinstance(v, str):
        v = [v]
    if not isinstance(v, list) or not all(isinstance(x, str) and rx.fullmatch(x) for x in v):
        raise ConfigError(f"{what}: lista de valori invalida")
    return tuple(v)


def config_from_dict(data: dict) -> Config:
    """Configurarea din YAML, validata strict (o greseala = ConfigError, nu o corelare gresita)."""
    if not isinstance(data, dict):
        raise ConfigError("radacina trebuie sa fie un dictionar")
    hosts: dict[str, HostCfg] = {}
    for name, h in (data.get("hosts") or {}).items():
        if not isinstance(name, str) or not _HOST_RE.fullmatch(name.lower()) or not isinstance(h, dict):
            raise ConfigError("hosts: nume de gazda sau intrare invalida")
        engine = h.get("engine")
        if engine not in ENGINES:
            raise ConfigError(f"hosts.{name}.engine trebuie sa fie unul din {ENGINES}")
        apps = []
        for a in h.get("apps") or []:
            if not isinstance(a, dict):
                raise ConfigError(f"hosts.{name}.apps: intrare invalida")
            user = a.get("user")
            if not isinstance(user, str) or not _USER_RE.fullmatch(user):
                raise ConfigError(f"hosts.{name}.apps.user invalid")
            doms = tuple(d.lower() for d in _strs(a.get("domains"), f"hosts.{name}.apps.domains", _HOST_RE))
            roots = _strs(a.get("roots") or [], f"hosts.{name}.apps.roots", re.compile(r"^/[A-Za-z0-9._/-]{1,255}$"))
            if not doms:
                raise ConfigError(f"hosts.{name}.apps: fiecare aplicatie are cel putin un domeniu")
            apps.append(App(user=user, domains=doms, roots=roots))
        if not apps:
            raise ConfigError(f"hosts.{name}: cel putin o aplicatie")
        hosts[name.lower()] = HostCfg(name.lower(), engine, tuple(apps))
    if not hosts:
        raise ConfigError("hosts: cel putin o gazda")
    f = Fields()
    over = data.get("fields") or {}
    if not isinstance(over, dict):
        raise ConfigError("fields trebuie sa fie un dictionar")
    for k, v in over.items():
        if k not in Fields.__dataclass_fields__:
            raise ConfigError(f"fields.{k} necunoscut")
        cur = getattr(f, k)
        if isinstance(cur, tuple):
            f = replace(f, **{k: _strs(v, f"fields.{k}", _FIELD_RE)})
        else:
            if not isinstance(v, str) or not _FIELD_RE.fullmatch(v):
                raise ConfigError(f"fields.{k} invalid")
            f = replace(f, **{k: v})
    cfg = Config(hosts=hosts, fields=f)
    win = data.get("window") or {}
    kw: dict = {}
    for k, lo, hi in (("before_s", 1, 300), ("after_s", 0, 120), ("skew_s", 0, 30)):
        if k in win:
            v = win[k]
            if isinstance(v, bool) or not isinstance(v, (int, float)) or not lo <= v <= hi:
                raise ConfigError(f"window.{k} trebuie in [{lo}, {hi}]")
            kw[k] = float(v)
    for k, lo, hi in (("margin", 1, 20), ("max_docs", 10, 5000)):
        if k in data:
            v = data[k]
            if isinstance(v, bool) or not isinstance(v, int) or not lo <= v <= hi:
                raise ConfigError(f"{k} trebuie in [{lo}, {hi}]")
            kw[k] = v
    if "index" in data:
        if not isinstance(data["index"], str) or not _INDEX_RE.fullmatch(data["index"]):
            raise ConfigError("index invalid")
        kw["index"] = data["index"]
    return replace(cfg, **kw)


def load_config(path: Path | None) -> Config:
    """config/web-correlation.yml (sau WEB_CORRELATION_CONFIG); fisierul lipsa = DEFAULT_CONFIG."""
    if path is None or not path.exists():
        return DEFAULT_CONFIG
    with path.open(encoding="utf-8") as fh:
        return config_from_dict(yaml.safe_load(fh) or {})


# ------------------------------------------------------------------ campuri

def _g(d: object, path: str):
    if not isinstance(d, dict):
        return None
    if path in d:
        return d[path]
    cur: object = d
    for part in path.split("."):
        if not isinstance(cur, dict):
            return None
        cur = cur.get(part)
    return cur


def _first(v):
    return v[0] if isinstance(v, list) and v else v


def _s(v) -> str | None:
    v = _first(v)
    return v if isinstance(v, str) and v else None


def _gs(d: dict, names: tuple[str, ...] | str) -> str | None:
    for n in ((names,) if isinstance(names, str) else names):
        v = _s(_g(d, n))
        if v is not None:
            return v
    return None


def _all(v) -> list:
    return v if isinstance(v, list) else [] if v is None else [v]


def parse_time(v: object) -> datetime | None:
    v = _first(v)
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


def _ip(v: object) -> str | None:
    import ipaddress
    v = _first(v)
    if not isinstance(v, str) or not v or len(v) > 45:
        return None
    try:
        a = ipaddress.ip_address(v.strip())
    except ValueError:
        return None
    if isinstance(a, ipaddress.IPv6Address) and a.ipv4_mapped is not None:
        a = a.ipv4_mapped
    return str(a)


def _int(v: object) -> int | None:
    v = _first(v)
    if isinstance(v, bool):
        return None
    if isinstance(v, int):
        return v
    if isinstance(v, str) and v.isdigit() and len(v) <= 9:
        return int(v)
    return None


# ------------------------------------------------------------------ declansatorul

@dataclass(frozen=True)
class Trigger:
    kind: str                   # EXEC | FILE_WRITE
    host: str
    user: str
    at: datetime
    parent: str | None = None
    file_path: str | None = None


def trigger_time(alert: dict) -> datetime | None:
    return parse_time(_g(alert, "kibana.alert.original_time")) or parse_time(_g(alert, "@timestamp"))


def trigger_from_alert(alert: dict, cfg: Config) -> Trigger | None:
    """Declansatorul din alerta (Defend / regula EQL pe proces sau fisier), sau None.

    Doar gazdele din configurare (tintele web) si doar conturile web: acelasi criteriu ca podeaua de
    escaladare, deci corelarea nu porneste pe procese pe care SOC-ul nu le-ar considera web."""
    host = _s(_g(alert, "host.name"))
    host = host.lower() if host else None
    if host not in cfg.hosts:
        return None
    hc = cfg.hosts[host]
    user = _s(_g(alert, "user.name")) or _s(_g(alert, "process.user.name"))
    at = trigger_time(alert)
    if user is None or at is None:
        return None
    cats = [c for c in _all(_g(alert, "event.category")) if isinstance(c, str)]
    fpath = _s(_g(alert, "file.path"))
    if fpath and ("file" in cats or not cats):
        actions = {a.lower() for a in _all(_g(alert, "event.type")) + _all(_g(alert, "event.action"))
                   if isinstance(a, str)}
        ext = (_s(_g(alert, "file.extension")) or fpath.rsplit("/", 1)[-1].rpartition(".")[2]).lower()
        if (user in WEB_SVC_USERS and ext in SCRIPT_EXT and hc.under_root(fpath)
                and (not actions or actions & FILE_ACTIONS)):
            return Trigger(FILE_WRITE, host, user, at, file_path=fpath)
        return None
    parent = _s(_g(alert, "process.parent.name"))
    if parent is None:
        pexe = _s(_g(alert, "process.parent.executable"))
        parent = pexe.rsplit("/", 1)[-1] if pexe else None
    sudo_by = _s(_g(alert, "user.Ext.real.name")) if parent == "sudo" else None
    if web_exec_floor(user in WEB_SVC_USERS, parent, sudo_by, user):
        return Trigger(EXEC, host, user, at, parent=parent)
    return None


def candidate_domains(tr: Trigger, cfg: Config) -> tuple[str, ...]:
    hc = cfg.hosts[tr.host]
    if tr.kind == FILE_WRITE:
        return hc.domains_for_path(tr.file_path, tr.user)
    return hc.domains_for_user(tr.user)


def http_query(tr: Trigger, cfg: Config) -> dict:
    """Interogarea Query DSL pentru documentele HTTP ale gazdei in fereastra (doar term + range; gazda
    vine din alerta si e validata de config, momentul e o data). Domeniul / calea se filtreaza in cod:
    campul domeniului poate lipsi din unele loguri."""
    f = cfg.fields
    lo = tr.at - timedelta(seconds=cfg.before_s + cfg.skew_s)
    hi = tr.at + timedelta(seconds=cfg.after_s + cfg.skew_s)
    return {"bool": {"filter": [{"term": {f.host: tr.host}},
                                {"range": {f.timestamp: {"gte": lo.isoformat(), "lte": hi.isoformat()}}}]}}


# ------------------------------------------------------------------ cererile

@dataclass(frozen=True)
class Request:
    start: datetime
    end: datetime
    domain: str | None = None
    path: str | None = None
    query: str | None = None
    method: str | None = None
    status: int | None = None
    source_ip: str | None = None
    user_agent: str | None = None
    mime: str | None = None
    rule_ids: tuple[int, ...] = ()
    blocked: bool | None = None
    doc_ids: tuple[str, ...] = ()


def normalize(doc: dict, cfg: Config, doc_id: str | None = None) -> Request | None:
    """Un document HTTP (audit WAF sau acces) -> Request, sau None daca nu e o cerere HTTP."""
    f = cfg.fields
    ts = parse_time(_g(doc, f.timestamp))
    orig = _s(_g(doc, f.original))
    path = _s(_g(doc, f.path))
    query = _s(_g(doc, f.query))
    if path is None and orig:
        path = orig.split("?", 1)[0].split("#", 1)[0] or None
    if query is None and orig and "?" in orig:
        query = orig.split("?", 1)[1].split("#", 1)[0] or None
    if ts is None or path is None:
        return None
    start = parse_time(_g(doc, f.start))
    end = parse_time(_g(doc, f.end))
    dur = _int(_g(doc, f.duration))
    if start is None and end is None and dur is not None and 0 < dur <= 600 * 10**9:
        # Nu stim daca @timestamp e inceputul (Apache %t) sau sfarsitul cererii (Nginx, Caddy):
        # intervalul acopera ambele variante (corelare conservatoare).
        d = timedelta(microseconds=dur // 1000)
        start, end = ts - d, ts + d
    start = start or ts
    end = end or max(ts, start)
    if end < start:
        start, end = end, start
    method = _s(_g(doc, f.method))
    method = method.upper() if method and re.fullmatch(r"[A-Za-z]{1,16}", method) else None
    status = _int(_g(doc, f.status))
    status = status if status is not None and 100 <= status <= 599 else None
    ids: list[int] = []
    for x in _all(_g(doc, f.rule_ids)):
        i = _int(x)
        if i is not None and 1 <= i <= 99_999_999 and i not in ids:
            ids.append(i)
    blocked = _g(doc, f.blocked)
    blocked = _first(blocked) if isinstance(_first(blocked), bool) else None
    dom = _gs(doc, f.domain)
    return Request(start=start, end=end, domain=dom.lower().rstrip(".") if dom else None, path=path,
                   query=query, method=method, status=status, source_ip=_ip(_gs(doc, f.source_ip)),
                   user_agent=_s(_g(doc, f.user_agent)), mime=(_gs(doc, f.mime) or "").lower() or None,
                   rule_ids=tuple(ids[:50]), blocked=blocked, doc_ids=(doc_id,) if doc_id else ())


def _same(a: Request, b: Request, skew: timedelta) -> bool:
    return (a.source_ip == b.source_ip and a.path == b.path and a.query == b.query
            and (a.method is None or b.method is None or a.method == b.method)
            and (a.domain is None or b.domain is None or a.domain == b.domain)
            and abs(a.start - b.start) <= skew)


def merge(reqs: list[Request], cfg: Config) -> list[Request]:
    """Aceeasi cerere apare in auditul WAF si in logul de acces: le unim (regulile din audit, codul
    din oricare, blocarea daca oricare spune ca a blocat)."""
    skew = timedelta(seconds=max(cfg.skew_s, 1.0))
    out: list[Request] = []
    for r in sorted(reqs, key=lambda x: (x.start, x.doc_ids)):
        for i, o in enumerate(out):
            if _same(o, r, skew):
                ids = list(o.rule_ids) + [x for x in r.rule_ids if x not in o.rule_ids]
                out[i] = replace(
                    o, start=min(o.start, r.start), end=max(o.end, r.end), domain=o.domain or r.domain,
                    method=o.method or r.method, status=o.status if o.status is not None else r.status,
                    user_agent=o.user_agent or r.user_agent, mime=o.mime or r.mime, rule_ids=tuple(ids[:50]),
                    blocked=True if (o.blocked or r.blocked) else (o.blocked if o.blocked is not None else r.blocked),
                    doc_ids=o.doc_ids + r.doc_ids)
                break
        else:
            out.append(r)
    return out


def _values(r: Request) -> list[str]:
    """Valorile alese de atacator (decodate o data, litere mici): segmentele caii si valorile interogarii."""
    vals: list[str] = []
    if r.path:
        vals.append(unquote_plus(r.path).lower())
    if r.query:
        for part in r.query.split("&")[:100]:
            _, _, v = part.partition("=")
            k = part.split("=", 1)[0]
            vals.append(unquote_plus(v).lower())
            vals.append(unquote_plus(k).lower())       # cheile Drupal: #post_render[], #markup
    return vals


def _served(r: Request) -> bool:
    if r.blocked is True:
        return False
    if r.status in NOT_SERVED:
        return False
    if r.status == 403 and r.rule_ids:
        return False               # WAF-ul a refuzat (auditul fara camp de blocare explicit)
    return True


def _static(r: Request) -> bool:
    if r.method not in (None, "GET", "HEAD") or r.query:
        return False
    last = (r.path or "").rsplit("/", 1)[-1]
    return "." in last and last.rsplit(".", 1)[1].lower() in STATIC_EXT


def signals(r: Request, tr: Trigger, cfg: Config, *, single_domain: bool) -> tuple[str, ...]:
    out: list[str] = []
    skew = timedelta(seconds=cfg.skew_s)
    if r.start - skew <= tr.at <= r.end + skew:
        out.append(SIG_DURING)
    elif r.end < tr.at:
        out.append(SIG_BEFORE)
    if r.method in ("POST", "PUT", "PATCH", "DELETE"):
        out.append(SIG_WRITE)
    if r.mime and r.mime.startswith("multipart/form-data"):
        out.append(SIG_UPLOAD)
    vals = _values(r)
    if any(_SHELL_RE.search(v) for v in vals):
        out.append(SIG_SHELL)
    if any(t in v for v in vals for t in _CODE_TOKENS):
        out.append(SIG_CODE)
    if any(932 <= i // 1000 <= 934 for i in r.rule_ids):
        out.append(SIG_WAF_RCE)
    elif r.rule_ids:
        out.append(SIG_WAF)
    if r.status is not None and 200 <= r.status <= 299:
        out.append(SIG_STATUS_OK)
    elif r.status is not None and r.status >= 500:
        out.append(SIG_STATUS_5XX)
    if r.domain is None and not single_domain:
        out.append(SIG_NO_DOMAIN)
    return tuple(out)


def _score(sigs: tuple[str, ...], tr: Trigger) -> int:
    s = sum(WEIGHTS[x] for x in sigs)
    if tr.kind == FILE_WRITE and SIG_UPLOAD in sigs:
        s += UPLOAD_FILE_BONUS
    return s


def _strong(sigs: tuple[str, ...], tr: Trigger) -> bool:
    return bool(STRONG & set(sigs)) or (tr.kind == FILE_WRITE and SIG_UPLOAD in sigs)


@dataclass(frozen=True)
class Scored:
    request: Request
    signals: tuple[str, ...]
    score: int
    strong: bool


@dataclass(frozen=True)
class Correlation:
    status: str
    trigger: Trigger
    request: Request | None = None      # cererea aleasa (doar UNIQUE si doar daca e sigura)
    source_ip: str | None = None        # IP-ul atacatorului (UNIQUE)
    candidates: int = 0                 # cereri plauzibile
    distinct_ips: int = 0
    signals: tuple[str, ...] = ()       # semnalele cererii alese (sau ale celei mai bune, la AMBIGUOUS)
    reason: str = ""

    def facts(self) -> dict:
        """Faptele pentru Tier 2 si audit: doar enumerari, numere si booleeni (nimic ales de atacator)."""
        r = self.request
        out: dict = {"status": self.status, "kind": self.trigger.kind, "candidates": self.candidates,
                     "distinct_ips": self.distinct_ips, "signals": list(self.signals),
                     "attacker_ip_known": self.source_ip is not None}
        if r is not None:
            out |= {"method": r.method, "status_code": r.status,
                    "blocked_by_waf": bool(r.blocked), "waf_rules_hit": len(r.rule_ids)}
        return out


def correlate(tr: Trigger, docs: list[tuple[str | None, dict]], cfg: Config, *,
              truncated: bool = False) -> Correlation:
    """Cererea care a produs declansatorul. `docs` = (id, _source) citite cu `http_query`; `truncated` =
    cautarea a atins max_docs (nu le-am vazut pe toate -> nu putem spune `unique`)."""
    reqs = [r for r in (normalize(d, cfg, i) for i, d in docs) if r is not None]
    if not reqs:
        return Correlation(NO_LOGS, tr, reason="niciun document HTTP al gazdei in fereastra")
    doms = set(candidate_domains(tr, cfg))
    single = len(cfg.hosts[tr.host].all_domains()) == 1
    lo = tr.at - timedelta(seconds=cfg.before_s + cfg.skew_s)
    hi = tr.at + timedelta(seconds=cfg.after_s + cfg.skew_s)
    plaus: list[Scored] = []
    for r in merge(reqs, cfg):
        if r.end < lo or r.start > hi:
            continue
        if r.domain is not None and r.domain not in doms:
            continue
        if not _served(r) or _static(r):
            continue
        sigs = signals(r, tr, cfg, single_domain=single)
        plaus.append(Scored(r, sigs, _score(sigs, tr), _strong(sigs, tr)))
    if not plaus:
        return Correlation(NONE, tr, reason="nicio cerere plauzibila (blocate, statice sau alt domeniu)")
    # Rafala pe IP: acelasi IP cu inca o cerere de scriere / tare in fereastra.
    busy: dict[str | None, int] = {}
    for p in plaus:
        if SIG_WRITE in p.signals or p.strong:
            busy[p.request.source_ip] = busy.get(p.request.source_ip, 0) + 1
    plaus = [Scored(p.request, p.signals + (SIG_BURST,), p.score + WEIGHTS[SIG_BURST], p.strong)
             if p.request.source_ip is not None and busy.get(p.request.source_ip, 0) >= 2 else p
             for p in plaus]
    plaus.sort(key=lambda p: (-p.score, abs((p.request.start - tr.at).total_seconds()), p.request.doc_ids))
    ips = {p.request.source_ip for p in plaus}
    n, nip = len(plaus), len(ips)
    top = plaus[0]
    if truncated:
        return Correlation(AMBIGUOUS, tr, candidates=n, distinct_ips=nip, signals=top.signals,
                           reason="fereastra are prea multe cereri (cautare trunchiata)")
    if n == 1:
        return Correlation(UNIQUE, tr, request=top.request, source_ip=top.request.source_ip, candidates=1,
                           distinct_ips=1, signals=top.signals, reason="o singura cerere plauzibila")
    others = [p for p in plaus[1:] if p.request.source_ip != top.request.source_ip]
    second_any = plaus[1]
    exact = top.strong and top.score - second_any.score >= cfg.margin
    if nip == 1 and top.request.source_ip is not None:
        return Correlation(UNIQUE, tr, request=top.request if exact else None, source_ip=top.request.source_ip,
                           candidates=n, distinct_ips=1, signals=top.signals,
                           reason="toate cererile plauzibile vin de la acelasi IP"
                                  + ("" if exact else "; cererea exacta e ambigua"))
    best_other = others[0] if others else None
    if (top.request.source_ip is not None and top.strong and best_other is not None
            and not best_other.strong and top.score - best_other.score >= cfg.margin):
        return Correlation(UNIQUE, tr, request=top.request if exact else None, source_ip=top.request.source_ip,
                           candidates=n, distinct_ips=nip, signals=top.signals,
                           reason="o cerere dominanta (semnale tari, diferenta >= marja)")
    return Correlation(AMBIGUOUS, tr, candidates=n, distinct_ips=nip, signals=top.signals,
                       reason="mai multe cereri plauzibile de la IP-uri diferite, niciuna dominanta")

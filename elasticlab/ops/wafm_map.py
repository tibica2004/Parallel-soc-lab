"""Faza 33: maparea (PURA) verdict SOC + alerta -> decizie `waf-decision/1` (contracts/waf_decision.py).

Fara retea, fara Elasticsearch, fara ceas implicit: primeste documentele citite si momentul `now`.

Ce decide SOC-ul (codul, nu modelul; aceeasi regula ca metricile pe trei decizii):
  - decizia SISTEMULUI pe verdict = core.feedback_stats.system_decision, cu cascada luata in seama
    doar cand a lucrat EFECTIV (`applied` = a inchis -> Drop; `applied_reasons` = motivele ei au
    escaladat). Un `would_close` din umbra NU e o decizie: verdictul scris ramane cel care conteaza.
      suspicious / malicious -> Escalate; undetermined sau benign cu actiune care escaladeaza ->
      Investigate; benign care se inchide -> Drop.
    job_id = calea: soc-cascade (cascada a decis), soc-tier1 (fast), soc-tier2 (hunt), soc-correlate;
    decided_at = @timestamp-ul verdictului (momentul scrierii lui; stabil la reluare);
    confidence_score = confidence / 100; bucket_id = grupul (soc-buckets), cand exista;
    outlier = cascade.outlier, cand e boolean.
  - eticheta OMULUI pe verdict (label_source=human, ground_truth attack/benign) = o decizie noua a
    aceleiasi surse: job_id soc-human, Escalate / Drop, incredere 1.0, decided_at = labeled_at. O
    reetichetare are alt labeled_at, deci e alta decizie (Manager-ul o ordoneaza dupa decided_at; un Drop
    al omului retrage sustinerea regulilor SOC pe acelasi grup / aceeasi pereche gazda + IP).

Ce se trimite: doar verdictele care au cel putin o alerta WEB in dovezi (o regula web a SOC-ului sau
campuri url.*), cate o decizie per alerta web (cel mult `max_events`): event_id = <id verdict>:<id
alerta>, deci fiecare eveniment are faptele lui. Faptele (event.*) vin din ALERTA, in campuri ECS, si
trec prin aceleasi forme ca la Manager: un camp care nu trece e OMIS (nu reparat); fara gazda valida
sau fara moment, nicio decizie (motivul se intoarce, fara valori din telemetrie). Textul liber al
SOC-ului (naratiunea modelului) NU intra in decizie; `summary` e construit de cod din enumerari.

Cuplaj de stiut (docs/format.md al Manager-ului): Manager-ul recunoaste faptele de atac si dupa
numele regulilor SOC (`soc-web-sqli-attempt`, ...): event.rule.name = rule_id-ul regulii SOC (nu numele
afisat in Kibana); pentru regulile care nu sunt ale SOC-ului, numele din Kibana.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from datetime import datetime, timedelta
from urllib.parse import parse_qsl

from pydantic import ValidationError

from elasticlab.contracts import waf_decision as W
from elasticlab.contracts.learning import to_decision
from elasticlab.core import honeytokens
from elasticlab.core import web_correlation as WC
from elasticlab.core.feedback_stats import system_decision

MAX_AGE = timedelta(hours=168)          # [policy] max_age_h al Manager-ului
MAX_SKEW = timedelta(seconds=300)       # [api] max_clock_skew_s
MAX_EVENTS_PER_VERDICT = 10
# Indicii alertelor de securitate: aliasul si indexul concret (_index-ul din evidence_refs e cel concret).
ALERTS_PREFIXES = (".alerts-security.alerts-", ".internal.alerts-security.alerts-")
MODSEC_RULE_ID = "soc-modsec-anomaly"

LABELS = {"escalate": W.ResultLabel.ESCALATE, "drop": W.ResultLabel.DROP,
          "investigate": W.ResultLabel.INVESTIGATE}
PATH_JOBS = {"fast": "soc-tier1", "hunt": "soc-tier2", "correlate": "soc-correlate"}
CASCADE_JOB = "soc-cascade"
HUMAN_JOB = "soc-human"

# Regulile SOC care aduc dovezi web (tier1/sensor_rules.py) si ce tip de atac arata.
RULE_ATTACK: dict[str, W.AttackType | None] = {
    "soc-web-sqli-attempt": W.AttackType.SQLI,
    "soc-web-xss-attempt": W.AttackType.XSS,
    "soc-web-traversal-attempt": W.AttackType.LFI,
    "soc-web-content-enum": W.AttackType.SCANNER,
    "soc-http-auth-bruteforce": W.AttackType.BRUTEFORCE,
    "soc-suricata-webattack": None,
    MODSEC_RULE_ID: None,               # tipul vine din id-urile CRS
}
# Familiile de reguli CRS 3.x / 4.x (aceleasi ca src/catalog.rs::crs_kinds al Manager-ului), in ordinea
# preferintei cand o alerta ModSecurity are mai multe.
CRS_FAMILIES: tuple[tuple[range, W.AttackType], ...] = (
    (range(942, 943), W.AttackType.SQLI), (range(941, 942), W.AttackType.XSS),
    (range(930, 932), W.AttackType.LFI), (range(932, 935), W.AttackType.RCE),
    (range(913, 914), W.AttackType.SCANNER))
# Tokenii (decodati, litere mici) care arata argumentul atacat cand cererea are mai multe argumente.
SQLI_MARKERS = ("union select", "union all select", "order by", "sleep(", "benchmark(",
                "information_schema", "extractvalue", "updatexml", " or 1=1", " and 1=1",
                "' or '", "\" or \"", "' or 1", "'--", "/**/")
XSS_MARKERS = ("<script", "<svg", "<img", "<iframe", "javascript:", "onerror=", "onload=",
               "onmouseover=", "onfocus=", "alert(", "prompt(", "document.cookie")

_ARGS_IN_MODSEC = re.compile(r"\bARGS:([A-Za-z0-9_\-]{1,64}(?:\[\])?)")
_MODSEC_ID = re.compile(r'\[id "(\d{1,8})"\]')
_MODSEC_URI = re.compile(r'\[uri "([^"]{1,2048})"\]')
_MODSEC_CLIENT = re.compile(r"\[client ([0-9a-fA-F:.]{3,52})\]")
_SIMPLE = re.compile(r"^[a-z_]{1,32}$")


# ------------------------------------------------------------------ campuri

def _g(d: object, path: str):
    """Camp plat ('a.b', ca in documentele Kibana) sau imbricat."""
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


def _str(v) -> str | None:
    v = _first(v)
    return v if isinstance(v, str) and v else None


def _int(v) -> int | None:
    v = _first(v)
    if isinstance(v, bool):
        return None
    if isinstance(v, int):
        return v
    if isinstance(v, str) and v.isdigit() and len(v) <= 9:
        return int(v)
    return None


def _message(alert: dict) -> str:
    msg = alert.get("message")
    if isinstance(msg, list):
        msg = " ".join(m for m in msg if isinstance(m, str))
    return msg if isinstance(msg, str) else ""


# ------------------------------------------------------------------ alerta -> event

def is_web_alert(alert: dict) -> bool:
    """O alerta cu fapte web: o regula web a SOC-ului sau campuri url.* (cererea HTTP)."""
    return (honeytokens.rule_id_of(alert) in RULE_ATTACK
            or _str(_g(alert, "url.path")) is not None or _str(_g(alert, "url.original")) is not None)


def _modsec(alert: dict) -> dict | None:
    """Faptele ModSecurity 2 din mesajul jurnalului Apache (doar alertele soc-modsec-anomaly)."""
    if honeytokens.rule_id_of(alert) != MODSEC_RULE_ID:
        return None
    msg = _message(alert)
    if not msg:
        return None
    ids: list[int] = []
    for x in _MODSEC_ID.findall(msg):
        i = int(x)
        if 1 <= i <= 99_999_999 and i not in ids:
            ids.append(i)
    uri = _MODSEC_URI.search(msg)
    cli = None
    for c in _MODSEC_CLIENT.findall(msg):            # "[client IP:port]" sau "[client IP]"
        cli = W.canonical_ip(c) or W.canonical_ip(c.rsplit(":", 1)[0])
        if cli:
            break
    blocked: bool | None = None
    if "Access denied with code" in msg:
        blocked = True
    elif "ModSecurity: Warning." in msg:
        blocked = False                 # DetectionOnly / doar scor: cererea a trecut
    return {"rule_ids": ids[:W.MAX_WAF_RULE_IDS], "uri": uri.group(1) if uri else None,
            "client_ip": cli, "blocked": blocked,
            "args": _ARGS_IN_MODSEC.findall(msg)[:20]}


def _source_ip(alert: dict, modsec: dict | None) -> str | None:
    cands = [_str(_g(alert, "source.ip"))]
    for t in _g(alert, "kibana.alert.threshold_result.terms") or []:
        if isinstance(t, dict) and t.get("field") == "source.ip":
            cands.append(_str(t.get("value")))
    if modsec:
        cands.append(modsec.get("client_ip"))
    return next((ip for ip in (W.canonical_ip(c) for c in cands if c) if ip), None)


def _path_query(alert: dict, modsec: dict | None) -> tuple[str | None, str | None]:
    orig = _str(_g(alert, "url.original"))
    path = _str(_g(alert, "url.path")) or (modsec or {}).get("uri")
    if path is None and orig:
        path = orig.split("?", 1)[0].split("#", 1)[0] or None
    query = _str(_g(alert, "url.query"))
    if query is None and orig and "?" in orig:
        query = orig.split("?", 1)[1].split("#", 1)[0]
    return path, query


def crs_kinds(rule_ids: list[int]) -> list[W.AttackType]:
    fams = {i // 1000 for i in rule_ids}
    return [k for r, k in CRS_FAMILIES if any(f in r for f in fams)]


def attacked_arg(query: str | None, kind: W.AttackType, modsec_args: list[str] | None = None) -> str | None:
    """Argumentul atacat, doar daca e NEAMBIGUU: ModSecurity a numit un singur ARGS:x, sau un singur
    argument din interogare poarta tokeni de injectie (decodati), sau interogarea are un singur
    argument. Altfel None (Manager-ul isi face oricum propria extragere, la fel de stricta)."""
    names = sorted({a for a in (modsec_args or []) if W.ARG_RE.fullmatch(a)})
    if len(names) == 1:
        return names[0]
    if len(names) > 1 or not query or len(query) > 4096:
        return None
    try:
        pairs = parse_qsl(query, keep_blank_values=True)
    except ValueError:
        return None
    marks = SQLI_MARKERS if kind is W.AttackType.SQLI else XSS_MARKERS
    hit = {k for k, v in pairs if any(m in v.lower() for m in marks)}
    pick = hit or {k for k, _ in pairs}
    if len(pick) != 1:
        return None
    a = next(iter(pick))
    return a if W.ARG_RE.fullmatch(a) else None


def _attack(rid: str | None, modsec: dict | None, query: str | None) -> dict | None:
    kind = RULE_ATTACK.get(rid or "")
    if kind is None and modsec:
        kinds = crs_kinds(modsec["rule_ids"])
        kind = kinds[0] if kinds else None
    if kind is None:
        return None
    out: dict = {"type": kind.value}
    if kind in (W.AttackType.SQLI, W.AttackType.XSS):
        arg = attacked_arg(query, kind, (modsec or {}).get("args"))
        if arg:
            out["arg"] = arg
    return out


def event_time(alert: dict) -> datetime | None:
    """Momentul evenimentului: kibana.alert.original_time (cererea), altfel @timestamp-ul alertei."""
    return W.parse_date(_str(_g(alert, "kibana.alert.original_time"))) or W.parse_date(_str(_g(alert, "@timestamp")))


def event_from_alert(alert: dict, *, alert_id: str, alert_index: str | None,
                     techniques: list[str] | None = None) -> tuple[dict | None, str | None]:
    """(event, None) sau (None, motiv). Campurile care nu trec formele Manager-ului se omit."""
    host = _str(_g(alert, "host.name"))
    host = host.lower() if host else None
    if not W.hostname_ok(host):
        return None, "host.name lipsa sau invalid"
    ts = event_time(alert)
    if ts is None:
        return None, "alerta fara moment valid"
    ev: dict = {"@timestamp": W.format_date(ts), "host": {"name": host}}
    if W.ident_ok(alert_id):
        a: dict = {"id": alert_id}
        idx = (alert_index or "").lower()
        if W.INDEX_RE.fullmatch(idx):
            a["index"] = idx
        ev["alert"] = a
    rid = honeytokens.rule_id_of(alert)
    name = rid if rid and rid.startswith("soc-") else _str(_g(alert, "kibana.alert.rule.name"))
    if name and W.text_ok(name, 256, min_len=1):
        ev["rule"] = {"name": name}
    techs: list[str] = []
    for t in (techniques or []):
        if isinstance(t, str) and W.TECHNIQUE_RE.fullmatch(t) and t not in techs:
            techs.append(t)
    if techs:
        ev["threat"] = {"technique": {"id": techs[:W.MAX_TECHNIQUES]}}
    modsec = _modsec(alert)
    ip = _source_ip(alert, modsec)
    if ip:
        ev["source"] = {"ip": ip}
    path, query = _path_query(alert, modsec)
    url: dict = {}
    dom = _str(_g(alert, "url.domain"))
    if dom and W.hostname_ok(dom):
        url["domain"] = dom
    if path is not None and W.text_ok(path, 2048):
        url["path"] = path
    if query is not None and W.text_ok(query, 4096):
        url["query"] = query
    if url:
        ev["url"] = url
    http: dict = {}
    method = _str(_g(alert, "http.request.method"))
    if method and W.METHOD_RE.fullmatch(method.upper()):
        http["request"] = {"method": method.upper()}
    code = _int(_g(alert, "http.response.status_code"))
    if code is not None and 100 <= code <= 599:
        http["response"] = {"status_code": code}
    if http:
        ev["http"] = http
    ua = _str(_g(alert, "user_agent.original"))
    if ua is not None and W.text_ok(ua, 1024):
        ev["user_agent"] = {"original": ua}
    if modsec and (modsec["rule_ids"] or modsec["blocked"] is not None):
        waf: dict = {"engine": W.WafEngine.MODSECURITY2.value}     # jurnalul de erori Apache = ModSecurity 2
        if modsec["rule_ids"]:
            waf["rule_ids"] = modsec["rule_ids"]
        if modsec["blocked"] is not None:
            waf["blocked"] = modsec["blocked"]
        ev["waf"] = waf
    att = _attack(rid, modsec, url.get("query"))
    if att:
        ev["attack"] = att
    return ev, None


# ------------------------------------------------------------------ faza 34: proces web corelat cu cererea HTTP

# Numele regulii trimis Manager-ului pentru un proces / fisier web corelat cu cererea care l-a produs.
# Manager-ul trebuie sa-l recunoasca in catalog (src/catalog.rs::rule_name_kind -> Rce), altfel decizia
# Escalate e `skipped` ("fara fapte de atac recunoscute") daca cererea nu are si id-uri CRS 932-934.
CORRELATED_RULE = "soc-web-exec-correlated"
TRIGGER_TECHNIQUE = {WC.EXEC: "T1059.004", WC.FILE_WRITE: "T1505.003"}
CORR_REFUSALS = {WC.NONE: "proces web fara cerere HTTP plauzibila in fereastra",
                 WC.NO_LOGS: "proces web, dar fara loguri HTTP ale gazdei in fereastra"}


def event_from_correlation(alert: dict, corr: WC.Correlation, *, alert_id: str, alert_index: str | None,
                           engine: str | None, techniques: list[str] | None = None
                           ) -> tuple[dict | None, str | None]:
    """Evenimentul unei alerte de proces / fisier web, cu faptele cererii HTTP corelate (faza 34).

    UNIQUE: IP-ul atacatorului (+ cererea, daca e sigura: cale, interogare, metoda, cod, UA, regulile WAF
    lovite fara blocare). AMBIGUOUS: doar gazda, alerta, regula si tipul (fara IP, fara cerere: nu stim
    cine a fost). Campurile trec prin aceleasi forme ca la alertele web; ce nu trece se omite."""
    tr = corr.trigger
    host = tr.host
    if not W.hostname_ok(host):
        return None, "host.name lipsa sau invalid"
    ev: dict = {"@timestamp": W.format_date(tr.at), "host": {"name": host}, "rule": {"name": CORRELATED_RULE}}
    if W.ident_ok(alert_id):
        a: dict = {"id": alert_id}
        idx = (alert_index or "").lower()
        if W.INDEX_RE.fullmatch(idx):
            a["index"] = idx
        ev["alert"] = a
    techs: list[str] = []
    for t in [*(techniques or []), "T1190", TRIGGER_TECHNIQUE[tr.kind]]:
        if isinstance(t, str) and W.TECHNIQUE_RE.fullmatch(t) and t not in techs:
            techs.append(t)
    ev["threat"] = {"technique": {"id": techs[:W.MAX_TECHNIQUES]}}
    if corr.status == WC.UNIQUE:
        ip = W.canonical_ip(corr.source_ip) if corr.source_ip else None
        if ip:
            ev["source"] = {"ip": ip}
        r = corr.request
        if r is not None:
            url: dict = {}
            if r.domain and W.hostname_ok(r.domain):
                url["domain"] = r.domain
            if r.path is not None and W.text_ok(r.path, 2048):
                url["path"] = r.path
            if r.query is not None and W.text_ok(r.query, 4096):
                url["query"] = r.query
            if url:
                ev["url"] = url
            http: dict = {}
            if r.method and W.METHOD_RE.fullmatch(r.method):
                http["request"] = {"method": r.method}
            if r.status is not None:
                http["response"] = {"status_code": r.status}
            if http:
                ev["http"] = http
            if r.user_agent is not None and W.text_ok(r.user_agent, 1024):
                ev["user_agent"] = {"original": r.user_agent}
            waf: dict = {"blocked": False}
            if engine in {e.value for e in W.WafEngine}:
                waf["engine"] = engine
            if r.rule_ids:
                waf["rule_ids"] = list(r.rule_ids[:W.MAX_WAF_RULE_IDS])
            ev["waf"] = waf
    ev["attack"] = {"type": W.AttackType.RCE.value}
    return ev, None


# ------------------------------------------------------------------ verdict -> decizie

def verdict_event_prefix(verdict_id: str) -> str:
    """Partea din event_id care numeste verdictul: _id-ul lui, daca e un identificator valid (pentru
    _id-urile automate ES care incep cu '-' / '_': "v" in fata), altfel un rezumat sha256."""
    if W.ident_ok(verdict_id) and len(verdict_id) <= 80:
        return verdict_id
    if W.ident_ok("v" + verdict_id) and len(verdict_id) <= 79:
        return "v" + verdict_id
    return "v" + hashlib.sha256(verdict_id.encode()).hexdigest()[:40]


def event_id_for(verdict_id: str, alert_id: str) -> str:
    v = verdict_event_prefix(verdict_id)
    eid = f"{v}:{alert_id}"
    if W.ident_ok(eid):
        return eid
    return f"{v}:{hashlib.sha256(alert_id.encode()).hexdigest()[:16]}"


def system_choice(vdoc: dict) -> tuple[str, str] | None:
    """(decizia, job_id) a SISTEMULUI pe verdict, sau None daca nu se poate citi."""
    c = vdoc.get("cascade") if isinstance(vdoc.get("cascade"), dict) else {}
    eff = {"applied": c.get("applied") is True,
           "reasons": list(c.get("reasons") or []) if c.get("applied_reasons") is True else []}
    by_cascade = system_decision(eff, cascade_only=True)
    if by_cascade is not None:
        return by_cascade, CASCADE_JOB
    cls = vdoc.get("classification")
    act = vdoc.get("proposed_action")
    dec = system_decision(None, cls if isinstance(cls, str) else None, act if isinstance(act, str) else None)
    if dec is None:
        return None
    return dec, PATH_JOBS.get(str(vdoc.get("source_path")), "soc-verdict")


def human_choice(vdoc: dict) -> tuple[str, datetime] | None:
    """(decizia, labeled_at) a OMULUI pe verdict, sau None (fara eticheta umana citibila)."""
    if vdoc.get("label_source") != "human":
        return None
    d = to_decision(vdoc.get("ground_truth"))
    at = W.parse_date(vdoc.get("labeled_at"))
    if d is None or at is None:
        return None
    return d.value, at


def idempotency_key(d: W.WafDecision) -> str:
    """Cheia locala a deciziei (outbox): sha256 peste (source, job_id, event_id, decided_at), ca la
    Manager. Aceeasi decizie retrimisa -> aceeasi cheie -> Manager-ul raspunde 200 duplicate."""
    x = d.decision
    return hashlib.sha256("\x00".join((x.source, x.job_id, x.event_id, x.decided_at)).encode()).hexdigest()


def _corr_summary(kind: str, dec: str, corr: WC.Correlation) -> str:
    who = "eticheta umana" if kind == "human" else "verdict"
    return (f"SOC: {who}, proces web ({corr.trigger.kind}) corelat cu cererea HTTP: {corr.status}, "
            f"{corr.candidates} cereri plauzibile, {corr.distinct_ips} IP-uri -> {dec}")


@dataclass(frozen=True)
class Built:
    """O decizie construita (decision + key) sau un refuz (reason), pentru un verdict si o alerta."""
    verdict_id: str
    alert_id: str | None
    kind: str                           # "system" | "human"
    decision: W.WafDecision | None = None
    key: str | None = None
    reason: str | None = None


def _summary(kind: str, dec: str, vdoc: dict) -> str:
    cls = vdoc.get("classification")
    path = vdoc.get("source_path")
    cls = cls if isinstance(cls, str) and _SIMPLE.match(cls) else "-"
    path = path if isinstance(path, str) and _SIMPLE.match(path) else "-"
    if kind == "human":
        return f"SOC: eticheta umana pe verdict -> {dec}"
    return f"SOC: verdict {cls}, cale {path} -> {dec}"


def build(vdoc: dict, verdict_id: str, alerts: dict[str, tuple[str | None, dict]], *, kind: str,
          now: datetime, max_events: int = MAX_EVENTS_PER_VERDICT,
          hosts: frozenset[str] | None = None,
          correlations: dict[str, WC.Correlation] | None = None,
          corr_cfg: WC.Config | None = None) -> list[Built]:
    """Deciziile unui verdict: cate una per alerta web din dovezi (cel mult `max_events`).
    `alerts` = id alerta -> (indexul concret, documentul) pentru alertele citite din ES.
    `kind` = "system" (verdictul) sau "human" (eticheta omului). `hosts` (optional, WAFM_HOSTS) =
    doar aceste host.name. Fara alerta web: lista goala (verdictul nu priveste WAF-ul).
    Faza 34: `correlations` = id alerta de proces / fisier web -> corelarea cu cererea HTTP (calculata de
    apelant cu core/web_correlation.py). O astfel de alerta da o decizie: UNIQUE cu decizia verdictului,
    AMBIGUOUS cu Escalate coborat la Investigate (nu stim cine a fost), NONE / NO_LOGS niciuna (motiv)."""
    def no(reason: str, alert_id: str | None = None) -> list[Built]:
        return [Built(verdict_id, alert_id, kind, reason=reason)]

    if kind == "human":
        hc = human_choice(vdoc)
        if hc is None:
            return no("fara eticheta umana citibila")
        dec, at = hc
        job, conf, result = HUMAN_JOB, 1.0, f"human-{dec}"
    else:
        sc = system_choice(vdoc)
        if sc is None:
            return no("verdict fara decizie citibila")
        dec, job = sc
        at = W.parse_date(vdoc.get("@timestamp"))
        c = vdoc.get("confidence")
        if at is None:
            return no("verdict fara @timestamp valid")
        if isinstance(c, bool) or not isinstance(c, (int, float)) or not 0 <= c <= 100:
            return no("verdict fara incredere valida")
        conf, result = round(float(c) / 100.0, 4), dec
    if at < now - MAX_AGE:
        return no("decizie mai veche decat max_age_h al Manager-ului")
    if at > now + MAX_SKEW:
        return no("decizie in viitor")
    decided_at = W.format_date(at)
    refs = [r for r in (vdoc.get("evidence_refs") or [])
            if isinstance(r, dict) and str(r.get("index") or "").startswith(ALERTS_PREFIXES)
            and isinstance(r.get("doc_id"), str)]
    seen: set[str] = set()
    out: list[Built] = []
    techniques = [t for t in (vdoc.get("mitre_techniques") or []) if isinstance(t, str)]
    bucket = vdoc.get("bucket_id")
    cascade = vdoc.get("cascade") if isinstance(vdoc.get("cascade"), dict) else {}
    for r in refs:
        aid = r["doc_id"]
        if aid in seen or aid not in alerts:
            continue
        seen.add(aid)
        index, alert = alerts[aid]
        corr = None
        if not is_web_alert(alert):
            corr = (correlations or {}).get(aid)
            if corr is None:
                continue
        if len([b for b in out if b.decision is not None]) >= max_events:
            break
        label, res = dec, result
        if corr is not None:
            if corr.status in CORR_REFUSALS:
                out.append(Built(verdict_id, aid, kind, reason=CORR_REFUSALS[corr.status]))
                continue
            if corr.status == WC.AMBIGUOUS and dec == "escalate":
                label, res = "investigate", f"{result}-ambiguous"
            hc = (corr_cfg or WC.DEFAULT_CONFIG).hosts.get(corr.trigger.host)
            ev, why = event_from_correlation(alert, corr, alert_id=aid, alert_index=index or r.get("index"),
                                             engine=hc.engine if hc else None, techniques=techniques)
        else:
            ev, why = event_from_alert(alert, alert_id=aid, alert_index=index or r.get("index"),
                                       techniques=techniques)
        if ev is None:
            out.append(Built(verdict_id, aid, kind, reason=why))
            continue
        if hosts and ev["host"]["name"] not in hosts:
            out.append(Built(verdict_id, aid, kind, reason="gazda in afara WAFM_HOSTS"))
            continue
        evt = W.parse_date(ev["@timestamp"])
        if evt is not None and at + MAX_SKEW < evt:
            out.append(Built(verdict_id, aid, kind, reason="decizia e inaintea evenimentului"))
            continue
        d: dict = {"job_id": job, "event_id": event_id_for(verdict_id, aid), "result": res,
                   "result_label": LABELS[label].value, "confidence_score": conf, "decided_at": decided_at}
        if W.ident_ok(bucket):
            d["bucket_id"] = bucket
        if kind == "system" and isinstance(cascade.get("outlier"), bool):
            d["outlier"] = cascade["outlier"]
        try:
            summ = _summary(kind, label, vdoc) if corr is None else _corr_summary(kind, label, corr)
            wd = W.WafDecision.model_validate({"decision": d, "event": ev, "summary": summ})
        except ValidationError as e:
            # Nu ar trebui sa se intample (campurile au trecut deja formele); fara valori in motiv.
            locs = sorted({".".join(str(p) for p in err["loc"]) for err in e.errors()})[:5]
            out.append(Built(verdict_id, aid, kind, reason=f"decizie invalida: {', '.join(locs)}"))
            continue
        out.append(Built(verdict_id, aid, kind, decision=wd, key=idempotency_key(wd)))
    return out

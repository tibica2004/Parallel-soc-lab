"""Faza 29 (waf-livrare): LIVRAREA pachetelor de reguli WAF (ModSecurity 2) pe tinte.

Ruleaza pe es-node-1 (soc-waf-push.timer, la 5 minute). Pentru fiecare tinta ACTIVATA din
config/targets.yml construieste un WafBundle din regulile ACTIVE (shadow + enforce) din indexul
soc-waf-rules (scrise de generarea din tier3, agentul 3) pentru tinta respectiva + cele cu target "all":

- fiecare regula: rule_sha256 trebuie sa fie sha256(rule_text); altfel pachetul tintei e REFUZAT
  (tinta ramane pe pachetul anterior) si unitatea esueaza (soc-notify-failure@);
- regulile expirate (expires_at <= acum) nu se livreaza, chiar daca starea n-a fost inca actualizata;
- faza 30 (waf-retele): regulile pe IP se verifica DIN NOU la livrare (ops/targets.waf_ip_policy):
  never_block (NEVER_BLOCK_IPS + soc_host + listele din targets.yml) si retelele private blocabile
  (WAF_BLOCKABLE_NETS, implicit niciuna). O regula al carei IP nu (mai) e blocabil e EXCLUSA din pachet
  (retragere = directia sigura; jurnal + audit `excluded_ids`), nu opreste livrarea celorlalte.
  WAF_BLOCKABLE_NETS refuzat la incarcare = configurare invalida (iesire 2), cu exceptia kill switch-ului;
- conf_text = rule_text-urile in ordinea rule_id (ops/waf_conf.join_rules), RETROGRADAT la pass,log
  pentru regulile in starea shadow (mereu) si pentru toate cand SHADOW_MODE != "false"
  (ops/waf_conf.downgrade, transformare validata); validat cu aceeasi lista alba ca pe tinta;
- serial monoton per tinta (data/waf-push-state.json; creste doar cand continutul se schimba);
  bundle_sha256 = sha256(conf_text).

Livrarea: doar daca pachetul difera de ce a confirmat tinta. SSH cu cheia DEDICATA
(~/.ssh/soc-waf-push, StrictHostKeyChecking=yes), fara comanda: pe tinta, authorized_keys forteaza
`sudo -n /usr/local/sbin/soc-waf-apply`; pachetul merge pe stdin, nimic din SOC nu e interpretat de un
shell. Raspunsul tintei (WafApplyResult, o linie JSON) se valideaza si se inregistreaza.

Comutatoare:
- WAF_PUSH=off|shadow|on (implicit off). off: nu face nimic (nici nu citeste). shadow: construieste,
  jurnalizeaza si scrie in soc-audit ce AR livra, nu livreaza. on: livreaza.
- SHADOW_MODE (fortat true in ExecStart-ul unitatii): cat e true, NICIO regula nu ajunge `deny` pe tinta
  (totul pass,log: doar masoara). deny doar cu SHADOW_MODE=false SI WAF_PUSH=on SI regula in starea
  enforce (promovata de om sau de autonomia castigata din ciclul de viata, agentul 3) SI fara kill switch.
- Kill switch global data/autonomy-waf.disabled (WAF_KILL_FILE): livreaza pachetul GOL (scoate toate
  regulile SOC) pe fiecare tinta activata pe care SOC-ul a pus vreodata ceva — in ORICE mod, chiar off
  (retragerea propriilor reguli e directia sigura). Nu citeste Elasticsearch.

Privilegii: citirea soc-waf-rules cere ES_WAF_READER_API_KEY (cheia soc-waf-reader: doar read +
view_index_metadata pe soc-waf-rules; o creeaza `deploy/install.sh admin`). Auditul merge prin
store/writer.index_audit (ES_WRITER_API_KEY), metricile in soc-metrics (ES_METRICS_WRITER_API_KEY).
Pe tinte nu ajunge niciun secret al SOC-ului (R16): tinta are doar cheia PUBLICA in authorized_keys.

Coduri de iesire: 0 bine, 1 cel putin un esec (refuz, SSH, raspuns, audit, metrici) -> OnFailure,
2 configurare invalida (WAF_PUSH necunoscut, targets.yml invalid).

    python -m elasticlab.ops.waf_push                    # o rulare (ca unitatea)
    python -m elasticlab.ops.waf_push --plan             # ce ar livra acum, fara stare/audit/livrare
    SHADOW_MODE=false python -m elasticlab.ops.waf_push --canar srv-web1 --mod deny   # test capat la capat
"""
from __future__ import annotations

import argparse
import fcntl
import json
import logging
import os
import subprocess
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from pydantic import ValidationError

from elasticlab.contracts.waf import (ACTIVE_STATES, WafApplyResult, WafBundle, WafParams, WafRule,
                                      WafState, WafTemplate, waf_read_context)
from elasticlab.ops import targets as T
from elasticlab.ops import waf_conf as C
from elasticlab.paths import REPO_ROOT

log = logging.getLogger("soc.waf_push")

WAF_RULES_IDX = "soc-waf-rules"
METRICS_IDX = "soc-metrics"
MODES = ("off", "shadow", "on")
READ_MAX = 5000
SSH_TIMEOUT_S = 120
EMPTY_SHA = C.sha256_text("")
IN_SYNC = ("applied", "unchanged")
CANARY_ID = 9299989             # ultimul id livrabil: rezervat testului capat la capat
CANARY_PATH = "/soc-waf-canar-test"
CANARY_PROPOSAL = "w" + "0" * 23 + "c"


class PushError(RuntimeError):
    """Refuz sau esec de livrare: se inregistreaza si unitatea iese cu 1."""


# ------------------------------------------------------------------ configurare

def mode(env: dict | None = None) -> str:
    v = (env if env is not None else os.environ).get("WAF_PUSH", "off").strip().lower() or "off"
    if v not in MODES:
        raise ValueError(f"WAF_PUSH={v!r} necunoscut (permise: off, shadow, on)")
    return v


def shadow_on(env: dict | None = None) -> bool:
    """Aceeasi regula ca core.policy.shadow_mode(): shadow daca valoarea nu e exact "false"."""
    return (env if env is not None else os.environ).get("SHADOW_MODE", "true").strip().lower() != "false"


def _path(var: str, default: Path, env: dict | None = None) -> Path:
    return Path((env if env is not None else os.environ).get(var) or default)


def kill_file(env: dict | None = None) -> Path:
    return _path("WAF_KILL_FILE", REPO_ROOT / "data" / "autonomy-waf.disabled", env)


def state_file(env: dict | None = None) -> Path:
    return _path("WAF_PUSH_STATE", REPO_ROOT / "data" / "waf-push-state.json", env)


def key_file(env: dict | None = None) -> Path:
    return _path("WAF_PUSH_KEY", Path.home() / ".ssh" / "soc-waf-push", env)


# ------------------------------------------------------------------ starea per tinta

@dataclass
class TargetState:
    serial: int = 0                    # ultimul serial alocat
    sha: str | None = None             # continutul caruia i-a fost alocat serialul
    pushed_sha: str | None = None      # ultimul continut confirmat de tinta (applied/unchanged)
    last_outcome: str | None = None
    at: str | None = None

    @classmethod
    def from_dict(cls, d: dict) -> "TargetState":
        s = cls(**{k: d.get(k) for k in ("serial", "sha", "pushed_sha", "last_outcome", "at")})
        if not isinstance(s.serial, int) or isinstance(s.serial, bool) or s.serial < 0:
            raise ValueError("serial invalid in starea livrarii")
        return s


def load_state(path: Path) -> dict[str, TargetState]:
    if not path.exists():
        return {}
    raw = json.loads(path.read_text(encoding="utf-8"))   # stare corupta -> exceptie (nu o ghicim)
    return {k: TargetState.from_dict(v) for k, v in raw.items()}


def save_state(path: Path, st: dict[str, TargetState]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump({k: v.__dict__ for k, v in sorted(st.items())}, f, indent=1, sort_keys=True)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


# ------------------------------------------------------------------ pachetul (pur)

def verify_rule(r: WafRule) -> None:
    if r.rule_text is None or r.rule_sha256 is None:
        raise PushError(f"regula {r.rule_id} ({r.proposal_id}) nu e randata")
    if C.sha256_text(r.rule_text) != r.rule_sha256:
        raise PushError(f"regula {r.rule_id} ({r.proposal_id}): rule_sha256 nu corespunde textului")


def ip_excluded(r: WafRule, policy: T.WafIpPolicy | None = None) -> str | None:
    """Faza 30: motivul pentru care o regula pe IP NU se livreaza (never_block / IP neblocabil), sau None."""
    if not r.params.src_ip:
        return None
    return (policy or T.WafIpPolicy()).refusal(r.params.src_ip)


def select_rules(rules: list[WafRule], target: str, now: datetime,
                 policy: T.WafIpPolicy | None = None) -> list[WafRule]:
    """Regulile active ale tintei (+ "all"), neexpirate, cu IP blocabil (faza 30), in ordinea rule_id."""
    out = [r for r in rules if r.state in ACTIVE_STATES and T.rule_applies(r.target, target)
           and (r.expires_at is None or r.expires_at > now) and ip_excluded(r, policy) is None]
    return sorted(out, key=lambda r: r.rule_id)


def render_conf(rules: list[WafRule], *, shadow: bool) -> str:
    """conf_text: textele in ordinea rule_id; regulile shadow (mereu) si toate (in SHADOW_MODE)
    retrogradate la pass,log. Validat cu lista alba a tintei. PushError la orice abatere."""
    parts = []
    for r in rules:
        verify_rule(r)
        text = r.rule_text or ""
        try:
            if shadow or r.state is WafState.SHADOW:
                text = C.downgrade(text)
            else:
                C.validate_conf(text)
        except C.ConfError as e:
            raise PushError(f"regula {r.rule_id} ({r.proposal_id}): {e}") from None
        parts.append(text)
    conf = C.join_rules(parts)
    try:
        C.validate_conf(conf)
        if shadow and C.blocking_ids(conf):
            raise PushError("SHADOW_MODE, dar pachetul are reguli care blocheaza")
    except C.ConfError as e:
        raise PushError(f"pachetul compus: {e}") from None
    return conf


def build_bundle(target: str, rules: list[WafRule], *, serial: int, now: datetime, shadow: bool) -> WafBundle:
    conf = render_conf(rules, shadow=shadow)
    try:
        return WafBundle(target=target, generated_at=now, serial=serial, rules=tuple(rules),
                         conf_text=conf, bundle_sha256=C.sha256_text(conf))
    except ValidationError as e:
        raise PushError(f"pachetul pentru {target} nu respecta contractul: {e.errors()[0]['msg']}") from None


@dataclass
class Plan:
    target: str
    action: str                # nothing | push | would_push
    reason: str
    bundle: WafBundle | None = None
    previous_sha: str | None = None
    excluded: list[int] = field(default_factory=list)     # faza 30: reguli pe IP neblocabil, scoase


def plan_target(t: T.Target, rules: list[WafRule], st: TargetState, *, mode_: str, shadow: bool,
                kill: bool, now: datetime, policy: T.WafIpPolicy | None = None) -> Plan:
    """Ce trebuie facut pentru o tinta. Pur; serialul nou NU e inca scris in stare."""
    excluded: list[int] = []
    if kill:
        if st.pushed_sha == EMPTY_SHA and st.last_outcome in IN_SYNC:
            return Plan(t.name, "nothing", "kill switch: tinta are deja pachetul gol")
        if mode_ != "on" and st.pushed_sha is None and st.last_outcome is None:
            return Plan(t.name, "nothing", "kill switch: SOC-ul n-a livrat nimic pe tinta")
        sel: list[WafRule] = []
    else:
        if mode_ == "off":
            return Plan(t.name, "nothing", "WAF_PUSH=off")
        sel = select_rules(rules, t.name, now, policy)
        excluded = sorted(r.rule_id for r in rules if r.state in ACTIVE_STATES
                          and T.rule_applies(r.target, t.name) and ip_excluded(r, policy))
    conf_sha = C.sha256_text(render_conf(sel, shadow=shadow))
    serial = st.serial if (st.sha == conf_sha and st.serial >= 1) else st.serial + 1
    bundle = build_bundle(t.name, sel, serial=serial, now=now, shadow=shadow)
    if mode_ == "shadow" and not kill:
        if st.sha == bundle.bundle_sha256:
            return Plan(t.name, "nothing", "shadow: pachet neschimbat", bundle, st.pushed_sha, excluded)
        return Plan(t.name, "would_push", "shadow: AR livra", bundle, st.pushed_sha, excluded)
    if st.pushed_sha == bundle.bundle_sha256 and st.last_outcome in IN_SYNC:
        return Plan(t.name, "nothing", "tinta are deja pachetul", bundle, st.pushed_sha, excluded)
    return Plan(t.name, "push", "kill switch: pachet gol" if kill else "pachet nou", bundle, st.pushed_sha,
                excluded)


# ------------------------------------------------------------------ dependintele (injectabile)

def ssh_argv(t: T.Target, key: Path) -> list[str]:
    """Fara comanda la distanta: comanda e fortata de authorized_keys pe tinta. Pur."""
    return ["ssh", "-i", str(key), "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes",
            "-o", "StrictHostKeyChecking=yes", "-o", "ConnectTimeout=10",
            "-o", "ServerAliveInterval=15", "-T", f"{t.ssh_user}@{t.ip}"]


def parse_result(stdout: bytes, target: str) -> WafApplyResult:
    lines = [x for x in stdout.decode("utf-8", "replace").splitlines() if x.strip()]
    if not lines:
        raise PushError(f"{target}: raspuns gol")
    try:
        res = WafApplyResult.model_validate_json(lines[-1])
    except ValidationError:
        raise PushError(f"{target}: raspuns necitibil") from None
    if res.target != target:
        raise PushError(f"{target}: raspunsul e al altei tinte ({res.target})")
    return res


def ssh_push(t: T.Target, payload: bytes, *, key: Path) -> WafApplyResult:
    try:
        r = subprocess.run(ssh_argv(t, key), input=payload, capture_output=True, timeout=SSH_TIMEOUT_S)
    except subprocess.TimeoutExpired:
        raise PushError(f"{t.name}: timeout SSH {SSH_TIMEOUT_S}s") from None
    except OSError as e:
        raise PushError(f"{t.name}: ssh nu porneste: {e}") from None
    if not r.stdout.strip():
        err = r.stderr.decode("utf-8", "replace").strip().splitlines()[-1:] or [""]
        raise PushError(f"{t.name}: rc={r.returncode}, fara raspuns: {err[0][:200]}")
    return parse_result(r.stdout, t.name)


def read_active_rules(es) -> list[WafRule]:
    """Regulile active din soc-waf-rules (interogare term, fara text din telemetrie). Un document
    nevalid sau o citire trunchiata = PushError (nu livram un pachet partial)."""
    fields = list(WafRule.model_fields)
    r = es.search(index=WAF_RULES_IDX, size=READ_MAX, track_total_hits=True, source=fields,
                  query={"bool": {"filter": [{"terms": {"state": sorted(s.value for s in ACTIVE_STATES)}}]}})
    hits = r["hits"]["hits"]
    total = r["hits"]["total"]["value"]
    if total > len(hits):
        raise PushError(f"{WAF_RULES_IDX}: {total} reguli active, citite doar {len(hits)}")
    out, bad = [], []
    for h in hits:
        src = {k: v for k, v in (h.get("_source") or {}).items() if k in WafRule.model_fields}
        try:
            # faza 30: forma documentului; politica IP (never_block, retele blocabile) o aplica
            # select_rules, ca o regula pe un IP devenit neblocabil sa fie exclusa, nu sa opreasca tot.
            out.append(WafRule.model_validate(src, context=waf_read_context()))
        except ValidationError:
            bad.append(str(h.get("_id"))[:64])
    if bad:
        raise PushError(f"{WAF_RULES_IDX}: documente nevalide: {', '.join(bad[:5])}")
    return out


def _es(var: str):
    from elasticlab.store import writer
    return writer._client(var)


def default_reader() -> Callable[[], list[WafRule]]:
    def read() -> list[WafRule]:
        es = _es("ES_WAF_READER_API_KEY")
        if es is None:
            raise PushError("ES_WAF_READER_API_KEY lipsa (deploy/install.sh admin creeaza cheia soc-waf-reader)")
        try:
            return read_active_rules(es)
        except PushError:
            raise
        except Exception as e:  # noqa: BLE001 - retea, 403, index lipsa: esec vizibil
            raise PushError(f"citirea {WAF_RULES_IDX}: {type(e).__name__}: {str(e)[:200]}") from None
    return read


def default_audit(doc: dict) -> None:
    from elasticlab.store import writer
    es = writer.verdict_client()
    if es is None:
        raise PushError("ES_WRITER_API_KEY lipsa: auditul nu se poate scrie")
    writer.index_audit(es, doc)


def default_metric(doc: dict) -> None:
    es = _es("ES_METRICS_WRITER_API_KEY")
    if es is None:
        raise PushError("ES_METRICS_WRITER_API_KEY lipsa: metricile nu se pot scrie")
    es.index(index=METRICS_IDX, document=doc)


def default_notify(title: str, detail: str, key: str) -> None:
    from elasticlab.ops import notify
    notify.notify_human(title, detail, severity="medium", dedup_key=key, dedup_minutes=60, host="es-node-1")


# ------------------------------------------------------------------ rularea

@dataclass
class Deps:
    read_rules: Callable[[], list[WafRule]]
    push: Callable[[T.Target, bytes], WafApplyResult]
    audit: Callable[[dict], None]
    metric: Callable[[dict], None]
    notify: Callable[[str, str, str], None]


def default_deps(env: dict | None = None) -> Deps:
    key = key_file(env)
    return Deps(read_rules=default_reader(), push=lambda t, p: ssh_push(t, p, key=key),
                audit=default_audit, metric=default_metric, notify=default_notify)


@dataclass
class Summary:
    mode: str
    shadow: bool
    kill: bool
    counts: dict = field(default_factory=lambda: {"pushed": 0, "would_push": 0, "unchanged": 0,
                                                  "failed": 0, "kill_switch_target": 0, "excluded_ip": 0})
    errors: list[str] = field(default_factory=list)
    rules_active: int = 0


def _audit_doc(p: Plan, *, phase: str, mode_: str, shadow: bool, kill: bool, now: datetime,
               outcome: str, detail: str | None = None, canary: bool = False) -> dict:
    b = p.bundle
    deny = C.blocking_ids(b.conf_text) if b is not None else []
    return {
        "@timestamp": now.isoformat(), "type": "waf_push", "shadow_mode": shadow,
        "policy_decision": f"waf_push {mode_}: {p.reason}",
        "action_result": outcome,
        "waf": {
            "phase": phase, "mode": mode_, "target": p.target, "kill_switch": kill, "canary": canary,
            "serial": b.serial if b else None, "bundle_sha256": b.bundle_sha256 if b else None,
            "previous_sha256": p.previous_sha, "rules_count": len(b.rules) if b else 0,
            "rule_ids": [r.rule_id for r in b.rules][:500] if b else [],
            "proposal_ids": [r.proposal_id for r in b.rules][:500] if b else [],
            "blocking_ids": deny, "outcome": outcome, "detail": (detail or "")[:300] or None,
            "excluded_ids": p.excluded[:500],
            "rollback": "touch data/autonomy-waf.disabled (pachet gol pe toate tintele) sau, pe tinta, "
                        "touch /etc/soc/waf-disabled",
        },
    }


def _deliver(t: T.Target, p: Plan, st: TargetState, deps: Deps, s: Summary, now: datetime, *,
             canary: bool = False) -> WafApplyResult | None:
    """Livrarea unui plan `push`: audit intai (fara audit nu livram, cu exceptia pachetului gol al
    kill switch-ului), apoi SSH, apoi rezultatul in audit si in stare. Erorile ajung in s.errors."""
    b = p.bundle
    assert b is not None
    st.serial, st.sha = b.serial, b.bundle_sha256
    try:
        deps.audit(_audit_doc(p, phase="intent", mode_=s.mode, shadow=s.shadow, kill=s.kill, now=now,
                              outcome="pending", canary=canary))
    except Exception as e:  # noqa: BLE001
        msg = f"{t.name}: auditul inainte de livrare a esuat: {str(e)[:200]}"
        s.errors.append(msg)
        if not (s.kill and not b.rules):
            log.error("%s; NU livrez", msg)
            s.counts["failed"] += 1
            return None
        log.error("%s; livrez totusi pachetul GOL (kill switch)", msg)
    payload = b.model_dump_json().encode("utf-8") + b"\n"
    res: WafApplyResult | None = None
    try:
        res = deps.push(t, payload)
        outcome, detail = res.outcome, res.detail
    except PushError as e:
        outcome, detail = "push_failed", str(e)
    except Exception as e:  # noqa: BLE001 - orice alt esec al livrarii e tot esec vizibil
        outcome, detail = "push_failed", f"{type(e).__name__}: {str(e)[:200]}"
    if res is not None and res.outcome in IN_SYNC and (res.serial != b.serial or res.bundle_sha256 != b.bundle_sha256):
        outcome, detail = "push_failed", f"tinta a confirmat alt pachet (serial {res.serial})"
    st.last_outcome, st.at = outcome, now.isoformat()
    if outcome in IN_SYNC:
        st.pushed_sha = b.bundle_sha256
        s.counts["pushed" if outcome == "applied" else "unchanged"] += 1
        log.info("%s: %s serial=%d sha=%s reguli=%d blocante=%d", t.name, outcome, b.serial,
                 b.bundle_sha256[:12], len(b.rules), len(C.blocking_ids(b.conf_text)))
    elif outcome == "kill_switch":
        # Kill switch-ul LOCAL al tintei (decizia omului acolo): nu e esec; reincercam la rularea urmatoare.
        s.counts["kill_switch_target"] += 1
        log.warning("%s: kill switch local activ pe tinta (/etc/soc/waf-disabled); pachetul nu e aplicat", t.name)
    else:
        s.counts["failed"] += 1
        s.errors.append(f"{t.name}: {outcome}: {detail}")
        log.error("%s: livrare esuata: %s: %s", t.name, outcome, detail)
    try:
        deps.audit(_audit_doc(p, phase="result", mode_=s.mode, shadow=s.shadow, kill=s.kill, now=now,
                              outcome=outcome, detail=detail, canary=canary))
    except Exception as e:  # noqa: BLE001
        s.errors.append(f"{t.name}: auditul rezultatului a esuat: {str(e)[:200]}")
        log.error("%s: auditul rezultatului a esuat: %s", t.name, e)
    deny = C.blocking_ids(b.conf_text)
    if outcome == "applied" and deny:
        # Actiune autonoma reala (reguli care blocheaza pe o tinta): pointer la om, cel mult o data pe ora.
        try:
            deps.notify(f"WAF: pachet cu {len(deny)} reguli care blocheaza aplicat pe {t.name}",
                        f"serial {b.serial}, sha {b.bundle_sha256[:12]}; soc-audit type=waf_push. "
                        "Retragere: touch ~/lab/data/autonomy-waf.disabled", f"waf-push:{t.name}")
        except Exception as e:  # noqa: BLE001 - notificarea nu opreste livrarea
            log.warning("notificarea a esuat: %s", e)
    return res


def run(*, env: dict | None = None, now: datetime | None = None, cfg: T.TargetsConfig | None = None,
        deps: Deps | None = None, plan_only: bool = False) -> int:
    env = env if env is not None else dict(os.environ)
    now = now or datetime.now(timezone.utc)
    try:
        mode_ = mode(env)
        cfg = cfg or T.load(Path(env["WAF_TARGETS_CONFIG"]) if env.get("WAF_TARGETS_CONFIG") else None)
    except Exception as e:  # noqa: BLE001
        log.error("configurare invalida: %s", e)
        return 2
    shadow = shadow_on(env)
    kill = kill_file(env).exists()
    targets = cfg.enabled()
    try:
        policy = T.waf_ip_policy(env, cfg)        # faza 30: WAF_BLOCKABLE_NETS + never_block
    except ValueError as e:
        if not kill:
            log.error("configurare invalida: %s", e)
            return 2
        log.error("%s; kill switch activ: livrez totusi pachetul gol", e)
        policy = T.WafIpPolicy()
    if mode_ == "off" and not kill:
        log.info("WAF_PUSH=off: nimic de facut (%d tinte activate)", len(targets))
        return 0
    deps = deps or default_deps(env)
    s = Summary(mode=mode_, shadow=shadow, kill=kill)
    spath = state_file(env)
    lock_path = spath.with_suffix(".lock")
    spath.parent.mkdir(parents=True, exist_ok=True)
    with open(lock_path, "a") as lk:
        fcntl.flock(lk, fcntl.LOCK_EX)
        try:
            state = load_state(spath)
        except Exception as e:  # noqa: BLE001
            log.error("starea livrarii %s necitibila: %s (nu o ghicim; repar-o sau mut-o)", spath, e)
            return 1
        rules: list[WafRule] = []
        if not kill and targets:
            try:
                rules = deps.read_rules()
            except PushError as e:
                s.errors.append(str(e))
                log.error("%s; nicio livrare in aceasta rulare (tintele raman pe pachetul anterior)", e)
                targets = []
            s.rules_active = len(rules)
            known = {t.name for t in cfg.targets} | {T.BROADCAST}
            for r in rules:
                if r.target not in known:
                    log.warning("regula %d are tinta necunoscuta %r (nu e in targets.yml)", r.rule_id, r.target)
                why = ip_excluded(r, policy)
                if why and r.state in ACTIVE_STATES:
                    s.counts["excluded_ip"] += 1
                    log.warning("regula %d (%s): IP-ul nu se livreaza (%s); ciclul de viata o retrage",
                                r.rule_id, r.proposal_id, why)
        for t in targets:
            st = state.setdefault(t.name, TargetState())
            try:
                p = plan_target(t, rules, st, mode_=mode_, shadow=shadow, kill=kill, now=now, policy=policy)
            except PushError as e:
                s.counts["failed"] += 1
                s.errors.append(f"{t.name}: {e}")
                log.error("%s: pachet REFUZAT (tinta ramane pe pachetul anterior): %s", t.name, e)
                try:
                    deps.audit(_audit_doc(Plan(t.name, "refused", str(e)), phase="result", mode_=mode_,
                                          shadow=shadow, kill=kill, now=now, outcome="refused", detail=str(e)))
                except Exception as ae:  # noqa: BLE001
                    s.errors.append(f"{t.name}: audit: {ae}")
                continue
            b = p.bundle
            if plan_only:
                print(json.dumps({"target": t.name, "action": p.action, "reason": p.reason,
                                  "serial": b.serial if b else None, "sha": b.bundle_sha256 if b else None,
                                  "rules": [r.rule_id for r in b.rules] if b else [], "excluded": p.excluded,
                                  "blocking": C.blocking_ids(b.conf_text) if b else []}, ensure_ascii=True))
                if b is not None and p.action != "nothing":
                    print(b.conf_text, end="")
                continue
            if p.action == "nothing":
                log.info("%s: %s", t.name, p.reason)
                if b is not None and st.sha == b.bundle_sha256:
                    s.counts["unchanged"] += 1
                continue
            if p.action == "would_push":
                assert b is not None
                st.serial, st.sha = b.serial, b.bundle_sha256
                s.counts["would_push"] += 1
                log.info("%s: shadow: AR livra serial=%d sha=%s reguli=%d blocante=%d", t.name, b.serial,
                         b.bundle_sha256[:12], len(b.rules), len(C.blocking_ids(b.conf_text)))
                try:
                    deps.audit(_audit_doc(p, phase="result", mode_=mode_, shadow=shadow, kill=kill, now=now,
                                          outcome="would_push"))
                except Exception as e:  # noqa: BLE001
                    s.errors.append(f"{t.name}: audit: {str(e)[:200]}")
                    log.error("%s: auditul (shadow) a esuat: %s", t.name, e)
                continue
            # serialul se scrie INAINTE de livrare: un serial nu se refoloseste pentru alt continut
            st.serial, st.sha = b.serial, b.bundle_sha256
            save_state(spath, state)
            _deliver(t, p, st, deps, s, now)
        if not plan_only:
            save_state(spath, state)
    if plan_only:
        return 1 if s.errors else 0
    doc = {"@timestamp": now.isoformat(), "type": "waf_push", "ok": not s.errors,
           "error": "; ".join(s.errors)[:1000] or None,
           "waf": {"mode": mode_, "shadow_mode": shadow, "kill_switch": kill,
                   "targets_enabled": len(cfg.enabled()), "rules_active": s.rules_active, **s.counts}}
    try:
        deps.metric(doc)
    except Exception as e:  # noqa: BLE001
        s.errors.append(f"metrici: {e}")
        log.error("metricile nu s-au scris: %s", e)
    if s.errors:
        log.error("rulare cu %d esecuri: %s", len(s.errors), " | ".join(s.errors)[:500])
        return 1
    log.info("gata: mod=%s shadow=%s kill=%s %s", mode_, shadow, kill, s.counts)
    return 0


# ------------------------------------------------------------------ canarul (testul omului)

def canary_rule(target: str, kind: str, now: datetime) -> WafRule:
    """Regula de test capat la capat: cale inofensiva, id rezervat CANARY_ID. NU vine din soc-waf-rules:
    o foloseste doar omul, din linia de comanda (pas-29-waf-livrare.md)."""
    act = "deny,status:403,log" if kind == "deny" else "pass,log"
    text = (f'SecRule REQUEST_FILENAME "@streq {CANARY_PATH}" "id:{CANARY_ID},phase:1,{act},t:none,'
            f"msg:'SOC WAF canar (test de livrare)',tag:'soc-waf-canar'\"\n")
    return WafRule(proposal_id=CANARY_PROPOSAL, rule_id=CANARY_ID, target=target,
                   template=WafTemplate.BLOCK_PATH, params=WafParams(path=CANARY_PATH),
                   state=WafState.ENFORCE if kind == "deny" else WafState.SHADOW,
                   approved_by="om-canar" if kind == "deny" else None, created_at=now,
                   rule_text=text, rule_sha256=C.sha256_text(text))


def run_canary(target: str, kind: str, *, env: dict | None = None, now: datetime | None = None,
               cfg: T.TargetsConfig | None = None, deps: Deps | None = None) -> int:
    """Livreaza pe O tinta un pachet cu doar canarul (log | deny) sau gol. Actiunea OMULUI: nu cere
    WAF_PUSH=on si nici enabled: true (tinta trebuie doar sa fie in targets.yml), dar respecta kill
    switch-ul si SHADOW_MODE (deny doar cu SHADOW_MODE=false). Aceeasi stare/serial ca timerul."""
    env = env if env is not None else dict(os.environ)
    now = now or datetime.now(timezone.utc)
    cfg = cfg or T.load(Path(env["WAF_TARGETS_CONFIG"]) if env.get("WAF_TARGETS_CONFIG") else None)
    t = cfg.get(target)
    if t is None:
        log.error("tinta necunoscuta in targets.yml: %s", target)
        return 2
    kill = kill_file(env).exists()
    shadow = shadow_on(env)
    if kill and kind != "gol":
        log.error("kill switch activ (%s): canarul nu se livreaza", kill_file(env))
        return 1
    deps = deps or default_deps(env)
    s = Summary(mode="canar", shadow=shadow, kill=kill)
    spath = state_file(env)
    spath.parent.mkdir(parents=True, exist_ok=True)
    with open(spath.with_suffix(".lock"), "a") as lk:
        fcntl.flock(lk, fcntl.LOCK_EX)
        state = load_state(spath)
        st = state.setdefault(t.name, TargetState())
        rules = [] if kind == "gol" else [canary_rule(t.name, kind, now)]
        try:
            conf_sha = C.sha256_text(render_conf(rules, shadow=shadow))
            serial = st.serial if (st.sha == conf_sha and st.serial >= 1) else st.serial + 1
            b = build_bundle(t.name, rules, serial=serial, now=now, shadow=shadow)
        except PushError as e:
            log.error("canar: %s", e)
            return 1
        p = Plan(t.name, "push", f"canar {kind}", b, st.pushed_sha)
        st.serial, st.sha = b.serial, b.bundle_sha256
        save_state(spath, state)
        res = _deliver(t, p, st, deps, s, now, canary=True)
        save_state(spath, state)
    print(res.model_dump_json() if res is not None else json.dumps({"error": s.errors}))
    if kind == "deny" and shadow:
        print("ATENTIE: SHADOW_MODE nu e false: canarul a fost livrat retrogradat (pass,log), nu blocheaza.",
              file=sys.stderr)
    return 1 if s.errors else 0


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s", stream=sys.stderr)
    ap = argparse.ArgumentParser(description="livrarea regulilor WAF pe tinte (faza 29)")
    ap.add_argument("--plan", action="store_true", help="arata ce ar livra acum (fara stare, audit, livrare)")
    ap.add_argument("--canar", metavar="TINTA", help="testul omului: livreaza doar regula canar pe TINTA")
    ap.add_argument("--mod", choices=("log", "deny", "gol"), default="log", help="tipul canarului")
    a = ap.parse_args(argv)
    if a.canar:
        return run_canary(a.canar, a.mod)
    if a.plan:
        env = dict(os.environ)
        if env.get("WAF_PUSH", "off").strip().lower() == "off":
            env["WAF_PUSH"] = "shadow"            # --plan arata planul si cand timerul e oprit
        return run(env=env, plan_only=True)
    return run()


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:  # noqa: BLE001 - orice exceptie neprinsa = esec vizibil (OnFailure)
        log.exception("waf_push a esuat: %s", e)
        sys.exit(1)

"""Faza 29: inchiderea automata in Kibana a alertelor false (benign/Drop clar) si revenirea ei.

Ce face:
  - `KibanaCloser.close(ids)`: eticheta `soc-decizie:auto-closed` (API-ul de etichete) si apoi
    `kibana.alert.workflow_status = closed` (POST /api/detection_engine/signals/status, forma cu
    interogare: DOAR id-urile date SI doar cele inca `open`; o alerta luata deja de om —
    acknowledged / in-progress / closed — nu se atinge). Idempotent: a doua oara 0 alerte atinse.
  - `KibanaCloser.reopen(ids)`: rollback-ul. `open` DOAR pe id-urile date care sunt inca `closed`
    SI poarta eticheta noastra (o inchidere facuta de om nu se redeschide); eticheta devine
    `soc-decizie:redeschis`.
  - `AutoCloser.handle(...)` (chemat de orchestrator DUPA ce verdictul e scris): decide prin
    core/autonomy daca un caz se inchide, AR fi inchis (umbra) sau nu, executa si scrie in
    soc-audit (prin store/writer) + contoare pentru soc-metrics (type=cycle, campul `autoclose`).
  - `rollback(...)`: gaseste in soc-audit inchiderile unui grup / verdict / model si le redeschide
    (la eticheta umana de atac si la retrogradarea modelului), cu inregistrare in audit.

Garantii:
  - cheia proprie KIBANA_ALERT_CLOSE_API_KEY (rol creat de deploy/install.sh admin); fara ea nu se
    trimite nicio cerere (refuz, numarat);
  - niciun secret in jurnal sau in audit: erorile sunt "HTTP <cod>" sau numele tipului exceptiei;
    redirectarile nu se urmeaza (cheia nu pleaca spre alta adresa); timeout pe fiecare cerere;
  - id-urile vin din documentele citite de cod (`_soc_ref`), validate (contracts/autonomy), cel mult
    MAX_ALERTS pe caz, pe bucati de MAX_IDS; o lista goala nu pleaca niciodata (o interogare fara
    id-uri ar putea atinge alte alerte);
  - nicio exceptie nu iese din `handle` / `rollback`: inchiderea esuata nu strica ciclul.
"""
from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable

from elasticlab.contracts.autonomy import (ALERT_ID_RE, MAX_ALERT_IDS, AutonomyAuditRecord,
                                           AutonomyEvent, AutonomyKind, AutonomyMode,
                                           AutonomyOutcome, AutonomyReason, ClosePath,
                                           EarnedEvidence, RollbackTrigger)
from elasticlab.core import autonomy as A

STATUS_API = "/api/detection_engine/signals/status"
TAGS_API = "/api/detection_engine/signals/tags"
CLOSE_TAG = "soc-decizie:auto-closed"
REOPEN_TAG = "soc-decizie:redeschis"
MAX_IDS = 50
MAX_ALERTS = MAX_ALERT_IDS
AUDIT_IDX = "soc-audit"
KIND = AutonomyKind.AUTO_CLOSE
# Motivul de inchidere al Kibana (documentatia 9.x: false_positive, duplicate, true_positive,
# benign_positive, automated_closure, other). Gol = nu se trimite (Kibana mai vechi il refuza).
DEFAULT_REASON = "automated_closure"
EVIDENCE_TTL_S = 600            # cifrele etichetelor se recitesc cel mult o data la 10 minute
ROLLBACK_WINDOW_DAYS = 30       # cat de departe in urma cauta rollback-ul inchiderile
DEMOTION_CHECK_S = 300          # cat de des se uita orchestratorul dupa retrogradari
ALERT_INDEX_PREFIXES = (".alerts-security.alerts-", ".internal.alerts-security.alerts-")

Post = Callable[[str, dict, dict, float], tuple[int, dict | None]]


def _post_requests(url: str, body: dict, headers: dict, timeout: float) -> tuple[int, dict | None]:
    import requests
    r = requests.post(url, json=body, headers=headers, timeout=timeout, allow_redirects=False)
    try:
        data = r.json()
    except ValueError:
        data = None
    return r.status_code, data if isinstance(data, dict) else None


def valid_ids(ids) -> list[str]:
    """Id-uri unice, valide, in ordine, cel mult MAX_ALERTS."""
    out, seen = [], set()
    for i in ids or []:
        if isinstance(i, str) and ALERT_ID_RE.match(i) and i not in seen:
            seen.add(i)
            out.append(i)
    return out[:MAX_ALERTS]


def status_body(ids: list[str], status: str, reason: str | None = None) -> dict:
    """Corpul cererii de stare: forma cu interogare, restransa la `ids` SI la starea de plecare
    (closed <- open; open <- closed + eticheta noastra). Fara id-uri -> ValueError (niciodata o
    interogare care ar putea atinge altceva)."""
    if not ids:
        raise ValueError("fara id-uri de alerta")
    if status not in ("closed", "open"):
        raise ValueError("stare nepermisa")
    filt: list[dict] = [{"ids": {"values": list(ids)}}]
    if status == "closed":
        filt.append({"term": {"kibana.alert.workflow_status": "open"}})
    else:
        filt += [{"term": {"kibana.alert.workflow_status": "closed"}},
                 {"term": {"kibana.alert.workflow_tags": CLOSE_TAG}}]
    body: dict = {"status": status, "query": {"bool": {"filter": filt}}, "conflicts": "proceed"}
    if status == "closed" and reason:
        body["reason"] = reason
    return body


def tags_body(ids: list[str], add: str, remove: list[str]) -> dict:
    if not ids:
        raise ValueError("fara id-uri de alerta")
    return {"ids": list(ids), "tags": {"tags_to_add": [add], "tags_to_remove": list(remove)}}


@dataclass
class CloseResult:
    ok: bool
    updated: int = 0
    attempted: int = 0
    error: str | None = None


@dataclass
class KibanaCloser:
    """Clientul HTTP. `post` se poate injecta (teste); implicit `requests`, fara redirectari."""
    url: str = field(default_factory=lambda: os.environ.get("KIBANA_URL", "http://localhost:5601"))
    api_key: str | None = field(default_factory=lambda: os.environ.get("KIBANA_ALERT_CLOSE_API_KEY") or None)
    space: str = field(default_factory=lambda: os.environ.get("KIBANA_ALERTS_SPACE", "default"))
    reason: str = field(default_factory=lambda: os.environ.get("KIBANA_ALERT_CLOSE_REASON", DEFAULT_REASON))
    timeout: float = 10.0
    post: Post = _post_requests
    calls: list = field(default_factory=list)

    @property
    def configured(self) -> bool:
        return bool(self.api_key) and self.api_key != "CHANGE_ME"

    def _base(self) -> str | None:
        import re
        if self.space in ("", "default"):
            return self.url.rstrip("/")
        if not re.match(r"^[a-z0-9_-]{1,64}$", self.space):
            return None
        return f"{self.url.rstrip('/')}/s/{self.space}"

    def _send(self, path: str, body: dict) -> tuple[bool, int, str | None]:
        base = self._base()
        if base is None:
            return False, 0, "spatiu Kibana invalid"
        self.calls.append(("POST", path, body))
        del self.calls[:-200]
        try:
            code, data = self.post(base + path, body,
                                   {"kbn-xsrf": "soc", "Authorization": f"ApiKey {self.api_key}",
                                    "elastic-api-version": "2023-10-31",
                                    "Content-Type": "application/json"}, self.timeout)
        except Exception as e:  # noqa: BLE001 — esecul nu atinge ciclul; doar tipul, fara mesaj
            return False, 0, type(e).__name__
        if not 200 <= code < 300:
            return False, 0, f"HTTP {code}"
        data = data or {}
        if data.get("failures"):
            return False, int(data.get("updated") or 0), "esecuri partiale"
        return True, int(data.get("updated") or 0), None

    def _status(self, ids: list[str], status: str, tag_add: str, tag_remove: list[str],
                tag_first: bool) -> CloseResult:
        ids = valid_ids(ids)
        if not ids:
            return CloseResult(ok=False, error="fara id-uri valide")
        if not self.configured:
            return CloseResult(ok=False, attempted=len(ids), error="fara cheie KIBANA_ALERT_CLOSE_API_KEY")
        res = CloseResult(ok=True, attempted=len(ids))
        for k in range(0, len(ids), MAX_IDS):
            part = ids[k:k + MAX_IDS]
            if tag_first:
                # Eticheta INAINTE de inchidere: rollback-ul redeschide doar ce poarta eticheta.
                ok, _, err = self._send(TAGS_API, tags_body(part, tag_add, tag_remove))
                if not ok:
                    res.ok, res.error = False, f"eticheta: {err}"
                    continue
            ok, n, err = self._send(STATUS_API, status_body(part, status, self.reason or None))
            res.updated += n
            if not ok:
                res.ok, res.error = False, f"stare: {err}"
                if tag_first:   # inchiderea a esuat: eticheta nu mai spune adevarul, se scoate
                    self._send(TAGS_API, tags_body(part, REOPEN_TAG, [tag_add]))
                continue
            if not tag_first:
                ok, _, err = self._send(TAGS_API, tags_body(part, tag_add, tag_remove))
                if not ok:
                    res.error = f"eticheta: {err}"        # starea e schimbata; eticheta e doar informativa
        return res

    def close(self, ids: list[str]) -> CloseResult:
        return self._status(ids, "closed", CLOSE_TAG, [REOPEN_TAG], tag_first=True)

    def reopen(self, ids: list[str]) -> CloseResult:
        return self._status(ids, "open", REOPEN_TAG, [CLOSE_TAG], tag_first=False)


# ---------------------------------------------------------------------------------------------
# soc-audit: scriere (prin store/writer) si cautarea inchiderilor pentru rollback
# ---------------------------------------------------------------------------------------------

def write_audit(es, rec: AutonomyAuditRecord) -> bool:
    if es is None:
        return False
    from elasticlab.store import writer
    try:
        writer.index_audit(es, rec.document())
        return True
    except Exception:  # noqa: BLE001
        return False


def find_closed(es, *, bucket_id: str | None = None, chain_id: str | None = None,
                pipeline: str | None = None, model_hash: str | None = None,
                since: datetime | None = None, size: int = 500) -> list[dict]:
    """Inregistrarile `closed` ale inchiderii automate care se potrivesc (term pe campuri, niciun
    text interpolat). Cel putin un criteriu e obligatoriu (altfel ValueError)."""
    crit = [("bucket_id", bucket_id), ("chain_id", chain_id), ("pipeline", pipeline),
            ("model_hash", model_hash)]
    crit = [(k, v) for k, v in crit if v]
    if not crit:
        raise ValueError("rollback fara criteriu")
    filt: list[dict] = [{"term": {"record_type.keyword": "autonomy"}},
                        {"term": {"autonomy.kind.keyword": KIND.value}},
                        {"term": {"autonomy.event.keyword": AutonomyEvent.CLOSED.value}}]
    filt += [{"term": {f"autonomy.{k}.keyword": v}} for k, v in crit]
    if since is not None:
        filt.append({"range": {"@timestamp": {"gte": since.isoformat()}}})
    r = es.search(index=AUDIT_IDX, size=size, query={"bool": {"filter": filt}},
                  sort=[{"@timestamp": "desc"}])
    return [h["_source"].get("autonomy") or {} for h in r["hits"]["hits"]]


def rollback(audit_es, closer: KibanaCloser, *, trigger: RollbackTrigger, actor: str = "system",
             bucket_id: str | None = None, chain_id: str | None = None, pipeline: str | None = None,
             model_hash: str | None = None, now: datetime | None = None,
             window_days: int = ROLLBACK_WINDOW_DAYS) -> AutonomyAuditRecord | None:
    """Redeschide alertele inchise automat care se potrivesc criteriului. None = nimic de facut
    (nicio inchidere gasita, fara cheie, fara audit). Nu ridica exceptii."""
    now = now or datetime.now(timezone.utc)
    if audit_es is None or not closer.configured:
        return None
    try:
        recs = find_closed(audit_es, bucket_id=bucket_id, chain_id=chain_id, pipeline=pipeline,
                           model_hash=model_hash, since=now - timedelta(days=window_days))
    except Exception:  # noqa: BLE001 — soc-audit necitit: nimic de redeschis acum (se reia la urmatorul semnal)
        return None
    ids = valid_ids([i for r in recs for i in (r.get("alert_ids") or [])])
    if not ids:
        return None
    res = closer.reopen(ids)
    first = recs[0] if recs else {}
    kw = dict(kind=KIND, event=AutonomyEvent.REOPENED if res.ok else AutonomyEvent.REOPEN_FAILED,
              at=now, actor=actor, trigger=trigger, alert_ids=ids, alerts_updated=res.updated,
              error=res.error, detail=f"rollback ({trigger.value}): {len(recs)} inchideri, {len(ids)} alerte")
    try:
        rec = AutonomyAuditRecord(pipeline=pipeline or first.get("pipeline"), bucket_id=bucket_id,
                                  chain_id=chain_id, model_hash=model_hash, **kw)
    except ValueError:      # un identificator din document nu trece validarea: auditul fara el
        rec = AutonomyAuditRecord(**kw)
    write_audit(audit_es, rec)
    return rec


def autoclose_counts(es, pipeline: str) -> dict[str, int]:
    """Cazurile inchise automat (pe cale) si cele redeschise, pentru "timpul economisit". Orice
    eroare (fara index, fara drept) -> zerouri: cifra nu are voie sa strice pagina."""
    out = {"tier1_closed": 0, "cascade_closed": 0, "reopened": 0}
    if es is None:
        return out
    base = [{"term": {"record_type.keyword": "autonomy"}}, {"term": {"autonomy.kind.keyword": KIND.value}},
            {"term": {"autonomy.pipeline.keyword": pipeline}}]

    def f(event: str, path: str | None = None) -> dict:
        x = base + [{"term": {"autonomy.event.keyword": event}}]
        if path:
            x.append({"term": {"autonomy.path.keyword": path}})
        return {"bool": {"filter": x}}
    try:
        r = es.search(index=AUDIT_IDX, size=0, query={"bool": {"filter": base}}, aggs={"e": {"filters": {"filters": {
            "tier1_closed": f("closed", "tier1"), "cascade_closed": f("closed", "cascade"),
            "reopened": f("reopened")}}}})
        b = r["aggregations"]["e"]["buckets"]
        return {k: int((b.get(k) or {}).get("doc_count") or 0) for k in out}
    except Exception:  # noqa: BLE001
        return out


# ---------------------------------------------------------------------------------------------
# Carligul orchestratorului
# ---------------------------------------------------------------------------------------------

def current_mode(env=None) -> AutonomyMode:
    return A.mode_from_env(KIND, os.environ if env is None else env)


def alert_ids_of(members: list[dict]) -> list[str]:
    ids = []
    for m in members or []:
        ref = m.get("_soc_ref") or {}
        if str(ref.get("index") or "").startswith(ALERT_INDEX_PREFIXES) and ref.get("id"):
            ids.append(ref["id"])
    return valid_ids(ids)


def bucket_evidence(learning_es, pipeline: str, now: datetime, models_root: Path | None = None
                    ) -> EarnedEvidence | None:
    """Cifrele criteriului din soc-buckets (etichetele umane ale pipeline-ului) + retrogradarile
    din MANIFEST. None = necitite (criteriul nu e indeplinit)."""
    if learning_es is None:
        return None
    from elasticlab.store import buckets as B
    from elasticlab.store import models as M
    try:
        docs = B.listing(learning_es, pipeline, "decided")
    except Exception:  # noqa: BLE001
        return None
    try:
        trans = M.load_manifest(models_root or M.models_dir()).get("transitions") or []
    except Exception:  # noqa: BLE001 — registru necitit: prudent, ca o retrogradare
        return A.drop_evidence(docs, now, demoted=True)
    return A.drop_evidence(docs, now, demoted=A.recently_demoted(trans, pipeline, now))


@dataclass
class AutoCloser:
    """Starea carligului pe durata procesului: clientii, cache-ul cifrelor, configurarea."""
    audit_es: object = None
    learning_es: object = None
    closer: KibanaCloser = field(default_factory=KibanaCloser)
    evidence_fn: Callable[[str, datetime], EarnedEvidence | None] | None = None
    root: Path | None = None
    env: dict | None = None
    models_root: Path | None = None
    _cache: dict = field(default_factory=dict)
    _cfg: object = None
    _last_demotion_check: float = 0.0

    def _env(self):
        return os.environ if self.env is None else self.env

    def _root(self) -> Path:
        if self.root is not None:
            return self.root
        from elasticlab.paths import REPO_ROOT
        return REPO_ROOT

    def evidence(self, pipeline: str, now: datetime) -> EarnedEvidence | None:
        if self.evidence_fn is not None:
            return self.evidence_fn(pipeline, now)
        hit = self._cache.get(pipeline)
        if hit and time.monotonic() - hit[0] < EVIDENCE_TTL_S:
            return hit[1]
        ev = bucket_evidence(self.learning_es, pipeline, now, self.models_root)
        self._cache[pipeline] = (time.monotonic(), ev)
        return ev

    def _pipeline_cfg(self, rule: str | None):
        try:
            from elasticlab.core import pipelines
            if self._cfg is None:
                self._cfg = pipelines.load()
            return pipelines.pipeline_for(self._cfg, rule)
        except Exception:  # noqa: BLE001 — fara configurare: fara pipeline, deci necastigat
            return None

    @staticmethod
    def _stats(stats: dict | None, mode: AutonomyMode) -> dict:
        if stats is None:
            return {}
        return stats.setdefault("autoclose", {
            "mode": mode.value, "eligible": 0, "would_close": 0, "closed": 0, "alerts_closed": 0,
            "failed": 0, "refused": {}, "audit_errors": 0, "rollbacks": 0, "reopened_alerts": 0})

    def handle(self, *, cdec, verdict, escalate: bool, failed: bool, members: list[dict],
               sample_key: str, rule: str | None, stats: dict | None = None,
               now: datetime | None = None) -> AutonomyAuditRecord | None:
        """Dupa verdictul scris: inchide / ar inchide / nimic. Nu ridica exceptii."""
        now = now or datetime.now(timezone.utc)
        env = self._env()
        mode = A.mode_from_env(KIND, env)
        if mode is AutonomyMode.OFF:
            return None
        st = self._stats(stats, mode)
        try:
            return self._handle(cdec, verdict, escalate, failed, members, sample_key, rule, st, now, env)
        except Exception:  # noqa: BLE001 — inchiderea automata nu are voie sa strice ciclul
            if st:
                st["failed"] += 1
            return None

    def _handle(self, cdec, v, escalate, failed, members, sample_key, rule, st, now, env):
        pcfg = self._pipeline_cfg(rule)
        pipeline = getattr(cdec, "pipeline", None) or (pcfg.id if pcfg is not None else None)
        pct = pcfg.thresholds.control_sample_pct if pcfg is not None else A.CONTROL_SAMPLE_PCT
        step = cdec.step.value if cdec is not None else None
        applied = bool(cdec is not None and cdec.applied)
        control = False
        if not applied:
            # Esantionul de control al cascadei (acelasi caz, acelasi procent): nu se inchide.
            from elasticlab.core.cascade import in_control_sample
            control = in_control_sample(sample_key, pct)
        path, why = A.close_path(
            classification=v.classification.value, model_id=v.model_id,
            proposed_action=v.proposed_action.value, escalate=escalate, failed=failed,
            cascade_step=step, cascade_applied=applied,
            cascade_control=bool(cdec is not None and cdec.control_sample), control_sample=control)
        if path is None:
            return None
        ids = alert_ids_of(members)
        if not ids:
            return None
        st["eligible"] += 1
        ev = self.evidence(pipeline, now) if pipeline else None
        kill = A.kill_switch_active(A.kill_switch_path(KIND, env, self._root()))
        d = A.decide(KIND, env, kill_switch=kill, evidence=ev)
        if d.reason is AutonomyReason.KILL_SWITCH:
            st["refused"]["kill_switch"] = st["refused"].get("kill_switch", 0) + 1
            return None
        pred = getattr(cdec, "prediction", None) if path is ClosePath.CASCADE else None
        common = dict(kind=KIND, at=now, decision=d, path=path, pipeline=pipeline,
                      bucket_id=getattr(cdec, "bucket_id", None),
                      model_hash=getattr(pred, "model_hash", None) if pred else None,
                      chain_id=v.chain_id, verdict_investigation_id=v.investigation_id[:64],
                      alert_ids=ids)
        if d.outcome is AutonomyOutcome.ALLOWED:
            res = self.closer.close(ids)
            if res.ok:
                st["closed"] += 1
                st["alerts_closed"] += res.updated
                event = AutonomyEvent.CLOSED
            else:
                st["failed"] += 1
                event = AutonomyEvent.CLOSE_FAILED
            rec = AutonomyAuditRecord(event=event, alerts_updated=res.updated, error=res.error,
                                      detail=f"{why}; {d.reason.value}", **common)
        else:
            if d.outcome is AutonomyOutcome.REFUSED:
                st["refused"][d.reason.value] = st["refused"].get(d.reason.value, 0) + 1
            st["would_close"] += 1
            rec = AutonomyAuditRecord(event=AutonomyEvent.WOULD_CLOSE,
                                      detail=f"{why}; {d.outcome.value}: {d.reason.value}", **common)
        if self.audit_es is not None and not write_audit(self.audit_es, rec):
            st["audit_errors"] += 1
        return rec

    # ---- retrogradarea modelului -> rollback ----
    def _state_path(self) -> Path:
        p = str(self._env().get("AUTONOMY_ROLLBACK_STATE") or "").strip()
        return Path(p) if p else self._root() / "data" / "autonomy-rollbacks.json"

    def check_demotions(self, now: datetime | None = None, stats: dict | None = None,
                        force: bool = False) -> list[AutonomyAuditRecord]:
        """Tranzitiile active -> altceva din MANIFEST, noi: redeschide inchiderile cascadei facute de
        acel model (fereastra ROLLBACK_WINDOW_DAYS). Starea (ce s-a tratat) in
        data/autonomy-rollbacks.json. Ruleaza indiferent de mod (inchiderile vechi raman de
        redeschis), dar nu face nimic fara cheie sau fara audit. Nu ridica exceptii."""
        out: list[AutonomyAuditRecord] = []
        if not force and time.monotonic() - self._last_demotion_check < DEMOTION_CHECK_S:
            return out
        self._last_demotion_check = time.monotonic()
        if self.audit_es is None or not self.closer.configured:
            return out
        now = now or datetime.now(timezone.utc)
        try:
            from elasticlab.store import models as M
            trans = M.load_manifest(self.models_root or M.models_dir()).get("transitions") or []
            sp = self._state_path()
            done = set(json.loads(sp.read_text()).get("done", [])) if sp.exists() else set()
        except Exception:  # noqa: BLE001
            return out
        since = now - timedelta(days=ROLLBACK_WINDOW_DAYS)
        changed = False
        for t in trans:
            if t.get("from_state") != "active" or t.get("to_state") == "active":
                continue
            key = f"{t.get('pipeline')}:{t.get('model_hash')}:{t.get('at')}"
            at = A._ts(t.get("at"))
            if key in done or at is None or at < since:
                continue
            rec = rollback(self.audit_es, self.closer, trigger=RollbackTrigger.MODEL_DEMOTED,
                           pipeline=t.get("pipeline"), model_hash=t.get("model_hash"), now=now)
            if rec is not None and rec.event is AutonomyEvent.REOPEN_FAILED:
                continue                    # se reia la urmatoarea verificare
            if rec is not None:
                out.append(rec)
                if stats is not None:
                    s = stats.setdefault("autoclose", {})
                    s["rollbacks"] = s.get("rollbacks", 0) + 1
                    s["reopened_alerts"] = s.get("reopened_alerts", 0) + (rec.alerts_updated or 0)
            done.add(key)
            changed = True
        if changed:
            try:
                sp.parent.mkdir(parents=True, exist_ok=True)
                tmp = sp.with_suffix(".tmp")
                tmp.write_text(json.dumps({"done": sorted(done)[-500:]}))
                tmp.replace(sp)
            except OSError:
                pass
        return out


def reopen_after_human_label(audit_es, *, label: str, actor: str, bucket_id: str | None = None,
                             chain_id: str | None = None, closer: KibanaCloser | None = None
                             ) -> AutonomyAuditRecord | None:
    """Pentru label_ui: eticheta umana de atac (attack / Escalate / Investigate) pe un grup sau pe un
    verdict -> redeschide alertele inchise automat ale lui. Alte etichete: nimic. Nu ridica."""
    if str(label).strip().lower() not in A.ATTACK_LABELS or not (bucket_id or chain_id):
        return None
    try:
        import re
        who = actor if re.match(r"^[a-z][a-z0-9_.\-]{0,31}$", actor or "") else "system"
        trig = RollbackTrigger.HUMAN_LABEL_BUCKET if bucket_id else RollbackTrigger.HUMAN_LABEL_VERDICT
        return rollback(audit_es, closer or KibanaCloser(), trigger=trig, actor=who,
                        bucket_id=bucket_id, chain_id=None if bucket_id else chain_id)
    except Exception:  # noqa: BLE001 — eticheta omului e scrisa; rollback-ul se poate reface de mana
        return None


def main(argv: list[str] | None = None) -> int:
    """Rollback manual (omul): python -m elasticlab.ops.kibana_close --bucket B | --chain C |
    --pipeline P --model-hash H. Foloseste ES_WRITER_API_KEY (soc-audit) si cheia de inchidere."""
    import argparse
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--bucket")
    ap.add_argument("--chain")
    ap.add_argument("--pipeline")
    ap.add_argument("--model-hash")
    ap.add_argument("--zile", type=int, default=ROLLBACK_WINDOW_DAYS)
    a = ap.parse_args(argv)
    if not (a.bucket or a.chain or a.pipeline):
        ap.error("da cel putin --bucket, --chain sau --pipeline")
    from elasticlab.store import writer
    es = writer.verdict_client()
    closer = KibanaCloser()
    if es is None or not closer.configured:
        print("lipseste ES_WRITER_API_KEY sau KIBANA_ALERT_CLOSE_API_KEY")
        return 2
    rec = rollback(es, closer, trigger=RollbackTrigger.MANUAL, actor="system", bucket_id=a.bucket,
                   chain_id=a.chain, pipeline=a.pipeline, model_hash=a.model_hash, window_days=a.zile)
    if rec is None:
        print("nicio inchidere automata gasita")
        return 0
    print(f"{rec.event.value}: {len(rec.alert_ids)} alerte, {rec.alerts_updated} redeschise"
          + (f" ({rec.error})" if rec.error else ""))
    return 0 if rec.event is AutonomyEvent.REOPENED else 1


if __name__ == "__main__":
    raise SystemExit(main())

"""Capat la capat, fara servicii reale: ciclul ADEVARAT al orchestratorului (`run_positioned`) peste un
Elasticsearch fals cu stare (in memorie) si un model fals.

Ce e real aici: citirea ferestrei (calea veche si intake), gruparea, cascada (cu un model antrenat
si pus ACTIV intr-un registru temporar), `persist` (verdict + audit + caz + urma), scrierile
conditionate din store/cases si store/writer, pozitia si cheile vazute din soc-state,
`cursor_hold`, documentul type=cycle. Ce e fals: Elasticsearch (clasa `ES` de mai jos), graful
modelului (`Graph`), notificarea omului, eticheta Kibana.

Invariantele verificate dupa fiecare scenariu (`check`):
  1. fiecare alerta are EXACT un verdict (sau e reluata la ciclul urmator, apoi are exact unul);
  2. nimic nu se inchide de cascada decat cu T1_CASCADE=on + model ACTIV + caz necritic;
  3. esecul escaladeaza (undetermined + escalate_human), nu inchide;
  4. in umbra nu se executa nimic (audit: shadow_mode, nicio eticheta Kibana);
  5. ground_truth ramane gol;
  6. documentul ciclului se scrie, cu campurile noi.

Scenarii acoperite deja de teste existente (nu se repeta aici): izolarea esecurilor per caz si
abandonul dupa reincercari (tests/test_runtime_robustete.py), cascada pas cu pas pe graf fals
(tests/test_cascada_orchestrator.py), gruparea si potopul (tests/test_intrare_grupare.py),
modul degradat pe bucati (tests/test_degraded.py)."""
from __future__ import annotations

import types
import uuid
from datetime import datetime, timedelta, timezone

import pytest
from elasticsearch import ConflictError, ConnectionTimeout, NotFoundError

from elasticlab.apps import orchestrator
from elasticlab.contracts.learning import LabeledBucket, ModelRecord, ModelState, ValidationMetrics
from elasticlab.contracts.schemas import Verdict
from elasticlab.core import classifier, degraded, decision_points as DP, pipelines
from elasticlab.ops import notify
from elasticlab.store import buckets as B
from elasticlab.store import models as M
from elasticlab.store import state
from elasticlab.tier1 import cascade as T
from modswap import swap_module

RULE = "RCE: Web server spawns shell"
CFG = pipelines.load()
P = pipelines.pipeline_for(CFG, RULE)
FACTS = {"rule_name": RULE,
         "execution": {"user": "deploy", "process": "apt-get", "parent": "bash",
                       "executable": "/usr/bin/apt-get", "sudo_invoked_by": "tiberiu"},
         "ran_by_web_service_account": False, "ran_by_known_admin": True, "sensitive_action": False,
         "in_maintenance_window": True, "pair_in_baseline": True}
CRITICAL_FACTS = {**FACTS, "ran_by_web_service_account": True,
                  "execution": {"user": "www-data", "parent": "apache2", "process": "sh"}}
CRITICAL_ENTITY = "E-critic"
ALERTS_INDEX = ".alerts-security.alerts-default"


def _meta(status: int):
    return type("M", (), {"status": status, "headers": {}})()


class ES:
    """Elasticsearch fals cu stare: index/get/search/update, numere de secventa si conflicte ca la
    cel adevarat (op_type=create pe document existent, if_seq_no nepotrivit -> ConflictError).
    `fail(op, index, kw)` poate intoarce o exceptie de aruncat (injectarea penelor)."""

    def __init__(self):
        self.idx: dict[str, dict[str, dict]] = {}
        self.fail = lambda op, index, kw: None
        self.ops: list[tuple[str, str]] = []

    def _check(self, op: str, index: str, kw: dict) -> None:
        self.ops.append((op, index))
        e = self.fail(op, index, kw)
        if e is not None:
            raise e

    def docs(self, index: str) -> list[dict]:
        return [d["_source"] for d in self.idx.get(index, {}).values()]

    def index(self, *, index, document, id=None, op_type=None, if_seq_no=None,
              if_primary_term=None, refresh=None, **_):
        self._check("index", index, {"id": id, "document": document})
        store = self.idx.setdefault(index, {})
        id = id or uuid.uuid4().hex
        cur = store.get(id)
        if op_type == "create" and cur is not None:
            raise ConflictError("exista", _meta(409), {})
        if if_seq_no is not None and (cur is None or cur["_seq_no"] != if_seq_no
                                      or cur["_primary_term"] != if_primary_term):
            raise ConflictError("versiune", _meta(409), {})
        store[id] = {"_source": dict(document), "_seq_no": (cur["_seq_no"] + 1) if cur else 0,
                     "_primary_term": 1}
        # ca Elasticsearch real (faza 29: store/state tine versiunea pentru scrierea conditionata)
        return {"_id": id, "result": "updated" if cur else "created",
                "_seq_no": store[id]["_seq_no"], "_primary_term": 1}

    def get(self, *, index, id, **_):
        self._check("get", index, {"id": id})
        cur = self.idx.get(index, {}).get(id)
        if cur is None:
            raise NotFoundError("nf", _meta(404), {"found": False})
        return {"_id": id, "_index": index, **cur}

    def search(self, *, index, size=10, query=None, sort=None, search_after=None, aggs=None, **_):
        self._check("search", index, {"query": query})
        if index.startswith(".alerts"):
            return self._alerts(size, query or {}, search_after)
        if aggs:                         # _integrity_watch: max(@timestamp) pe pulsul de integritate
            last = max((d.get("@timestamp") for d in self.docs(index)
                        if d.get("type") == "integrity_check"), default=None)
            return {"hits": {"hits": []}, "aggregations": {"last": {"value_as_string": last}}}
        return {"hits": {"hits": [], "total": {"value": 0}}}

    def _alerts(self, size: int, query: dict, after) -> dict:
        if "ids" in query:               # faza 29: reluarea cazurilor amanate, dupa _id
            want = set(query["ids"]["values"])
            rows = [{"_index": ALERTS_INDEX, "_id": id, "_source": d["_source"]}
                    for id, d in self.idx.get(ALERTS_INDEX, {}).items() if id in want]
            return {"hits": {"hits": rows[:size]}}
        rng = query["bool"]["filter"][0]["range"]["@timestamp"]
        lo, hi = (datetime.fromisoformat(rng[k]) for k in ("gte", "lte"))
        rows = []
        for id, d in self.idx.get(ALERTS_INDEX, {}).items():
            src = d["_source"]
            ts = datetime.fromisoformat(src["@timestamp"].replace("Z", "+00:00"))
            if not lo <= ts <= hi or src.get("kibana.alert.workflow_status") == "closed" \
                    or "tier3-shadow" in (src.get("kibana.alert.rule.tags") or []):
                continue
            rows.append({"_index": ALERTS_INDEX, "_id": id, "_source": src,
                         "sort": [src["@timestamp"], src.get("kibana.alert.uuid") or "~" + id]})
        rows.sort(key=lambda h: h["sort"])
        if after is not None:
            rows = [h for h in rows if h["sort"] > list(after)]
        return {"hits": {"hits": rows[:size]}}


class Graph:
    """Modelul fals: verdict `suspicious` (escaladat de cod) sau ce spune `plan` pentru entitate."""

    def __init__(self):
        self.calls: list[str] = []
        self.hook = lambda n: None           # apelat inaintea fiecarui raspuns (pene, SIGTERM)
        self.cls = "benign"

    def invoke(self, inp, config=None):
        ent = inp["alert"]["process"]["entity_id"]
        self.calls.append(ent)
        self.hook(len(self.calls))
        if getattr(self, "fallback_model", None):      # faza 29: a raspuns rezerva locala
            from elasticlab.core import tracing
            tracing.record_model(self.fallback_model, True)
        v = Verdict(investigation_id=str(uuid.uuid4()), source_path="fast", entity_type="host",
                    entity_id="web-prod", classification=self.cls, confidence=95, rarity_score=0.0,
                    model_id="m")
        return {"verdict": v, "narrative": "", "floor_applied": False,
                "context": {"pair_in_baseline": True}}


class Stop:
    def __init__(self):
        self._set = False

    def is_set(self):
        return self._set

    def set(self):
        self._set = True

    def clear(self):
        self._set = False

    def wait(self, timeout=None):
        return self._set


def _vals() -> dict:
    return DP.derive(FACTS, {"host": {"name": "web-prod"}, "kibana.alert.rule.name": RULE},
                     P, list(CFG.network_zones))


def make_model(root, state_: ModelState = ModelState.ACTIVE) -> str:
    """Un model REAL (clasificatorul proiectului), antrenat sa inchida ca benign valorile din FACTS,
    pus in registrul temporar in starea ceruta."""
    t0 = datetime(2026, 11, 1, tzinfo=timezone.utc)
    vals = _vals()
    samples = [LabeledBucket(bucket_id="b%024d" % i, values=dict(vals), label="benign",
                             first_seen=t0, last_seen=t0) for i in range(30)]
    samples += [LabeledBucket(bucket_id="b%024d" % i,
                              values={k: (v if k == "rule" else "x%d" % (i % 3)) for k, v in vals.items()},
                              label="attack", first_seen=t0, last_seen=t0) for i in range(30, 60)]
    art = classifier.train(P.id, P.decision_points_version, P.decision_points, samples, P.thresholds)
    h = M.save_artifact(root, art)
    man = M.empty_manifest()
    M.upsert(man, ModelRecord(pipeline=P.id, model_hash=h, algorithm=classifier.ALGORITHM,
                              dp_version=P.decision_points_version, trained_at=t0, n_train=60,
                              n_validation=0, labels_attack=30, labels_benign=30,
                              validation=ValidationMetrics(), state=state_, state_since=t0,
                              ever_active=state_ is ModelState.ACTIVE))
    M.save_manifest(root, man)
    return h


class World:
    """Orchestratorul adevarat, cu marginile false. `run()` = un ciclu (`run_positioned`)."""

    def __init__(self, monkeypatch, tmp_path, *, pipeline="legacy", cascade="off", n=8,
                 model: ModelState | None = ModelState.ACTIVE):
        m = monkeypatch
        self.m, self.es, self.graph, self.pages, self.tags = m, ES(), Graph(), [], []
        self.stop = Stop()
        self.mode, self.cascade = pipeline, cascade
        self.root = tmp_path / "models"
        self.root.mkdir()
        if model is not None:
            make_model(self.root, model)
        m.setenv("SOC_PIPELINE", pipeline)
        m.setenv("T1_CASCADE", cascade)
        m.setenv("CASCADE_KILL_FILE", str(tmp_path / "nu-exista"))
        m.delenv("SOC_SHADOW", raising=False)
        for name in ("ES", "WRITER", "_CASES_ES", "LEARNING"):
            m.setattr(orchestrator, name, self.es)
        m.setattr(state, "_writer", lambda: self.es)
        m.setattr(degraded, "STOP", self.stop)
        self.healthy = True
        m.setattr(orchestrator.degraded, "llm_healthy", lambda role, fetch=None: self.healthy)
        m.setattr(notify, "notify_human",
                  lambda title, detail="", **k: self.pages.append((title, detail, k)) or True)
        m.setattr(notify, "recent", lambda key, minutes: False)
        m.setattr(orchestrator, "_TAGGER", types.SimpleNamespace(
            tag=lambda ids, tag: self.tags.append((tuple(ids), tag)) or True))
        m.setattr(orchestrator, "_RECORD_RETRIES", type(orchestrator._RECORD_RETRIES)())
        m.setattr(orchestrator, "_RECORD_STALL", {"n": 0})
        swap_module(m, "elasticlab.tier1.fast_path", types.SimpleNamespace(
            build_fast_path=lambda: self.graph, lookup_asset=lambda h: {"criticality": "high"}))
        m.setattr(T, "build_prefetched", lambda config=None: self.graph)
        m.setattr(orchestrator, "_cascade_runtime", self._runtime)
        orchestrator.take_side_errors()
        now = datetime.now(timezone.utc)
        self.es.index(index="soc-metrics", document={"type": "integrity_check",
                                                     "@timestamp": now.isoformat()})
        # n alerte obisnuite (ultimele doua = acelasi caz), plus una critica (executie web).
        base = now - timedelta(minutes=5)
        self.alert_ids: list[str] = []
        ents = [f"E{i}" for i in range(n - 1)] + [f"E{n - 2}", CRITICAL_ENTITY]
        for i, ent in enumerate(ents):
            self.add_alert(f"a{i:02d}", ent, base + timedelta(seconds=i))
        self.es.ops.clear()

    def add_alert(self, id: str, ent: str, ts: datetime) -> None:
        self.alert_ids.append(id)
        self.es.idx.setdefault(ALERTS_INDEX, {})[id] = {"_seq_no": 0, "_primary_term": 1, "_source": {
            "@timestamp": ts.isoformat().replace("+00:00", "Z"), "host": {"name": "web-prod"},
            "kibana.alert.rule.name": RULE, "kibana.alert.severity": "high",
            "kibana.alert.uuid": id, "process": {"entity_id": ent}}}

    def _runtime(self):
        mode = T.current_mode()
        if mode.value == "off":
            return None
        return T.load_runtime(
            mode, bucket_reader=lambda bid: orchestrator._read_bucket(B, bid), models_root=self.root,
            build_context=lambda a: dict(CRITICAL_FACTS if a["process"]["entity_id"] == CRITICAL_ENTITY
                                         else FACTS))

    def run(self, **kw) -> int:
        self.stop.clear()
        args = types.SimpleNamespace(**{**dict(
            loop=False, sweep=False, sweep_every=0, metrics_every=0, interval=120, limit=50,
            fetch_limit=500, t2_limit=0, hunt_limit=0, intake_max=20000, intake_page=3), **kw})
        rc = orchestrator.run_positioned(args)
        self.m.setattr(degraded, "STOP", self.stop)      # run_positioned nu il schimba; explicit
        return rc

    # ---- citirea rezultatului ----
    def verdicts(self) -> list[dict]:
        return self.es.docs("verdicts-history")

    def audits(self) -> list[dict]:
        return self.es.docs("soc-audit")

    def cycles(self) -> list[dict]:
        return [d for d in self.es.docs("soc-metrics") if d.get("type") == "cycle"]

    def verdicts_per_alert(self, docs=None) -> dict[str, int]:
        out = {a: 0 for a in self.alert_ids}
        for v in (self.verdicts() if docs is None else docs):
            for r in v.get("evidence_refs") or []:
                if r["doc_id"] in out:
                    out[r["doc_id"]] += 1
        return out

    def cursor(self):
        d = self.es.idx.get("soc-state", {}).get(state.CURSOR_ID)
        return d and d["_source"]["last_ts"]

    def closed_by_cascade(self) -> list[dict]:
        return [v for v in self.verdicts() if str(v["model_id"]).startswith("cascade:")]

    def check(self, *, exactly_one: bool = True) -> None:
        """Invariantele comune (vezi docstring-ul modulului)."""
        vs, au = self.verdicts(), self.audits()
        if exactly_one:
            assert self.verdicts_per_alert() == {a: 1 for a in self.alert_ids}
            assert len(au) == len(vs)
        by_inv = {a["investigation_id"]: a for a in au}
        for v in vs:
            assert v["ground_truth"] is None and "label_source" not in v           # 5
            a = by_inv.get(v["investigation_id"])
            if a is not None:
                assert a["shadow_mode"] is True and a["action_result"] != "executat"   # 4
            if v["model_id"] == "none":                                            # 3
                assert v["classification"] == "undetermined"
                assert v["proposed_action"] == "escalate_human"
                assert a is None or (a["escalate"] is True and a["failure"])
            if str(v["model_id"]).startswith("cascade:"):                          # 2
                assert self.cascade == "on" and v["classification"] == "benign"
                assert v["cascade"]["applied"] is True and v["cascade"]["pipeline_active"] is True
                assert v["cascade"]["step"] != "critical"
        if self.cascade != "on":
            assert self.tags == []                                                 # 4
        for c in self.cycles():                                                    # 6
            assert c["pipeline"] == self.mode and c["shadow"] is True
            for k in ("cycle_id", "alerts_processed", "escalated", "consecutive_failures",
                      "llm_observe", "prompt_set", "error"):
                assert k in c


PIPES = ("legacy", "intake")


# ---------------------------------------------------------------------------------------------
# Cele doua intrari x cele trei moduri ale cascadei
# ---------------------------------------------------------------------------------------------

@pytest.mark.parametrize("pipe", PIPES)
def test_cascada_off_un_verdict_per_alerta_si_nicio_urma_de_cascada(monkeypatch, tmp_path, pipe):
    w = World(monkeypatch, tmp_path, pipeline=pipe, cascade="off")
    assert w.run() == 0
    w.check()
    assert len(w.verdicts()) == 8                       # 9 alerte, doua sunt acelasi caz
    assert len(w.graph.calls) == 8                      # fiecare caz a trecut prin model
    assert all("cascade" not in v for v in w.verdicts())
    assert w.es.docs("soc-buckets") == [] and w.closed_by_cascade() == []
    grouped = [v for v in w.verdicts() if v.get("case_alert_count")]
    assert len(grouped) == 1 and grouped[0]["case_alert_count"] == 2
    c = w.cycles()
    assert len(c) == 1 and c[0]["alerts_processed"] == 8 and c[0]["error"] is None
    assert "cascade" not in c[0] and (("intake" in c[0]) == (pipe == "intake"))
    if pipe == "intake":
        assert c[0]["intake"]["citite"] == 9 and c[0]["intake"]["cazuri"] == 8
    assert len(w.es.docs("soc-traces")) == 8
    # Al doilea ciclu: cursorul a trecut de fereastra si cheile sunt vazute -> nimic nou.
    before = w.cursor()
    assert w.run() == 0
    w.check()
    assert len(w.verdicts()) == 8 and w.cursor() >= before


@pytest.mark.parametrize("pipe", PIPES)
def test_umbra_verdicte_ca_pe_off_decizia_doar_inregistrata(monkeypatch, tmp_path, pipe):
    w = World(monkeypatch, tmp_path, pipeline=pipe, cascade="shadow")
    assert w.run() == 0
    w.check()
    vs = w.verdicts()
    assert len(vs) == 8 and len(w.graph.calls) == 8      # modelul de limbaj judeca TOT
    assert w.closed_by_cascade() == [] and w.tags == []
    assert all(v["model_id"] == "m" for v in vs)
    cas = [v["cascade"] for v in vs]
    assert all(c["mode"] == "shadow" and c["applied"] is False for c in cas)
    assert sum(c["would_close"] for c in cas) >= 1        # modelul activ AR fi inchis
    assert sum(c["step"] == "critical" for c in cas) == 1
    cyc = w.cycles()[0]["cascade"]
    assert cyc["mode"] == "shadow" and cyc["closed"] == 0 and cyc["would_close"] >= 1
    assert len(w.es.docs("soc-buckets")) >= 1             # grupurile se numara si in umbra


@pytest.mark.parametrize("pipe", PIPES)
def test_on_inchide_doar_necriticul_cu_model_activ(monkeypatch, tmp_path, pipe):
    w = World(monkeypatch, tmp_path, pipeline=pipe, cascade="on")
    assert w.run() == 0
    w.check()
    vs = w.verdicts()
    closed = w.closed_by_cascade()
    assert len(vs) == 8 and 1 <= len(closed) <= 7
    # Cazul critic (executie din serviciul web) a mers la model, nu la cascada.
    crit = [v for v in vs if v["cascade"]["step"] == "critical"]
    assert len(crit) == 1 and crit[0]["model_id"] == "m" and CRITICAL_ENTITY in w.graph.calls
    # Ce nu s-a inchis a trecut prin model: inchise + judecate = toate cazurile.
    assert len(closed) + len(w.graph.calls) == 8
    control = [v for v in vs if v["cascade"]["control_sample"]]
    assert all(v["model_id"] == "m" for v in control)     # esantionul de control merge la om
    assert all(v["proposed_action"] == "none" and v["confidence"] >= 90 for v in closed)
    cyc = w.cycles()[0]
    assert cyc["cascade"]["closed"] == len(closed) and cyc["closed_t1"] >= len(closed)
    # Inchiderea cascadei NU deschide caz escaladat si nu pagineaza pe nimeni.
    assert w.pages == []


@pytest.mark.parametrize("model", [None, ModelState.SHADOW, ModelState.CANDIDATE])
def test_on_fara_model_activ_nu_inchide_nimic(monkeypatch, tmp_path, model):
    w = World(monkeypatch, tmp_path, pipeline="intake", cascade="on", model=model)
    assert w.run() == 0
    w.check()
    assert w.closed_by_cascade() == [] and len(w.graph.calls) == 8
    assert all(v["cascade"]["applied"] is False for v in w.verdicts())
    assert w.cycles()[0]["cascade"]["closed"] == 0


def test_on_registru_corupt_nu_inchide_nimic(monkeypatch, tmp_path):
    w = World(monkeypatch, tmp_path, pipeline="legacy", cascade="on")
    (w.root / "MANIFEST.json").write_text("{nu e json")
    assert w.run() == 0
    w.check()
    assert w.closed_by_cascade() == [] and len(w.verdicts()) == 8


def test_on_fisierul_de_oprire_readuce_tot_la_model(monkeypatch, tmp_path):
    w = World(monkeypatch, tmp_path, pipeline="intake", cascade="on")
    kill = tmp_path / "cascade-off"
    kill.write_text("")
    monkeypatch.setenv("CASCADE_KILL_FILE", str(kill))
    assert w.run() == 0
    w.cascade = "off"                 # efectiv: oprit
    w.check()
    assert w.closed_by_cascade() == [] and len(w.graph.calls) == 8


# ---------------------------------------------------------------------------------------------
# Modelul cade
# ---------------------------------------------------------------------------------------------

@pytest.mark.parametrize("pipe", PIPES)
@pytest.mark.parametrize("cascade", ["off", "on"])
def test_model_cazut_de_la_inceput_totul_escaladeaza(monkeypatch, tmp_path, pipe, cascade):
    # faza 29: comportamentul de dinainte = LLM_DEFER=off (cu on, cazurile se amana: teste mai jos)
    monkeypatch.setenv("LLM_DEFER", "off")
    w = World(monkeypatch, tmp_path, pipeline=pipe, cascade=cascade)
    w.healthy = False
    assert w.run() == 0
    w.check()
    assert w.graph.calls == []
    not_closed = [v for v in w.verdicts() if not str(v["model_id"]).startswith("cascade:")]
    assert not_closed and all(v["model_id"] == "none" for v in not_closed)
    assert len(not_closed) + len(w.closed_by_cascade()) == 8
    by_inv = {a["investigation_id"]: a for a in w.audits()}
    assert all(by_inv[v["investigation_id"]]["failure"] == "model_unavailable" for v in not_closed)
    cyc = w.cycles()[0]
    assert cyc["no_model"] == len(not_closed) and cyc["failures"] == {"model_unavailable": len(not_closed)}
    # Cazurile raman deschise pentru om (soc-cases), niciunul inchis de cod.
    cases = w.es.docs("soc-cases")
    assert cases and all(c.get("status") != "closed" for c in cases)


def test_model_cazut_in_mijlocul_lotului_restul_escaladeaza_fara_model(monkeypatch, tmp_path):
    monkeypatch.setenv("LLM_DEFER", "off")          # faza 29: comportamentul de dinainte
    w = World(monkeypatch, tmp_path, pipeline="legacy", cascade="off")

    def hook(n):
        if n >= 3:
            w.healthy = False
            raise RuntimeError("conexiune refuzata")
    w.graph.hook = hook
    assert w.run() == 0
    w.check()
    vs = w.verdicts()
    assert len(vs) == 8 and sum(v["model_id"] == "m" for v in vs) == 2
    assert sum(v["model_id"] == "none" for v in vs) == 6
    assert len(w.graph.calls) == 3          # dupa prima eroare nu se mai asteapta modelul
    assert w.cycles()[0]["failures"] == {"model_unavailable": 6}


def test_eroare_de_model_pe_un_singur_caz_restul_judecate(monkeypatch, tmp_path):
    w = World(monkeypatch, tmp_path, pipeline="intake", cascade="off")

    def hook(n):
        if n == 2:
            raise ValueError("iesire neparsabila")
    w.graph.hook = hook
    assert w.run() == 0
    w.check()
    vs = w.verdicts()
    assert sum(v["model_id"] == "none" for v in vs) == 1 and sum(v["model_id"] == "m" for v in vs) == 7
    assert w.cycles()[0]["failures"] == {"processing_error": 1}


# ---------------------------------------------------------------------------------------------
# Elasticsearch cade o data, apoi isi revine
# ---------------------------------------------------------------------------------------------

def _fail_once(w: World, op: str, index: str, nth: int = 1):
    seen = {"n": 0}

    def fail(o, i, kw):
        if o == op and i == index:
            seen["n"] += 1
            if seen["n"] == nth:
                return ConnectionTimeout("timeout")
        return None
    w.es.fail = fail


@pytest.mark.parametrize("pipe", PIPES)
def test_scrierea_verdictului_cade_o_data_cazul_e_reluat_si_are_exact_un_verdict(monkeypatch, tmp_path, pipe):
    w = World(monkeypatch, tmp_path, pipeline=pipe, cascade="off")
    _fail_once(w, "index", "verdicts-history", nth=3)
    assert w.run() == 0
    per = w.verdicts_per_alert()
    missing = [a for a, n in per.items() if n == 0]
    assert len(missing) == 1 and len(w.verdicts()) == 7           # restul lotului NU a asteptat
    held = w.cursor()
    cyc = w.cycles()[0]
    assert cyc["error"] is None and cyc["alerts_processed"] == 7
    # Cursorul a ramas la cazul nescris: nu dincolo de alerta lui.
    ts = w.es.idx[ALERTS_INDEX][missing[0]]["_source"]["@timestamp"].replace("Z", "+00:00")
    assert datetime.fromisoformat(held) <= datetime.fromisoformat(ts)
    assert w.run() == 0                                           # ES si-a revenit
    w.check()
    assert len(w.verdicts()) == 8 and len(w.graph.calls) == 9     # doar cazul nescris e rejudecat
    assert datetime.fromisoformat(w.cursor()) > datetime.fromisoformat(ts)
    assert w.pages == []                                          # reluare reusita: fara paginare


def test_scrierea_auditului_cade_o_data_exact_un_verdict_dupa_reluare(monkeypatch, tmp_path):
    """Faza 29 (era limita cunoscuta in pas-28): verdictul se scrie INAINTEA auditului, deci un audit
    cazut lasa un verdict fara audit. Acum verdictul si auditul au acelasi _id DETERMINIST (cheia
    cazului + prima alerta): reluarea scrie PESTE verdictul orfan, nu alaturi. Exact un verdict, cu
    auditul lui pereche, pentru fiecare alerta."""
    w = World(monkeypatch, tmp_path, pipeline="intake", cascade="off")
    _fail_once(w, "index", "soc-audit", nth=2)
    assert w.run() == 0
    assert len(w.audits()) == 7 and len(w.verdicts()) == 8        # orfanul exista dupa primul ciclu
    assert w.run() == 0
    w.check()                                                    # exact unul per alerta
    assert len(w.audits()) == 8 and len(w.verdicts()) == 8
    ids_v = set(w.es.idx["verdicts-history"])
    assert ids_v == set(w.es.idx["soc-audit"])                   # acelasi _id: verdict <-> audit
    by_inv = {a["investigation_id"] for a in w.audits()}
    assert all(v["investigation_id"] in by_inv for v in w.verdicts())


def test_scrierea_cazului_cade_verdictul_ramane_si_ciclul_o_numara(monkeypatch, tmp_path):
    w = World(monkeypatch, tmp_path, pipeline="legacy", cascade="off")
    w.graph.cls = "suspicious"
    w.es.fail = lambda o, i, kw: ConnectionTimeout("t") if (o, i) == ("get", "soc-cases") else None
    assert w.run() == 0
    w.check()
    assert len(w.verdicts()) == 8 and w.es.docs("soc-cases") == []
    assert w.cycles()[0]["side_errors"]["case"] == 8


def test_conflict_la_scrierea_cazului_se_reia_si_verdictul_ajunge_in_caz(monkeypatch, tmp_path):
    """Scrierea conditionata a cazului da conflict o data (altcineva a scris intre citire si
    scriere): store/cases._rmw reciteste si scrie din nou; ciclul nu numara nicio eroare de caz."""
    from elasticlab.store import cases as C
    monkeypatch.setattr(C, "RMW_BACKOFF_S", 0.0)
    w = World(monkeypatch, tmp_path, pipeline="legacy", cascade="off", n=3)
    w.graph.cls = "suspicious"
    hit = {"n": 0}

    def fail(o, i, kw):
        if (o, i) == ("index", "soc-cases") and hit["n"] == 0:
            hit["n"] = 1
            return ConflictError("versiune", _meta(409), {})
        return None
    w.es.fail = fail
    assert w.run() == 0
    w.check()
    assert hit["n"] == 1 and "case" not in (w.cycles()[0].get("side_errors") or {})
    assert len(w.es.docs("soc-cases")) == 3


@pytest.mark.parametrize("pipe", PIPES)
def test_citirea_alertelor_cade_ciclul_e_eroare_cursorul_sta_apoi_isi_revine(monkeypatch, tmp_path, pipe):
    w = World(monkeypatch, tmp_path, pipeline=pipe, cascade="off")
    _fail_once(w, "search", ".alerts-security.alerts-*")
    assert w.run() == 0
    assert w.verdicts() == [] and w.cursor() is None
    c = w.cycles()[0]
    assert c["error"] and c["consecutive_failures"] == 1 and c["alerts_processed"] == 0
    assert w.run() == 0
    w.check()
    assert len(w.verdicts()) == 8 and w.cycles()[-1]["error"] is None


def test_pozitia_necitibila_nu_pierde_fereastra(monkeypatch, tmp_path):
    """soc-state cade la citirea cursorului (nu "lipseste"): ciclul e eroare, nimic nu se muta."""
    w = World(monkeypatch, tmp_path, pipeline="legacy", cascade="off")
    n = {"get": 0}

    def fail(o, i, kw):
        if (o, i) == ("get", "soc-state") and kw["id"] == state.CURSOR_ID:
            n["get"] += 1
            if n["get"] == 1:
                return ConnectionTimeout("t")
        return None
    w.es.fail = fail
    assert w.run() == 0
    assert w.verdicts() == [] and w.cursor() is None and w.cycles()[0]["error"]
    assert w.run() == 0
    w.check()
    assert len(w.verdicts()) == 8


# ---------------------------------------------------------------------------------------------
# SIGTERM in mijlocul lotului
# ---------------------------------------------------------------------------------------------

@pytest.mark.parametrize("pipe", PIPES)
@pytest.mark.parametrize("cascade", ["off", "on"])
def test_sigterm_in_mijlocul_lotului_restul_se_reia_fara_dubluri(monkeypatch, tmp_path, pipe, cascade):
    w = World(monkeypatch, tmp_path, pipeline=pipe, cascade=cascade)

    def hook(n):
        if n == 1:
            w.stop.set()                 # ce face handler-ul de SIGTERM (degraded.STOP.set())
    w.graph.hook = hook
    assert w.run() == 0
    done = len(w.verdicts())
    assert 1 <= done < 8                                 # cazul in lucru s-a terminat, restul nu
    assert w.cursor() is None                            # cursorul NU s-a mutat
    c = w.cycles()[0]
    assert c["interrupted"] is True and c["error"] is None and c["alerts_processed"] == done
    saved = w.es.idx["soc-state"][state.SEEN_ID]["_source"]["entries"]
    assert len(saved) == done                            # cheile cazurilor scrise sunt salvate
    w.graph.hook = lambda n: None
    assert w.run() == 0                                  # repornire
    w.check()
    assert len(w.verdicts()) == 8 and w.cursor() is not None


def test_sigterm_inainte_de_primul_caz_nu_scrie_niciun_verdict(monkeypatch, tmp_path):
    w = World(monkeypatch, tmp_path, pipeline="intake", cascade="off")
    real = orchestrator.intake_cycle

    def cycle(*a, **k):
        w.stop.set()
        return real(*a, **k)
    monkeypatch.setattr(orchestrator, "intake_cycle", cycle)
    assert w.run() == 0
    assert w.verdicts() == [] and w.cursor() is None and w.cycles()[0]["interrupted"] is True
    monkeypatch.setattr(orchestrator, "intake_cycle", real)
    assert w.run() == 0
    w.check()
    assert len(w.verdicts()) == 8



# ---------------------------------------------------------------------------------------------
# Faza 29 (llm-fiabil): amanarea, termenul, bugetul ciclului, rezerva locala, soc-state conditionat
# ---------------------------------------------------------------------------------------------

def _queue(w: World) -> list[dict]:
    d = w.es.idx.get("soc-state", {}).get(state.DEFERRED_ID)
    return list(d["_source"]["entries"]) if d else []


@pytest.mark.parametrize("pipe", PIPES)
def test_model_cazut_amanat_apoi_modelul_revine_verdict_normal(monkeypatch, tmp_path, pipe):
    """Model cazut -> cazurile obisnuite se AMANA (niciun undetermined pe loc), cursorul merge mai
    departe; modelul revine -> acelasi caz primeste verdictul normal al modelului, exact o data.
    Alerta critica nu asteapta: escaladeaza pe loc, ca inainte."""
    w = World(monkeypatch, tmp_path, pipeline=pipe, cascade="off")
    crit_id = w.alert_ids[0]
    w.es.idx[ALERTS_INDEX][crit_id]["_source"]["kibana.alert.severity"] = "critical"
    w.healthy = False
    assert w.run() == 0
    vs = w.verdicts()
    assert len(vs) == 1 and vs[0]["model_id"] == "none"                 # doar critica, pe loc
    assert w.verdicts_per_alert()[crit_id] == 1
    q = _queue(w)
    assert len(q) == 7 and all(e["why"] == "model_down" and e["attempts"] == 1 for e in q)
    assert w.cursor() is not None                                        # cursorul nu sta pe loc
    c = w.cycles()[0]
    assert c["error"] is None and c["llm_available"] is False and c["degraded"] == "model_down"
    assert c["deferred"] == 7 and c["deferred_new"] == 7 and c["consecutive_failures"] == 0
    assert w.graph.calls == []
    # al doilea ciclu, tot cazut: nimic nou, coada neschimbata, niciun verdict in plus
    assert w.run() == 0
    assert len(w.verdicts()) == 1 and len(_queue(w)) == 7
    # modelul revine
    w.healthy = True
    assert w.run() == 0
    w.check()                                                            # exact un verdict per alerta
    vs = w.verdicts()
    assert len(vs) == 8 and sum(v["model_id"] == "m" for v in vs) == 7
    resumed = [v for v in vs if v.get("deferred_why") == "model_down"]
    assert len(resumed) == 7 and all(v["deferred_s"] >= 0 for v in resumed)
    assert _queue(w) == [] and len(w.graph.calls) == 7
    last = w.cycles()[-1]
    assert last["llm_available"] is True and last["deferred"] == 0 and last["deferred_resumed"] == 7
    assert "degraded" not in last
    # nimic nu a fost scris pe calea fara model pentru cazurile amanate
    by_inv = {a["investigation_id"]: a for a in w.audits()}
    assert sum(1 for a in by_inv.values() if a["failure"] == "model_unavailable") == 1


@pytest.mark.parametrize("pipe", PIPES)
def test_model_cazut_peste_termen_escaladeaza_undetermined_ca_inainte(monkeypatch, tmp_path, pipe):
    """Cazurile amanate ajunse la termen (modelul tot cazut) escaladeaza EXACT ca inainte:
    undetermined + escalate_human, failure=model_unavailable, motivele undetermined + tier1_failure."""
    w = World(monkeypatch, tmp_path, pipeline=pipe, cascade="off")
    w.healthy = False
    assert w.run() == 0
    assert w.verdicts() == [] and len(_queue(w)) == 8
    # timpul trece: termenul fiecarui caz e in trecut (documentul din soc-state)
    doc = w.es.idx["soc-state"][state.DEFERRED_ID]["_source"]
    past = (datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat()
    for e in doc["entries"]:
        e["deadline"] = past
    assert w.run() == 0
    w.check()
    vs = w.verdicts()
    assert len(vs) == 8 and all(v["model_id"] == "none" for v in vs)
    assert all(v["classification"] == "undetermined" and v["proposed_action"] == "escalate_human" for v in vs)
    assert all(v.get("deferred_expired") is True for v in vs)
    aus = w.audits()
    assert all(a["failure"] == "model_unavailable" and a["escalate"] is True for a in aus)
    assert all(set(a["escalation_reasons"]) >= {"undetermined", "tier1_failure"} for a in aus)
    assert _queue(w) == [] and w.graph.calls == []
    assert w.cycles()[-1]["deferred_expired"] == 8


def test_alerta_mai_veche_decat_termenul_nu_se_amana(monkeypatch, tmp_path):
    """O alerta care a depasit deja termenul (ex. restanta dupa o oprire lunga) nu mai asteapta."""
    monkeypatch.setenv("SOC_SLA_HIGH_MIN", "2")        # 50% = 1 min; alertele au ~5 min
    w = World(monkeypatch, tmp_path, pipeline="legacy", cascade="off")
    w.healthy = False
    assert w.run() == 0
    w.check()
    assert len(w.verdicts()) == 8 and _queue(w) == []
    assert all(v["model_id"] == "none" for v in w.verdicts())


def test_llm_defer_off_nu_amana(monkeypatch, tmp_path):
    monkeypatch.setenv("LLM_DEFER", "off")
    w = World(monkeypatch, tmp_path, pipeline="intake", cascade="off")
    w.healthy = False
    assert w.run() == 0
    w.check()
    assert len(w.verdicts()) == 8 and _queue(w) == []


def test_bugetul_ciclului_amana_restul_si_se_termina_in_ciclurile_urmatoare(monkeypatch, tmp_path):
    import time as _time
    monkeypatch.setenv("CYCLE_BUDGET_S", "0.05")
    w = World(monkeypatch, tmp_path, pipeline="legacy", cascade="off")
    w.graph.hook = lambda n: _time.sleep(0.03)
    assert w.run() == 0
    first = len(w.verdicts())
    assert 1 <= first < 8 and len(_queue(w)) == 8 - first
    assert all(e["why"] == "cycle_budget" for e in _queue(w))
    assert w.cycles()[0]["degraded"] == "cycle_budget" and w.cycles()[0]["llm_available"] is True
    for _ in range(10):
        if not _queue(w):
            break
        assert w.run() == 0
    w.check()
    assert len(w.verdicts()) == 8 and all(v["model_id"] == "m" for v in w.verdicts())


@pytest.mark.parametrize("may_close", ["off", "on"])
def test_rezerva_locala_nu_inchide_decat_cu_fallback_may_close(monkeypatch, tmp_path, may_close):
    monkeypatch.setenv("FALLBACK_MAY_CLOSE", may_close)
    w = World(monkeypatch, tmp_path, pipeline="legacy", cascade="off", n=3)
    w.graph.fallback_model = "qwen3:8b"            # verdictul benign/95 vine de la rezerva
    assert w.run() == 0
    w.check()
    vs, aus = w.verdicts(), w.audits()
    assert all(v["model_id"] == "qwen3:8b" and v["llm_fallback"] is True for v in vs)
    assert all(v["models_used"] == ["qwen3:8b"] for v in vs)
    if may_close == "off":
        assert all(a["escalate"] is True and "model_fallback" in a["escalation_reasons"] for a in aus)
    else:
        assert all("model_fallback" not in a["escalation_reasons"] for a in aus)
    assert w.cycles()[0]["fallback_verdicts"] == len(vs)


def test_alt_orchestrator_scrie_cursorul_conflict_pagina_si_nu_suprascrie(monkeypatch, tmp_path):
    w = World(monkeypatch, tmp_path, pipeline="legacy", cascade="off", n=2)
    assert w.run() == 0
    w.check()
    bumped = {"n": 0}

    def other_instance(o, i, kw):
        if (o, i) == ("index", "soc-state") and kw["id"] == state.CURSOR_ID and not bumped["n"]:
            bumped["n"] = 1
            w.es.idx["soc-state"][state.CURSOR_ID]["_seq_no"] += 5      # alta instanta a scris
        return None
    w.es.fail = other_instance
    before = dict(w.es.idx["soc-state"][state.CURSOR_ID]["_source"])
    assert w.run() == 0
    c = w.cycles()[-1]
    assert c["error"] and c["error"].startswith("StateConflict")
    assert any("ALTA instanta" in t for t, _, _ in w.pages)
    assert w.es.idx["soc-state"][state.CURSOR_ID]["_source"] == before   # nu s-a suprascris

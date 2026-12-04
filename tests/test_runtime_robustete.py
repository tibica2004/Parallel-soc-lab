"""Robustetea buclei serviciului (soc-orchestrator): pornire, izolarea esecurilor, cursor, oprire,
watchdog. Totul cu falsuri: fara Elasticsearch, fara model, fara retea.

Fixeaza si trei lucruri sterse candva de mana din copia de productie: `sdnotify.ready()`,
ordonarea restantei (`degraded.order_backlog`) si `stats["backlog"]`."""
from __future__ import annotations

import logging
import threading
import time
import types
import uuid
from datetime import datetime, timedelta, timezone

import pytest
from elasticsearch import NotFoundError

from elasticlab.apps import orchestrator
from elasticlab.bus.base import MAX_ERRORS, InProcessBus
from elasticlab.bus.rabbitmq import RECONNECT_COOLDOWN_S, RabbitBus
from elasticlab.contracts.messages import RezumatTier2
from elasticlab.contracts.schemas import EscalationReason as R
from elasticlab.contracts.schemas import Verdict
from elasticlab.core import degraded
from elasticlab.intake.grouping import BoundedSeen, dedup_key_alert
from elasticlab.ops import notify
from elasticlab.store import cases as C
from elasticlab.store import esread, state
from modswap import swap_module

T0 = datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc)


def _nf() -> NotFoundError:
    return NotFoundError("nf", type("M", (), {"status": 404, "headers": {}})(), {"found": False})


def _alert(n: int, sev: str = "high") -> dict:
    return {"@timestamp": (T0 + timedelta(seconds=n)).isoformat().replace("+00:00", "Z"),
            "host": {"name": "web-prod"}, "kibana.alert.rule.name": f"R{n}",
            "kibana.alert.severity": sev, "process": {"entity_id": f"E{n}"},
            "_soc_ref": {"index": ".alerts-security.alerts-default", "id": f"id{n}"}}


def _verdict(cls: str = "suspicious") -> Verdict:
    return Verdict(investigation_id=str(uuid.uuid4()), source_path="fast", entity_type="host",
                   entity_id="web-prod", classification=cls, confidence=95, rarity_score=0.0, model_id="m")


def _fast(monkeypatch, invoke=None):
    invoke = invoke or (lambda inp, config=None: {"verdict": _verdict(), "narrative": "",
                                                  "floor_applied": False,
                                                  "context": {"pair_in_baseline": True}})
    swap_module(monkeypatch, "elasticlab.tier1.fast_path", types.SimpleNamespace(
        build_fast_path=lambda: types.SimpleNamespace(invoke=invoke),
        lookup_asset=lambda h: {"criticality": "high"}))


class FakeStop:
    """Inlocuieste degraded.STOP: `wait` nu doarme; se "seteaza" dupa `after` asteptari."""

    def __init__(self, after: int | None = None):
        self.after, self.waits, self._set = after, 0, False

    def is_set(self) -> bool:
        return self._set

    def set(self) -> None:
        self._set = True

    def clear(self) -> None:
        self._set = False

    def wait(self, timeout=None) -> bool:
        self.waits += 1
        if self.after is not None and self.waits >= self.after:
            self._set = True
        return self._set


class Loop:
    """Bucla serviciului cu toate marginile false; tine minte ce s-a intamplat."""

    def __init__(self, monkeypatch, *, alerts=(), cursor=T0, stop_after=None):
        self.cursors, self.seen_saves, self.docs, self.sd, self.pages = [], [], [], [], []
        self.until = T0 + timedelta(minutes=5)
        self.stop = FakeStop(stop_after)
        m = monkeypatch
        m.setattr(degraded, "STOP", self.stop)
        m.setattr(orchestrator, "load_seen", lambda: [])
        m.setattr(orchestrator, "load_cursor", lambda: cursor)
        m.setattr(orchestrator, "window_end", lambda: self.until)
        m.setattr(orchestrator, "save_cursor", self.cursors.append)
        m.setattr(orchestrator, "save_seen", lambda entries: self.seen_saves.append(list(entries)))
        # faza 29: coada de amanare, langa cheile vazute (aceeasi stare falsa)
        self.deferred_saves: list = []
        m.setattr(orchestrator, "load_deferred", lambda: [])
        m.setattr(orchestrator, "save_deferred", self.deferred_saves.append)
        m.setattr(orchestrator, "fetch_alerts_between", lambda s, u, limit: list(alerts))
        m.setattr(orchestrator, "_metrics_snapshot", lambda: None)
        m.setattr(orchestrator, "_integrity_watch", lambda now: None)
        m.setattr(orchestrator, "show", lambda *a, **k: None)
        m.setattr(orchestrator.degraded, "llm_healthy", lambda role, fetch=None: True)
        m.setattr(orchestrator.cycle_metrics, "write", lambda es, doc: self.docs.append(doc))
        m.setattr(orchestrator.sdnotify, "ready", lambda: self.sd.append("READY"))
        m.setattr(orchestrator.sdnotify, "watchdog", lambda: self.sd.append("WD"))
        m.setattr(orchestrator.notify, "notify_human",
                  lambda title, detail="", **k: self.pages.append((title, detail, k)) or True)
        m.setattr(orchestrator, "_RECORD_RETRIES", type(orchestrator._RECORD_RETRIES)())
        m.setattr(orchestrator, "_RECORD_STALL", {"n": 0})
        m.delenv("SOC_PIPELINE", raising=False)
        orchestrator.take_side_errors()

    def run(self, loop: bool = False) -> int:
        args = types.SimpleNamespace(loop=loop, sweep=False, sweep_every=0, metrics_every=0,
                                     interval=120, limit=50, fetch_limit=500, t2_limit=0, hunt_limit=0)
        return orchestrator.run_positioned(args)


# ---------------------------------------------------------------------------------------------
# Ce a fost sters candva de mana: READY, ordonarea restantei, stats["backlog"]
# ---------------------------------------------------------------------------------------------


def test_ready_o_data_la_pornire_si_watchdog_dupa_ciclul_reusit(monkeypatch):
    lp = Loop(monkeypatch)
    assert lp.run() == 0
    assert lp.sd == ["READY", "WD"]
    assert lp.cursors == [lp.until]                      # fereastra goala: cursorul avanseaza
    d = lp.docs[0]
    assert d["error"] is None and d["consecutive_failures"] == 0 and d["backlog"] is False


def test_restanta_ordoneaza_coada_si_ajunge_in_documentul_ciclului(monkeypatch):
    monkeypatch.setattr(degraded, "BACKLOG_THRESHOLD", 3)
    ordered = []
    real = degraded.order_backlog

    def spy(alerts, criticality_of):
        ordered.append(len(alerts))
        return real(alerts, criticality_of)
    monkeypatch.setattr(degraded, "order_backlog", spy)
    _fast(monkeypatch)
    persisted = []
    monkeypatch.setattr(orchestrator, "persist", lambda v, *a, **k: persisted.append(k["escalation"].reasons))
    lp = Loop(monkeypatch, alerts=[_alert(1), _alert(2), _alert(3), _alert(4), _alert(5, "critical")])
    assert lp.run() == 0
    assert ordered == [5]                                 # order_backlog chiar e apelata
    assert persisted[0] == [R.BACKLOG_SEVERE]             # cea critical (ultima sosita) e prima
    assert lp.docs[0]["backlog"] is True                  # stats["backlog"] -> documentul type=cycle
    assert lp.docs[0]["alerts_processed"] == 5


def test_fara_restanta_backlog_ramane_fals_in_stats(monkeypatch):
    _fast(monkeypatch)
    monkeypatch.setattr(orchestrator, "persist", lambda *a, **k: None)
    monkeypatch.setattr(orchestrator, "show", lambda *a, **k: None)
    stats = {"total": 0, "escalated": 0}
    orchestrator.process_alerts([_alert(1)], BoundedSeen(), stats)
    assert stats["backlog"] is False


# ---------------------------------------------------------------------------------------------
# Izolarea esecurilor si watchdog-ul
# ---------------------------------------------------------------------------------------------


def test_ciclul_esuat_nu_hraneste_watchdogul_si_nu_muta_cursorul(monkeypatch, capsys):
    lp = Loop(monkeypatch)

    def boom():
        raise ConnectionError("ES cazut " + "x" * 5000)
    monkeypatch.setattr(orchestrator, "load_cursor", boom)
    assert lp.run() == 0
    assert lp.sd == ["READY"] and lp.cursors == []
    d = lp.docs[0]
    assert d["error"].startswith("ConnectionError") and len(d["error"]) <= 160
    assert d["consecutive_failures"] == 1
    out = capsys.readouterr().out
    line = next(x for x in out.splitlines() if "EROARE in ciclul 1" in x)
    assert "ConnectionError" in line and " in boom]" in line and len(line) < 600   # context, marginit


def test_trei_cicluri_esuate_la_rand_pagineaza_omul_o_data(monkeypatch):
    lp = Loop(monkeypatch, stop_after=4)
    monkeypatch.setattr(orchestrator, "load_cursor",
                        lambda: (_ for _ in ()).throw(TimeoutError("soc-state")))
    assert lp.run(loop=True) == 0
    assert [d["consecutive_failures"] for d in lp.docs] == [1, 2, 3, 4]
    assert len(lp.pages) == 1 and "3 cicluri esuate" in lp.pages[0][0]
    assert lp.pages[0][2]["dedup_key"] == "cycle:failing"
    assert "WD" not in lp.sd                               # niciun ciclu dus la capat


def test_esecul_se_reseteaza_dupa_un_ciclu_bun(monkeypatch):
    lp = Loop(monkeypatch, stop_after=2)
    calls = []

    def cursor():
        calls.append(1)
        if len(calls) == 1:
            raise TimeoutError("o data")
        return T0
    monkeypatch.setattr(orchestrator, "load_cursor", cursor)
    assert lp.run(loop=True) == 0
    assert [d["consecutive_failures"] for d in lp.docs] == [1, 0]
    assert lp.sd == ["READY", "WD"]


def test_err_e_scurt_si_pe_un_rand():
    s = orchestrator._err(ValueError("a\nb\r\n" + "x" * 5000))
    assert s.startswith("ValueError: a b ") and "\n" not in s and len(s) <= orchestrator.ERR_CHARS + 20


# ---------------------------------------------------------------------------------------------
# Cazul nescris nu se pierde: cursorul ramane la el
# ---------------------------------------------------------------------------------------------


def _persist_failing_on(rule: str, written: list):
    def persist(v, narrative, d, t0, t1, extra=None, **k):
        if (extra or {}).get("rule_name") == rule:
            raise RuntimeError("mapping respins")
        written.append((extra or {}).get("rule_name"))
    return persist


def test_cazul_nescris_tine_cursorul_si_se_reia(monkeypatch):
    _fast(monkeypatch)
    written: list = []
    monkeypatch.setattr(orchestrator, "persist", _persist_failing_on("R2", written))
    lp = Loop(monkeypatch, alerts=[_alert(1), _alert(2), _alert(3)])
    assert lp.run() == 0
    assert written == ["R1", "R3"]
    assert lp.cursors == [T0 + timedelta(seconds=2)]       # nu `until`: alerta 2 se reciteste
    saved = {k for k, _ in lp.seen_saves[-1]}
    assert dedup_key_alert(_alert(2)) not in saved and dedup_key_alert(_alert(3)) in saved
    d = lp.docs[0]
    assert d["failures"] == {"record_error": 1} and d["error"] is None
    assert lp.sd[0] == "READY" and lp.sd[-1] == "WD" and lp.pages == []


def test_cazul_otravit_e_abandonat_cu_paginare_dupa_reincercari(monkeypatch):
    seen, pages = BoundedSeen(), []
    monkeypatch.setattr(orchestrator, "_RECORD_RETRIES", type(orchestrator._RECORD_RETRIES)())
    monkeypatch.setattr(orchestrator.notify, "notify_human",
                        lambda title, detail="", **k: pages.append((title, detail, k)) or True)
    target, first = T0 + timedelta(minutes=5), T0 + timedelta(seconds=2)
    for attempt in range(1, orchestrator.RECORD_MAX_RETRIES + 1):
        stats = {"total": 2, "_record_failed": [("cheie", first, "web-prod · R2")]}
        got = orchestrator.cursor_hold(target, stats, seen)
        if attempt < orchestrator.RECORD_MAX_RETRIES:
            assert got == first and "cheie" not in seen and not pages
    assert got == target and "cheie" in seen and stats["record_abandoned"] == 1
    assert len(pages) == 1 and "NEINREGISTRAT" in pages[0][0] and pages[0][2]["dedup_key"].startswith("record:")
    assert "cheie" not in orchestrator._RECORD_RETRIES


def test_scrierea_cazuta_de_tot_nu_abandoneaza_nimic(monkeypatch):
    """Nimic scris in ciclu = pana de scriere (ES, cheie, index blocat), nu caz otravit."""
    seen, pages = BoundedSeen(), []
    monkeypatch.setattr(orchestrator, "_RECORD_RETRIES", type(orchestrator._RECORD_RETRIES)())
    monkeypatch.setattr(orchestrator.notify, "notify_human", lambda *a, **k: pages.append(a) or True)
    first = T0 + timedelta(seconds=1)
    monkeypatch.setattr(orchestrator, "_RECORD_STALL", {"n": 0})
    for _ in range(orchestrator.RECORD_MAX_RETRIES + 5):
        stats = {"total": 0, "_record_failed": [("k1", first, "e1"), ("k2", first + timedelta(seconds=5), "e2")]}
        assert orchestrator.cursor_hold(T0 + timedelta(minutes=5), stats, seen) == first
    assert "k1" not in seen and "k2" not in seen and "record_abandoned" not in stats
    # ...dar omul afla ca nimic nu se mai scrie (o data, dupa RECORD_STALL_NOTIFY cicluri la rand)
    assert len(pages) == 1 and "niciun verdict nu se poate scrie" in pages[0][0]
    assert orchestrator.take_side_errors().get("record_stall") == 1


def test_cursor_hold_fara_esecuri_nu_schimba_nimic():
    stats = {"total": 3}
    assert orchestrator.cursor_hold(T0, stats, BoundedSeen()) == T0 and stats == {"total": 3}


def test_potopul_nescris_tine_cursorul(monkeypatch):
    from elasticlab.intake.grouping import FloodCase

    def boom(*a, **k):
        raise RuntimeError("ES cazut")
    monkeypatch.setattr(orchestrator, "_record", boom)
    monkeypatch.setattr(orchestrator, "_RECORD_RETRIES", type(orchestrator._RECORD_RETRIES)())
    fc = FloodCase(key="potop|R|s|w", rule="R", source="s", window="w", host="web-prod",
                   members=[_alert(7), _alert(4)], distinct_keys={"a", "b"})
    seen, stats = BoundedSeen(), {"total": 0}
    orchestrator.process_floods([fc], seen, stats)
    assert fc.key not in seen and stats["fail_record_error"] == 1
    assert orchestrator.cursor_hold(T0 + timedelta(minutes=5), stats, seen) == T0 + timedelta(seconds=4)


def test_pagina_plina_cu_acelasi_timestamp_nu_blocheaza_cursorul(monkeypatch):
    """Calea veche nu pagineaza: 500 de alerte (deja vazute) cu @timestamp == cursor s-ar reciti
    la nesfarsit. Cursorul sare 1 ms si omul e anuntat."""
    same = [{**_alert(0), "process": {"entity_id": "E"}} for _ in range(4)]
    lp = Loop(monkeypatch, alerts=same)
    monkeypatch.setattr(orchestrator, "load_seen", lambda: [(dedup_key_alert(same[0]), time.time())])
    a = types.SimpleNamespace(loop=False, sweep=False, sweep_every=0, metrics_every=0, interval=120,
                              limit=2, fetch_limit=4, t2_limit=0, hunt_limit=0)
    assert orchestrator.run_positioned(a) == 0
    assert lp.cursors == [T0 + timedelta(milliseconds=1)]
    assert len(lp.pages) == 1 and lp.pages[0][2]["dedup_key"] == "cursor:stall"
    assert lp.docs[0]["side_errors"] == {"cursor_stall": 1}


def test_pagina_plina_cu_progres_continua_de_la_ultima_alerta(monkeypatch):
    _fast(monkeypatch)
    monkeypatch.setattr(orchestrator, "persist", lambda *a, **k: None)
    lp = Loop(monkeypatch, alerts=[_alert(1), _alert(2), _alert(3)])
    a = types.SimpleNamespace(loop=False, sweep=False, sweep_every=0, metrics_every=0, interval=120,
                              limit=2, fetch_limit=3, t2_limit=0, hunt_limit=0)
    assert orchestrator.run_positioned(a) == 0
    assert lp.cursors == [T0 + timedelta(seconds=2)] and lp.pages == []   # plafon de 2 cazuri: a 3-a ramane


def test_retry_dict_e_marginit(monkeypatch):
    monkeypatch.setattr(orchestrator, "_RECORD_RETRIES", type(orchestrator._RECORD_RETRIES)())
    monkeypatch.setattr(orchestrator, "_RECORD_RETRIES_MAX", 10)
    stats = {"total": 0, "_record_failed": [(f"k{i}", T0, "e") for i in range(50)]}
    orchestrator.cursor_hold(T0 + timedelta(minutes=1), stats, BoundedSeen())
    assert len(orchestrator._RECORD_RETRIES) == 10


# ---------------------------------------------------------------------------------------------
# Oprire curata (SIGTERM) si salvarea cheilor vazute in timpul lotului
# ---------------------------------------------------------------------------------------------


def test_run_with_timeout_abandoneaza_la_oprire(monkeypatch):
    stop = threading.Event()
    monkeypatch.setattr(degraded, "STOP", stop)
    threading.Timer(0.1, stop.set).start()
    t0 = time.monotonic()
    with pytest.raises(degraded.Shutdown):
        degraded.run_with_timeout(lambda: time.sleep(5), 30)
    assert time.monotonic() - t0 < 2
    assert not issubclass(degraded.Shutdown, Exception)    # `except Exception` nu o inghite


def test_run_with_timeout_neschimbat_fara_oprire():
    assert degraded.run_with_timeout(lambda: 7, 5) == 7
    with pytest.raises(degraded.CaseTimeout):
        degraded.run_with_timeout(lambda: time.sleep(1), 0.05)
    with pytest.raises(KeyError):
        degraded.run_with_timeout(lambda: {}["x"], 5)


def test_oprirea_in_timpul_unui_caz_salveaza_cheile_si_nu_muta_cursorul(monkeypatch):
    lp = Loop(monkeypatch, alerts=[_alert(1), _alert(2), _alert(3)])
    judged = []

    def invoke(inp, config=None):
        judged.append(inp["alert"]["kibana.alert.rule.name"])
        if len(judged) == 2:
            lp.stop.set()                 # SIGTERM in timpul celui de-al doilea caz
            time.sleep(5)
        return {"verdict": _verdict(), "narrative": "", "floor_applied": False,
                "context": {"pair_in_baseline": True}}
    _fast(monkeypatch, invoke)
    written = []
    monkeypatch.setattr(orchestrator, "persist",
                        lambda v, n, d, t0, t1, extra=None, **k: written.append(extra["rule_name"]))
    t0 = time.monotonic()
    assert lp.run(loop=True) == 0
    assert time.monotonic() - t0 < 3                       # nu asteapta modelul
    assert written == ["R1"] and judged == ["R1", "R2"]   # al doilea: abandonat fara verdict
    assert lp.cursors == []                                # cursorul nu s-a mutat: 2 si 3 se reiau
    assert {k for k, _ in lp.seen_saves[-1]} == {dedup_key_alert(_alert(1))}
    assert lp.docs[0]["interrupted"] is True and lp.docs[0]["error"] is None
    assert lp.sd.count("WD") == 2                          # doar pingurile per caz, niciunul de sfarsit
    assert lp.stop.waits == 0                              # nu mai doarme un interval


def test_oprirea_intre_cicluri_iese_din_asteptare(monkeypatch):
    lp = Loop(monkeypatch, stop_after=1)
    assert lp.run(loop=True) == 0
    assert len(lp.docs) == 1 and lp.stop.waits == 1


def test_handlerul_de_semnal_doar_seteaza_steagul_si_se_restaureaza(monkeypatch):
    import signal
    before = signal.getsignal(signal.SIGTERM)
    seen_handler = []
    lp = Loop(monkeypatch)
    monkeypatch.setattr(orchestrator, "_integrity_watch",
                        lambda now: seen_handler.append(signal.getsignal(signal.SIGTERM)))
    lp.run()
    assert seen_handler == [orchestrator._on_stop_signal]
    assert signal.getsignal(signal.SIGTERM) is before
    orchestrator._on_stop_signal(signal.SIGTERM, None)
    assert lp.stop.is_set()


def test_checkpoint_doar_pentru_seen_al_serviciului_si_rar(monkeypatch):
    saves = []
    monkeypatch.setattr(orchestrator, "save_seen", lambda e: saves.append(len(e)))
    service, manual = BoundedSeen(), BoundedSeen()
    monkeypatch.setattr(orchestrator, "_CKPT", {"seen": service, "at": time.monotonic() - 1000})
    manual.add("m")
    orchestrator._checkpoint_seen(manual)                  # rularea manuala nu scrie soc-state
    assert saves == []
    service.add("a")
    orchestrator._checkpoint_seen(service)
    service.add("b")
    orchestrator._checkpoint_seen(service)                 # prea devreme: fara a doua scriere
    assert saves == [1]


def test_cheile_se_salveaza_in_timpul_lotului(monkeypatch):
    _fast(monkeypatch)
    monkeypatch.setattr(orchestrator, "persist", lambda *a, **k: None)
    monkeypatch.setattr(orchestrator, "SEEN_CHECKPOINT_S", 0.0)
    lp = Loop(monkeypatch, alerts=[_alert(1), _alert(2), _alert(3)])
    lp.run()
    assert [len(s) for s in lp.seen_saves] == [1, 2, 3, 3]   # dupa fiecare caz + la sfarsit


# ---------------------------------------------------------------------------------------------
# Starea (soc-state) si pornirea
# ---------------------------------------------------------------------------------------------


class _StateES:
    def __init__(self, behaviour):
        self.behaviour = behaviour

    def get(self, index, id):
        if isinstance(self.behaviour, Exception):
            raise self.behaviour
        return {"_source": self.behaviour}


def test_load_seen_lipsa_e_lista_goala_dar_eroarea_urca(monkeypatch):
    monkeypatch.setattr(state, "_writer", lambda: _StateES(_nf()))
    assert state.load_seen() == []
    monkeypatch.setattr(state, "_writer", lambda: _StateES(TimeoutError("ES porneste")))
    with pytest.raises(TimeoutError):
        state.load_seen()


def test_clientul_de_stare_se_construieste_o_singura_data(monkeypatch):
    built = []
    monkeypatch.setattr(state, "Elasticsearch", lambda *a, **k: built.append((a, k)) or object())
    monkeypatch.setattr(state, "_CLIENT", None)
    monkeypatch.setenv("ES_WRITER_API_KEY", "k1")
    a, b = state._writer(), state._writer()
    assert a is b and len(built) == 1 and built[0][1]["request_timeout"] == 30
    monkeypatch.setenv("ES_WRITER_API_KEY", "k2")          # cheie rotita: client nou
    assert state._writer() is not a and len(built) == 2
    monkeypatch.delenv("ES_WRITER_API_KEY")
    with pytest.raises(state.StateConfigError):
        state._writer()


def test_wait_for_state_asteapta_elasticsearch(monkeypatch):
    monkeypatch.setattr(degraded, "STOP", FakeStop())
    calls = []

    def load():
        calls.append(1)
        if len(calls) < 3:
            raise ConnectionError("refuzat")
        return [("k", 1.0)]
    assert orchestrator.wait_for_state(load, wait_s=60, step_s=0) == [("k", 1.0)] and len(calls) == 3


def test_wait_for_state_renunta_la_termen_si_imediat_la_cheie_lipsa(monkeypatch):
    monkeypatch.setattr(degraded, "STOP", FakeStop())
    now = [0.0]

    def clock():
        now[0] += 10
        return now[0]
    with pytest.raises(ConnectionError):
        orchestrator.wait_for_state(lambda: (_ for _ in ()).throw(ConnectionError("x")),
                                    wait_s=25, step_s=0, clock=clock)
    calls = []

    def nokey():
        calls.append(1)
        raise state.StateConfigError("ES_WRITER_API_KEY lipseste")
    with pytest.raises(state.StateConfigError):
        orchestrator.wait_for_state(nokey, wait_s=600, step_s=0)
    assert len(calls) == 1


def test_startup_problems():
    ok = types.SimpleNamespace(interval=120, limit=50, fetch_limit=500, t2_limit=3, hunt_limit=5,
                               sweep_every=30, metrics_every=30, intake_page=500, intake_max=20000)
    env = {"ES_WRITER_API_KEY": "k", "ES_URL": "http://localhost:9200"}
    assert orchestrator.startup_problems(ok, env) == []
    assert "ES_WRITER_API_KEY" in orchestrator.startup_problems(ok, {})[0]
    bad_url = orchestrator.startup_problems(ok, {**env, "ES_URL": "localhost:9200"})
    assert bad_url == ["ES_URL nu e o adresa http(s)"]
    bad = types.SimpleNamespace(**{**vars(ok), "interval": 0, "intake_page": 50_000})
    got = orchestrator.startup_problems(bad, env)
    assert len(got) == 2 and "--interval=0" in got[0] and "--intake-page=50000" in got[1]


def test_main_refuza_pornirea_fara_cheia_de_scriere(monkeypatch, capsys):
    import sys
    pages = []
    monkeypatch.delenv("ES_WRITER_API_KEY", raising=False)
    monkeypatch.delenv("SOC_PIPELINE", raising=False)
    monkeypatch.setattr(orchestrator.notify, "notify_human", lambda *a, **k: pages.append(a) or False)
    monkeypatch.setattr(orchestrator, "run_positioned",
                        lambda args: (_ for _ in ()).throw(AssertionError("nu trebuia pornit")))
    monkeypatch.setattr(sys, "argv", ["orchestrator.py", "--loop"])
    assert orchestrator.main() == 2
    assert "[pornire] REFUZ: ES_WRITER_API_KEY lipseste" in capsys.readouterr().out and len(pages) == 1


def test_main_iese_cu_cod_cand_starea_nu_se_poate_citi(monkeypatch, capsys):
    import sys
    monkeypatch.setenv("ES_WRITER_API_KEY", "k")
    monkeypatch.delenv("SOC_PIPELINE", raising=False)
    monkeypatch.setattr(orchestrator.prompts, "verify", lambda: (True, [], "x"))
    monkeypatch.setattr(orchestrator, "run_positioned",
                        lambda args: (_ for _ in ()).throw(ConnectionError("soc-state")))
    monkeypatch.setattr(sys, "argv", ["orchestrator.py", "--loop"])
    assert orchestrator.main() == 5
    assert "[pornire] ESEC: ConnectionError" in capsys.readouterr().out


def test_cheia_de_citire_lipsa_da_un_mesaj_clar(monkeypatch):
    monkeypatch.delenv("ES_API_KEY", raising=False)
    monkeypatch.delenv("ES_READONLY_API_KEY", raising=False)
    with pytest.raises(RuntimeError, match="ES_API_KEY .* lipseste"):
        esread.read_api_key()
    monkeypatch.setenv("ES_READONLY_API_KEY", "ro")
    assert esread.read_api_key() == "ro"


# ---------------------------------------------------------------------------------------------
# Cazuri (soc-cases): o eroare de citire nu suprascrie cazul
# ---------------------------------------------------------------------------------------------


def test_eroarea_de_citire_nu_suprascrie_cazul_existent():
    cid = "11111111-1111-4111-8111-111111111111"
    writes = []

    class ES:
        def get(self, index, id):
            raise TimeoutError("soc-cases")

        def index(self, index, id, document):
            writes.append(id)
    v = _verdict().model_copy(update={"chain_id": cid})
    with pytest.raises(TimeoutError):
        C.upsert_from_verdict(ES(), v, 1, T0, host="web-prod", origin="tier1_alert", rule_name="R",
                              alert_ids=[], reasons=None, escalate=True, plan=None)
    assert writes == []                                    # inainte: caz nou scris peste cel inchis de om


def test_cazul_lipsa_sau_invalid_se_deschide_nou():
    class Missing:
        def get(self, index, id):
            raise _nf()

    class Invalid:
        def get(self, index, id):
            return {"_source": {"case_id": "x", "camp_necunoscut": 1}}
    assert C.load(Missing(), "c") is None and C.load(Invalid(), "c") is None


def test_esecul_cazului_se_numara_si_nu_opreste_auditul(monkeypatch):
    docs = []
    monkeypatch.setattr(orchestrator, "WRITER", types.SimpleNamespace(index=lambda **k: docs.append(k["index"])))
    monkeypatch.setattr(orchestrator, "PROMPT_SET", "t")
    monkeypatch.setattr(orchestrator, "_upsert_case",
                        lambda *a, **k: (_ for _ in ()).throw(TimeoutError("soc-cases")))
    monkeypatch.setattr(orchestrator.notify, "maybe_notify_escalation", lambda *a, **k: False)
    orchestrator.take_side_errors()
    v = orchestrator.with_chain(_verdict())
    orchestrator.persist(v, "", orchestrator.decide(v), T0, T0, {})
    assert docs == ["verdicts-history", "soc-audit"]
    assert orchestrator.take_side_errors() == {"case": 1} and orchestrator.take_side_errors() == {}


# ---------------------------------------------------------------------------------------------
# Notificari: fara secrete in jurnal, fara mentiuni, stare scrisa atomic pe proces
# ---------------------------------------------------------------------------------------------

HOOK = "https://discord.example/api/webhooks/123456/TOKEN-FOARTE-SECRET"


def test_eroarea_de_retea_nu_scrie_webhookul_in_jurnal(monkeypatch, caplog, tmp_path):
    monkeypatch.setattr(notify, "WEBHOOK", HOOK)
    monkeypatch.setattr(notify, "_STATE", tmp_path / "dedup.json")
    monkeypatch.setattr(notify.time, "sleep", lambda s: None)

    def post(url, json=None, timeout=None):
        raise notify.requests.ConnectionError(f"Max retries exceeded with url: {url}")
    monkeypatch.setattr(notify.requests, "post", post)
    with caplog.at_level(logging.DEBUG):
        assert notify.notify_human("titlu", "detaliu") is False
    assert "TOKEN-FOARTE-SECRET" not in caplog.text and "webhooks" not in caplog.text
    assert caplog.text.count("ConnectionError") == 2       # doua incercari, doar tipul erorii


def test_payloadul_nu_permite_mentiuni_si_starea_se_scrie_pe_proces(monkeypatch, tmp_path):
    import os
    sent = {}
    monkeypatch.setattr(notify, "WEBHOOK", HOOK)
    monkeypatch.setattr(notify, "_STATE", tmp_path / "dedup.json")
    tmp_names = []
    real_replace = type(tmp_path).replace

    def spy_replace(self, target):
        tmp_names.append(self.name)
        return real_replace(self, target)
    monkeypatch.setattr(type(tmp_path), "replace", spy_replace)
    monkeypatch.setattr(notify.requests, "post",
                        lambda url, json=None, timeout=None: sent.update(json=json, timeout=timeout)
                        or types.SimpleNamespace(status_code=204, text=""))
    assert notify.notify_human("regula @everyone", "x", dedup_key="k") is True
    assert sent["json"]["allowed_mentions"] == {"parse": []} and sent["timeout"] == 10
    assert tmp_names == [f"dedup.{os.getpid()}.tmp"]
    assert notify.notify_human("regula @everyone", "x", dedup_key="k") is False    # dedup


# ---------------------------------------------------------------------------------------------
# Magistrala: erori marginite; RabbitMQ se reconecteaza si nu blocheaza
# ---------------------------------------------------------------------------------------------


def _rez() -> RezumatTier2:
    return RezumatTier2(bucket_id="b" + "a" * 24, summary="s", at=T0)


def test_erorile_abonarilor_izolate_sunt_marginite():
    msg = _rez()
    bus = InProcessBus()
    bus.subscribe("tier2.rezumat", lambda m: (_ for _ in ()).throw(RuntimeError("x")), isolated=True)
    for _ in range(MAX_ERRORS + 50):
        bus.publish("tier2.rezumat", msg)
    assert len(bus.errors) == MAX_ERRORS and bus.error_count == MAX_ERRORS + 50


class _Chan:
    def __init__(self, conn):
        self.conn = conn

    def exchange_declare(self, **k):
        pass

    def confirm_delivery(self):
        pass

    def basic_publish(self, **k):
        if self.conn.dead:
            raise ConnectionError("conexiune inchisa de broker")
        self.conn.published.append(k["routing_key"])


class _Conn:
    def __init__(self, dead=False):
        self.dead, self.published, self.closed = dead, [], False

    def channel(self):
        return _Chan(self)

    def close(self):
        self.closed = True


def test_rabbit_se_reconecteaza_o_data_si_apoi_asteapta():
    msg = _rez()
    conns: list[_Conn] = []
    now = [100.0]
    broker_up = [True]

    def connect(url):
        if not broker_up[0]:
            raise ConnectionError("broker cazut")
        conns.append(_Conn())
        return conns[-1]
    bus = RabbitBus(url="amqp://x", connect=connect, clock=lambda: now[0])
    bus.publish("tier2.rezumat", msg)
    conns[0].dead = True                                   # heartbeat ratat cat a dormit bucla
    bus.publish("tier2.rezumat", msg)                      # reconectare + retrimitere
    assert len(conns) == 2 and conns[0].closed and conns[1].published == ["tier2.rezumat"]
    assert bus.reconnects == 1
    conns[1].dead, broker_up[0] = True, False
    with pytest.raises(ConnectionError):
        bus.publish("tier2.rezumat", msg)
    attempts = len(conns)
    with pytest.raises(ConnectionError, match="in asteptare"):
        bus.publish("tier2.rezumat", msg)                  # fara o noua incercare de conectare
    assert len(conns) == attempts
    broker_up[0] = True
    now[0] += RECONNECT_COOLDOWN_S + 1
    bus.publish("tier2.rezumat", msg)
    assert conns[-1].published == ["tier2.rezumat"]


def test_rabbit_cu_conexiune_injectata_nu_reconecteaza():
    msg = _rez()
    conn = _Conn(dead=True)
    bus = RabbitBus(connection=conn)
    with pytest.raises(ConnectionError):
        bus.publish("tier2.rezumat", msg)


# ---------------------------------------------------------------------------------------------
# Clientul LLM: timeout si reincercari marginite, pe fiecare rol
# ---------------------------------------------------------------------------------------------


def test_fiecare_rol_llm_are_timeout_si_reincercari_marginite(monkeypatch):
    from elasticlab.core import llm
    built = []
    monkeypatch.setattr(llm, "ChatOpenAI", lambda **k: built.append(k) or object())
    for role in llm.ROLES:
        llm.get_llm(role)
    assert len(built) == len(llm.ROLES)
    for k in built:
        assert 0 < k["timeout"] <= 300 and 0 <= k["max_retries"] <= 5 and 0 < k["max_tokens"] <= 4000


def test_raspunsul_neparsabil_ridica_valueerror_scurt():
    from elasticlab.core import llm
    with pytest.raises(ValueError) as ei:
        llm.parse_json_response("<think>x</think> nu e json " + "y" * 5000)
    assert len(str(ei.value)) < 400
    assert llm.parse_json_response('```json\n{"a": 1}\n```') == {"a": 1}

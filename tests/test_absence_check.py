"""Pasul 3.D: absenta si integritate. ES fals, fara retea, fara Discord."""
from datetime import datetime, timedelta, timezone

import pytest
from pydantic import ValidationError

from elasticlab.ops import absence_check as A
from elasticlab.ops import notify
from elasticlab.apps import orchestrator

NOW = datetime(2026, 10, 30, 9, 0, tzinfo=timezone.utc)


class FakeES:
    """search -> ultimul @timestamp per index (ages: index -> minute sau None); index -> captat."""

    def __init__(self, ages=None, fail=()):
        self.ages, self.fail, self.indexed, self.queries = ages or {}, set(fail), [], []

    def search(self, index, size=0, query=None, aggs=None):
        self.queries.append((index, query))
        if index in self.fail:
            raise ConnectionError("es cazut")
        age = self.ages.get(index, 1.0)
        v = None if age is None else (NOW - timedelta(minutes=age)).isoformat().replace("+00:00", "Z")
        return {"aggregations": {"last": {"value_as_string": v}}}

    def index(self, index, document):
        self.indexed.append((index, document))


@pytest.fixture(autouse=True)
def izolat(monkeypatch, tmp_path):
    monkeypatch.setattr(notify, "_STATE", tmp_path / "dedup.json")
    sent = []
    monkeypatch.setattr(notify, "notify_human", lambda *a, **k: sent.append((a, k)) or True)
    return sent


def _run(inc=None):
    return A.Run(NOW, inc if inc is not None else FakeES())


# ---------------- fluxurile ----------------

def test_toate_fluxurile_proaspete_nicio_problema():
    run = _run()
    A.check_streams(FakeES(), run)
    assert run.kinds == [] and not run.failed
    assert set(run.ages) == {s[0] for s in A.STREAMS}


def test_flux_tacut_scrie_incident_si_pagineaza(izolat):
    inc = FakeES()
    run = _run(inc)
    A.check_streams(FakeES({"logs-auditd_manager.auditd-*": 45}), run)
    assert run.kinds == ["telemetry_silence:auditd"]
    (idx, doc), = inc.indexed
    assert idx == "soc-incidents" and doc["type"] == "integrity_alert"
    assert doc["kind"] == "telemetry_silence" and doc["subject"] == "auditd"
    assert doc["age_min"] == 45 and doc["threshold_min"] == 10 and doc["severity"] == "high"
    assert "@timestamp" in doc and doc["status"] == "open"
    assert izolat[0][1]["dedup_key"] == "absence:telemetry_silence:auditd"


def test_flux_fara_date_in_24h_e_tacut():
    run = _run()
    A.check_streams(FakeES({"logs-suricata.eve-*": None}), run)
    assert run.kinds == ["telemetry_silence:suricata"] and run.ages["suricata"] is None


def test_toate_tacute_adauga_alerta_critica():
    inc = FakeES()
    run = _run(inc)
    A.check_streams(FakeES({s[1]: None for s in A.STREAMS}), run)
    assert "telemetry_silence:all_streams" in run.kinds
    assert [d for _, d in inc.indexed if d["subject"] == "all_streams"][0]["severity"] == "critical"


def test_pragul_e_per_flux():
    run = _run()
    # 12 min: peste pragul de 10 (auditd), sub cel de 15 (fisiere)
    A.check_streams(FakeES({"logs-auditd_manager.auditd-*": 12, "logs-endpoint.events.file-*": 12}), run)
    assert run.kinds == ["telemetry_silence:auditd"]


def test_suricata_filtrat_dupa_agent_name_si_hostul_e_term():
    es = FakeES()
    A.check_streams(es, _run())
    q = dict(es.queries)
    assert {"term": {"agent.name": "web-prod"}} in q["logs-suricata.eve-*"]["bool"]["filter"]
    assert {"term": {"host.name": "web-prod"}} in q["logs-system.syslog-*"]["bool"]["filter"]


def test_apache_nu_e_verificat():
    # poate tacea ore legitim (fara trafic); revine cu generatorul benign (pasul 4)
    assert not any("apache" in s[1] for s in A.STREAMS)


def test_flux_ilizibil_e_esec_nu_tacere():
    run = _run()
    A.check_streams(FakeES(fail={"logs-system.auth-*"}), run)
    assert run.failed and run.kinds == ["check_failed:stream_auth"]


# ---------------- dedup si inregistrare ----------------

def test_incident_dedup_10_minute():
    inc = FakeES()
    for _ in range(3):
        A.check_streams(FakeES({"logs-system.syslog-*": 30}), _run(inc))
    assert len(inc.indexed) == 1


def test_fara_cheie_de_incidente_e_esec_dar_pagineaza(izolat):
    run = A.Run(NOW, None)
    A.check_streams(FakeES({"logs-system.syslog-*": 30}), run)
    assert run.failed and izolat


def test_schema_respinge_campuri_in_plus_si_tipuri_necunoscute():
    with pytest.raises(ValidationError):
        A.IntegrityAlert(timestamp=NOW, kind="telemetry_silence", severity="high", host="h",
                         subject="s", detail="d", exploit="x")
    with pytest.raises(ValidationError):
        A.IntegrityAlert(timestamp=NOW, kind="altceva", severity="high", host="h",
                         subject="s", detail="d")


# ---------------- fleet-server ----------------

class R:
    def __init__(self, ok=True, status_code=200, body=None):
        self.ok, self.status_code, self._b = ok, status_code, body or {}

    def json(self):
        return self._b


@pytest.mark.parametrize("resp,problema", [
    (R(body={"name": "fleet-server", "status": "HEALTHY"}), False),
    (R(body={"status": "DEGRADED"}), True),
    (R(ok=False, status_code=503), True),
    (ConnectionError("refuzat"), True),
])
def test_fleet_server(monkeypatch, resp, problema):
    def get(url, timeout):
        if isinstance(resp, Exception):
            raise resp
        return resp
    monkeypatch.setattr(A.requests, "get", get)
    run = _run()
    A.check_fleet_server(run)
    assert (run.kinds == ["fleet_down:fleet_server"]) is problema


# ---------------- pulsul ----------------

def test_pulsul_ok_si_alert():
    m = FakeES()
    A.write_heartbeat(m, _run())
    run = _run()
    run.kinds.append("fleet_down:fleet_server")
    A.write_heartbeat(m, run)
    assert [d["result"] for _, d in m.indexed] == ["ok", "alert"]
    assert all(i == "soc-metrics" and d["type"] == "integrity_check" for i, d in m.indexed)


def test_fara_cheie_de_metrici_e_esec():
    run = _run()
    A.write_heartbeat(None, run)
    assert run.failed


# ---------------- orchestratorul pazeste pulsul ----------------

class W:
    def __init__(self, age):
        self.age = age

    def search(self, **kw):
        assert kw["query"] == {"term": {"type.keyword": "integrity_check"}}
        v = None if self.age is None else (NOW - timedelta(minutes=self.age)).isoformat()
        return {"aggregations": {"last": {"value_as_string": v}}}


@pytest.mark.parametrize("age,pagineaza", [(1, False), (4.9, False), (6, True), (None, True)])
def test_orchestrator_pagineaza_cand_pulsul_lipseste(monkeypatch, izolat, age, pagineaza):
    monkeypatch.setattr(orchestrator, "WRITER", W(age))
    orchestrator._integrity_watch(NOW)
    assert bool(izolat) is pagineaza
    if pagineaza:
        assert izolat[0][1]["dedup_key"] == "integrity:checker_down"


def test_orchestrator_nu_cade_daca_es_cade(monkeypatch, izolat):
    class Boom:
        def search(self, **kw):
            raise ConnectionError("x")
    monkeypatch.setattr(orchestrator, "WRITER", Boom())
    orchestrator._integrity_watch(NOW)   # nu ridica
    assert izolat == []


# ---------------- 1b.2: hash-uri pe web-prod prin soc-reader ----------------

H1, H2, H3 = "a" * 64, "b" * 64, "c" * 64


@pytest.fixture
def hashes(monkeypatch, tmp_path):
    ref, state = tmp_path / "canary.sha256", tmp_path / "cron.sha256"
    monkeypatch.setattr(A, "CANARY_REF", str(ref))
    monkeypatch.setattr(A, "CRON_STATE", str(state))
    out = {}
    def run(cmd):
        assert isinstance(cmd, A.reader.ReaderCommand)      # doar comenzi din enumerare
        if isinstance(out.get(cmd), Exception):
            raise out[cmd]
        return out.get(cmd, "")
    monkeypatch.setattr(A.reader, "run", run)
    return ref, state, out


def _sums(d):
    return "".join(f"{h}  {p}\n" for p, h in d.items())


def test_hash_diff():
    assert A.hash_diff({"/a": H1, "/b": H2}, {"/a": H3, "/c": H1}) == {
        "added": ["/c"], "removed": ["/b"], "changed": ["/a"]}


def test_canar_identic_cu_referinta(hashes):
    ref, _, out = hashes
    ref.write_text(_sums({"/usr/local/bin/soc-canary": H1, "/etc/cron.d/soc-canary": H2}))
    out[A.reader.ReaderCommand.CANARY_HASH] = _sums({"/usr/local/bin/soc-canary": H1, "/etc/cron.d/soc-canary": H2})
    run = _run()
    A.check_canary_hash(run)
    assert run.kinds == [] and not run.failed


def test_canar_modificat_e_critic(hashes):
    ref, _, out = hashes
    ref.write_text(_sums({"/usr/local/bin/soc-canary": H1, "/etc/cron.d/soc-canary": H2}))
    out[A.reader.ReaderCommand.CANARY_HASH] = _sums({"/usr/local/bin/soc-canary": H3, "/etc/cron.d/soc-canary": H2})
    inc = FakeES()
    run = _run(inc)
    A.check_canary_hash(run)
    assert run.kinds == ["canary_tampered:canary_hash"]
    assert inc.indexed[0][1]["severity"] == "critical"
    # referinta NU se actualizeaza singura: o scrie omul
    assert H1 in ref.read_text()


def test_canar_fara_referinta_nu_trece_drept_ok(hashes):
    run = _run()
    A.check_canary_hash(run)
    assert run.failed and run.kinds == ["check_failed:canary_ref"]


def test_cron_invata_apoi_raporteaza_o_data(hashes):
    _, state, out = hashes
    out[A.reader.ReaderCommand.CRON_HASH] = _sums({"/etc/crontab": H1, "/etc/cron.d/php": H2})
    run = _run()
    A.check_cron_hash(run)                       # prima rulare: invata, fara alerta
    assert run.kinds == [] and A.reader.parse_sha256sum(state.read_text()) == {
        "/etc/crontab": H1, "/etc/cron.d/php": H2}
    out[A.reader.ReaderCommand.CRON_HASH] = _sums({"/etc/crontab": H1, "/etc/cron.d/php": H2,
                                                   "/etc/cron.d/evil": H3})
    run = _run()
    A.check_cron_hash(run)
    assert run.kinds == ["cron_changed:cron"]
    run = _run()
    A.check_cron_hash(run)                       # aceeasi stare: raportat o singura data
    assert run.kinds == []


def test_cron_raspuns_gol_e_esec(hashes):
    with pytest.raises(A.reader.ReaderError):
        A.check_cron_hash(_run())


def test_main_hash_doar_la_10_minute_si_esecul_escaladeaza(monkeypatch, hashes):
    ref, _, out = hashes
    ref.write_text(_sums({"/usr/local/bin/soc-canary": H1}))
    out[A.reader.ReaderCommand.CANARY_HASH] = A.reader.ReaderError("DENIED de gate")
    for fn in ("check_services", "check_fleet_server", "check_backup", "check_canary", "check_streams",
               "check_orchestrator_cycles", "check_llm_probe", "check_es_health",
               "check_suricata_rules", "check_timer_units", "check_cycle_failures"):
        monkeypatch.setattr(A, fn, lambda *a, **k: None)
    monkeypatch.setattr(A, "TARGETS_ABSENT_FILE", "/nu/exista/targets-absent")   # gazdele sunt "prezente" aici
    monkeypatch.setattr(A, "_es", lambda: FakeES())
    monkeypatch.setattr(A, "write_heartbeat", lambda m, run: seen.append(run))
    monkeypatch.setattr(A, "_client", lambda var, req: FakeES())
    seen = []

    class T(datetime):
        @classmethod
        def now(cls, tz=None):
            return cls._t
    monkeypatch.setattr(A, "datetime", T)
    T._t = NOW.replace(minute=7)
    assert A.main() == 0 and seen[-1].kinds == []          # nu e minutul de hash
    T._t = NOW.replace(minute=10)
    out[A.reader.ReaderCommand.CRON_HASH] = _sums({"/etc/crontab": H1})
    assert A.main() == 1
    assert "check_failed:check_canar_hash" in seen[-1].kinds and seen[-1].failed


# --- pasul 7: orchestrator blocat / lent, sonda LLM tacuta ------------------------------

class _MetricsES:
    """Raspunde la _last_age_min (agregarea max) si la numararea ciclurilor lente."""
    def __init__(self, last: str | None, slow: int = 0):
        self.last, self.slow = last, slow

    def search(self, index, size=0, query=None, aggs=None, **kw):
        if aggs:
            return {"aggregations": {"last": {"value_as_string": self.last}}}
        return {"hits": {"total": {"value": self.slow}}}


def test_orchestrator_blocat_cand_ultimul_ciclu_e_vechi():
    run = _run()
    old = (run.now - timedelta(minutes=A.CYCLE_MAX_AGE_MIN + 1)).isoformat()
    A.check_orchestrator_cycles(_MetricsES(old), run)
    assert run.kinds == ["orchestrator_stalled:soc-orchestrator"]


def test_orchestrator_fara_niciun_ciclu_e_blocat():
    run = _run()
    A.check_orchestrator_cycles(_MetricsES(None), run)
    assert run.kinds == ["orchestrator_stalled:soc-orchestrator"]


def test_orchestrator_lent_si_normal():
    run = _run()
    A.check_orchestrator_cycles(_MetricsES(run.now.isoformat(), slow=A.SLOW_COUNT), run)
    assert run.kinds == ["orchestrator_slow:soc-orchestrator"]
    run = _run()
    A.check_orchestrator_cycles(_MetricsES(run.now.isoformat(), slow=A.SLOW_COUNT - 1), run)
    assert run.kinds == []


def test_sonda_llm_tacuta():
    run = _run()
    A.check_llm_probe(_MetricsES((run.now - timedelta(minutes=9)).isoformat()), run)
    assert run.kinds == ["probe_missing:soc-llm-probe"]
    run = _run()
    A.check_llm_probe(_MetricsES(run.now.isoformat()), run)
    assert run.kinds == []


# --- pasul 11: sanatatea Elasticsearch ------------------------------------------------

def _nodes(avail, total=100, heap=50):
    return {"nodes": {"n1": {"name": "es01", "fs": {"total": {"total_in_bytes": total,
                                                              "available_in_bytes": avail}},
                             "jvm": {"mem": {"heap_used_percent": heap}}}}}


def test_es_galben_e_normal_rosu_nu():
    assert A.es_health_problems({"status": "yellow"}, _nodes(85)) == []
    kinds = [k for k, _, _ in A.es_health_problems({"status": "red", "unassigned_shards": 3}, _nodes(85))]
    assert kinds == ["es_red"]


def test_es_disc_si_heap_peste_prag():
    probs = A.es_health_problems({"status": "green"}, _nodes(avail=15, heap=95))
    assert {k for k, _, _ in probs} == {"es_disk", "es_heap"}
    assert A.es_health_problems({"status": "green"}, _nodes(avail=25, heap=90)) == []


# --- pasul 12: vechimea regulilor Suricata --------------------------------------------

class _EsqlES:
    def __init__(self, values):
        self.values = values

    class _E:
        pass

    @property
    def esql(self):
        outer = self
        class Q:
            def query(self, query, format):
                assert "soc-suricata-update" in query and 'STARTS_WITH(message, "OK")' in query
                return {"values": outer.values}
        return Q()


def test_reguli_suricata_oprit_implicit(monkeypatch):
    monkeypatch.setattr(A, "SURICATA_RULES_CHECK", False)
    run = _run()
    A.check_suricata_rules(_EsqlES([]), run)
    assert run.kinds == []


def test_reguli_suricata_vechi_sau_lipsa(monkeypatch):
    monkeypatch.setattr(A, "SURICATA_RULES_CHECK", True)
    run = _run()
    A.check_suricata_rules(_EsqlES([]), run)
    assert run.kinds == ["suricata_rules_stale:suricata_rules"]
    run = _run()
    old = (run.now - timedelta(hours=30)).isoformat()
    A.check_suricata_rules(_EsqlES([[old]]), run)
    assert run.kinds == ["suricata_rules_stale:suricata_rules"]
    run = _run()
    A.check_suricata_rules(_EsqlES([[(run.now - timedelta(hours=3)).isoformat()]]), run)
    assert run.kinds == []


# ---------------- G8 rotatia cheilor, B1 testul de restore, 3.4 agentul (2026-11-03) ----------------

@pytest.mark.parametrize("s,days", [("2026-10-29", 1.375), ("2026-10-30T09:00:00Z", 0.0), ("", None),
                                    ("nu-e-data", None)])
def test_days_since(s, days):
    got = A.days_since(s, NOW)
    assert got == days if days is None else abs(got - days) < 1e-6


def test_rotatia_cheilor_ok_restanta_si_necunoscuta(monkeypatch):
    monkeypatch.setattr(A, "KEYS_ROTATED_ON", "2026-10-01")
    run = _run(); A.check_key_rotation(run); assert run.kinds == []
    monkeypatch.setattr(A, "KEYS_ROTATED_ON", "2026-07-01")
    run = _run(); A.check_key_rotation(run); assert run.kinds == ["key_rotation_overdue:keys"]
    monkeypatch.setattr(A, "KEYS_ROTATED_ON", "")        # necunoscut = raportat, nu tacut (R9)
    run = _run(); A.check_key_rotation(run); assert run.kinds == ["key_rotation_overdue:keys"]


def test_restore_stamp(monkeypatch, tmp_path):
    st = tmp_path / "stamp"
    monkeypatch.setattr(A, "RESTORE_STAMP", str(st))
    run = _run(); A.check_restore_test(run); assert run.kinds == ["restore_test_stale:restore_test"]
    st.write_text("2026-10-20T03:00:00Z\n"); run = _run(); A.check_restore_test(run); assert run.kinds == []
    st.write_text("2026-09-01T03:00:00Z\n"); run = _run(); A.check_restore_test(run)
    assert run.kinds == ["restore_test_stale:restore_test"]


def test_agent_problems():
    ok = {"status": "online", "last_checkin": (NOW - timedelta(minutes=1)).isoformat()}
    assert A.agent_problems([ok], NOW) == []
    assert A.agent_problems([], NOW) == ["niciun agent inrolat cu acest nume"]
    bad = A.agent_problems([{"status": "offline", "last_checkin": (NOW - timedelta(minutes=30)).isoformat()}], NOW)
    assert bad == ["status=offline", "ultimul check-in acum 30 min"]
    assert A.agent_problems([{"status": "online"}], NOW) == ["fara check-in"]


def test_agent_sarit_fara_cheie_si_critic_cand_e_offline(monkeypatch):
    monkeypatch.setattr(A, "KIBANA_FLEET_API_KEY", "")
    run = _run(); A.check_agent(run); assert run.kinds == [] and "agent_ok" not in run.ages
    monkeypatch.setattr(A, "KIBANA_FLEET_API_KEY", "k")
    monkeypatch.setattr(A.requests, "get", lambda *a, **k: R(body={"items": [{"status": "offline"}]}))
    run = _run(); A.check_agent(run)
    assert run.kinds == ["agent_unhealthy:elastic-agent"] and run.ages["agent_ok"] == 0.0


# --- faza 22 L: CANARY_HOST ca parametru, nu in textul interogarii ----------------------------

def test_canary_host_intra_prin_params(monkeypatch):
    seen = {}

    class _ES:
        class esql:
            @staticmethod
            def query(query, params=None, format="json"):
                seen.update(query=query, params=params)
                return {"values": [["2026-11-05T10:00:00.000Z"]]}
    monkeypatch.setattr(A, "CANARY_HOST", 'web-prod" OR true')
    run = _run()
    A.check_canary(_ES(), run)
    assert "host.name == ?" in seen["query"] and 'web-prod" OR true' not in seen["query"]
    assert seen["params"] == ['web-prod" OR true']


# --- faza 28: gazdele-tinta absente, unitatile programate, ciclurile esuate ---------------------

def _main_cu_tot_inlocuit(monkeypatch, tmp_path, absent: bool):
    """main() cu fiecare verificare inlocuita de una care isi noteaza numele; intoarce (cod, nume, puls)."""
    called, beats = [], []
    for fn in ("check_services", "check_fleet_server", "check_agent", "check_backup", "check_canary",
               "check_streams", "check_suricata_rules", "check_canary_hash", "check_cron_hash",
               "check_orchestrator_cycles", "check_cycle_failures", "check_llm_probe", "check_es_health",
               "check_timer_units", "check_key_rotation", "check_restore_test"):
        monkeypatch.setattr(A, fn, lambda *a, _n=fn, **k: called.append(_n))
    marker = tmp_path / "targets-absent"
    if absent:
        marker.touch()
    monkeypatch.setattr(A, "TARGETS_ABSENT_FILE", str(marker))
    monkeypatch.setattr(A, "_es", lambda: FakeES())
    met = FakeES()
    monkeypatch.setattr(A, "_client", lambda var, req: met)

    class T(datetime):
        @classmethod
        def now(cls, tz=None):
            return NOW.replace(minute=10)                  # minutul verificarilor lente si al hash-urilor
    monkeypatch.setattr(A, "datetime", T)
    rc = A.main()
    beats = [d for i, d in met.indexed if d.get("type") == "integrity_check"]
    return rc, called, beats


WEB_PROD_CHECKS = {"check_agent", "check_backup", "check_canary", "check_streams", "check_suricata_rules",
                   "check_canary_hash", "check_cron_hash", "check_restore_test"}


def test_gazdele_absente_nu_mai_pagineaza_verificarile_web_prod(monkeypatch, tmp_path, izolat, caplog):
    import logging
    with caplog.at_level(logging.INFO, logger="soc.absence"):
        rc, called, beats = _main_cu_tot_inlocuit(monkeypatch, tmp_path, absent=True)
    assert rc == 0 and not WEB_PROD_CHECKS & set(called)
    # ce priveste es-node-1 ruleaza in continuare
    assert {"check_services", "check_fleet_server", "check_timer_units", "check_orchestrator_cycles",
            "check_cycle_failures", "check_llm_probe", "check_es_health", "check_key_rotation"} <= set(called)
    assert beats[-1]["targets_absent"] is True and beats[-1]["result"] == "ok" and izolat == []
    assert len([r for r in caplog.records if "declarate absente" in r.getMessage()]) == 1   # o singura linie


def test_cu_gazdele_prezente_verificarile_web_prod_ruleaza(monkeypatch, tmp_path):
    rc, called, beats = _main_cu_tot_inlocuit(monkeypatch, tmp_path, absent=False)
    assert rc == 0 and WEB_PROD_CHECKS <= set(called) and "targets_absent" not in beats[-1]


def test_interfata_de_etichetare_e_printre_serviciile_urmarite(monkeypatch):
    assert "soc-label-ui" in A.SERVICES
    monkeypatch.setattr(A, "SERVICES", ["soc-label-ui"])
    monkeypatch.setattr(A.subprocess, "run", lambda *a, **k: type("R", (), {"stdout": "failed\n"})())
    inc = FakeES()
    run = _run(inc)
    A.check_services(run)
    assert run.kinds == ["service_down:soc-label-ui"] and "Interfata de etichetare" in inc.indexed[0][1]["detail"]


def test_parse_timer_units():
    assert A.parse_timer_units(A.TIMER_UNITS_DEFAULT) == [("soc-tier3", 180), ("soc-learn", 180),
                                                          ("soc-learn-guard", 20), ("soc-learn-gold", 1560),
                                                          ("soc-exposure", 60)]      # faza 29
    assert A.parse_timer_units("") == [] and A.parse_timer_units(" , ") == []
    # intrarile gresite sunt sarite, cele bune raman (numele nu ajunge niciodata intr-un shell)
    assert A.parse_timer_units("soc-x:10, rau:5, soc-y, soc-z:abc, soc-w:0, soc-a;rm:5, ../x:1,soc-b:7") == \
        [("soc-x", 10), ("soc-b", 7)]


def test_last_success_ts():
    ok = {"LoadState": "loaded", "ActiveState": "inactive", "Result": "success", "ExecMainStatus": "0",
          "ExecMainExitTimestamp": "@1796212800"}
    assert A.last_success_ts(ok) == 1796212800
    for change in ({"ActiveState": "failed"}, {"ActiveState": "activating"}, {"Result": "exit-code"},
                   {"Result": "timeout"}, {"ExecMainStatus": "1"}, {"ExecMainExitTimestamp": ""},
                   {"ExecMainExitTimestamp": "n/a"}, {"ExecMainExitTimestamp": "@0"}):
        assert A.last_success_ts(ok | change) is None, change


def _units(monkeypatch, tmp_path, units="soc-learn:180"):
    monkeypatch.setattr(A, "TIMER_UNITS", units)
    monkeypatch.setattr(A, "UNITS_STATE", str(tmp_path / "units.json"))


def _props(ts, **k):
    return {"LoadState": "loaded", "ActiveState": "inactive", "Result": "success", "ExecMainStatus": "0",
            "ExecMainExitTimestamp": f"@{int(ts)}" if ts else ""} | k


def test_unitate_cu_rulare_reusita_recenta_e_ok_si_tinuta_minte(monkeypatch, tmp_path):
    import json
    _units(monkeypatch, tmp_path)
    run = _run()
    t = NOW.timestamp() - 30 * 60
    A.check_timer_units(run, show=lambda u: _props(t), boot=lambda n: None)
    assert run.kinds == [] and run.ages["unit_soc-learn"] == 30.0
    assert json.loads((tmp_path / "units.json").read_text())["soc-learn"]["ok"] == t
    # rularea urmatoare esueaza: ultima REUSITA ramane cea tinuta minte, deci inca nu e alerta
    run2 = A.Run(NOW + timedelta(minutes=60), FakeES())
    A.check_timer_units(run2, show=lambda u: _props(t + 3600, ActiveState="failed", Result="exit-code"),
                        boot=lambda n: None)
    assert run2.kinds == [] and run2.ages["unit_soc-learn"] == 90.0


def test_unitate_care_esueaza_mereu_ajunge_alerta(monkeypatch, tmp_path):
    _units(monkeypatch, tmp_path)
    t = NOW.timestamp() - 30 * 60
    A.check_timer_units(_run(), show=lambda u: _props(t), boot=lambda n: None)
    inc = FakeES()
    run = A.Run(NOW + timedelta(minutes=200), inc)
    A.check_timer_units(run, show=lambda u: _props(t + 9000, ActiveState="failed", Result="exit-code"),
                        boot=lambda n: None)
    assert run.kinds == ["unit_stale:soc-learn"]
    doc = inc.indexed[0][1]
    assert doc["kind"] == "unit_stale" and doc["threshold_min"] == 180 and "Result=exit-code" in doc["detail"]


def test_unitate_noua_nu_pagineaza_pe_loc_ci_dupa_un_prag_fara_reusita(monkeypatch, tmp_path):
    _units(monkeypatch, tmp_path)
    never = lambda u: _props(None)                                           # noqa: E731
    run = _run()
    A.check_timer_units(run, show=never, boot=lambda n: None)
    assert run.kinds == [] and run.ages["unit_soc-learn"] == 0.0             # abia urmarita
    run2 = A.Run(NOW + timedelta(minutes=181), FakeES())
    A.check_timer_units(run2, show=never, boot=lambda n: None)
    assert run2.kinds == ["unit_stale:soc-learn"]                            # timer oprit / nu a rulat niciodata


def test_timpul_cat_masina_a_fost_oprita_nu_se_numara(monkeypatch, tmp_path):
    _units(monkeypatch, tmp_path)
    t = NOW.timestamp() - 30 * 60
    A.check_timer_units(_run(), show=lambda u: _props(t), boot=lambda n: None)
    later = NOW + timedelta(days=2)                                          # masina oprita doua zile
    run = A.Run(later, FakeES())
    A.check_timer_units(run, show=lambda u: _props(None), boot=lambda n: n - 120)   # pornita acum 2 min
    assert run.kinds == [] and run.ages["unit_soc-learn"] == 2.0
    run2 = A.Run(later + timedelta(minutes=200), FakeES())
    A.check_timer_units(run2, show=lambda u: _props(None), boot=lambda n: n - 202 * 60)
    assert run2.kinds == ["unit_stale:soc-learn"]                            # nici dupa pornire nu a rulat


def test_unitate_neinstalata_si_stare_necitibila(monkeypatch, tmp_path):
    _units(monkeypatch, tmp_path, "soc-learn:180,soc-tier3:180")
    (tmp_path / "units.json").write_text("{stricat")                         # fisier de stare stricat: se reface

    def show(u):
        if u == "soc-learn":
            return {"LoadState": "not-found", "ActiveState": "inactive"}
        raise TimeoutError("systemctl")
    run = _run()
    A.check_timer_units(run, show=show, boot=lambda n: None)
    assert run.kinds == ["unit_stale:soc-learn", "check_failed:unit_soc-tier3"] and run.failed
    monkeypatch.setattr(A, "TIMER_UNITS", "")
    run2 = _run()
    A.check_timer_units(run2, show=show)
    assert run2.kinds == [] and not run2.failed                              # lista goala = verificare oprita


def test_unit_show_cere_momentele_ca_secunde_si_nu_trece_prin_shell(monkeypatch):
    seen = []

    def fake(argv, **k):
        seen.append((argv, k))
        return type("R", (), {"stdout": "LoadState=loaded\nActiveState=inactive\nResult=success\n"
                                          "ExecMainStatus=0\nExecMainExitTimestamp=@1796212800\n"})()
    monkeypatch.setattr(A.subprocess, "run", fake)
    assert A.last_success_ts(A.unit_show("soc-learn")) == 1796212800
    argv, k = seen[0]
    assert argv[:4] == ["systemctl", "show", "soc-learn.service", "--timestamp=unix"] and "shell" not in k


class _CycleES:
    def __init__(self, docs):
        self.docs, self.calls = docs, []

    def search(self, **k):
        self.calls.append(k)
        return {"hits": {"hits": [{"_source": d} for d in self.docs]}}


def test_cycle_failures_pur():
    assert A.cycle_failures([]) == (0, 0, "")
    assert A.cycle_failures([{"error": None, "consecutive_failures": 0}, {}]) == (0, 0, "")     # si documente vechi
    docs = [{"error": "TimeoutError: es:9200 secret", "consecutive_failures": 4}, {"error": "X: y", "consecutive_failures": 3}]
    assert A.cycle_failures(docs) == (4, 2, "TimeoutError")
    assert A.cycle_failures([{"consecutive_failures": True}, None, {"consecutive_failures": "5"}]) == (0, 0, "")


def test_sirul_de_cicluri_esuate_e_critic(izolat):
    inc = FakeES()
    run = _run(inc)
    es = _CycleES([{"error": "TimeoutError: detalii interne", "consecutive_failures": 3},
                   {"error": "TimeoutError: x", "consecutive_failures": 2}])
    A.check_cycle_failures(es, run)
    assert run.kinds == ["orchestrator_failing:cycle_streak"]
    doc = inc.indexed[0][1]
    assert doc["severity"] == "critical" and "TimeoutError" in doc["detail"] and "detalii interne" not in doc["detail"]
    q = es.calls[0]
    assert q["source"][:3] == ["@timestamp", "error", "consecutive_failures"] and q["size"] == A.CYCLE_ERROR_WINDOW
    assert set(q["source"][3:]) == {"llm_available", "deferred", "deferred_oldest_min"}    # faza 29
    assert {"term": {"type.keyword": "cycle"}} in q["query"]["bool"]["filter"]


def test_cicluri_esuate_intermitent_si_cicluri_sanatoase():
    run = _run()
    ok, bad = {"error": None, "consecutive_failures": 0}, {"error": "ValueError: x", "consecutive_failures": 1}
    A.check_cycle_failures(_CycleES([ok, bad, ok, bad, ok, bad]), run)
    assert run.kinds == ["orchestrator_failing:cycle_errors"]
    for docs in ([ok] * 10, [bad, ok, ok, bad], [], [{}] * 5):            # un esec izolat nu pagineaza
        run2 = _run()
        A.check_cycle_failures(_CycleES(docs), run2)
        assert run2.kinds == [], docs

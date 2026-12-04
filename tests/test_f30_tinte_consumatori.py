"""Faza 30 (tinte): consumatorii gazdelor monitorizate. Cu config-ul din depozit totul e exact ca
inainte (web-prod); cu Srv-Web1 in config/targets.yml interogarile si listele il contin, ca termeni."""
import os
from datetime import datetime, timedelta, timezone

import pytest
import yaml

from elasticlab.core import honeytokens
from elasticlab.core import monitored as M
from elasticlab.ops import absence_check as A
from elasticlab.ops import notify
from elasticlab.tier1 import behavioral_rules as B
from elasticlab.tier2 import elastic_tools as E
from elasticlab.tier2 import risk

from tests.test_f30_tinte_monitored import SRV, write_cfg

NOW = datetime(2026, 12, 4, 9, 10, tzinfo=timezone.utc)

OLD_OUTBOUND = (
    'network where host.name == "web-prod" and\n'
    '  event.type == "connection_attempted" and network.direction == "egress" and\n'
    '  not cidrmatch(destination.ip, "192.168.10.0/24") and\n'
    '  not destination.port in (53, 123)'
)


@pytest.fixture
def repo_cfg(monkeypatch):
    monkeypatch.delenv("WAF_TARGETS_CONFIG", raising=False)
    M._PROBLEM.clear()


@pytest.fixture
def srv_cfg(monkeypatch, tmp_path):
    p = write_cfg(tmp_path, SRV)
    monkeypatch.setenv("WAF_TARGETS_CONFIG", str(p))
    M._PROBLEM.clear()
    yield p
    M._PROBLEM.clear()


class _SearchES:
    def __init__(self, hits=()):
        self.calls, self.hits = [], list(hits)

    def search(self, **kw):
        self.calls.append(kw)
        return {"hits": {"hits": self.hits}}


def _no_whitelist(monkeypatch, tmp_path):
    monkeypatch.setattr(B, "WHITELIST_FILE", tmp_path / "nu-exista.json")


# ---------------- implicit = ca inainte ----------------

def test_implicit_constantele_modulelor_sunt_web_prod(repo_cfg):
    from elasticlab.extras import build_whitelists, nday_watch, static_triage, wp_inventory
    from elasticlab.eval import coverage
    from elasticlab.ops import reader
    from elasticlab.store import cases
    from elasticlab.tier3 import tier3
    for mod, attr, var in ((cases, "MONITORED_HOST", "MONITORED_HOST"), (A, "CANARY_HOST", "CANARY_HOST"),
                           (nday_watch, "HOST", "NDAY_HOST"), (wp_inventory, "HOST", "WP_HOST"),
                           (build_whitelists, "HOST", "BWL_HOST"), (static_triage, "HOST", "STATIC_HOST"),
                           (coverage, "HOST", "COVERAGE_HOST")):
        assert getattr(mod, attr) == os.environ.get(var, "web-prod"), (mod.__name__, attr)
    for mod, attr in ((reader, "TARGET"), (static_triage, "READER_TARGET")):
        assert getattr(mod, attr) == os.environ.get("SOC_READER_TARGET", "soc-reader@192.168.10.138")
    if "WP_SELF_IPS" not in os.environ:
        assert tier3.WP_SELF_IPS == ("192.168.10.138", "172.30.6.249", "127.0.0.1", "::1")


def test_implicit_ip_urile_proprii_ca_inainte(repo_cfg, monkeypatch):
    monkeypatch.delenv("WP_SELF_IPS", raising=False)
    monkeypatch.delenv("BENIGN_GEN_IPS", raising=False)
    assert {str(x) for x in honeytokens.known_own_ips()} == {
        "192.168.10.138", "172.30.6.249", "127.0.0.1", "::1", "192.168.10.150"}


def test_implicit_risk_filtreaza_term_web_prod(repo_cfg):
    es = _SearchES()
    risk.fetch_events(es, NOW)
    assert es.calls[0]["query"]["bool"]["filter"][0] == {"term": {"host.name": "web-prod"}}


def test_implicit_regula_de_iesire_neschimbata(repo_cfg, monkeypatch, tmp_path):
    _no_whitelist(monkeypatch, tmp_path)
    r = B.build_rules()["soc-webprod-new-outbound"]
    assert r["query"] == OLD_OUTBOUND
    assert r["name"] == "Comportament: web-prod a deschis o conexiune outbound noua"
    assert r["description"].startswith("web-prod a incercat")
    assert set(B.build_rules()) == set(B.RULES) == set(B.SEVERITY)


def test_implicit_sbom_drift_interogheaza_web_prod(repo_cfg, monkeypatch):
    es = _SearchES()
    monkeypatch.setattr(E, "ES", es)
    assert E.sweep_sbom_drift(1) == []
    assert [c["query"] for c in es.calls] == [{"term": {"host.name": "web-prod"}}]


# ---------------- cu Srv-Web1 in config ----------------

def test_srv_risk_toate_gazdele_ca_termeni(srv_cfg):
    es = _SearchES()
    risk.fetch_events(es, NOW)
    assert es.calls[0]["query"]["bool"]["filter"][0] == {
        "terms": {"host.name": ["srv-web1", "srv-db", "srv-ca"]}}
    es = _SearchES()
    risk.fetch_events(es, NOW, host="srv-db")          # gazda explicita: ca inainte, un term
    assert es.calls[0]["query"]["bool"]["filter"][0] == {"term": {"host.name": "srv-db"}}


def test_srv_sbom_drift_doar_gazdele_cu_senzor(srv_cfg, monkeypatch):
    es = _SearchES()
    monkeypatch.setattr(E, "ES", es)
    E.sweep_sbom_drift(1)
    assert [c["query"] for c in es.calls] == [{"term": {"host.name": "srv-web1"}}]


def test_srv_regula_de_iesire(srv_cfg, monkeypatch, tmp_path):
    _no_whitelist(monkeypatch, tmp_path)
    r = B.build_rules()["soc-webprod-new-outbound"]
    q = r["query"]
    assert q.startswith('network where host.name == "srv-web1" and\n') and "web-prod" not in q
    # conexiunile spre celelalte gazde monitorizate (Srv-DB) nu sunt iesiri
    assert 'not destination.ip in ("192.168.10.170", "172.30.6.249", "192.168.20.108", "192.168.30.209")' in q
    assert "srv-web1" in r["name"] and "web-prod" not in r["name"]


def test_srv_regula_de_iesire_mai_multe_gazde_web(monkeypatch, tmp_path):
    d = {"monitored": [{"host_name": "srv-web1", "ips": ["192.168.10.170"]},
                       {"host_name": "srv-web2", "ips": ["192.168.10.171"]},
                       {"host_name": "srv-db", "role": "db", "ips": ["192.168.20.108"]}]}
    monkeypatch.setenv("WAF_TARGETS_CONFIG", str(write_cfg(tmp_path, d)))
    _no_whitelist(monkeypatch, tmp_path)
    q = B.build_rules()["soc-webprod-new-outbound"]["query"]
    assert q.startswith('network where host.name in ("srv-web1", "srv-web2") and\n')


def test_srv_ip_urile_proprii(srv_cfg, monkeypatch):
    monkeypatch.delenv("WP_SELF_IPS", raising=False)
    own = {str(x) for x in honeytokens.known_own_ips()}
    assert {"192.168.10.170", "172.30.6.249", "192.168.20.108"} <= own and "192.168.10.138" not in own
    assert "192.168.10.170" in risk.excluded_ips()
    # momeala atinsa de pe Srv-Web1 insusi = configurare gresita, nu intruziune
    alert = {"kibana.alert.rule.rule_id": next(iter(honeytokens.RULES)), "source.ip": "192.168.10.170"}
    assert honeytokens.is_config_error(alert)
    monkeypatch.setenv("WP_SELF_IPS", "10.9.9.9")       # mediul are prioritate
    assert "192.168.10.170" not in {str(x) for x in honeytokens.known_own_ips()}


def test_srv_monitored_host_al_cazurilor(srv_cfg, monkeypatch):
    monkeypatch.delenv("MONITORED_HOST", raising=False)
    assert M.env_or("MONITORED_HOST", M.primary_host) == "srv-web1"
    monkeypatch.setenv("MONITORED_HOST", "web-prod")
    assert M.env_or("MONITORED_HOST", M.primary_host) == "web-prod"


# ---------------- absence_check pe gazde ----------------

class _FakeES:
    def __init__(self):
        self.indexed = []

    def index(self, index, document):
        self.indexed.append((index, document))


@pytest.fixture
def izolat(monkeypatch, tmp_path):
    monkeypatch.setattr(notify, "_STATE", tmp_path / "dedup.json")
    sent = []
    monkeypatch.setattr(notify, "notify_human", lambda *a, **k: sent.append((a, k)) or True)
    return sent


def _main(monkeypatch, tmp_path):
    called: list[tuple[str, str | None]] = []
    for fn in ("check_services", "check_fleet_server", "check_agent", "check_backup", "check_canary",
               "check_streams", "check_suricata_rules", "check_canary_hash", "check_cron_hash",
               "check_orchestrator_cycles", "check_cycle_failures", "check_llm_probe", "check_es_health",
               "check_timer_units", "check_key_rotation", "check_restore_test"):
        monkeypatch.setattr(A, fn, lambda *a, _n=fn, **k: called.append((_n, k.get("host"), k.get("streams"))))
    monkeypatch.setattr(A, "TARGETS_ABSENT_FILE", str(tmp_path / "targets-absent"))
    monkeypatch.setattr(A, "_es", lambda: _FakeES())
    met = _FakeES()
    monkeypatch.setattr(A, "_client", lambda var, req: met)

    class T(datetime):
        @classmethod
        def now(cls, tz=None):
            return NOW.replace(minute=10)
    monkeypatch.setattr(A, "datetime", T)
    rc = A.main()
    beats = [d for _, d in met.indexed if d.get("type") == "integrity_check"]
    return rc, called, beats


def test_absence_implicit_verificarile_web_prod_ca_inainte(repo_cfg, monkeypatch, tmp_path, izolat):
    rc, called, beats = _main(monkeypatch, tmp_path)
    names = [c[0] for c in called]
    for fn in ("check_agent", "check_backup", "check_canary", "check_streams", "check_suricata_rules",
               "check_canary_hash", "check_cron_hash", "check_restore_test"):
        assert names.count(fn) == 1, fn
    # apelurile legacy nu primesc gazda explicita (folosesc CANARY_HOST / web-prod ca inainte)
    assert all(h is None for _, h, _ in called)
    assert rc == 0 and "targets_absent_hosts" not in beats[-1]


def test_absence_srv_dupa_senzori_si_gazda_absenta_sarita(srv_cfg, monkeypatch, tmp_path, izolat):
    rc, called, beats = _main(monkeypatch, tmp_path)
    by = {}
    for n, h, s in called:
        by.setdefault(n, []).append((h, s))
    assert [h for h, _ in by["check_agent"]] == ["srv-web1", "srv-db"]           # srv-ca absent
    assert [h for h, _ in by["check_streams"]] == ["srv-web1", "srv-db"]
    streams = {h: [x[0] for x in s] for h, s in by["check_streams"]}
    assert "suricata" not in streams["srv-web1"] and "defend_process" in streams["srv-web1"]
    # fara senzorii canary / backup / suricata / soc_reader: verificarile lor nu ruleaza
    for fn in ("check_canary", "check_backup", "check_suricata_rules", "check_canary_hash",
               "check_cron_hash", "check_restore_test"):
        assert fn not in by, fn
    assert rc == 0 and beats[-1]["targets_absent_hosts"] == ["srv-ca"]


def test_absence_global_targets_absent_sare_si_gazdele_din_config(srv_cfg, monkeypatch, tmp_path, izolat):
    (tmp_path / "targets-absent").touch()
    rc, called, beats = _main(monkeypatch, tmp_path)
    names = {c[0] for c in called}
    assert not names & {"check_agent", "check_streams", "check_canary", "check_backup"}
    assert beats[-1]["targets_absent"] is True


def test_absence_mai_multe_gazde_subiect_per_gazda(srv_cfg, izolat):
    """Doua gazde tacute: doua probleme distincte (dedup separat), ages_min cu sufix @gazda."""
    class ES:
        def search(self, index, size=0, query=None, aggs=None):
            return {"aggregations": {"last": {"value_as_string": None}}}
    run = A.Run(NOW, _FakeES())
    hosts = [h for h in M.hosts() if not h.absent]
    A.check_monitored_es(ES(), run, hosts, slow=False)
    assert "telemetry_silence:auditd@srv-web1" in run.kinds
    assert "telemetry_silence:auditd@srv-db" in run.kinds
    assert "telemetry_silence:all_streams@srv-db" in run.kinds
    assert "auditd@srv-web1" in run.ages and "auditd" not in run.ages
    assert run.tag == ""


def test_absence_o_singura_gazda_fara_sufix(monkeypatch, tmp_path, izolat):
    d = {"monitored": [{"host_name": "srv-web1", "ips": ["192.168.10.170"], "sensors": ["auditd"]}]}
    monkeypatch.setenv("WAF_TARGETS_CONFIG", str(write_cfg(tmp_path, d)))

    class ES:
        def __init__(self):
            self.queries = []

        def search(self, index, size=0, query=None, aggs=None):
            self.queries.append((index, query))
            return {"aggregations": {"last": {"value_as_string": None}}}
    es = ES()
    run = A.Run(NOW, _FakeES())
    A.check_monitored_es(es, run, list(M.hosts()), slow=False)
    assert run.kinds == ["telemetry_silence:auditd", "telemetry_silence:all_streams"]
    # gazda intra ca termen, nu in text
    assert es.queries == [("logs-auditd_manager.auditd-*", {"bool": {"filter": [
        {"term": {"host.name": "srv-web1"}},
        {"range": {"@timestamp": {"gte": "now-24h", "lte": "now+5m"}}}]}})]


def test_absence_config_invalid_pagineaza(monkeypatch, tmp_path, izolat):
    monkeypatch.setenv("WAF_TARGETS_CONFIG", str(write_cfg(tmp_path, {"monitored": [{"host_name": "a b"}]})))
    M._PROBLEM.clear()
    rc, called, beats = _main(monkeypatch, tmp_path)
    assert rc == 1 and "check_failed:targets_config" in beats[-1]["kinds"]
    assert "check_canary" in {c[0] for c in called}      # implicitul web-prod ruleaza in continuare
    M._PROBLEM.clear()

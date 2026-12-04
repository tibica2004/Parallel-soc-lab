"""Faza 30 (tinte): core/monitored.py — gazdele monitorizate din config/targets.yml.

Doua lumi: (1) config-ul din depozit (fara sectiunea `monitored:`) -> totul exact ca inainte
(web-prod); (2) un targets.yml cu Srv-Web1 / Srv-DB -> listele si interogarile le contin."""
import os
from pathlib import Path

import pytest
import yaml

from elasticlab.core import monitored as M
from elasticlab.ops import targets as T
from elasticlab.paths import REPO_ROOT

OLD_SELF_IPS = ("192.168.10.138", "172.30.6.249", "127.0.0.1", "::1")

SRV = {
    "schema_version": 1,
    "targets": [{"name": "srv-web1", "ip": "192.168.10.170"}],
    "monitored": [
        {"host_name": "srv-web1", "role": "web", "ips": ["192.168.10.170", "172.30.6.249"],
         "sensors": ["defend", "auditd", "syslog", "apache", "modsecurity", "fleet_agent", "sbom"],
         "waf_target": "srv-web1"},
        {"host_name": "srv-db", "role": "db", "ips": ["192.168.20.108"],
         "sensors": ["defend", "auditd", "syslog", "fleet_agent"]},
        {"host_name": "srv-ca", "role": "ca", "ips": ["192.168.30.209"], "sensors": ["defend"],
         "absent": True},
    ],
}


def write_cfg(tmp_path: Path, data) -> Path:
    p = tmp_path / "targets.yml"
    p.write_text(yaml.safe_dump(data), encoding="utf-8")
    return p


@pytest.fixture
def repo_cfg(monkeypatch):
    monkeypatch.delenv("WAF_TARGETS_CONFIG", raising=False)
    M._PROBLEM.clear()
    yield
    M._PROBLEM.clear()


@pytest.fixture
def srv_cfg(monkeypatch, tmp_path):
    p = write_cfg(tmp_path, SRV)
    monkeypatch.setenv("WAF_TARGETS_CONFIG", str(p))
    M._PROBLEM.clear()
    yield p
    M._PROBLEM.clear()


# ---------------- implicitul: config-ul din depozit = comportamentul de dinainte ----------------

def test_config_din_depozit_e_legacy_web_prod(repo_cfg):
    assert M.configured() == ()                      # sectiunea monitored: e doar comentata
    assert M.is_legacy() and M.hosts() == (M.LEGACY,)
    assert M.host_names() == ["web-prod"]
    for sensor in M.SENSORS:
        assert M.host_names(sensor=sensor) == ["web-prod"]
        assert M.primary_host(sensor=sensor) == "web-prod"
    assert M.primary_host() == "web-prod" and M.primary_host(role="db") == "web-prod"
    assert M.own_ips() == OLD_SELF_IPS
    assert M.reader_target() == "soc-reader@192.168.10.138"
    assert M.host_filter(M.host_names()) == {"term": {"host.name": "web-prod"}}
    assert M.problems() == []


def test_ops_targets_valideaza_tot_fisierul_din_depozit(repo_cfg):
    c = T.load(REPO_ROOT / "config" / "targets.yml")
    assert c.monitored == () and c.get("srv-web1") is not None


def test_fisier_lipsa_e_legacy(monkeypatch, tmp_path):
    monkeypatch.setenv("WAF_TARGETS_CONFIG", str(tmp_path / "nu-exista.yml"))
    M._PROBLEM.clear()
    assert M.hosts() == (M.LEGACY,) and M.problems() == []


def test_env_or_pastreaza_semantica_os_environ_get(monkeypatch):
    monkeypatch.delenv("F30_X", raising=False)
    assert M.env_or("F30_X", lambda: "din-config") == "din-config"
    monkeypatch.setenv("F30_X", "din-mediu")
    assert M.env_or("F30_X", lambda: "din-config") == "din-mediu"
    monkeypatch.setenv("F30_X", "")                  # pusa, dar goala: ca os.environ.get(var, implicit)
    assert M.env_or("F30_X", lambda: "din-config") == ""


# ---------------- cu Srv-Web1 in config ----------------

def test_srv_web1_in_config(srv_cfg):
    assert not M.is_legacy()
    assert M.host_names() == ["srv-web1", "srv-db", "srv-ca"]
    assert M.host_names(role="web") == ["srv-web1"] and M.host_names(role="db") == ["srv-db"]
    assert M.host_names(sensor="sbom") == ["srv-web1"] and M.host_names(sensor="canary") == []
    assert M.primary_host() == "srv-web1" and M.primary_host(sensor="canary") == "srv-web1"
    assert M.primary_host(role="db") == "srv-db"
    assert M.own_ips() == ("192.168.10.170", "172.30.6.249", "192.168.20.108", "192.168.30.209",
                           "127.0.0.1", "::1")
    # nicio gazda cu soc_reader: tinta veche (esueaza vizibil ca si azi, nu ghiceste alta masina)
    assert M.reader_target() == "soc-reader@192.168.10.138"
    assert M.host_filter(M.host_names()) == {"terms": {"host.name": ["srv-web1", "srv-db", "srv-ca"]}}
    c = T.load(srv_cfg)
    assert [h.host_name for h in c.monitored] == ["srv-web1", "srv-db", "srv-ca"]


def test_reader_target_din_senzor(monkeypatch, tmp_path):
    d = {"monitored": [{"host_name": "srv-web1", "ips": ["192.168.10.170"], "sensors": ["soc_reader"]}]}
    monkeypatch.setenv("WAF_TARGETS_CONFIG", str(write_cfg(tmp_path, d)))
    assert M.reader_target() == "soc-reader@192.168.10.170"


def test_cache_urmareste_fisierul(monkeypatch, tmp_path):
    p = write_cfg(tmp_path, SRV)
    monkeypatch.setenv("WAF_TARGETS_CONFIG", str(p))
    assert M.primary_host() == "srv-web1"
    d = {"monitored": [{"host_name": "srv-web2", "ips": ["192.168.10.171"]}]}
    p.write_text(yaml.safe_dump(d), encoding="utf-8")
    os.utime(p, ns=(1, 10**18))                      # alt mtime, sigur
    assert M.primary_host() == "srv-web2"


# ---------------- validare: nimic ignorat in tacere ----------------

@pytest.mark.parametrize("bad", [
    {"host_name": 'web-prod" or true'},              # ar iesi din sirul EQL
    {"host_name": "srv web1"},
    {"host_name": ""},
    {"host_name": "srv-web1", "sensors": ["necunoscut"]},
    {"host_name": "srv-web1", "role": "mail"},
    {"host_name": "srv-web1", "ips": ["nu-ip"]},
    {"host_name": "srv-web1", "cheie_noua": 1},       # extra=forbid
])
def test_intrari_invalide_sunt_respinse(bad):
    with pytest.raises(ValueError):
        M.validate_hosts([bad])


def test_host_name_duplicat_respins():
    with pytest.raises(ValueError, match="duplicat"):
        M.validate_hosts([{"host_name": "a"}, {"host_name": "a"}])


def test_waf_target_trebuie_sa_fie_aceeasi_masina():
    base = {"targets": [{"name": "srv-web1", "ip": "192.168.10.170"}]}
    with pytest.raises(ValueError, match="nu e in targets"):
        T.parse(base | {"monitored": [{"host_name": "x", "ips": ["192.168.10.170"], "waf_target": "srv-web9"}]})
    with pytest.raises(ValueError, match="lipseste din ips"):
        T.parse(base | {"monitored": [{"host_name": "x", "ips": ["192.168.10.99"], "waf_target": "srv-web1"}]})
    T.parse(base | {"monitored": [{"host_name": "x", "ips": ["192.168.10.170"], "waf_target": "srv-web1"}]})


def test_fisier_invalid_legacy_plus_problema_si_refuz_de_pornire(monkeypatch, tmp_path):
    p = write_cfg(tmp_path, {"monitored": [{"host_name": 'x"y'}]})
    monkeypatch.setenv("WAF_TARGETS_CONFIG", str(p))
    M._PROBLEM.clear()
    assert M.hosts() == (M.LEGACY,) and M.is_legacy()
    assert M.problems() and "invalid" in M.problems()[0]
    from elasticlab.apps import orchestrator
    import argparse
    out = orchestrator.startup_problems(argparse.Namespace(), env={"ES_WRITER_API_KEY": "k"})
    assert any("targets.yml" in x for x in out)
    # reparat -> problema dispare
    p.write_text(yaml.safe_dump(SRV), encoding="utf-8")
    os.utime(p, ns=(1, 10**18))
    assert M.primary_host() == "srv-web1" and M.problems() == []
    out = orchestrator.startup_problems(argparse.Namespace(), env={"ES_WRITER_API_KEY": "k"})
    assert not any("targets.yml" in x for x in out)


def test_cli_listeaza_gazdele(srv_cfg, capsys):
    assert T.main(["--fisier", str(srv_cfg)]) == 0
    out = capsys.readouterr().out
    assert "monitorizat srv-web1" in out and "ABSENT" in out

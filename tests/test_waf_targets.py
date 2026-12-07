"""Faza 29 (waf-livrare): config/targets.yml si incarcatorul lui (Pydantic, extra=forbid, "all")."""
import pytest
import yaml
from pydantic import ValidationError

from elasticlab.ops import targets as T
from elasticlab.paths import REPO_ROOT


def cfg(**kw):
    base = {"schema_version": 1, "soc_host": "192.168.10.121", "never_block": ["127.0.0.1"],
            "targets": [{"name": "srv-web1", "ip": "192.168.10.170", "enabled": True},
                        {"name": "srv-web2", "ip": "192.168.10.171", "enabled": False,
                         "never_block": ["10.0.0.0/8"]}]}
    base.update(kw)
    return T.parse(base)


def test_fisierul_din_depozit_se_incarca_si_srv_web1_e_dezactivat():
    c = T.load(REPO_ROOT / "config" / "targets.yml")
    w1 = c.get("srv-web1")
    assert w1 is not None and w1.ip == "192.168.10.170" and w1.enabled is False
    assert w1.waf == "modsecurity2" and w1.ssh_user == "soc-waf"
    # din 2026-12-07 SOC-ul ruleaza pe Srv-AISOC; es-node-1 (Elastic) ramane in never_block
    assert c.enabled() == [] and c.soc_host == "192.168.40.10"
    assert "192.168.10.121" in c.never_block
    # srv-web2/3 sunt doar exemple comentate
    assert [t.name for t in c.targets] == ["srv-web1"]


def test_difuzarea_all_ajunge_doar_la_tintele_activate():
    c = cfg()
    assert T.expand(c, "all") == ["srv-web1"]
    assert T.expand(c, "srv-web1") == ["srv-web1"]
    assert T.expand(c, "srv-web2") == []          # dezactivata
    assert T.expand(c, "srv-web9") == []          # necunoscuta
    assert T.rule_applies("all", "srv-web2") and T.rule_applies("srv-web2", "srv-web2")
    assert not T.rule_applies("srv-web1", "srv-web2")


def test_never_block_contine_soc_host_comune_si_ale_tintei_fara_dubluri():
    c = cfg(never_block=["127.0.0.1", "192.168.10.121"])
    assert T.never_block_for(c, "srv-web2") == ["192.168.10.121", "127.0.0.1", "10.0.0.0/8"]
    with pytest.raises(KeyError):
        T.never_block_for(c, "srv-web9")


@pytest.mark.parametrize("change", [
    {"extra": 1},                                                               # cheie necunoscuta
    {"schema_version": 2},
    {"soc_host": "nu-e-ip"},
    {"never_block": ["10.0.0.1/8"]},                                            # biti de host in CIDR
    {"targets": [{"name": "all", "ip": "192.168.10.1"}]},                       # nume rezervat
    {"targets": [{"name": "Srv_Web1", "ip": "192.168.10.1"}]},                  # nu respecta TARGET_RE
    {"targets": [{"name": "srv-web1", "ip": "192.168.10.1", "waf": "nginx"}]},
    {"targets": [{"name": "srv-web1", "ip": "192.168.10.1", "parola": "x"}]},   # extra=forbid
    {"targets": [{"name": "srv-web1", "ip": "192.168.10.1", "ssh_user": "root;id"}]},
    {"targets": [{"name": "a", "ip": "192.168.10.1"}, {"name": "a", "ip": "192.168.10.2"}]},
    {"targets": [{"name": "a", "ip": "192.168.10.1"}, {"name": "b", "ip": "192.168.10.1"}]},
])
def test_configurarea_invalida_e_respinsa(change):
    with pytest.raises((ValidationError, ValueError)):
        cfg(**change)


def test_fisier_gol_inseamna_fara_tinte(tmp_path):
    p = tmp_path / "t.yml"
    p.write_text("")
    assert T.load(p).targets == ()


def test_cli_never_block(tmp_path, capsys):
    p = tmp_path / "t.yml"
    p.write_text(yaml.safe_dump({"targets": [{"name": "srv-web1", "ip": "192.168.10.170"}],
                                 "never_block": ["::1"]}))
    assert T.main(["--fisier", str(p), "never-block", "srv-web1"]) == 0
    assert capsys.readouterr().out.strip() == "192.168.10.121,::1"
    assert T.main(["--fisier", str(p), "never-block", "srv-web9"]) == 2
    p.write_text("targets: [{name: x, ip: 1.2.3.4, enabled: da}]\n")
    assert T.main(["--fisier", str(p)]) == 2

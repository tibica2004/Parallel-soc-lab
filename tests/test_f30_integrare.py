"""Faza 30 (integrare): legatura dintre `monitored:` (tinte) si WAF_BLOCKABLE_NETS (waf-retele).
IP-urile gazdelor monitorizate sunt adrese proprii: o retea blocabila care le atinge e refuzata."""
import pytest

from elasticlab.ops import targets as T

CFG = T.parse({
    "soc_host": "192.168.10.121",
    "targets": [{"name": "srv-web1", "ip": "192.168.10.170"}],
    "monitored": [
        {"host_name": "srv-web1", "role": "web", "ips": ["192.168.10.170"], "sensors": ["defend"],
         "waf_target": "srv-web1"},
        {"host_name": "srv-db", "role": "db", "ips": ["10.20.0.8"], "sensors": ["defend"]},
    ],
})


def test_ip_urile_monitorizate_sunt_proprii():
    assert "10.20.0.8" in T.own_addresses(CFG, env={})


def test_retea_blocabila_peste_o_gazda_monitorizata_e_refuzata():
    with pytest.raises(ValueError):
        T.waf_ip_policy({"WAF_BLOCKABLE_NETS": "10.20.0.0/24"}, CFG)


def test_retea_de_laborator_separata_e_acceptata():
    T.waf_ip_policy({"WAF_BLOCKABLE_NETS": "10.10.0.0/24"}, CFG)

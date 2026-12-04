"""Faza 29 (waf-generare): randatorul ModSecurity 2 — fisiere de aur pentru fiecare sablon x mod,
refuzuri, determinism. Textele de aur au fost verificate o data intr-un container debian:stable-slim
cu apache2 2.4.71 + libapache2-mod-security2 2.9.11 + modsecurity-crs 3.3.7 (apache2ctl -t: Syntax OK
si test functional; docs/pasi/pas-29-waf-generare.md). Testul de aici NU ruleaza ModSecurity."""
from __future__ import annotations

import os
import re
from datetime import datetime, timezone
from pathlib import Path

import pytest

from elasticlab.contracts.waf import WafParams, WafTemplate as T, rule_ids_in_conf
from elasticlab.tier3 import waf_render as R

GOLDEN = Path(__file__).parent / "golden" / "waf"
PID = "w0123456789abcdef01234567"
EXP = datetime(2026, 12, 5, 12, 0, tzinfo=timezone.utc)
CASES = {
    T.BLOCK_SRC_IP: WafParams(src_ip="185.220.101.4"),
    T.BLOCK_PATH: WafParams(path="/wp-content/uploads/2026/12/s.php"),
    T.BLOCK_PATH_PREFIX: WafParams(path="/wp-content/plugins/vulnerabil/"),
    T.BLOCK_ARG_SQLI: WafParams(path="/index.php", arg="id"),
    T.BLOCK_ARG_XSS: WafParams(path="/", arg="s"),
    T.BLOCK_USER_AGENT: WafParams(user_agent_token="Gobuster"),
    T.RATE_LIMIT_PATH: WafParams(path="/my-account/login", limit_per_min=30),
    T.PROTECT_WP_LOGIN: WafParams(limit_per_min=10),
}


def test_catalogul_e_acoperit_complet():
    assert set(CASES) == set(T) == set(R.PHASE) == set(R.SEVERITY)


@pytest.mark.parametrize("template", list(T))
@pytest.mark.parametrize("mode", ["shadow", "enforce"])
def test_fisierele_de_aur(template, mode):
    rid = 9290001 + list(T).index(template)
    text = R.render(template, CASES[template], rid, mode, PID, expires_at=EXP)
    path = GOLDEN / f"{template.value}-{mode}.conf"
    if os.environ.get("WAF_GOLDEN_UPDATE") == "1":          # regenerare constienta, revizuita in git
        path.write_text(text, encoding="utf-8")
    assert text == path.read_text(encoding="utf-8")
    # proprietatile cerute fiecarei reguli
    first = text.splitlines()[0]
    assert f"id:{rid}," in first and f"phase:{R.PHASE[template]}," in first
    assert "tag:'soc-waf'" in first and f"msg:'soc-waf {PID}'" in first and "ver:'soc-waf/1'" in first
    assert f"severity:'{R.SEVERITY[template]}'" in first
    assert ("pass,log" in first and "deny" not in text) if mode == "shadow" else "deny,status:403,log" in first
    assert rule_ids_in_conf(text) == [rid]                    # un singur id, in intervalul rezervat
    assert R.sha256(text) == R.sha256(R.render(template, CASES[template], rid, mode, PID, expires_at=EXP))


def test_niciun_rx_construit_din_date_si_operatori_literali():
    for t, p in CASES.items():
        text = R.render(t, p, 9290001, "enforce", PID, expires_at=EXP)
        for op in re.findall(r'"(@\w+)', text):
            assert op in {"@ipMatch", "@lt", "@streq", "@beginsWith", "@detectSQLi", "@detectXSS",
                          "@contains", "@gt", "@rx"}, op
        if "@rx" in text:
            assert t is T.PROTECT_WP_LOGIN and f'"@rx {R.WP_LOGIN_RX}"' in text


def test_limitarea_de_rata_foloseste_colectia_ip_cu_expirare():
    for t in (T.RATE_LIMIT_PATH, T.PROTECT_WP_LOGIN):
        text = R.render(t, CASES[t], 9290007, "shadow", PID)
        assert "initcol:ip=%{REMOTE_ADDR}" in text and "setvar:ip.soc_waf_9290007=+1" in text
        assert "expirevar:ip.soc_waf_9290007=60" in text and 'SecRule IP:SOC_WAF_9290007 "@gt' in text


def test_blocarea_pe_ip_poarta_expirarea_in_text():
    text = R.render(T.BLOCK_SRC_IP, CASES[T.BLOCK_SRC_IP], 9290001, "enforce", PID, expires_at=EXP)
    assert f'SecRule TIME_EPOCH "@lt {int(EXP.timestamp())}"' in text
    with pytest.raises(R.RenderError):
        R.render(T.BLOCK_SRC_IP, CASES[T.BLOCK_SRC_IP], 9290001, "enforce", PID)


@pytest.mark.parametrize("params", [
    WafParams.model_construct(path='/a"b'), WafParams.model_construct(path="/a\\b"),
    WafParams.model_construct(path="/a b"), WafParams.model_construct(path="/a%{tx.x}"),
    WafParams.model_construct(path="/a%2fb"), WafParams.model_construct(path="/a/../b"),
    WafParams.model_construct(path="//a"), WafParams.model_construct(path="/a'b"),
    WafParams.model_construct(path="/a,b"), WafParams.model_construct(path="relativ"),
    WafParams.model_construct(path="/a\nSecRuleEngine Off"),
])
def test_caile_nesigure_sunt_refuzate_nu_reparate(params):
    with pytest.raises(R.RenderError):
        R.render(T.BLOCK_PATH, params, 9290001, "shadow", PID)


def test_alte_refuzuri_ale_randatorului():
    with pytest.raises(R.RenderError):
        R.render(T.BLOCK_PATH, CASES[T.BLOCK_PATH], 9289999, "shadow", PID)          # in afara intervalului
    with pytest.raises(R.RenderError):
        R.render(T.BLOCK_PATH, CASES[T.BLOCK_PATH], 9290001, "shadow", "w-rau")
    with pytest.raises(R.RenderError):
        R.render(T.BLOCK_ARG_SQLI, WafParams.model_construct(path="/", arg="a|ARGS"), 9290001, "shadow", PID)
    with pytest.raises(R.RenderError):
        R.render(T.BLOCK_USER_AGENT, WafParams.model_construct(user_agent_token='x" "id:1'), 9290001, "shadow", PID)
    with pytest.raises(R.RenderError):
        R.render(T.BLOCK_SRC_IP, WafParams.model_construct(src_ip="1.2.3.4 or"), 9290001, "shadow", PID,
                 expires_at=EXP)
    with pytest.raises(R.RenderError):
        R.render(T.RATE_LIMIT_PATH, WafParams.model_construct(path="/x", limit_per_min=0), 9290001, "shadow", PID)
    with pytest.raises(ValueError):
        R.render(T.BLOCK_PATH, CASES[T.BLOCK_PATH], 9290001, "monitor", PID)


def test_modul_vine_din_stare_si_pachetul_e_in_ordinea_id():
    assert R.mode_for_state("enforce") is R.Mode.ENFORCE
    assert all(R.mode_for_state(s) is R.Mode.SHADOW for s in ("proposed", "approved", "shadow"))
    assert R.bundle_text([(9290002, "b\n"), (9290001, "a\n")]) == "a\nb\n"


def _waf_conf():
    """Validatorul livrarii (agentul waf-livrare): modulul din pachet dupa contopire, altfel copia."""
    try:
        from elasticlab.ops import waf_conf  # type: ignore[attr-defined]
    except ImportError:
        from tests import waf_conf_livrare as waf_conf
    return waf_conf


@pytest.mark.parametrize("template", list(T))
def test_aurul_trece_validarea_livrarii_si_retrogradarea_da_exact_umbra(template):
    """Livrarea revalideaza fiecare regula (lista alba de directive/actiuni/operatori, id-uri
    livrabile) si, sub SHADOW_MODE, retrogradeaza enforce -> pass,log printr-o transformare de text.
    Umbra randata aici trebuie sa fie IDENTICA cu enforce retrogradat."""
    wc = _waf_conf()
    shadow = (GOLDEN / f"{template.value}-shadow.conf").read_text(encoding="utf-8")
    enforce = (GOLDEN / f"{template.value}-enforce.conf").read_text(encoding="utf-8")
    rid = 9290001 + list(T).index(template)
    assert wc.validate_conf(shadow) == wc.validate_conf(enforce) == [rid]
    assert wc.blocking_ids(enforce) == [rid] and wc.blocking_ids(shadow) == []
    assert wc.downgrade(enforce) == shadow
    assert wc.downgrade(shadow) == shadow


def test_pachetul_intreg_trece_validarea_si_id_urile_tintei_sunt_refuzate():
    wc = _waf_conf()
    texts = [(9290001 + i, R.render(t, CASES[t], 9290001 + i, "enforce", PID, expires_at=EXP))
             for i, t in enumerate(T)]
    assert wc.validate_conf(R.bundle_text(texts)) == [r for r, _ in texts]
    assert R.render(T.BLOCK_PATH, CASES[T.BLOCK_PATH], R.RULE_ID_RENDER_MAX, "shadow", PID)
    for rid in (9299990, 9299998, 9299999):
        with pytest.raises(R.RenderError):
            R.render(T.BLOCK_PATH, CASES[T.BLOCK_PATH], rid, "shadow", PID)

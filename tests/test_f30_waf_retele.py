"""Faza 30 (waf-retele): WAF_BLOCKABLE_NETS — retelele private blocabile pe IP.

Implicit (lista goala) = regula fazei 29: niciun IP privat nu se blocheaza. Cu lista: doar IP-urile
din retelele declarate; loopback / link-local / multicast / nespecificat / rezervat niciodata;
never_block castiga mereu; retelele proprii SOC / tinte (config/targets.yml, HOST_IP, WP_SELF_IPS)
nu se pot declara (refuz la incarcare, cu motiv). Verificat in contract (context Pydantic), in
generare (tier3/waf.py), in ciclul de viata, la livrare (ops/waf_push.py) si in pagina /waf."""
from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone

import pytest
from pydantic import ValidationError

from elasticlab.contracts import waf as CW
from elasticlab.contracts.waf import WafParams, WafRule, WafState as S, WafTemplate as TT
from elasticlab.ops import targets as T
from elasticlab.ops import waf_conf as C
from elasticlab.ops import waf_push as P
from elasticlab.paths import REPO_ROOT
from elasticlab.tier3 import waf as WAF
from tests.waf_fakes import FakeES

NOW = datetime(2026, 12, 4, 12, 0, tzinfo=timezone.utc)
LAB = "10.10.0.0/24"
ATK = "10.10.0.220"
TCFG = T.parse({"soc_host": "192.168.10.121", "never_block": ["127.0.0.1", "::1"],
                "own_nets": ["192.168.10.0/24", "172.30.6.0/24"],
                "targets": [{"name": "srv-web1", "ip": "192.168.10.170", "enabled": True,
                             "never_block": ["10.10.0.5"]}]})


def cfg_with(nets: str = LAB, **env) -> WAF.WafConfig:
    pol = T.waf_ip_policy({"WAF_BLOCKABLE_NETS": nets, **env}, TCFG)
    return WAF.WafConfig(ip_policy=pol)


# ------------------------------------------------------------------ contractul

def test_implicit_ca_in_faza_29_niciun_ip_privat():
    for ip in (ATK, "192.168.10.170", "172.30.6.133", "fd00::1"):
        with pytest.raises(ValidationError) as e:
            WafParams(src_ip=ip)
        assert e.value.errors()[0]["type"] == CW.WAF_IP_ERROR
    assert WafParams(src_ip="185.220.101.4").src_ip == "185.220.101.4"
    assert CW.ip_block_refusal(ATK) is not None and CW.ip_block_refusal("185.220.101.4") is None


def test_contextul_permite_doar_retelele_declarate():
    ctx = CW.waf_context([LAB])
    assert WafParams.model_validate({"src_ip": ATK}, context=ctx).src_ip == ATK
    for ip in ("10.10.1.5", "192.168.10.170"):
        with pytest.raises(ValidationError):
            WafParams.model_validate({"src_ip": ip}, context=ctx)


@pytest.mark.parametrize("ip", ["127.0.0.1", "0.0.0.0", "169.254.1.1", "224.0.0.5", "240.0.0.1",
                                "255.255.255.255", "::1", "::", "fe80::1", "ff02::1"])
def test_clasele_refuzate_mereu_chiar_si_cu_context_sau_la_citire(ip):
    for ctx in (CW.waf_context([LAB]), CW.waf_read_context(), None):
        with pytest.raises(ValidationError):
            WafParams.model_validate({"src_ip": ip}, context=ctx)


def test_contextul_de_citire_valideaza_forma_nu_politica():
    assert WafParams.model_validate({"src_ip": ATK}, context=CW.waf_read_context()).src_ip == ATK
    with pytest.raises(ValidationError):
        WafParams.model_validate({"src_ip": "nu-e-ip"}, context=CW.waf_read_context())


def test_un_context_fabricat_cu_retea_prea_larga_nu_trece():
    with pytest.raises(ValidationError):
        WafParams.model_validate({"src_ip": ATK}, context={CW.WAF_CTX_BLOCKABLE_NETS: ("10.0.0.0/8",)})
    with pytest.raises(ValueError):
        CW.waf_context(["10.0.0.0/8"])


@pytest.mark.parametrize("raw,why", [
    ("10.0.0.0/8", "prea larga"), ("10.10.0.0/15", "prea larga"), ("fd00::/8", "prea larga"),
    ("10.10.0.1/24", "nu e o retea valida"), ("zece", "nu e o retea valida"),
    ("8.8.8.0/24", "nu e privata"), ("100.64.0.0/16", "nu e privata"),
    ("127.0.0.0/16", "atinge"), ("169.254.0.0/16", "atinge"), ("0.0.0.0/16", "atinge"),
    ("192.168.10.0/24", "proprie"), ("192.168.10.128/25", "proprie"), ("192.168.0.0/16", "proprie"),
    ("10.10.0.0/24 172.30.6.0/28", "proprie"),
])
def test_retele_refuzate_cu_motiv(raw, why):
    with pytest.raises(ValueError, match=why):
        CW.parse_blockable_nets(raw, ["192.168.10.121", "192.168.10.170", "192.168.10.0/24", "172.30.6.0/24"])


def test_retele_acceptate_si_canonice():
    assert CW.parse_blockable_nets("") == ()
    assert CW.parse_blockable_nets(None) == ()
    got = CW.parse_blockable_nets("10.10.0.0/24, 10.10.0.0/24 fd12:3456:789a::/48", ["192.168.10.0/24"])
    assert [str(n) for n in got] == ["10.10.0.0/24", "fd12:3456:789a::/48"]
    with pytest.raises(ValueError, match="prea multe"):
        CW.parse_blockable_nets(" ".join(f"10.{i}.0.0/16" for i in range(30)))


# ------------------------------------------------------------------ incarcarea (ops/targets)

def test_lista_goala_nu_citeste_fisierul_tintelor(tmp_path):
    pol = T.waf_ip_policy({"WAF_TARGETS_CONFIG": str(tmp_path / "lipsa.yml"), "NEVER_BLOCK_IPS": "1.2.3.4"})
    assert pol.nets == () and pol.never_block == ("1.2.3.4",)
    assert pol.refusal(ATK) and pol.refusal("1.2.3.4") == "never_block" and pol.refusal("5.6.7.8") is None


def test_lista_cu_fisierul_din_depozit():
    env = {"WAF_BLOCKABLE_NETS": LAB, "WAF_TARGETS_CONFIG": str(REPO_ROOT / "config" / "targets.yml")}
    pol = T.waf_ip_policy(env)
    assert pol.nets == (LAB,) and "192.168.10.121" in pol.never_block
    assert pol.refusal(ATK) is None and pol.refusal("10.10.1.1")
    # reteaua SOC-ului si a tintelor (own_nets din fisier) + IP-ul es-node-1 nu se pot declara
    for bad in ("192.168.10.0/24", "192.168.10.120/29", "192.168.20.0/24", "172.30.6.0/24"):
        with pytest.raises(ValueError, match="WAF_BLOCKABLE_NETS: .*proprie"):
            T.waf_ip_policy({**env, "WAF_BLOCKABLE_NETS": bad})


def test_fisier_lipsa_sau_mediul_propriu_refuza(tmp_path):
    with pytest.raises(ValueError, match="necitibil"):
        T.waf_ip_policy({"WAF_BLOCKABLE_NETS": LAB, "WAF_TARGETS_CONFIG": str(tmp_path / "x.yml")})
    for var in ("HOST_IP", "WP_SELF_IPS"):
        with pytest.raises(ValueError, match="proprie 10.10.0.9"):
            T.waf_ip_policy({"WAF_BLOCKABLE_NETS": LAB, var: "10.10.0.9"}, TCFG)
    with pytest.raises(ValueError, match="proprie 10.10.0.0/24"):
        T.waf_ip_policy({"WAF_BLOCKABLE_NETS": LAB},
                        T.parse({**TCFG.model_dump(mode="json"), "own_nets": [LAB]}))


def test_never_block_castiga_mereu():
    pol = T.waf_ip_policy({"WAF_BLOCKABLE_NETS": LAB, "NEVER_BLOCK_IPS": "10.10.0.7"}, TCFG)
    assert pol.refusal("10.10.0.5") == "never_block"            # lista tintei din targets.yml
    assert pol.refusal("10.10.0.7") == "never_block"            # NEVER_BLOCK_IPS
    assert pol.refusal(ATK) is None
    assert pol.refusal("nu-e-ip") == "IP invalid" and pol.refusal(None) == "fara IP"


def test_cli_retele(capsys, monkeypatch):
    f = str(REPO_ROOT / "config" / "targets.yml")
    monkeypatch.setenv("WAF_BLOCKABLE_NETS", LAB)
    assert T.main(["--fisier", f, "retele"]) == 0
    assert LAB in capsys.readouterr().out
    monkeypatch.setenv("WAF_BLOCKABLE_NETS", "192.168.10.0/24")
    assert T.main(["--fisier", f, "retele"]) == 2
    assert "proprie" in capsys.readouterr().err


# ------------------------------------------------------------------ generarea (tier3/waf.py)

def ip_rule_template_rule_id() -> str:
    return next(r for r, ts in WAF.RULE_TEMPLATES.items() if TT.BLOCK_SRC_IP in ts)


def test_generarea_respecta_lista():
    rid = ip_rule_template_rule_id()
    f = WAF.WebFact(verdict_id="v1", rule_id=rid, host="srv-web1", src_ip=ATK)
    cands, refused = WAF.candidates_from([f], WAF.WafConfig(), frozenset())
    assert not [c for c in cands if c.template is TT.BLOCK_SRC_IP]
    assert any(r["template"] == "block_src_ip" and "protejat" in r["reason"] for r in refused)
    cfg = cfg_with()
    cands, _ = WAF.candidates_from([f], cfg, frozenset())
    ipc = [c for c in cands if c.template is TT.BLOCK_SRC_IP]
    assert len(ipc) == 1 and ipc[0].params.src_ip == ATK
    rule, doc = WAF.build_rule(ipc[0], 9290001, NOW, cfg)
    assert f"@ipMatch {ATK}" in rule.rule_text and doc["params"]["src_ip"] == ATK
    # in afara retelei / benign cunoscut / never_block: refuzat
    assert WAF.ip_refusal("10.10.1.5", frozenset(), cfg)
    assert "benign" in WAF.ip_refusal(ATK, frozenset({ATK}), cfg)
    assert "never_block" in WAF.ip_refusal("10.10.0.5", frozenset(), cfg)


def test_never_block_din_mediu_castiga_la_generare(monkeypatch):
    monkeypatch.setenv("NEVER_BLOCK_IPS", ATK)
    assert "never_block" in WAF.ip_refusal(ATK, frozenset(), cfg_with())


def test_wafconfig_din_mediu_refuzat_e_vizibil_si_sigur():
    c = WAF.WafConfig.from_env({"WAF_BLOCKABLE_NETS": "10.0.0.0/8"})
    assert c.ip_policy.nets == () and "prea larga" in c.ip_policy_error
    assert WAF.ip_protection(ATK, c)                     # refuzat: nicio retea privata blocabila
    assert WAF.WafConfig.from_env({}).ip_policy_error is None


def active_doc(state="shadow", cfg=None):
    cfg = cfg or cfg_with()
    c = WAF.Candidate(TT.BLOCK_SRC_IP, WafParams.model_validate({"src_ip": ATK}, context=cfg.ctx()), "all",
                      verdict_ids=["v1"], src_ips=[ATK], count=1)
    _, d = WAF.build_rule(c, 9290001, NOW - timedelta(hours=2), cfg)
    if state != "proposed":
        d = WAF.apply_step(d, WAF.Step(S.SHADOW, "ana", "aprobata"), NOW - timedelta(hours=2), cfg)
    return d


def ctx(cfg):
    from elasticlab.tier3 import waf_autonomy as A
    return WAF.Ctx(now=NOW, cfg=cfg, shadow_gate=A.Gate(A.KIND_SHADOW, "off", False, "t"),
                   enforce_gate=A.Gate(A.KIND_ENFORCE, "off", False, "t"))


def test_ciclul_retrage_cand_reteaua_e_scoasa_din_lista():
    d = active_doc()
    assert WAF.decide(d, ctx(cfg_with())) is None                    # inca blocabil: nimic
    st = WAF.decide(d, ctx(WAF.WafConfig()))                         # lista golita de om
    assert st.to is S.ROLLED_BACK and "neblocabil" in st.reason
    out = WAF.apply_step(d, st, NOW, WAF.WafConfig())                # retragerea merge fara lista
    assert out["state"] == "rolled_back"
    with pytest.raises(ValueError):                                  # activarea nu
        WAF.apply_step(active_doc("proposed"), WAF.Step(S.SHADOW, "ana", "x"), NOW, WAF.WafConfig())
    p = active_doc("proposed")
    assert WAF.decide(p, ctx(WAF.WafConfig())).to is S.REJECTED


def test_aprobarea_omului_si_configurarea_refuzata():
    p = active_doc("proposed")
    es = FakeES()
    es.put("soc-waf-rules", p, id=p["proposal_id"])
    bad = WAF.WafConfig.from_env({"WAF_BLOCKABLE_NETS": "192.168.10.0/24",
                                  "WAF_TARGETS_CONFIG": str(REPO_ROOT / "config" / "targets.yml")})
    assert bad.ip_policy_error
    assert WAF.human_action(es, p["proposal_id"], "approve", "ana", NOW, bad)[0] == "configurare"
    assert WAF.human_action(es, p["proposal_id"], "approve", "ana", NOW, WAF.WafConfig())[0] == "protejat"
    assert es.docs("soc-waf-rules")[p["proposal_id"]]["state"] == "proposed"
    assert WAF.human_action(es, p["proposal_id"], "approve", "ana", NOW, cfg_with())[0] == "ok"
    assert es.docs("soc-waf-rules")[p["proposal_id"]]["state"] == "shadow"
    # respingerea / retragerea merg si cu configurarea refuzata
    assert WAF.human_action(es, p["proposal_id"], "rollback", "ana", NOW, bad)[0] == "ok"


def test_rularea_cu_configurare_refuzata_nu_schimba_nimic():
    es = FakeES()
    d = active_doc()
    es.put("soc-waf-rules", d, id=d["proposal_id"])
    before = dict(es.docs("soc-waf-rules"))
    rep = WAF.run(write=True, es=es, now=NOW, env={"WAF_BLOCKABLE_NETS": "10.0.0.0/8"})
    assert rep.errors and "prea larga" in rep.errors[0]
    assert es.docs("soc-waf-rules") == before


def test_previzualizarea_pachetului_exclude_ip_neblocabil():
    d = active_doc()
    _, _, n = WAF.bundle_preview([d], "srv-web1", cfg_with())
    assert n == 1
    text, _, n = WAF.bundle_preview([d], "srv-web1", WAF.WafConfig())
    assert n == 0 and text == ""


# ------------------------------------------------------------------ livrarea (ops/waf_push.py)

def wrule(ip=ATK, rid=9290001, state=S.ENFORCE):
    d = active_doc(cfg=cfg_with())
    r = WafRule.model_validate({k: v for k, v in d.items() if k in WafRule.model_fields},
                               context=CW.waf_read_context())
    return r.model_copy(update={"rule_id": rid, "state": state, "approved_by": "ana",
                                "params": WafParams.model_validate({"src_ip": ip}, context=CW.waf_read_context()),
                                "expires_at": NOW + timedelta(hours=10)})


def path_rule(rid=9290002):
    text = (f'SecRule REQUEST_FILENAME "@streq /x" '
            f"\"id:{rid},phase:1,deny,status:403,log,msg:'SOC WAF {rid}'\"")
    return WafRule(proposal_id=f"w{rid:024x}", rule_id=rid, target="all", template=TT.BLOCK_PATH,
                   params=WafParams(path="/x"), state=S.ENFORCE, created_at=NOW, approved_by="ana",
                   rule_text=text, rule_sha256=C.sha256_text(text))


def test_livrarea_reverifica_politica():
    r, ok = wrule(), path_rule()
    pol0 = T.waf_ip_policy({}, TCFG)
    pol = T.waf_ip_policy({"WAF_BLOCKABLE_NETS": LAB}, TCFG)
    assert [x.rule_id for x in P.select_rules([r, ok], "srv-web1", NOW, pol0)] == [9290002]
    assert [x.rule_id for x in P.select_rules([r, ok], "srv-web1", NOW, pol)] == [9290001, 9290002]
    nb = wrule("10.10.0.5", rid=9290003)                                # never_block al tintei
    assert P.ip_excluded(nb, pol) == "never_block"
    t = TCFG.get("srv-web1")
    p = P.plan_target(t, [r, ok, nb], P.TargetState(), mode_="on", shadow=False, kill=False, now=NOW, policy=pol)
    assert [x.rule_id for x in p.bundle.rules] == [9290001, 9290002] and p.excluded == [9290003]
    assert f"@ipMatch {ATK}" in p.bundle.conf_text and C.validate_conf(p.bundle.conf_text)


def test_citirea_documentelor_nu_aplica_politica_dar_valideaza_forma():
    class Es:
        def __init__(self, docs):
            self.d = docs

        def search(self, **kw):
            return {"hits": {"total": {"value": len(self.d)}, "hits": [{"_id": i, "_source": x}
                                                                      for i, x in enumerate(self.d)]}}
    d = wrule().model_dump(mode="json")
    assert [r.params.src_ip for r in P.read_active_rules(Es([d]))] == [ATK]
    bad = {**d, "params": {"src_ip": "127.0.0.1"}}
    with pytest.raises(P.PushError, match="nevalide"):
        P.read_active_rules(Es([bad]))


class Fake:
    def __init__(self, rules):
        self.rules, self.pushed, self.audits, self.metrics = list(rules), [], [], []

    def deps(self):
        def push(t, payload):
            b = json.loads(payload)
            self.pushed.append(b)
            return CW.WafApplyResult(target=t.name, serial=b["serial"], bundle_sha256=b["bundle_sha256"],
                                     outcome="applied", at=NOW, rules_count=len(b["rules"]))
        return P.Deps(read_rules=lambda: self.rules, push=push, audit=self.audits.append,
                      metric=self.metrics.append, notify=lambda *a: None)


def env(tmp_path, **kw):
    return {"WAF_PUSH_STATE": str(tmp_path / "s.json"), "WAF_KILL_FILE": str(tmp_path / "kill"),
            "SHADOW_MODE": "false", "WAF_PUSH": "on", **kw}


def test_rularea_livrarii_exclude_si_auditeaza(tmp_path):
    f = Fake([wrule(), path_rule()])
    assert P.run(env=env(tmp_path), now=NOW, cfg=TCFG, deps=f.deps()) == 0
    assert [r["rule_id"] for r in f.pushed[0]["rules"]] == [9290002]
    res = [a for a in f.audits if a["waf"]["phase"] == "result"][0]
    assert res["waf"]["excluded_ids"] == [9290001] and f.metrics[0]["waf"]["excluded_ip"] == 1
    f2 = Fake([wrule(), path_rule()])
    assert P.run(env=env(tmp_path / "b", WAF_BLOCKABLE_NETS=LAB), now=NOW, cfg=TCFG, deps=f2.deps()) == 0
    assert [r["rule_id"] for r in f2.pushed[0]["rules"]] == [9290001, 9290002]


def test_lista_refuzata_la_livrare_e_configurare_invalida_dar_kill_switch_merge(tmp_path):
    f = Fake([path_rule()])
    assert P.run(env=env(tmp_path, WAF_BLOCKABLE_NETS="192.168.10.0/24"), now=NOW, cfg=TCFG,
                 deps=f.deps()) == 2
    assert f.pushed == []
    st = {"srv-web1": {"serial": 3, "sha": "a" * 64, "pushed_sha": "a" * 64, "last_outcome": "applied"}}
    (tmp_path / "s.json").write_text(json.dumps(st))
    (tmp_path / "kill").write_text("")
    assert P.run(env=env(tmp_path, WAF_BLOCKABLE_NETS="192.168.10.0/24"), now=NOW, cfg=TCFG,
                 deps=f.deps()) == 0
    assert f.pushed[0]["rules"] == [] and f.pushed[0]["conf_text"] == ""


# ------------------------------------------------------------------ pagina /waf

def test_pagina_waf_arata_retelele_si_opreste_aprobarea(monkeypatch):
    from tests.test_waf_ui import login, make
    c, es, _, _ = make()
    p = active_doc("proposed")
    p["proposal_id"] = "w" + "f" * 24
    es.put("soc-waf-rules", p, id=p["proposal_id"])
    login(c)
    monkeypatch.setenv("WAF_TARGETS_CONFIG", str(REPO_ROOT / "config" / "targets.yml"))
    assert "niciuna" in c.get("/waf").text
    page = c.get(f"/waf/r/{p['proposal_id']}").text
    assert "IP-ul acum" in page and not re.search(r'action="[^"]*/approve"', page)
    monkeypatch.setenv("WAF_BLOCKABLE_NETS", LAB)
    assert LAB in c.get("/waf").text
    page = c.get(f"/waf/r/{p['proposal_id']}").text
    assert "IP-ul acum" not in page and re.search(r"/approve", page)
    monkeypatch.setenv("WAF_BLOCKABLE_NETS", "192.168.10.0/24")
    assert "WAF_BLOCKABLE_NETS refuzat" in c.get("/waf").text


# ------------------------------------------------------------------ defectul gasit de proba (CRS 3.3.5)

def test_scanner_prins_de_crs_se_propune_cand_crs_nu_blocheaza_singur():
    """913100 aduna doar scorul critic (5): cu pragul senzorului (20) sau al tranzitiei (10000) CRS
    jurnalizeaza scannerul, nu-l blocheaza -> regula SOC nu e o dublura. Cu pragul <= 5, e."""
    assert {"gobuster", "nuclei", "wfuzz", "zgrab"} <= WAF.CRS_SCANNER_TOKENS
    rid = next(r for r, ts in WAF.RULE_TEMPLATES.items() if TT.BLOCK_USER_AGENT in ts)
    f = WAF.WebFact(verdict_id="v1", rule_id=rid, host="srv-web1", ua_token="nikto")
    for thr, proposed in ((20, True), (10000, True), (5, False)):
        cands, refused = WAF.candidates_from([f], WAF.WafConfig(crs_threshold=thr), frozenset())
        got = [c.params.user_agent_token for c in cands if c.template is TT.BLOCK_USER_AGENT]
        assert got == (["nikto"] if proposed else []), thr
        assert proposed or any("CRS" in r["reason"] for r in refused)

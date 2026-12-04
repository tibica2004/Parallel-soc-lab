"""Faza 29 (waf-livrare): construirea si livrarea pachetelor WAF (ops/waf_push.py), fara retea si fara
Elasticsearch: cititorul, SSH-ul, auditul si metricile sunt injectate."""
import json
from datetime import datetime, timedelta, timezone

import pytest

from elasticlab.contracts.waf import WafApplyResult, WafBundle, WafParams, WafRule, WafState, WafTemplate
from elasticlab.ops import targets as T
from elasticlab.ops import waf_conf as C
from elasticlab.ops import waf_push as P

NOW = datetime(2026, 12, 4, 12, 0, tzinfo=timezone.utc)
CFG = T.parse({"targets": [{"name": "srv-web1", "ip": "192.168.10.170", "enabled": True},
                           {"name": "srv-web2", "ip": "192.168.10.171", "enabled": True},
                           {"name": "srv-web3", "ip": "192.168.10.172", "enabled": False}]})


def rule(rid, target="srv-web1", state=WafState.ENFORCE, path="/x", text=None, **kw):
    text = text or (f'SecRule REQUEST_FILENAME "@streq {path}" '
                    f"\"id:{rid},phase:1,deny,status:403,log,msg:'SOC WAF {rid}'\"")
    kw.setdefault("rule_sha256", C.sha256_text(text))
    return WafRule(proposal_id=f"w{rid:024x}", rule_id=rid, target=target, template=WafTemplate.BLOCK_PATH,
                   params=WafParams(path=path), state=state, created_at=NOW - timedelta(days=1),
                   approved_by="ana" if state in (WafState.ENFORCE, WafState.APPROVED) else None,
                   rule_text=text, **kw)


# ------------------------------------------------------------------ pachetul (pur)

def test_ordinea_hashul_si_difuzarea_all():
    rules = [rule(9290005), rule(9290001, target="all"), rule(9290003, target="srv-web2"),
             rule(9290002, state=WafState.PROPOSED), rule(9290004, state=WafState.EXPIRED)]
    sel = P.select_rules(rules, "srv-web1", NOW)
    assert [r.rule_id for r in sel] == [9290001, 9290005]
    b = P.build_bundle("srv-web1", sel, serial=1, now=NOW, shadow=False)
    assert isinstance(b, WafBundle) and b.bundle_sha256 == C.sha256_text(b.conf_text)
    assert C.validate_conf(b.conf_text) == [9290001, 9290005]
    assert b.conf_text == C.join_rules([r.rule_text for r in sel])          # fara SHADOW_MODE: neschimbat
    assert C.blocking_ids(b.conf_text) == [9290001, 9290005]
    assert [r.rule_id for r in P.select_rules(rules, "srv-web2", NOW)] == [9290001, 9290003]


def test_regula_expirata_nu_se_livreaza():
    r = rule(9290001, expires_at=NOW - timedelta(minutes=1))
    assert P.select_rules([r], "srv-web1", NOW) == []
    r2 = rule(9290002, expires_at=NOW + timedelta(hours=1))
    assert P.select_rules([r2], "srv-web1", NOW) == [r2]


def test_shadow_mode_retrogradeaza_tot_la_pass_log():
    sel = [rule(9290001), rule(9290002, state=WafState.SHADOW)]
    b = P.build_bundle("srv-web1", sel, serial=1, now=NOW, shadow=True)
    assert C.blocking_ids(b.conf_text) == [] and C.validate_conf(b.conf_text) == [9290001, 9290002]
    assert ",pass,log," in b.conf_text
    # regulile isi pastreaza textul si hash-ul originale (verificabile fata de soc-waf-rules)
    assert all(C.sha256_text(r.rule_text) == r.rule_sha256 for r in b.rules)


def test_regula_shadow_nu_blocheaza_nici_fara_shadow_mode():
    """Plasa de siguranta: o regula in starea shadow randata gresit cu deny e retrogradata oricum."""
    b = P.build_bundle("srv-web1", [rule(9290001, state=WafState.SHADOW), rule(9290002)], serial=1,
                       now=NOW, shadow=False)
    assert C.blocking_ids(b.conf_text) == [9290002]


def test_hash_gresit_al_unei_reguli_refuza_pachetul():
    bad = rule(9290001, rule_sha256="0" * 64)
    with pytest.raises(P.PushError, match="rule_sha256"):
        P.build_bundle("srv-web1", [bad], serial=1, now=NOW, shadow=False)


def test_textul_nepermis_al_unei_reguli_refuza_pachetul():
    bad = rule(9290001, text='SecRule ARGS "@rx x" "id:9290001,phase:1,ctl:ruleEngine=Off"')
    with pytest.raises(P.PushError, match="ctl"):
        P.build_bundle("srv-web1", [bad], serial=1, now=NOW, shadow=False)


def test_serialul_creste_doar_cand_se_schimba_continutul():
    t = CFG.get("srv-web1")
    st = P.TargetState()
    p1 = P.plan_target(t, [rule(9290001)], st, mode_="on", shadow=False, kill=False, now=NOW)
    assert p1.action == "push" and p1.bundle.serial == 1
    st.serial, st.sha, st.pushed_sha, st.last_outcome = 1, p1.bundle.bundle_sha256, p1.bundle.bundle_sha256, "applied"
    p2 = P.plan_target(t, [rule(9290001)], st, mode_="on", shadow=False, kill=False, now=NOW)
    assert p2.action == "nothing" and p2.bundle.serial == 1
    p3 = P.plan_target(t, [rule(9290001), rule(9290002)], st, mode_="on", shadow=False, kill=False, now=NOW)
    assert p3.action == "push" and p3.bundle.serial == 2


def test_kill_switch_livreaza_pachet_gol():
    t = CFG.get("srv-web1")
    st = P.TargetState(serial=4, sha="a" * 64, pushed_sha="a" * 64, last_outcome="applied")
    p = P.plan_target(t, [rule(9290001)], st, mode_="off", shadow=True, kill=True, now=NOW)
    assert p.action == "push" and p.bundle.rules == () and p.bundle.conf_text == ""
    assert p.bundle.serial == 5 and p.bundle.bundle_sha256 == P.EMPTY_SHA
    # deja gol si confirmat -> nimic; niciodata livrat (mod off) -> nimic
    st2 = P.TargetState(serial=5, sha=P.EMPTY_SHA, pushed_sha=P.EMPTY_SHA, last_outcome="applied")
    assert P.plan_target(t, [], st2, mode_="on", shadow=True, kill=True, now=NOW).action == "nothing"
    assert P.plan_target(t, [], P.TargetState(), mode_="off", shadow=True, kill=True, now=NOW).action == "nothing"


def test_ssh_fara_comanda_si_cu_verificarea_cheii_gazdei():
    argv = P.ssh_argv(CFG.get("srv-web1"), P.Path("/k"))
    assert argv[-1] == "soc-waf@192.168.10.170" and "-T" in argv
    assert "StrictHostKeyChecking=yes" in argv and "BatchMode=yes" in argv and "IdentitiesOnly=yes" in argv


def test_raspunsul_tintei_se_valideaza():
    ok = WafApplyResult(target="srv-web1", serial=1, bundle_sha256="a" * 64, outcome="applied", at=NOW,
                        rules_count=1).model_dump_json()
    assert P.parse_result(b"zgomot\n" + ok.encode() + b"\n", "srv-web1").outcome == "applied"
    with pytest.raises(P.PushError):
        P.parse_result(ok.encode(), "srv-web2")
    with pytest.raises(P.PushError):
        P.parse_result(b'{"outcome": "applied"}', "srv-web1")
    with pytest.raises(P.PushError):
        P.parse_result(b"", "srv-web1")


class FakeES:
    def __init__(self, docs, total=None):
        self.docs, self.total, self.calls = docs, total, []

    def search(self, **kw):
        self.calls.append(kw)
        return {"hits": {"total": {"value": self.total if self.total is not None else len(self.docs)},
                         "hits": [{"_id": str(i), "_source": d} for i, d in enumerate(self.docs)]}}


def test_citirea_regulilor_e_parametrizata_si_refuza_documente_nevalide():
    d = rule(9290001).model_dump(mode="json")
    es = FakeES([{**d, "@timestamp": NOW.isoformat()}])
    out = P.read_active_rules(es)
    assert [r.rule_id for r in out] == [9290001]
    q = es.calls[0]
    assert q["index"] == "soc-waf-rules" and q["query"]["bool"]["filter"][0]["terms"]["state"] == ["enforce", "shadow"]
    with pytest.raises(P.PushError, match="nevalide"):
        P.read_active_rules(FakeES([{**d, "rule_id": 5}]))
    with pytest.raises(P.PushError, match="citite doar"):
        P.read_active_rules(FakeES([d], total=9000))


# ------------------------------------------------------------------ rularea (dependinte false)

class Fake:
    def __init__(self, rules=(), outcome="applied", fail_push=False, fail_read=False, fail_audit=False):
        self.rules, self.outcome = list(rules), outcome
        self.fail_push, self.fail_read, self.fail_audit = fail_push, fail_read, fail_audit
        self.pushed, self.audits, self.metrics, self.notes, self.reads = [], [], [], [], 0

    def read(self):
        self.reads += 1
        if self.fail_read:
            raise P.PushError("soc-waf-rules: 403")
        return self.rules

    def push(self, t, payload):
        b = WafBundle.model_validate_json(payload)
        self.pushed.append((t.name, b))
        if self.fail_push:
            raise P.PushError(f"{t.name}: timeout SSH")
        return WafApplyResult(target=t.name, serial=b.serial, bundle_sha256=b.bundle_sha256,
                              outcome=self.outcome, at=NOW, rules_count=len(b.rules))

    def audit(self, doc):
        if self.fail_audit:
            raise RuntimeError("ES jos")
        self.audits.append(doc)

    def deps(self):
        return P.Deps(read_rules=self.read, push=self.push, audit=self.audit, metric=self.metrics.append,
                      notify=lambda *a: self.notes.append(a))


def env(tmp_path, **kw):
    e = {"WAF_PUSH_STATE": str(tmp_path / "state.json"), "WAF_KILL_FILE": str(tmp_path / "kill"),
         "SHADOW_MODE": "true"}
    e.update(kw)
    return e


def test_off_nu_face_nimic(tmp_path):
    f = Fake([rule(9290001)])
    assert P.run(env=env(tmp_path), now=NOW, cfg=CFG, deps=f.deps()) == 0
    assert f.reads == 0 and f.pushed == [] and f.audits == [] and f.metrics == []
    assert not (tmp_path / "state.json").exists()


def test_valoare_necunoscuta_pentru_waf_push(tmp_path):
    assert P.run(env=env(tmp_path, WAF_PUSH="da"), now=NOW, cfg=CFG, deps=Fake().deps()) == 2


def test_shadow_construieste_si_auditeaza_fara_livrare(tmp_path):
    f = Fake([rule(9290001, target="all")])
    assert P.run(env=env(tmp_path, WAF_PUSH="shadow"), now=NOW, cfg=CFG, deps=f.deps()) == 0
    assert f.pushed == []
    assert [a["waf"]["target"] for a in f.audits] == ["srv-web1", "srv-web2"]       # srv-web3 dezactivata
    assert {a["action_result"] for a in f.audits} == {"would_push"}
    assert f.metrics[0]["waf"]["would_push"] == 2 and f.metrics[0]["ok"] is True
    # a doua rulare, acelasi continut: niciun audit nou
    f.audits.clear()
    assert P.run(env=env(tmp_path, WAF_PUSH="shadow"), now=NOW, cfg=CFG, deps=f.deps()) == 0
    assert f.audits == []
    st = json.loads((tmp_path / "state.json").read_text())
    assert st["srv-web1"]["serial"] == 1 and st["srv-web1"]["pushed_sha"] is None


def test_on_livreaza_o_data_apoi_doar_la_schimbare(tmp_path):
    f = Fake([rule(9290001), rule(9290002, target="all")])
    assert P.run(env=env(tmp_path, WAF_PUSH="on"), now=NOW, cfg=CFG, deps=f.deps()) == 0
    assert sorted((n, b.serial) for n, b in f.pushed) == [("srv-web1", 1), ("srv-web2", 1)]
    web1 = dict(f.pushed)["srv-web1"]
    assert [r.rule_id for r in web1.rules] == [9290001, 9290002]
    assert C.blocking_ids(web1.conf_text) == []                       # SHADOW_MODE=true: pass,log
    assert [a["waf"]["phase"] for a in f.audits if a["waf"]["target"] == "srv-web1"] == ["intent", "result"]
    assert f.notes == []                                              # nimic care blocheaza
    f.pushed.clear()
    assert P.run(env=env(tmp_path, WAF_PUSH="on"), now=NOW, cfg=CFG, deps=f.deps()) == 0
    assert f.pushed == []
    f.rules.append(rule(9290003))
    assert P.run(env=env(tmp_path, WAF_PUSH="on"), now=NOW, cfg=CFG, deps=f.deps()) == 0
    assert [(n, b.serial) for n, b in f.pushed] == [("srv-web1", 2)]


def test_deny_doar_fara_shadow_mode_si_omul_e_anuntat(tmp_path):
    f = Fake([rule(9290001), rule(9290002, state=WafState.SHADOW)])
    assert P.run(env=env(tmp_path, WAF_PUSH="on", SHADOW_MODE="false"), now=NOW, cfg=CFG, deps=f.deps()) == 0
    b = dict(f.pushed)["srv-web1"]
    assert C.blocking_ids(b.conf_text) == [9290001]
    assert len(f.notes) == 1 and "srv-web1" in f.notes[0][0]


def test_kill_switch_scoate_regulile_chiar_in_modul_off(tmp_path):
    f = Fake([rule(9290001, target="all")])
    assert P.run(env=env(tmp_path, WAF_PUSH="on"), now=NOW, cfg=CFG, deps=f.deps()) == 0
    (tmp_path / "kill").touch()
    f.pushed.clear()
    reads = f.reads
    assert P.run(env=env(tmp_path, WAF_PUSH="off"), now=NOW, cfg=CFG, deps=f.deps()) == 0
    assert f.reads == reads                                           # nu citeste Elasticsearch
    assert {n for n, _ in f.pushed} == {"srv-web1", "srv-web2"}
    assert all(b.rules == () and b.conf_text == "" and b.serial == 2 for _, b in f.pushed)
    f.pushed.clear()
    assert P.run(env=env(tmp_path, WAF_PUSH="off"), now=NOW, cfg=CFG, deps=f.deps()) == 0
    assert f.pushed == []                                             # deja gol: nimic


def test_kill_switch_livreaza_golul_si_fara_audit(tmp_path):
    f = Fake([rule(9290001, target="all")])
    assert P.run(env=env(tmp_path, WAF_PUSH="on"), now=NOW, cfg=CFG, deps=f.deps()) == 0
    (tmp_path / "kill").touch()
    f.fail_audit, f.pushed = True, []
    assert P.run(env=env(tmp_path, WAF_PUSH="on"), now=NOW, cfg=CFG, deps=f.deps()) == 1   # esec vizibil
    assert len(f.pushed) == 2 and all(b.conf_text == "" for _, b in f.pushed)


def test_fara_audit_nu_se_livreaza(tmp_path):
    f = Fake([rule(9290001)], fail_audit=True)
    assert P.run(env=env(tmp_path, WAF_PUSH="on"), now=NOW, cfg=CFG, deps=f.deps()) == 1
    assert f.pushed == []


def test_hash_gresit_refuza_tinta_si_esueaza_unitatea(tmp_path):
    f = Fake([rule(9290001, rule_sha256="1" * 64), rule(9290002, target="srv-web2")])
    assert P.run(env=env(tmp_path, WAF_PUSH="on"), now=NOW, cfg=CFG, deps=f.deps()) == 1
    assert [n for n, _ in f.pushed] == ["srv-web2"]                   # cealalta tinta merge mai departe
    assert any(a["action_result"] == "refused" and a["waf"]["target"] == "srv-web1" for a in f.audits)
    assert f.metrics[0]["ok"] is False and f.metrics[0]["waf"]["failed"] == 1


def test_citirea_esuata_nu_livreaza_nimic(tmp_path):
    f = Fake([rule(9290001)], fail_read=True)
    assert P.run(env=env(tmp_path, WAF_PUSH="on"), now=NOW, cfg=CFG, deps=f.deps()) == 1
    assert f.pushed == [] and "403" in f.metrics[0]["error"]


def test_livrarea_esuata_se_reincearca_cu_acelasi_serial(tmp_path):
    f = Fake([rule(9290001)], fail_push=True)
    assert P.run(env=env(tmp_path, WAF_PUSH="on"), now=NOW, cfg=CFG, deps=f.deps()) == 1
    f.fail_push, f.pushed = False, []
    assert P.run(env=env(tmp_path, WAF_PUSH="on"), now=NOW, cfg=CFG, deps=f.deps()) == 0
    assert {b.serial for _, b in f.pushed} == {1}


@pytest.mark.parametrize("outcome,rc", [("rejected_serial", 1), ("configtest_failed", 1),
                                        ("kill_switch", 0), ("unchanged", 0)])
def test_rezultatul_tintei(tmp_path, outcome, rc):
    f = Fake([rule(9290001)], outcome=outcome)
    assert P.run(env=env(tmp_path, WAF_PUSH="on"), now=NOW, cfg=CFG, deps=f.deps()) == rc
    st = json.loads((tmp_path / "state.json").read_text())["srv-web1"]
    assert st["last_outcome"] == outcome
    assert (st["pushed_sha"] is not None) == (outcome == "unchanged")
    # kill switch local / esec: se reincearca la rularea urmatoare
    f.pushed.clear()
    P.run(env=env(tmp_path, WAF_PUSH="on"), now=NOW, cfg=CFG, deps=f.deps())
    assert bool(f.pushed) == (outcome != "unchanged")


def test_stare_corupta_nu_e_ghicita(tmp_path):
    (tmp_path / "state.json").write_text("{nu e json")
    f = Fake([rule(9290001)])
    assert P.run(env=env(tmp_path, WAF_PUSH="on"), now=NOW, cfg=CFG, deps=f.deps()) == 1
    assert f.pushed == []


def test_canarul_respecta_shadow_mode_si_kill_switch(tmp_path):
    f = Fake()
    cfg = T.parse({"targets": [{"name": "srv-web1", "ip": "192.168.10.170", "enabled": False}]})
    assert P.run_canary("srv-web1", "deny", env=env(tmp_path), now=NOW, cfg=cfg, deps=f.deps()) == 0
    b = f.pushed[-1][1]
    assert C.validate_conf(b.conf_text) == [P.CANARY_ID] and C.blocking_ids(b.conf_text) == []
    assert P.run_canary("srv-web1", "deny", env=env(tmp_path, SHADOW_MODE="false"), now=NOW, cfg=cfg,
                        deps=f.deps()) == 0
    assert C.blocking_ids(f.pushed[-1][1].conf_text) == [P.CANARY_ID] and f.pushed[-1][1].serial == 2
    assert all(a["waf"]["canary"] for a in f.audits)
    assert P.run_canary("srv-web1", "gol", env=env(tmp_path), now=NOW, cfg=cfg, deps=f.deps()) == 0
    assert f.pushed[-1][1].conf_text == "" and f.pushed[-1][1].serial == 3
    (tmp_path / "kill").touch()
    assert P.run_canary("srv-web1", "log", env=env(tmp_path), now=NOW, cfg=cfg, deps=f.deps()) == 1
    assert P.run_canary("srv-web9", "log", env=env(tmp_path), now=NOW, cfg=cfg, deps=f.deps()) == 2

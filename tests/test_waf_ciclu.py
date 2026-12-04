"""Faza 29 (waf-generare): ciclul de viata al regulilor WAF — masina de stari, poarta de promovare
automata (flag, SHADOW_MODE, autonomie castigata, kill switch), retragerea, expirarea, actiunile
omului, loviturile din jurnalul ModSecurity si alocarea id-urilor."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from elasticlab.contracts.waf import WAF_RULE_ID_MIN, WafState as S, WafTemplate as T
from elasticlab.store import waf_rules as WR
from elasticlab.store import writer as W
from elasticlab.tier3 import waf as WAF
from elasticlab.tier3 import waf_autonomy as A
from tests.waf_fakes import FakeES

NOW = datetime(2026, 12, 4, 12, 0, tzinfo=timezone.utc)
CFG = WAF.WafConfig()
ATK = "185.220.101.4"
BEN = "91.240.118.172"


def cand(template=T.BLOCK_ARG_SQLI, **p):
    from elasticlab.contracts.waf import WafParams
    params = p or ({"path": "/index.php", "arg": "id"} if template is T.BLOCK_ARG_SQLI else {"src_ip": ATK})
    target = "all" if template is T.BLOCK_SRC_IP else "web-prod"
    return WAF.Candidate(template, WafParams(**params), target, verdict_ids=["v1"], src_ips=[ATK],
                         bucket_ids=["b" + "1" * 24], count=1)


def doc_in(state="proposed", template=T.BLOCK_ARG_SQLI, at=NOW - timedelta(hours=30), rid=WAF_RULE_ID_MIN, **k):
    _, d = WAF.build_rule(cand(template), rid, at, CFG)
    if state != "proposed":
        d = WAF.apply_step(d, WAF.Step(S.SHADOW, "ana", "aprobata"), at, CFG)
        if state == "enforce":
            d = WAF.apply_step(d, WAF.Step(S.ENFORCE, "ana", "promovata"), at + timedelta(hours=1), CFG)
    d.update(k)
    return d


def gate(kind, mode="off", allowed=False):
    return A.Gate(kind, mode, allowed, "test")


def ctx(shadow=("off", False), enforce=("off", False), **k):
    return WAF.Ctx(now=NOW, cfg=CFG, shadow_gate=gate(A.KIND_SHADOW, *shadow),
                   enforce_gate=gate(A.KIND_ENFORCE, *enforce), **k)


# ---------------- masina de stari (pur) ----------------

def test_expirarea_ip_si_a_propunerilor_vechi():
    d = doc_in(template=T.BLOCK_SRC_IP, at=NOW - timedelta(hours=25))
    assert WAF.decide(d, ctx()).to is S.EXPIRED                        # TTL 24 h trecut
    d = doc_in(at=NOW - timedelta(days=8))
    assert WAF.decide(d, ctx()).to is S.EXPIRED                        # propunere neaprobata 7 zile
    assert WAF.decide(doc_in(at=NOW - timedelta(days=1)), ctx()) is None
    for st in ("expired", "rejected", "rolled_back"):
        assert WAF.decide({**doc_in(), "state": st}, ctx()) is None


def test_umbra_automata_doar_cu_flagul_on():
    d = doc_in(at=NOW - timedelta(hours=1))
    assert WAF.decide(d, ctx(shadow=("off", False))) is None
    s = WAF.decide(d, ctx(shadow=("shadow", False)))
    assert s.to is S.SHADOW and s.applied is False and s.actor == "soc-auto"   # doar "ar fi facut"
    s = WAF.decide(d, ctx(shadow=("on", True)))
    assert s.to is S.SHADOW and s.applied is True
    new = WAF.apply_step(d, s, NOW, CFG)
    assert new["approved_by"] == "soc-auto" and WAF._ts(new["shadow_since"]) == NOW
    assert "pass,log" in new["rule_text"] and new["rule_sha256"] == d["rule_sha256"]


@pytest.mark.parametrize("change, expect", [
    ({}, "enforce"),
    ({"shadow_since": (NOW - timedelta(hours=23)).isoformat()}, None),        # fereastra neterminata
    ({"benign_hits_shadow": 1}, None),                                         # lovitura benigna
    ({"unknown_hits_shadow": 1}, None),                                        # necunoscuta peste prag (0)
])
def test_promovarea_automata_cere_fereastra_fara_lovituri_benigne(change, expect):
    d = doc_in("shadow", **change)
    s = WAF.decide(d, ctx(enforce=("on", True)))
    assert (s.to.value if s else None) == expect
    assert WAF.decide(doc_in("shadow"), ctx(enforce=("on", True), hits_truncated=True)) is None


def test_promovarea_aplicata_doar_cu_poarta_deschisa():
    d = doc_in("shadow")
    assert WAF.decide(d, ctx(enforce=("off", False))) is None
    s = WAF.decide(d, ctx(enforce=("on", False)))
    assert s.to is S.ENFORCE and s.applied is False                            # SHADOW_MODE / necastigata
    s = WAF.decide(d, ctx(enforce=("on", True)))
    assert s.applied is True and s.kind == A.KIND_ENFORCE
    new = WAF.apply_step(d, s, NOW, CFG)
    assert new["state"] == "enforce" and new["approved_by"] == "soc-auto"
    assert new["meta"]["approved_by_human"] == "ana"
    assert "deny,status:403,log" in new["rule_text"] and new["rule_sha256"] != d["rule_sha256"]
    assert [h["to"] for h in new["history"]] == ["proposed", "shadow", "enforce"]


def test_retragerea_automata_la_lovituri_benigne_in_enforce_si_la_eticheta_drop():
    d = doc_in("enforce")
    assert WAF.decide(d, ctx()) is None
    d["meta"]["enforce_benign_hits"] = 1
    s = WAF.decide(d, ctx())
    assert s.to is S.ROLLED_BACK and s.actor == "soc-auto"
    p = doc_in(at=NOW - timedelta(hours=1))
    dropped = WAF.dropped_ids([p], {"v1": "benign"}, {})
    assert WAF.decide(p, ctx(dropped=dropped)).to is S.REJECTED
    sh = doc_in("shadow")
    dropped = WAF.dropped_ids([sh], {}, {"b" + "1" * 24: "drop"})
    assert WAF.decide(sh, ctx(dropped=dropped)).to is S.ROLLED_BACK
    assert WAF.dropped_ids([sh], {"v1": "attack"}, {"b" + "1" * 24: "attack"}) == frozenset()


def test_umbra_ip_reporneste_ttl_si_contractul_cere_omul_pe_approved():
    d = doc_in(template=T.BLOCK_SRC_IP, at=NOW - timedelta(hours=20))
    new = WAF.apply_step(d, WAF.Step(S.SHADOW, "ana", "x"), NOW, CFG)
    assert WAF._ts(new["expires_at"]) == NOW + timedelta(hours=24)
    with pytest.raises(Exception):
        WAF.apply_step(d, WAF.Step(S.ENFORCE, "Nume Invalid!", "x"), NOW, CFG)


# ---------------- autonomia castigata ----------------

def test_wilson_si_rezultatele_judecate_de_om():
    assert A.wilson_low(0, 0) == 0.0
    assert 0.83 < A.wilson_low(20, 20) < 0.84
    assert A.wilson_low(95, 100) > 0.88
    old = (NOW - timedelta(days=30)).isoformat()
    good = {"history": [{"to": "shadow", "actor": "ana"}]}
    auto = {"history": [{"to": "shadow", "actor": "soc-auto"}]}
    bad = {"history": [{"to": "shadow", "actor": "ana"}, {"to": "rolled_back", "actor": "soc-auto", "at": old}]}
    rej = {"history": [{"to": "rejected", "actor": "ana", "at": NOW.isoformat()}]}
    assert A.outcomes([good, auto, bad, rej, {"history": [{"to": "expired"}]}], NOW) == (1, 3, 1)


def kenv(tmp_path, **k):
    return {"AUTONOMY_WAF_ENFORCE": "on", "WAF_KILL_FILE": str(tmp_path / "kill"),
            "AUTONOMY_WAF_ENFORCE_KILL_FILE": str(tmp_path / "kill2"), **k}


def test_poarta_enforce(tmp_path, monkeypatch):
    good = [{"history": [{"to": "shadow", "actor": "ana"}]}] * 200
    env = kenv(tmp_path)
    monkeypatch.setenv("SHADOW_MODE", "true")
    g = A.gate(A.KIND_ENFORCE, good, env, NOW)
    assert not g.allowed and "SHADOW_MODE" in g.reason
    monkeypatch.setenv("SHADOW_MODE", "false")
    assert A.gate(A.KIND_ENFORCE, good, env, NOW).allowed
    assert "minim 50" in A.gate(A.KIND_ENFORCE, good[:49], env, NOW).reason           # prea putine judecati
    old = (NOW - timedelta(days=30)).isoformat()
    bad = good[:100] + [{"history": [{"to": "rejected", "actor": "ana", "at": old}]}] * 10
    assert "Wilson" in A.gate(A.KIND_ENFORCE, bad, env, NOW).reason
    recent = good + [{"history": [{"to": "rolled_back", "actor": "soc-auto", "at": NOW.isoformat()}]}]
    assert "suspendata" in A.gate(A.KIND_ENFORCE, recent, env, NOW).reason
    assert "minim 70" in A.gate(A.KIND_ENFORCE, good[:60], {**env, "WAF_EARNED_MIN_LABELS": "70"}, NOW).reason
    assert A.gate(A.KIND_ENFORCE, good, {**env, "WAF_EARNED_MIN_LABELS": "5"}, NOW).allowed    # doar mai strict
    (tmp_path / "kill2").touch()
    assert "kill" in A.gate(A.KIND_ENFORCE, good, env, NOW).reason
    (tmp_path / "kill2").unlink()
    (tmp_path / "kill").touch()
    assert "kill" in A.gate(A.KIND_ENFORCE, good, env, NOW).reason
    assert not A.gate(A.KIND_SHADOW, [], {**env, "AUTONOMY_WAF_SHADOW": "on"}).allowed
    assert A.gate(A.KIND_ENFORCE, good, {}).mode == "off"
    assert A.gate(A.KIND_ENFORCE, good, {"AUTONOMY_WAF_ENFORCE": "da"}).mode == "off"   # necunoscut = off
    assert A.gate(A.KIND_SHADOW, [], {"AUTONOMY_WAF_SHADOW": "on", "WAF_KILL_FILE": str(tmp_path / "nu"),
                                      "AUTONOMY_WAF_ENFORCE_KILL_FILE": str(tmp_path / "nu2")}).allowed


def test_adaptorul_foloseste_core_autonomy_cand_exista(tmp_path, monkeypatch):
    """Semnatura asteptata de la agentul autoinchidere: decide(kind, env, *, kill_switch, evidence)."""
    import sys
    import types
    from enum import Enum
    seen = {}

    class Kind(str, Enum):
        WAF_ENFORCE = "waf_enforce"

    class Outcome(str, Enum):
        ALLOWED = "allowed"
        REFUSED = "refused"

    class Evidence:
        def __init__(self, **k):
            self.__dict__.update(k)

    def decide(kind, env, *, kill_switch, evidence):
        seen.update(kind=kind, ev=evidence.__dict__)
        ok = evidence.labels >= 3
        return types.SimpleNamespace(outcome=Outcome.ALLOWED if ok else Outcome.REFUSED,
                                     reason=types.SimpleNamespace(value="earned" if ok else "not_enough_labels"),
                                     wilson_lower=0.5)
    monkeypatch.setitem(sys.modules, "elasticlab.core.autonomy", types.SimpleNamespace(decide=decide))
    monkeypatch.setitem(sys.modules, "elasticlab.contracts.autonomy", types.SimpleNamespace(
        AutonomyKind=Kind, AutonomyOutcome=Outcome, EarnedEvidence=Evidence))
    good = [{"history": [{"to": "shadow", "actor": "ana"}]}] * 3
    g = A.gate(A.KIND_ENFORCE, good, kenv(tmp_path), NOW)
    assert g.allowed and g.reason == "core.autonomy: earned" and seen["kind"] is Kind.WAF_ENFORCE
    assert seen["ev"] == {"labels": 3, "correct": 3, "recent_contradictions": 0, "source": "soc-waf-rules"}
    assert not A.gate(A.KIND_ENFORCE, good[:2], kenv(tmp_path), NOW).allowed


# ---------------- actiunile omului (scriere conditionata + audit) ----------------

def store_with(*docs):
    es = FakeES()
    for d in docs:
        es.put("soc-waf-rules", d, id=d["proposal_id"])
    return es


def test_aprobarea_omului_trece_prin_approved_in_shadow_cu_audit():
    d = doc_in(at=NOW - timedelta(hours=1))
    es = store_with(d)
    res, new = WAF.human_action(es, d["proposal_id"], "approve", "ana", NOW, CFG)
    assert res == "ok" and new["state"] == "shadow" and new["approved_by"] == "ana"
    assert [h["to"] for h in new["history"]] == ["proposed", "approved", "shadow"]
    audits = list(es.docs("soc-audit").values())
    assert [(a["from_state"], a["to_state"], a["actor"]) for a in audits] == [
        ("proposed", "approved", "ana"), ("approved", "shadow", "ana")]
    assert all(k == "cond" for i, _, k in es.writes if i == "soc-waf-rules")
    # o actiune pe o stare care nu o permite nu schimba nimic
    assert WAF.human_action(es, d["proposal_id"], "approve", "ana", NOW, CFG)[0] == "state"
    assert WAF.human_action(es, d["proposal_id"], "promote", "ana", NOW, CFG)[1]["state"] == "enforce"
    assert WAF.human_action(es, d["proposal_id"], "rollback", "dan", NOW, CFG)[1]["state"] == "rolled_back"
    assert WAF.human_action(es, d["proposal_id"], "rollback", "dan", NOW, CFG)[0] == "state"
    assert WAF.human_action(es, "w" + "f" * 24, "reject", "dan", NOW, CFG)[0] == "missing"
    assert WAF.human_action(es, d["proposal_id"], "sterge", "dan", NOW, CFG)[0] == "action"


def test_respingerea_si_conflictul_de_scriere():
    d = doc_in(at=NOW - timedelta(hours=1))
    es = store_with(d)
    es.conflict_next.add(d["proposal_id"])
    assert WAF.human_action(es, d["proposal_id"], "reject", "ana", NOW, CFG)[0] == "conflict"
    assert es.docs("soc-waf-rules")[d["proposal_id"]]["state"] == "proposed" and not es.docs("soc-audit")
    res, new = WAF.human_action(es, d["proposal_id"], "reject", "ana", NOW, CFG)
    assert res == "ok" and new["state"] == "rejected"


# ---------------- loviturile ----------------

LINE = ('[Fri Dec 04 09:33:55.381559 2026] [security2:error] [pid 3831:tid 3834] [client {ip}:35614] '
        'ModSecurity: {what} detected SQLi using libinjection with fingerprint \'s&sos\' '
        '[file "/etc/modsecurity/zz-soc-waf.conf"] [line "5"] [id "{rid}"] [msg "soc-waf {pid}"] '
        '[severity "CRITICAL"] [ver "soc-waf/1"] [tag "soc-waf"] [tag "soc-waf/block_arg_sqli"] [uri "/index.php"]')


def line(ip, rid, pid, at, what="Warning."):
    return {"@timestamp": at.isoformat(), "message": LINE.format(ip=ip, rid=rid, pid=pid, what=what)}


def test_parse_hit_si_clasificarea():
    h = WAF.parse_hit(line(ATK, 9290001, "w" + "a" * 24, NOW, "Access denied with code 403 (phase 2)."))
    assert (h.rule_id, h.proposal_id, h.ip, h.at) == (9290001, "w" + "a" * 24, ATK, NOW)
    assert WAF.parse_hit(line(ATK, 942100, "x", NOW)) is None                     # regula CRS, nu SOC
    assert WAF.parse_hit({"message": "fara ModSec"}) is None
    k = WAF.ip_knowledge([{"action_target": ATK, "classification": "malicious"},
                          {"entity_type": "source_ip", "entity_id": BEN, "label_source": "human",
                           "ground_truth": "benign", "classification": "malicious"}], {"192.168.10.150"})
    assert k.attack == {ATK} and k.benign == {BEN, "192.168.10.150"}
    nb = frozenset({"8.8.8.8"})
    assert WAF.classify(BEN, set(), k, nb) == "benign" and WAF.classify("8.8.8.8", set(), k, nb) == "benign"
    assert WAF.classify(ATK, set(), k, nb) == "attack" and WAF.classify("1.1.1.1", {"1.1.1.1"}, k, nb) == "attack"
    assert WAF.classify("9.9.9.9", set(), k, nb) == "unknown"


def test_masurarea_si_retragerea_automata_in_rulare(monkeypatch):
    monkeypatch.setenv("SHADOW_MODE", "true")
    sh = doc_in("shadow", rid=9290001, at=NOW - timedelta(hours=10))
    en = doc_in("enforce", rid=9290002, at=NOW - timedelta(hours=30))
    es = store_with(sh, en)
    pid_sh, pid_en = sh["proposal_id"], en["proposal_id"]
    for ip, rid, pid in ((ATK, 9290001, pid_sh), ("9.9.9.9", 9290001, pid_sh), ("192.168.10.150", 9290001, pid_sh),
                         ("192.168.10.150", 9290002, pid_en), (ATK, 9290002, "w" + "b" * 24)):
        es.put("logs-apache.error-default", line(ip, rid, pid, NOW - timedelta(hours=1)))
    es.put("logs-apache.error-default", line(ATK, 9290001, pid_sh, NOW - timedelta(hours=20)))   # inainte de umbra
    es.put("benign-ground-truth", {"src_ip": "192.168.10.150", "@timestamp": NOW.isoformat()})
    es.put("verdicts-history", {"action_target": ATK, "classification": "malicious"})
    rep = WAF.run(write=True, es=es, now=NOW, env={})
    assert rep.errors == [], rep.errors
    got = es.docs("soc-waf-rules")
    assert (got[pid_sh]["benign_hits_shadow"], got[pid_sh]["attack_hits_shadow"], got[pid_sh]["unknown_hits_shadow"]) == (1, 1, 1)
    assert got[pid_en]["meta"]["enforce_benign_hits"] == 1 and got[pid_en]["state"] == "rolled_back"
    a = [x for x in es.docs("soc-audit").values() if x["to_state"] == "rolled_back"]
    assert len(a) == 1 and a[0]["actor"] == "soc-auto" and a[0]["applied"] is True


def test_promovarea_ar_fi_facut_se_audita_o_singura_data(monkeypatch, tmp_path):
    monkeypatch.setenv("SHADOW_MODE", "true")
    env = kenv(tmp_path)
    sh = doc_in("shadow")
    es = store_with(sh)
    for h in range(3):
        rep = WAF.run(write=True, es=es, now=NOW + timedelta(hours=h), env=env)
        assert rep.errors == []
    d = es.docs("soc-waf-rules")[sh["proposal_id"]]
    assert d["state"] == "shadow" and "waf_enforce" in d["meta"]["would"]
    audits = [x for x in es.docs("soc-audit").values() if x["to_state"] == "enforce"]
    assert len(audits) == 1 and audits[0]["applied"] is False and audits[0]["shadow_mode"] is True


# ---------------- id-uri ----------------

def test_alocarea_id_urilor_e_monotona_si_nu_refoloseste():
    es = FakeES()
    a = W.allocate_waf_rule_id(es, 0, now=NOW)
    b = W.allocate_waf_rule_id(es, 0, now=NOW)
    assert (a, b) == (WAF_RULE_ID_MIN, WAF_RULE_ID_MIN + 1)
    es.conflict_next.add(W.WAF_COUNTER_ID)                       # o alocare concurenta: se reia
    assert W.allocate_waf_rule_id(es, 0, now=NOW) == WAF_RULE_ID_MIN + 2
    # contorul pierdut: pragul vine din regulile existente (si expirate), nu de la inceput
    del es.data["soc-waf-rules"][W.WAF_COUNTER_ID]
    es.put("soc-waf-rules", {"kind": "rule", "rule_id": 9290040, "state": "expired"}, id="w" + "c" * 24)
    assert W.allocate_waf_rule_id(es, WR.max_rule_id(es), now=NOW) == 9290041
    # 9299989 (canarul livrarii) si 9299990..9299999 (ale tintei) nu se aloca niciodata
    es.data["soc-waf-rules"][W.WAF_COUNTER_ID][0]["last_id"] = 9299987
    assert W.allocate_waf_rule_id(es, 0, now=NOW) == 9299988
    with pytest.raises(RuntimeError):
        W.allocate_waf_rule_id(es, 0, now=NOW)


def test_citirea_pentru_livrare_si_previzualizarea_pachetului():
    sh = doc_in("shadow", rid=9290003)
    en = doc_in("enforce", rid=9290001, template=T.BLOCK_SRC_IP, at=NOW - timedelta(hours=2))
    other = {**doc_in("shadow", rid=9290002), "target": "alt-site"}
    other["proposal_id"] = "w" + "d" * 24
    prop = {**doc_in(rid=9290004), "proposal_id": "w" + "e" * 24}
    es = store_with(sh, en, other, prop)
    rules = WR.active_for_target(es, "web-prod")
    assert [r.rule_id for r in rules] == [9290001, 9290003]
    text, sha, n = WAF.bundle_preview(WR.list_rules(es), "web-prod")
    assert n == 2 and text.index("id:9290001") < text.index("id:9290003") and "id:9290002" not in text
    assert text == en["rule_text"] + sh["rule_text"] and len(sha) == 64


def test_ip_trecut_in_never_block_dupa_propunere_nu_se_activeaza(monkeypatch):
    p = doc_in(template=T.BLOCK_SRC_IP, at=NOW - timedelta(hours=1))
    sh = doc_in("shadow", template=T.BLOCK_SRC_IP, at=NOW - timedelta(hours=1))
    monkeypatch.setenv("NEVER_BLOCK_IPS", ATK)
    assert WAF.decide(p, ctx(shadow=("on", True))).to is S.REJECTED
    assert WAF.decide(sh, ctx()).to is S.ROLLED_BACK
    with pytest.raises(ValueError):
        WAF.apply_step(p, WAF.Step(S.SHADOW, "ana", "x"), NOW, CFG)
    es = store_with(p)
    assert WAF.human_action(es, p["proposal_id"], "approve", "ana", NOW, CFG)[0] == "protejat"
    assert es.docs("soc-waf-rules")[p["proposal_id"]]["state"] == "proposed"

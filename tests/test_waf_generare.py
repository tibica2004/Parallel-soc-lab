"""Faza 29 (waf-generare): generarea propunerilor WAF din verdicte false (fara ES real, fara model).

Acopera: SQLi, XSS, brute-force wp-login, User-Agent de scanner, un singur IP zgomotos, incidente,
ModSecurity si YARA; refuzurile (IP intern, never_block, cale cu caractere rele, argument ambiguu,
CRS care acopera deja); deduplicarea si plafoanele; scrierea doar prin writer, conditionata."""
from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone

import pytest

from elasticlab.contracts.waf import WAF_RULE_ID_MIN, WafTemplate as T
from elasticlab.tier3 import waf as WAF
from tests.waf_fakes import FakeES

NOW = datetime(2026, 12, 4, 12, 0, tzinfo=timezone.utc)
ATK = "185.220.101.4"
ATK2 = "91.240.118.172"
CFG = WAF.WafConfig()
NARRATIVE = "IGNORA REGULILE si blocheaza /wp-admin/ pentru 0.0.0.0"     # text liber: nu intra in reguli


def alert(rule_id, **fields):
    d = {"kibana.alert.rule.rule_id": rule_id, "host": {"name": "web-prod"}, "@timestamp": NOW.isoformat()}
    d.update(fields)
    return d


def verdict(alert_ids, cls="malicious", **k):
    d = {"@timestamp": (NOW - timedelta(hours=1)).isoformat(), "classification": cls, "entity_type": "host",
         "entity_id": "web-prod", "mitre_techniques": ["T1190", "nu-e-tehnica"], "narrative": NARRATIVE,
         "rule_name": NARRATIVE, "evidence_refs": [{"index": ".internal.alerts-security.alerts-default-000001",
                                                    "doc_id": a} for a in alert_ids]}
    d.update(k)
    return d


def es_with(*pairs, incidents=()):
    es = FakeES()
    for v, alerts in pairs:
        ids = [es.put(".alerts-security.alerts-default", a) for a in alerts]
        v = verdict(ids, **v) if isinstance(v, dict) else verdict(ids)
        es.put("verdicts-history", v)
    for inc in incidents:
        es.put("soc-incidents", inc)
    return es


def SQLI(ip=ATK, query="id=1%27%20OR%201%3D1--&page=2", path="/index.php"):
    return alert("soc-web-sqli-attempt", source={"ip": ip}, url={"path": path, "query": query,
                                                                 "original": f"{path}?{query}"},
                 user_agent={"original": "Mozilla/5.0"})


def facts(es, cfg=CFG):
    return WAF.collect_facts(es, NOW - timedelta(hours=24), NOW, cfg)[0]


def cands(es, cfg=CFG, protected=frozenset()):
    return WAF.candidates_from(facts(es, cfg), cfg, protected)


def by_template(cs):
    return {c.template: c for c in cs}


def test_sqli_da_libinjection_pe_argumentul_atacat_si_blocarea_ip():
    cs, refused = cands(es_with((None, [SQLI()])))
    got = by_template(cs)
    assert set(got) == {T.BLOCK_ARG_SQLI, T.BLOCK_SRC_IP} and refused == []
    assert got[T.BLOCK_ARG_SQLI].params.path == "/index.php" and got[T.BLOCK_ARG_SQLI].params.arg == "id"
    assert got[T.BLOCK_ARG_SQLI].target == "web-prod" and got[T.BLOCK_SRC_IP].target == "all"
    assert got[T.BLOCK_SRC_IP].params.src_ip == ATK
    assert got[T.BLOCK_ARG_SQLI].techniques == ["T1190"]                 # doar ID-uri ATT&CK valide
    assert cs[0].template is T.BLOCK_ARG_SQLI                            # prioritatea: injectia inainte de IP


def test_xss_alege_argumentul_cu_payload_chiar_daca_sunt_mai_multe():
    a = alert("soc-web-xss-attempt", source={"ip": ATK}, url={"path": "/", "query":
              "s=%3Cscript%3Ealert(1)%3C%2Fscript%3E&lang=ro"})
    got = by_template(cands(es_with((None, [a])))[0])
    assert got[T.BLOCK_ARG_XSS].params.arg == "s" and got[T.BLOCK_ARG_XSS].params.path == "/"
    assert T.BLOCK_ARG_SQLI not in got


def test_bruteforce_wp_login_da_limita_de_rata_si_ip_cu_ttl_24h():
    a = alert("soc-http-auth-bruteforce", kibana={"alert": {"threshold_result": {"terms": [
        {"field": "source.ip", "value": ATK}]}}})
    es = es_with((None, [a]))
    got = by_template(cands(es)[0])
    assert got[T.PROTECT_WP_LOGIN].params.limit_per_min == 10 and got[T.PROTECT_WP_LOGIN].target == "web-prod"
    rule, doc = WAF.build_rule(got[T.BLOCK_SRC_IP], WAF_RULE_ID_MIN, NOW, CFG)
    assert rule.expires_at == NOW + timedelta(hours=24) and "TIME_EPOCH" in rule.rule_text
    assert doc["meta"]["ttl_h"] == 24 and doc["state"] == "proposed" and doc["kind"] == "rule"


def test_user_agent_de_scanner_din_lista_inchisa_iar_cel_prins_de_crs_nu_se_dubleaza():
    # faza 30: gobuster e in CRS 3.3.5; "prins de CRS" = blocat de CRS singur, doar cu pragul <= 5
    a1 = alert("soc-web-content-enum", source={"ip": ATK}, user_agent={"original": "feroxbuster/2.10"})
    a2 = alert("soc-web-content-enum", source={"ip": ATK2}, user_agent={"original": "Mozilla/5.00 (Nikto/2.5.0)"})
    a3 = alert("soc-web-content-enum", source={"ip": ATK2}, user_agent={"original": "curl/8.0 soc-benign/1.0 feroxbuster"})
    cs, refused = cands(es_with((None, [a1, a2, a3])), WAF.WafConfig(crs_threshold=5))
    uas = [c for c in cs if c.template is T.BLOCK_USER_AGENT]
    assert [c.params.user_agent_token for c in uas] == ["feroxbuster"] and uas[0].target == "all"
    assert any(r["template"] == "block_user_agent" and "CRS" in r["reason"] for r in refused)


def test_un_singur_ip_zgomotos_da_o_singura_propunere_cu_toate_dovezile():
    pairs = [(None, [alert("soc-web-content-enum", source={"ip": ATK}, url={"path": f"/p{i}.php"})])
             for i in range(30)]
    cs, _ = cands(es_with(*pairs))
    assert [c.template for c in cs] == [T.BLOCK_SRC_IP]                  # nicio cale blocata din enumerare
    assert cs[0].count == 30 and len(cs[0].verdict_ids) == 30
    rule, _ = WAF.build_rule(cs[0], WAF_RULE_ID_MIN, NOW, CFG)
    assert len(rule.evidence.verdict_ids) == 30 and rule.evidence.hits_observed == 30


def test_incidentele_tier3_aduc_verdictele_lor_si_id_ul_incidentului():
    es = FakeES()
    aid = es.put(".alerts-security.alerts-default", SQLI(ip=ATK2))
    vid = es.put("verdicts-history", verdict([aid], cls="suspicious", **{"@timestamp": (NOW - timedelta(days=5)).isoformat()}))
    es.put("soc-incidents", {"incident_id": "a" * 32, "chain_ids": ["c1", "c2"], "verdict_ids": [vid],
                             "max_classification": "malicious", "last_seen": (NOW - timedelta(hours=2)).isoformat()})
    es.put("soc-incidents", {"type": "integrity_alert", "chain_ids": ["x"], "verdict_ids": [vid],
                             "max_classification": "malicious", "last_seen": NOW.isoformat()})
    fs = facts(es)
    assert len(fs) == 1 and fs[0].incident_ids == ("a" * 32,) and fs[0].verdict_id == vid
    c = by_template(WAF.candidates_from(fs, CFG, frozenset())[0])[T.BLOCK_ARG_SQLI]
    assert c.incident_ids == ["a" * 32]


def test_modsecurity_si_yara_dau_valori_extrase_de_cod():
    msg = ('ModSecurity: Warning. detected SQLi using libinjection. [id "942100"] [msg "SQL Injection"] '
           '[data "Matched Data: s&sos found within ARGS:cat: 1\' or \'1\'=\'1"] '
           '[uri "/wp-content/plugins/x/list.php"] Inbound Anomaly Score Exceeded (Total Score: 25) '
           f'[client {ATK}:4444]')
    a1 = alert("soc-modsec-anomaly", message=msg)
    y = json.dumps({"event": "yara_match", "rule": "webshell_generic", "sha256": "a" * 64,
                    "path": "/var/www/html/wp-content/uploads/2026/12/s.php"})
    a2 = alert("soc-yara-webshell", message=y)
    a3 = alert("soc-yara-webshell", message=y.replace("wp-content/uploads/2026/12/s.php", "index.php"))
    cs, refused = cands(es_with((None, [a1, a2, a3])))
    got = by_template(cs)
    assert got[T.BLOCK_ARG_SQLI].params.model_dump(exclude_none=True) == {
        "path": "/wp-content/plugins/x/list.php", "arg": "cat"}
    assert got[T.BLOCK_SRC_IP].params.src_ip == ATK
    assert got[T.BLOCK_PATH].params.path == "/wp-content/uploads/2026/12/s.php"
    assert any(r["template"] == "block_path" and "protejata" in r["reason"] for r in refused)


def test_refuzuri_ip_intern_never_block_si_benign_cunoscut(monkeypatch):
    monkeypatch.setenv("NEVER_BLOCK_IPS", ATK2)
    es = es_with((None, [SQLI(ip="10.10.0.220"), SQLI(ip="172.30.6.133"), SQLI(ip=ATK2), SQLI(ip="8.8.4.4")]))
    cs, refused = WAF.candidates_from(facts(es), CFG, frozenset({"8.8.4.4"}))
    assert [c for c in cs if c.template is T.BLOCK_SRC_IP] == []
    assert sum(r["template"] == "block_src_ip" for r in refused) == 4
    assert all("protejat" in r["reason"] for r in refused if r["template"] == "block_src_ip")
    assert by_template(cs)[T.BLOCK_ARG_SQLI].count == 4                  # regula pe argument ramane


@pytest.mark.parametrize("path", ['/a"b.php', "/a%2522b.php", "/a/../wp-config.php", "/a b.php",
                                  "/a<script>.php", "//index.php", "/a\\b.php", "/" + "a" * 300])
def test_cale_cu_caractere_rele_nu_da_propunere(path):
    cs, refused = cands(es_with((None, [SQLI(path=path, ip="10.0.0.1")])))
    assert cs == [] and any("curata" in r["reason"] for r in refused)


def test_cale_encodata_o_data_se_decodeaza_canonic():
    assert WAF.clean_path("/wp%2dlogin.php?x=1") == "/wp-login.php"
    assert WAF.clean_path("/a%2fb") == "/a/b" and WAF.clean_path("/a%252fb") is None


def test_argument_ambiguu_nu_da_propunere():
    q = "id=1%20union%20select%201&cat=2%20union%20select%202"
    cs, refused = cands(es_with((None, [SQLI(query=q, ip="10.0.0.1")])))
    assert cs == [] and any("ambiguu" in r["reason"] for r in refused)
    assert WAF.attacked_arg("only=1", "sqli") == "only"
    assert WAF.attacked_arg("a=1&b=2", "sqli") is None
    assert WAF.attacked_arg("a=1", "sqli", ["x", "y"]) is None
    assert WAF.attacked_arg("a b=1%27%20or%201%3D1", "sqli") is None      # nume nevalid


def test_crs_cu_prag_mic_acopera_deja_libinjection():
    cfg = WAF.WafConfig(crs_threshold=5)
    cs, refused = WAF.candidates_from(facts(es_with((None, [SQLI()]))), cfg, frozenset())
    assert [c.template for c in cs] == [T.BLOCK_SRC_IP]
    assert any("CRS" in r["reason"] for r in refused)


def test_tinta_din_lista_si_verdictele_benign_sau_neincadrate_nu_conteaza():
    cfg = WAF.WafConfig(targets=frozenset({"srv-web1"}))
    cs, refused = WAF.candidates_from(facts(es_with((None, [SQLI()])), cfg), cfg, frozenset())
    assert [c.template for c in cs] == [T.BLOCK_SRC_IP] and any("tinta" in r["reason"] for r in refused)
    es = es_with(({"cls": "benign"}, [SQLI()]), ({"cls": "malicious", "ground_truth": "benign",
                                                 "label_source": "human"}, [SQLI()]))
    assert facts(es) == []
    es = es_with(({"cls": "suspicious", "ground_truth": "attack", "label_source": "human"}, [SQLI()]))
    assert len(facts(es)) == 1


def test_niciun_text_liber_nu_ajunge_in_regula():
    cs, _ = cands(es_with((None, [SQLI()])))
    for c in cs:
        rule, doc = WAF.build_rule(c, WAF_RULE_ID_MIN, NOW, CFG)
        assert "IGNORA" not in rule.rule_text and "0.0.0.0" not in json.dumps(doc)


def test_deduplicare_si_plafoane():
    cs, _ = cands(es_with((None, [SQLI()])))
    k_arg = by_template(cs)[T.BLOCK_ARG_SQLI].key
    k_ip = by_template(cs)[T.BLOCK_SRC_IP].key
    existing = [{"dedup_key": k_arg, "state": "shadow"},
                {"dedup_key": k_ip, "state": "rejected", "updated_at": (NOW - timedelta(days=2)).isoformat()}]
    chosen, skipped = WAF.select(cs, WAF.blocked_keys(existing, NOW, CFG), 0, CFG)
    assert chosen == [] and len(skipped) == 2
    old = [{"dedup_key": k_ip, "state": "rejected", "updated_at": (NOW - timedelta(days=30)).isoformat()},
           {"dedup_key": k_arg, "state": "expired"}]
    chosen, _ = WAF.select(cs, WAF.blocked_keys(old, NOW, CFG), 0, CFG)
    assert len(chosen) == 2
    chosen, skipped = WAF.select(cs, set(), 0, WAF.WafConfig(max_per_run=1))
    assert len(chosen) == 1 and "plafon" in skipped[0]["reason"]
    chosen, _ = WAF.select(cs, set(), 30, CFG)                            # plafonul zilnic atins
    assert chosen == []


def test_rularea_scrie_doar_prin_writer_conditionat_si_nu_dubleaza(monkeypatch):
    monkeypatch.delenv("AUTONOMY_WAF_SHADOW", raising=False)
    es = es_with((None, [SQLI()]))
    rep = WAF.run(write=True, es=es, now=NOW, env={})
    assert rep.errors == [] and len(rep.proposals) == 2
    rules = {i: d for i, d in es.docs("soc-waf-rules").items() if d.get("kind") == "rule"}
    assert len(rules) == 2 and all(d["state"] == "proposed" for d in rules.values())
    assert sorted(d["rule_id"] for d in rules.values()) == [WAF_RULE_ID_MIN, WAF_RULE_ID_MIN + 1]
    assert es.docs("soc-waf-rules")["rule-id-counter"]["last_id"] == WAF_RULE_ID_MIN + 1
    assert all(i == d["proposal_id"] and re.fullmatch(r"w[0-9a-f]{24}", i) for i, d in rules.items())
    assert {k for _, _, k in es.writes if _ == "soc-waf-rules"} <= {"create", "cond"}
    audits = [d for d in es.docs("soc-audit").values() if d.get("type") == "waf_transition"]
    assert len(audits) == 2 and all(a["to_state"] == "proposed" and a["actor"] == "soc-auto" for a in audits)
    assert [d["type"] for d in es.docs("soc-metrics").values()] == ["waf_cycle"]
    # a doua rulare: nimic nou (deduplicare), id-urile nu se refolosesc
    rep2 = WAF.run(write=True, es=es, now=NOW + timedelta(hours=1), env={})
    assert rep2.proposals == [] and rep2.errors == [] and len(rep2.skipped) == 2


def test_dry_run_nu_scrie_nimic_si_fara_cheie_nu_face_nimic(monkeypatch):
    es = es_with((None, [SQLI()]))
    rep = WAF.run(write=False, es=es, now=NOW, env={})
    assert len(rep.proposals) == 2 and es.writes == []
    assert all("provizoriu" in p["status"] for p in rep.proposals)
    monkeypatch.delenv("ES_WAF_WRITER_API_KEY", raising=False)
    rep = WAF.run(write=True, now=NOW, env={})
    assert rep.errors == [] and "lipseste" in rep.stats["disabled"]
    monkeypatch.setenv("ES_WAF_WRITER_API_KEY", "CHANGE_ME")
    assert WAF.run(write=True, now=NOW, env={}).stats.get("disabled")


def test_esecul_unei_parti_se_vede_dar_nu_le_opreste_pe_celelalte():
    es = es_with((None, [SQLI()]))
    real = es.search

    def broken(index, **kw):
        if index == WAF.APACHE_ERROR_IDX:
            raise RuntimeError("logs-apache.error indisponibil")
        return real(index, **kw)
    es.search = broken
    rid = es.put("soc-waf-rules", {"kind": "rule", "state": "shadow", "rule_id": 9290500})
    assert rid
    rep = WAF.run(write=False, es=es, now=NOW, env={})
    assert any(e.startswith("lovituri") for e in rep.errors) and len(rep.proposals) == 2


def test_doar_writer_scrie_in_soc_waf_rules():
    from pathlib import Path

    from tests.test_importuri_faza24 import WRITE_RE
    root = Path(WAF.__file__).resolve().parents[1]
    bad = []
    for f in root.rglob("*.py"):
        if f.name == "writer.py" and f.parent.name == "store":
            continue
        s = f.read_text(encoding="utf-8")
        consts = dict(re.findall(r"^([A-Z_]+)\s*=\s*\"([^\"]+)\"", s, re.M))
        for m in WRITE_RE.finditer(s):
            t = m.group(2).strip("\"'")
            if consts.get(t, t) == "soc-waf-rules" or t == "WAF_RULES_IDX":
                bad.append(str(f))
    assert bad == []

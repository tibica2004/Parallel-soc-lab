"""Faza 29 (waf-generare): pagina /waf din label_ui — autentificare, administrator, CSRF, confirmare,
escaparea textului, previzualizarea pachetului (doar citire)."""
from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient

from elasticlab.apps import label_ui
from elasticlab.contracts.waf import WafTemplate as T
from elasticlab.tier3 import waf as WAF
from tests.test_waf_ciclu import doc_in
from tests.waf_fakes import FakeES

PW = "parola-de-test-lunga"
NOW = datetime.now(timezone.utc)


def make(users=None, admins=None):
    es = FakeES()
    prop = doc_in(at=NOW - timedelta(hours=1), rid=9290001)
    sh = doc_in("shadow", rid=9290002, template=T.BLOCK_SRC_IP, at=NOW - timedelta(hours=2))
    sh["proposal_id"] = "w" + "b" * 24
    bad = {**doc_in("shadow", rid=9290003), "proposal_id": "w" + "c" * 24,
           "rule_text": "<script>alert(1)</script>", "target": "alt-site"}
    for d in (prop, sh, bad):
        es.put("soc-waf-rules", d, id=d["proposal_id"])
    app = label_ui.create_app(password=PW, es=FakeES(), learning_es=FakeES(), session_secret="s" * 32,
                              users=users, admins=admins, api_tokens={})
    app.state.waf_es = es
    return TestClient(app, follow_redirects=False), es, prop, sh


def login(c, user=None, pw=PW):
    assert c.post("/login", data={"password": pw} | ({"username": user} if user else {})).status_code == 303
    return re.search(r'name="csrf" value="([^"]+)"', c.get("/waf").text).group(1)


def test_fara_sesiune_totul_duce_la_login():
    c, es, prop, _ = make()
    for u in ("/waf", f"/waf/r/{prop['proposal_id']}", "/waf/bundle/web-prod"):
        r = c.get(u)
        assert r.status_code == 303 and r.headers["location"] == "/login"
    r = c.post(f"/waf/r/{prop['proposal_id']}/approve", data={"csrf": "x"})
    assert r.headers["location"] == "/login" and es.writes == []


def test_lista_detaliul_si_escaparea():
    c, es, prop, sh = make()
    login(c)
    page = c.get("/waf").text
    assert prop["proposal_id"] in page and "block_arg_sqli" in page and "Autonomie" in page
    assert sh["proposal_id"] not in page                                   # e in vederea "active"
    page = c.get("/waf?state=active").text
    assert sh["proposal_id"] in page and "w" + "c" * 24 in page
    assert "web-prod" in page and "/waf/bundle/alt-site" in page
    page = c.get(f"/waf/r/{prop['proposal_id']}").text
    assert "SecRule REQUEST_FILENAME" in page and "@detectSQLi" in page
    assert f'href="/v/v1"' in page and f'href="/b/{"b" + "1" * 24}"' in page   # legaturi spre dovezi
    assert "Aproba" in page and "Respinge" in page and "Promoveaza" not in page
    page = c.get("/waf/r/w" + "c" * 24).text
    assert "<script>alert(1)</script>" not in page and "&lt;script&gt;" in page
    assert c.get("/waf/r/w" + "f" * 24).status_code == 404 and c.get("/waf/r/nu-e-id").status_code == 404


def test_actiunile_cer_administrator_si_csrf():
    users = {"ana": label_ui.hash_password("parola-ana-lunga1"), "sef": label_ui.hash_password("parola-sef-lunga1")}
    c, es, prop, sh = make(users=users, admins={"sef"})
    csrf = login(c, "ana", "parola-ana-lunga1")
    assert "Aproba" not in c.get(f"/waf/r/{prop['proposal_id']}").text      # butoanele doar la administrator
    assert c.post(f"/waf/r/{prop['proposal_id']}/approve", data={"csrf": csrf}).status_code == 403
    assert es.writes == []
    s, es2, prop2, sh2 = make(users=users, admins={"sef"})
    csrf = login(s, "sef", "parola-sef-lunga1")
    pid = prop2["proposal_id"]
    assert s.post(f"/waf/r/{pid}/approve", data={"csrf": "rau"}).status_code == 403
    assert s.post(f"/waf/r/{pid}/approve", data={}).status_code == 403
    assert s.post(f"/waf/r/{pid}/sterge", data={"csrf": csrf}).status_code == 400
    assert es2.writes == []
    r = s.post(f"/waf/r/{pid}/approve", data={"csrf": csrf})
    assert r.status_code == 303 and r.headers["location"] == f"/waf/r/{pid}?msg=ok"
    d = es2.docs("soc-waf-rules")[pid]
    assert d["state"] == "shadow" and d["approved_by"] == "sef"
    assert [a["actor"] for a in es2.docs("soc-audit").values()] == ["sef", "sef"]
    # promovarea si retragerea cer bifa de confirmare (fara scripturi nu exista "esti sigur?")
    r = s.post(f"/waf/r/{pid}/promote", data={"csrf": csrf})
    assert r.headers["location"] == f"/waf/r/{pid}?msg=neconfirmat" and es2.docs("soc-waf-rules")[pid]["state"] == "shadow"
    assert "NU s-a facut nimic" in s.get(f"/waf/r/{pid}?msg=neconfirmat").text
    s.post(f"/waf/r/{pid}/promote", data={"csrf": csrf, "confirm": "da"})
    d = es2.docs("soc-waf-rules")[pid]
    assert d["state"] == "enforce" and "deny,status:403" in d["rule_text"] and d["approved_by"] == "sef"
    # o actiune nepermisa in starea curenta nu schimba nimic
    r = s.post(f"/waf/r/{pid}/approve", data={"csrf": csrf})
    assert r.headers["location"] == f"/waf/r/{pid}?msg=state"
    s.post(f"/waf/r/{pid}/rollback", data={"csrf": csrf, "confirm": "da"})
    assert es2.docs("soc-waf-rules")[pid]["state"] == "rolled_back"
    assert s.post(f"/waf/r/w{'f' * 24}/reject", data={"csrf": csrf}).status_code == 404


def test_previzualizarea_pachetului_e_doar_citire():
    c, es, prop, sh = make()
    login(c)
    r = c.get("/waf/bundle/web-prod")
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/plain")
    assert "attachment" in r.headers["content-disposition"]
    text, sha, n = WAF.bundle_preview([es.docs("soc-waf-rules")[sh["proposal_id"]]], "web-prod")
    assert n == 1 and sha in r.text and text in r.text and "id:9290001" not in r.text   # propunerea nu intra
    assert "<script>" not in r.text                                         # regula altei tinte nu intra
    assert c.get("/waf/bundle/Rau!").status_code == 400
    assert es.writes == []


def test_fara_cheie_waf_pagina_spune_ce_lipseste(monkeypatch):
    monkeypatch.delenv("ES_WAF_WRITER_API_KEY", raising=False)
    app = label_ui.create_app(password=PW, es=FakeES(), learning_es=FakeES(), session_secret="s" * 32, api_tokens={})
    c = TestClient(app, follow_redirects=False)
    c.post("/login", data={"password": PW})
    assert "ES_WAF_WRITER_API_KEY lipseste" in c.get("/waf").text

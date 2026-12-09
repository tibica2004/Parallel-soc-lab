"""Verificarea finala (faza 28): imbinarile dintre bucati scrise separat si defectele gasite la
verificarea intregului arbore.

- garda de invatare (rularea fara antrenare) nu promoveaza: fara set de validare, poarta
  "validarea de acum" nu se poate evalua, deci activarea ramane a rularii orare;
- un caz al carui verdict nu se poate inregistra primeste un verdict MINIM scris de cod; e
  abandonat doar cu omul paginat (sau la plafonul dur, cu urma in documentul ciclului);
- substituentul de webhook (CHANGE_ME) e "nesetat"; LLM_BASE_URL gol cade pe OLLAMA_URL;
- fiecare variabila de mediu citita de cod e documentata in soc.env.example / env.sh.example;
- caile de stare documentate stau sub data/ (singurul loc scriibil sub ProtectSystem=strict);
- o sesiune intreaga de analist prin interfata (parola unica; multi-utilizator, admin si ne-admin).
"""
from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from elasticlab.apps import label_ui
from elasticlab.apps import orchestrator
from elasticlab.contracts.learning import ModelState, Transition
from elasticlab.core import classifier
from elasticlab.core import llm
from elasticlab.ops import notify
from elasticlab.store import models as M
from elasticlab.tier3 import learning as L
from test_capat_la_capat import ALERTS_INDEX, World
from test_controlor import NOW, FakeES, P, bucket_docs, rec, samples
from test_label_ui_arcanna import B1, B2, B3
from test_label_ui_productie import CASE1, ES as UiES, check_html, login, make

ROOT = Path(__file__).resolve().parent.parent


# ---------------------------------------------------------------------------------------------
# Garda de invatare nu promoveaza
# ---------------------------------------------------------------------------------------------

def _two_models(tmp_path):
    s = samples()
    h_sh = M.save_artifact(tmp_path, classifier.train(P.id, 1, P.decision_points, s, P.thresholds))
    h_act = M.save_artifact(tmp_path, classifier.train(P.id, 1, P.decision_points, s[:20], P.thresholds))
    m = M.empty_manifest()
    M.upsert(m, rec("a", ModelState.SHADOW).model_copy(update={"model_hash": h_sh}))
    M.upsert(m, rec("b", ModelState.ACTIVE, ever=True).model_copy(update={"model_hash": h_act}))
    M.save_manifest(tmp_path, m)
    return s, h_sh, h_act


def _promotion(h_sh, h_act):
    return lambda inp: [
        Transition(pipeline=P.id, model_hash=h_act, from_state=ModelState.ACTIVE,
                   to_state=ModelState.RETIRED, reason="inlocuit", at=inp.now),
        Transition(pipeline=P.id, model_hash=h_sh, from_state=ModelState.SHADOW,
                   to_state=ModelState.ACTIVE, reason="toate conditiile", at=inp.now)]


def test_garda_nu_promoveaza_chiar_daca_controlorul_ar_promova(tmp_path, monkeypatch):
    s, h_sh, h_act = _two_models(tmp_path)
    monkeypatch.setattr(L.controller, "step", _promotion(h_sh, h_act))
    monkeypatch.setattr(L.controller, "demotion_reasons", lambda inp: [])
    eff = L.Effects(tmp_path, write=False)
    rep = L.run(write=True, train=False, es=FakeES(bucket_docs(s)), root=tmp_path, effects=eff,
                now=NOW, only=P.id)[0]
    assert rep["transitions"] == [] and rep["guard_skipped_promotions"] == 2
    m = M.load_manifest(tmp_path)
    assert M.find(m, P.id, h_act).state is ModelState.ACTIVE
    assert M.find(m, P.id, h_sh).state is ModelState.SHADOW
    assert not [d for d in eff.sent if d.get("type") == "cascade_transition"]


def test_rularea_orara_cu_aceleasi_intrari_promoveaza(tmp_path, monkeypatch):
    """Perechea testului de mai sus: restrictia e doar a garzii, nu a rularii cu antrenare."""
    s, h_sh, h_act = _two_models(tmp_path)
    monkeypatch.setattr(L.controller, "step", _promotion(h_sh, h_act))
    monkeypatch.setattr(L.controller, "demotion_reasons", lambda inp: [])
    rep = L.run(write=True, train=True, es=FakeES(bucket_docs(s)), root=tmp_path,
                effects=L.Effects(tmp_path, write=False), now=NOW, only=P.id)[0]
    assert "guard_skipped_promotions" not in rep
    assert M.find(M.load_manifest(tmp_path), P.id, h_sh).state is ModelState.ACTIVE


def test_garda_retrogradeaza_in_continuare(tmp_path, monkeypatch):
    s, h_sh, h_act = _two_models(tmp_path)
    monkeypatch.setattr(L.controller, "demotion_reasons", lambda inp: ["hash nepotrivit"])
    rep = L.run(write=True, train=False, es=FakeES(bucket_docs(s)), root=tmp_path,
                effects=L.Effects(tmp_path, write=False), now=NOW, only=P.id)[0]
    assert "guard_skipped_promotions" not in rep
    m = M.load_manifest(tmp_path)
    assert M.in_state(m, P.id, ModelState.ACTIVE) is None
    assert M.find(m, P.id, h_act).state is ModelState.SHADOW


# ---------------------------------------------------------------------------------------------
# Cazul care nu se poate inregistra: verdict minim, apoi pagina, abia apoi abandon
# ---------------------------------------------------------------------------------------------

def _fresh(w: World, n: int) -> None:
    """O alerta noua (alt caz) inaintea ciclului: restul SOC-ului scrie, deci pana nu e a scrierii."""
    w.add_alert(f"n{n:02d}", f"N{n}", datetime.now(timezone.utc) - timedelta(seconds=100 - n))


def _poison(w: World, alert_id: str, also_fallback: bool):
    """Scrierea verdictului pentru `alert_id` esueaza mereu; verdictul minim (model_id=none) trece,
    daca `also_fallback` nu e cerut."""
    from elasticsearch import ApiError

    def fail(op, index, kw):
        d = kw.get("document") or {}
        if op == "index" and index == "verdicts-history" \
                and any(r["doc_id"] == alert_id for r in d.get("evidence_refs") or []) \
                and (also_fallback or d.get("model_id") != "none"):
            return ApiError("mapper_parsing_exception", type("M", (), {"status": 400, "headers": {}})(), {})
        return None
    w.es.fail = fail


@pytest.mark.parametrize("pipe", ["legacy", "intake"])
def test_cazul_otravit_primeste_verdictul_minim_si_ajunge_la_om(monkeypatch, tmp_path, pipe):
    w = World(monkeypatch, tmp_path, pipeline=pipe, cascade="off")
    _poison(w, "a02", also_fallback=False)
    ts = datetime.fromisoformat(w.es.idx[ALERTS_INDEX]["a02"]["_source"]["@timestamp"].replace("Z", "+00:00"))
    for n in range(orchestrator.RECORD_MAX_RETRIES - 1):
        assert w.run() == 0
        assert w.verdicts_per_alert()["a02"] == 0
        assert datetime.fromisoformat(w.cursor()) <= ts          # cursorul asteapta la el
    assert len(w.verdicts()) == 7                                # restul NU a asteptat si nu s-a dublat
    assert w.run() == 0
    w.check()
    v = [x for x in w.verdicts() if any(r["doc_id"] == "a02" for r in x["evidence_refs"])]
    assert len(v) == 1 and v[0]["model_id"] == "none" and v[0]["proposed_action"] == "escalate_human"
    a = [x for x in w.audits() if x["investigation_id"] == v[0]["investigation_id"]][0]
    assert a["escalate"] is True and a["failure"] == "processing_error" and a["tier2"] == "skipped_budget"
    assert a["narrative"] == orchestrator.FALLBACK_NARRATIVE
    c = w.cycles()[-1]
    assert c["record_fallback"] == 1 and "record_abandoned" not in c
    assert datetime.fromisoformat(w.cursor()) > ts               # SOC-ul merge mai departe
    assert w.pages == []                                         # cazul e in coada omului, nu pierdut
    assert any(k.get("state") != "closed" for k in w.es.docs("soc-cases"))
    assert w.run() == 0
    assert len(w.verdicts()) == 8                                # nu se mai rejudeca


def test_nici_verdictul_minim_nu_se_scrie_omul_e_paginat_apoi_cazul_e_abandonat(monkeypatch, tmp_path):
    w = World(monkeypatch, tmp_path, pipeline="intake", cascade="off")
    _poison(w, "a02", also_fallback=True)
    for n in range(orchestrator.RECORD_MAX_RETRIES):
        _fresh(w, n)
        assert w.run() == 0
    assert [p[0] for p in w.pages] == ["Caz NEINREGISTRAT: verdictul nu s-a putut scrie"]
    c = w.cycles()[-1]
    assert c["record_abandoned"] == 1 and "record_abandoned_unpaged" not in c
    assert w.verdicts_per_alert()["a02"] == 0
    assert len(w.verdicts()) == 7 + orchestrator.RECORD_MAX_RETRIES
    calls = len(w.graph.calls)
    assert w.run() == 0
    assert len(w.graph.calls) == calls and len(w.pages) == 1     # abandonat: nu se mai reia


def test_pagina_neplecata_tine_cazul_pana_la_plafonul_dur(monkeypatch, tmp_path):
    """Webhook cazut sau nesetat: cazul nu se abandoneaza pe tacute la a treia incercare; e tinut
    pana la plafonul dur, apoi abandonat cu urma in documentul ciclului."""
    w = World(monkeypatch, tmp_path, pipeline="legacy", cascade="off")
    _poison(w, "a02", also_fallback=True)
    monkeypatch.setattr(notify, "notify_human", lambda title, detail="", **k: w.pages.append((title,)) and False)
    hard = orchestrator.RECORD_MAX_RETRIES * orchestrator.RECORD_HARD_CAP_FACTOR
    for n in range(1, hard):
        _fresh(w, n)
        assert w.run() == 0
        assert "record_abandoned" not in w.cycles()[-1], n
    _fresh(w, hard)
    assert w.run() == 0
    c = w.cycles()[-1]
    assert c["record_abandoned"] == 1 and c["record_abandoned_unpaged"] == 1
    assert c["side_errors"]["record_abandoned_unpaged"] == 1
    assert len(w.pages) == hard - orchestrator.RECORD_MAX_RETRIES + 1    # a incercat la fiecare ciclu
    assert w.verdicts_per_alert()["a02"] == 0 and len(w.verdicts()) == 7 + hard


def test_cazul_otravit_singur_intr_o_perioada_linistita_asteapta_si_omul_afla(monkeypatch, tmp_path):
    """Nici verdictul minim nu se scrie si nimic altceva nu se scrie in ciclu: nu se poate deosebi
    de o pana a scrierii, deci cazul asteapta (nu e abandonat), iar omul primeste pagina de blocaj."""
    w = World(monkeypatch, tmp_path, pipeline="intake", cascade="off")
    _poison(w, "a02", also_fallback=True)
    for _ in range(orchestrator.RECORD_STALL_NOTIFY + 3):
        assert w.run() == 0
    assert all("record_abandoned" not in c for c in w.cycles())
    assert len(w.pages) == 1 and w.pages[0][0].startswith("Orchestratorul: niciun verdict nu se poate scrie")
    _fresh(w, 1)                                                 # apare alt caz, care se scrie
    assert w.run() == 0
    assert w.cycles()[-1]["record_abandoned"] == 1               # acum e limpede ca e cazul, nu scrierea
    assert w.pages[-1][0] == "Caz NEINREGISTRAT: verdictul nu s-a putut scrie"


def test_scrierea_cazuta_de_tot_nu_abandoneaza_si_anunta_omul_o_data(monkeypatch, tmp_path):
    from elasticsearch import ConnectionTimeout
    w = World(monkeypatch, tmp_path, pipeline="intake", cascade="off")
    w.es.fail = lambda op, index, kw: (ConnectionTimeout("t") if (op, index) == ("index", "verdicts-history")
                                       else None)
    for _ in range(orchestrator.RECORD_STALL_NOTIFY + 2):
        assert w.run() == 0
    assert w.verdicts() == []
    assert [p[0] for p in w.pages] == [
        f"Orchestratorul: niciun verdict nu se poate scrie de {orchestrator.RECORD_STALL_NOTIFY} cicluri"]
    assert all("record_abandoned" not in c and "record_fallback" not in c for c in w.cycles())
    assert w.cycles()[orchestrator.RECORD_STALL_NOTIFY - 1]["side_errors"]["record_stall"] == 1
    w.es.fail = lambda op, index, kw: None                       # ES isi revine
    assert w.run() == 0
    w.check()
    assert len(w.verdicts()) == 8


# ---------------------------------------------------------------------------------------------
# Configurare: webhook substituent, adresa modelului
# ---------------------------------------------------------------------------------------------

@pytest.mark.parametrize("hook", ["", "CHANGE_ME", "discord.com/api/webhooks/1/x", "ftp://x"])
def test_webhook_nesetat_sau_substituent_nu_face_nicio_cerere(monkeypatch, hook):
    monkeypatch.setattr(notify, "WEBHOOK", hook)
    monkeypatch.setattr(notify.requests, "post", lambda *a, **k: pytest.fail("nu are voie sa ceara"))
    monkeypatch.setattr(notify.time, "sleep", lambda s: pytest.fail("nu are voie sa astepte"))
    assert notify.notify_human("titlu", "detaliu", dedup_key="k") is False


def test_adresa_modelului_goala_cade_pe_ollama(monkeypatch):
    monkeypatch.delenv("LLM_BASE_URL_FAST", raising=False)
    monkeypatch.setenv("LLM_BASE_URL", "")
    assert llm.base_url("fast") == llm.OLLAMA and llm.OLLAMA.startswith("http")
    monkeypatch.setenv("LLM_BASE_URL", "http://a:1/v1")
    assert llm.base_url("fast") == "http://a:1/v1"
    monkeypatch.setenv("LLM_BASE_URL_FAST", "http://b:2/v1")
    assert llm.base_url("fast") == "http://b:2/v1" and llm.base_url("hunt") == "http://a:1/v1"


def test_pornirea_verifica_adresa_care_chiar_se_foloseste():
    import types
    args = types.SimpleNamespace()
    ok = {"ES_WRITER_API_KEY": "k"}
    assert orchestrator.startup_problems(args, ok) == []
    assert orchestrator.startup_problems(args, {**ok, "OLLAMA_URL": "localhost:11434"}) \
        == ["OLLAMA_URL nu e o adresa http(s)"]
    assert orchestrator.startup_problems(args, {**ok, "LLM_BASE_URL": "x", "OLLAMA_URL": "http://ok"}) \
        == ["LLM_BASE_URL nu e o adresa http(s)"]
    # LLM_BASE_URL gol = nefolosit: conteaza OLLAMA_URL
    assert orchestrator.startup_problems(args, {**ok, "LLM_BASE_URL": " ", "OLLAMA_URL": "http://ok"}) == []


# ---------------------------------------------------------------------------------------------
# Mediu: orice variabila citita de cod e documentata; caile de stare stau sub data/
# ---------------------------------------------------------------------------------------------

ENV_READ = re.compile(r"""(?:os\.environ(?:\.get|\.pop|\.setdefault)?|os\.getenv|env\.get|environ\.get)"""
                      r"""\s*[\(\[]\s*(f?)["']([A-Z][A-Za-z0-9_{}.()]*)["']""")
# Citite de cod, dar nu sunt configurare a SOC-ului pe gazda:
ENV_ALLOWED = {
    "NOTIFY_SOCKET",        # pus de systemd (Type=notify), nu de om
    "BENIGN_ONCE",          # comutator de test al generatorului de trafic benign (extras/, alta gazda)
}
# Nume construite la rulare -> forma documentata in soc.env.example
ENV_DYNAMIC = {
    "LLM_BASE_URL_{role.upper()}": "LLM_BASE_URL_",
    "MODEL_{role.upper()}": "MODEL_",
    "SOC_SLA_{sev.upper()}_MIN": "SOC_SLA_",
    # faza 29 (llm-fiabil): rezerva locala per rol
    "MODEL_{role.upper()}_FALLBACK": "MODEL_",
    "LLM_BASE_URL_{role.upper()}_FALLBACK": "LLM_BASE_URL_",
}


def _env_names() -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    for p in [*ROOT.glob("*.py"), *(ROOT / "elasticlab").rglob("*.py"), *(ROOT / "deploy").glob("*.py")]:
        for m in ENV_READ.finditer(p.read_text(encoding="utf-8")):
            out.setdefault(m.group(2), set()).add(str(p.relative_to(ROOT)))
    return out


def test_fiecare_variabila_de_mediu_citita_e_documentata():
    doc = (ROOT / "soc.env.example").read_text() + (ROOT / "env.sh.example").read_text()
    documented = set(re.findall(r"\b([A-Z][A-Z0-9_]{2,})\b", doc))
    names = _env_names()
    assert len(names) > 60                       # extractorul chiar gaseste ceva
    missing = {}
    for name, files in names.items():
        if "{" in name:
            prefix = ENV_DYNAMIC.get(name)
            if prefix is None or not any(d.startswith(prefix) for d in documented):
                missing[name] = sorted(files)
        elif name not in documented and name not in ENV_ALLOWED:
            missing[name] = sorted(files)
    assert missing == {}, f"variabile citite de cod, nedocumentate in soc.env.example: {missing}"
    assert not (ENV_ALLOWED - set(names)), "lista de exceptii are nume pe care codul nu le mai citeste"


def test_caile_de_stare_documentate_sunt_sub_data():
    """Sub ProtectSystem=strict + ReadWritePaths=/home/tiberiu/lab/data, orice fisier scris la rulare
    trebuie sa stea in data/. Caile documentate ca exemplu sunt cele implicite din cod."""
    text = (ROOT / "soc.env.example").read_text()
    paths = dict(re.findall(r"^#?\s*([A-Z][A-Z0-9_]*(?:_STATE|_DIR|_FILE))=(\S+)$", text, re.M))
    read_only = {"GUIDES_DIR", "SOC_KILL_FILE",           # doar citite de servicii
                 "WAFM_KEY_FILE", "WAFM_CA_FILE"}         # faza 33: cheia API si CA-ul (in afara data/)
    assert len(paths) >= 8
    for name, path in paths.items():
        if name in read_only:
            continue
        assert path.startswith("/home/tiberiu/lab/data/"), (name, path)


def test_lacatul_registrului_sta_in_directorul_modelelor(tmp_path):
    """Fisierul de lacat se creeaza langa manifest (data/models), deci e scriibil sub unitatile
    intarite; iar lacatul nu ramane tinut dupa o exceptie din schimbare."""
    with pytest.raises(ZeroDivisionError):
        M.update_manifest(tmp_path, lambda m: 1 / 0)
    assert M.update_manifest(tmp_path, lambda m: "liber", timeout=1.0) == "liber"
    assert {p.name for p in tmp_path.iterdir()} <= {"MANIFEST.lock", "MANIFEST.json"}


# ---------------------------------------------------------------------------------------------
# install.sh: verificarea foloseste aceeasi adresa de model ca serviciul
# ---------------------------------------------------------------------------------------------

def test_install_verify_rezolva_adresa_modelului_ca_serviciul():
    sh = (ROOT / "deploy" / "install.sh").read_text()
    body = sh[sh.index("step_verify()"):]
    assert "LLM_BASE_URL" in body and "OLLAMA_URL" in body and "http://localhost:11434/v1" in body
    assert body.index("LLM_BASE_URL") < body.index("http://localhost:11434/v1")


# ---------------------------------------------------------------------------------------------
# O sesiune intreaga de analist
# ---------------------------------------------------------------------------------------------

PW_ANA, PW_DAN = "parola-ana-lunga1", "parola-dan-lunga1"


@pytest.mark.parametrize("mode", ["parola_unica", "admin", "ne_admin"])
def test_sesiunea_intreaga_a_analistului(tmp_path, mode):
    es = UiES()
    if mode == "parola_unica":
        c = make(es, tmp_path)
        user, pw, admin = None, None, True
    else:
        users = {"ana": label_ui.hash_password(PW_ANA), "dan": label_ui.hash_password(PW_DAN)}
        c = make(es, tmp_path, users=users, admins={"ana"})
        user, pw, admin = ("ana", PW_ANA, True) if mode == "admin" else ("dan", PW_DAN, False)
    seen: list[int] = []

    def get(url, ok=(200,)):
        r = c.get(url)
        seen.append(r.status_code)
        return check_html(r, ok=ok)

    def post(url, data, ok=(303,)):
        r = c.post(url, data=data)
        seen.append(r.status_code)
        assert r.status_code in ok, (url, r.status_code, r.text[:300])
        return r

    # neautentificat: totul duce la /login
    assert c.get("/buckets").status_code == 303 and c.get("/buckets").headers["location"] == "/login"
    check_html(c.get("/login"))
    csrf = login(c, user, pw) if user else login(c)
    # tur: pipeline-uri, pagina unuia, toate vederile si paginile cozii
    get("/pipelines")
    get("/p/executie_web")
    get("/p/nu_exista", ok=(404,))
    for view in ("queue", "decided", "all"):
        for page in (0, 1, 2):
            get(f"/buckets?view={view}&page={page}")
        get(f"/buckets?view={view}&pipeline=executie_web")
    get("/buckets?view=altceva&page=-3&pipeline=%3Cscript%3E")       # filtre stricate: pagina, nu 500
    get(f"/b/{B3}")
    # vot pe grupul nedecis -> redirect spre urmatorul din coada
    r = post(f"/b/{B3}/label", {"label": "benign", "notes": "mentenanta", "csrf": csrf})
    votes = es.buckets[B3]["votes"]
    assert [v["label"] for v in votes] == ["drop"]          # faza 29: formularul vechi -> decizia drop
    assert votes[0]["user"] == (user or label_ui.LEGACY_USER)
    get(r.headers["location"])
    get(f"/b/{B3}")
    # decizia asteptata: doar administratorul
    r = c.post(f"/b/{B2}/override", data={"label": "benign", "notes": "verificat", "csrf": csrf})
    seen.append(r.status_code)
    if admin:
        assert r.status_code == 303 and es.buckets[B2]["override"]["label"] == "drop"     # faza 29
    else:
        check_html(r, ok=(403,))
        assert "override" not in es.buckets[B2]
    get(f"/b/{B2}")
    get(f"/b/{B1}")
    # antrenarea ceruta de om: doar administratorul
    r = c.post("/p/executie_web/train", data={"csrf": csrf})
    seen.append(r.status_code)
    assert r.status_code == (303 if admin else 403)
    # cazuri: lista, inchidere, a doua inchidere e "deja", caz inexistent e 404
    get("/cases")
    get("/cases?state=all")
    assert post(f"/cases/{CASE1}/close", {"reason": "duplicate", "notes": "dublura", "csrf": csrf}
                ).headers["location"] == "/cases?msg=inchis"
    assert es.cases[CASE1]["state"] == "closed"
    assert post(f"/cases/{CASE1}/close", {"reason": "duplicate", "csrf": csrf}
                ).headers["location"] == "/cases?msg=deja"
    get("/cases?msg=inchis")
    get("/cases?state=closed")
    r = c.post("/cases/33333333-3333-4333-8333-333333333333/close", data={"reason": "duplicate", "csrf": csrf})
    seen.append(r.status_code)
    check_html(r, ok=(404,))
    # verdicte: lista si pagina unuia
    get("/")
    get("/v/doc1")
    # iesire: sesiunea nu mai e buna, nici cu vechiul cookie
    assert post("/logout", {"csrf": csrf}).headers["location"] == "/login"
    assert c.get("/buckets").status_code == 303
    assert c.post(f"/b/{B1}/label", data={"label": "attack", "csrf": csrf}).status_code == 303
    assert [v["label"] for v in es.buckets[B1]["votes"]] == ["benign", "benign"]     # nimic scris dupa iesire
    assert all(s < 500 for s in seen), seen
    assert len(seen) > 30

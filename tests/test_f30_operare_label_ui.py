"""Faza 30 (operare): intrarile vechi din LABEL_UI_USERS (hash sub 600 000 de iteratii) se vad la
pornire si pe paginile administratorilor (doar numele, niciodata hash-ul); toate fluxurile de
autentificare compara in timp constant (parole, CSRF, tokenurile API), iar costul login-ului nu
spune daca numele exista sau ce fel de intrare are."""
import hashlib
import hmac
import logging

from elasticlab.apps import label_ui
from test_label_ui_productie import ES, check_html, login, make

LEGACY_SALT = bytes(range(16))


def _legacy(pw: str) -> str:
    return LEGACY_SALT.hex() + ":" + hashlib.pbkdf2_hmac("sha256", pw.encode(), LEGACY_SALT, 200_000).hex()


def test_utilizatorii_cu_hash_vechi_sunt_gasiti_dupa_numarul_de_iteratii():
    users = {"ana": label_ui.hash_password("parola-ana-lunga1"), "dan": _legacy("parola-dan-lunga1"),
             "eva": label_ui.hash_password("parola-eva-lunga1", iterations=label_ui.PBKDF2_MIN_ITER)}
    assert label_ui.entry_iterations(users["dan"]) == 200_000
    weak = label_ui.weak_hash_users(users)
    assert "dan" in weak and "ana" not in weak
    # eva are PBKDF2_MIN_ITER: vechi doar daca e sub numarul curent (in teste fixture-ul il coboara)
    assert ("eva" in weak) == (label_ui.PBKDF2_MIN_ITER < label_ui.PBKDF2_ITER)
    msg = label_ui.weak_hash_message(["dan"])
    assert "dan" in msg and "--hash-parola NUME" in msg and users["dan"].split(":")[-1] not in msg
    assert label_ui.weak_hash_users({}) == []


def test_avertisment_la_pornire_si_banda_doar_pentru_administratori(tmp_path, caplog, monkeypatch):
    monkeypatch.setattr(label_ui, "PBKDF2_ITER", 600_000)     # numarul real (fixture-ul il coboara)
    ana = label_ui.hash_password("parola-ana-lunga1", iterations=label_ui.PBKDF2_MIN_ITER)
    ana_ok = label_ui.hash_password("parola-ana-lunga1", iterations=600_000)
    dan = _legacy("parola-dan-lunga1")
    with caplog.at_level(logging.WARNING, logger="label_ui"):
        c = make(ES(), tmp_path, users={"ana": ana_ok, "dan": dan, "ion": ana}, admins={"ana"})
    warn = [r.getMessage() for r in caplog.records if "hash vechi" in r.getMessage()]
    assert len(warn) == 1 and "dan, ion" in warn[0] and dan.split(":")[-1] not in warn[0]

    login(c, "ana", "parola-ana-lunga1")
    html = check_html(c.get("/pipelines"))
    assert "hash de parola vechi" in html and "dan, ion" in html and "--hash-parola NUME" in html
    assert dan.split(":")[-1] not in html

    c2 = make(ES(), tmp_path, users={"ana": ana_ok, "dan": dan, "ion": ana}, admins={"ana"})
    login(c2, "dan", "parola-dan-lunga1")                      # intrarea veche inca merge
    assert "hash de parola vechi" not in check_html(c2.get("/pipelines"))   # nu e administrator


def test_fara_hash_vechi_fara_avertisment(tmp_path, caplog):
    with caplog.at_level(logging.WARNING, logger="label_ui"):
        c = make(ES(), tmp_path, users={"ana": label_ui.hash_password("parola-ana-lunga1")}, admins={"ana"})
    assert not [r for r in caplog.records if "hash vechi" in r.getMessage()]
    login(c, "ana", "parola-ana-lunga1")
    assert "hash de parola vechi" not in c.get("/pipelines").text


def test_costul_loginului_e_egalizat_la_cea_mai_scumpa_intrare(tmp_path, monkeypatch):
    costs = []
    real = hashlib.pbkdf2_hmac

    def spy(name, pw, salt, n, *a):
        costs.append(n)
        return real(name, pw, salt, n, *a)

    monkeypatch.setattr(label_ui.hashlib, "pbkdf2_hmac", spy)
    top = label_ui.PBKDF2_ITER * 2
    users = {"ana": label_ui.hash_password("parola-ana-lunga1"), "dan": _legacy("parola-dan-lunga1"),
             "max": label_ui.hash_password("parola-max-lunga1", iterations=top)}
    costs.clear()
    c = make(ES(), tmp_path, users=users)
    per_login = []
    for who in ("ana", "dan", "max", "nimeni"):
        costs.clear()
        assert c.post("/login", data={"username": who, "password": "gresita-dar-lunga"}).status_code == 401
        per_login.append(sum(costs))
    assert per_login == [top] * 4, per_login


def test_tokenurile_api_se_compara_in_timp_constant_cu_fiecare_intrare(tmp_path, monkeypatch):
    seen = []
    real = hmac.compare_digest
    monkeypatch.setattr(label_ui.hmac, "compare_digest", lambda a, b: seen.append(1) or real(a, b))
    c = make(ES(), tmp_path)
    seen.clear()
    tok = "token-de-test-foarte-lung-1234567890"
    r = c.get("/api/v1/jobs", headers={"Authorization": f"Bearer {tok}"})
    assert r.status_code == 200 and len(seen) >= 1
    seen.clear()
    assert c.get("/api/v1/jobs", headers={"Authorization": "Bearer gresit-dar-lung"}).status_code == 401
    assert len(seen) >= 1                     # nepotrivirea trece si ea prin compare_digest


def test_fluxurile_de_autentificare_nu_compara_secrete_cu_egal():
    """Garda statica: parola unica, parolele per om, CSRF si tokenurile API trec prin
    hmac.compare_digest; nicio comparatie `==` pe secrete in label_ui / waf_ui / aprobari."""
    import inspect
    import re
    from elasticlab.apps import label_ui_approvals, waf_ui
    src = inspect.getsource(label_ui)
    assert src.count("hmac.compare_digest") >= 4
    assert "api_tokens.get(" not in src
    bad = re.compile(r"(password|passw|token|csrf|secret)[\w\]\)\"']*\s*[!=]=\s*|[!=]=\s*[\w.\[\"']*(password|token|csrf|secret)",
                     re.I)
    for mod in (label_ui, waf_ui, label_ui_approvals):
        for i, line in enumerate(inspect.getsource(mod).splitlines(), 1):
            code = line.split("#", 1)[0]
            assert not bad.search(code), (mod.__name__, i, line)

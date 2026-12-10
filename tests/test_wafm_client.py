"""Faza 33: transportul spre WAF Manager (ops/wafm_client.py), fara retea: clasificarea raspunsurilor,
politica de reincercare, configurarea din mediu, optiunile mTLS ale sesiunii si cheia care nu apare nicaieri."""
from __future__ import annotations

import json
import logging

import pytest

from elasticlab.ops import wafm_client as C
from wafm_fakes import make_pki, write_secret

KEY = "k" * 40 + "SECRETUL-DE-TEST-0123456789"


def _env(tmp_path, pki=None, **over) -> dict:
    kf = write_secret(tmp_path / "soc.key", KEY + "\n")
    pki = pki or {}
    env = {"WAFM_URL": "https://wafm.example.test:8443", "WAFM_KEY_FILE": str(kf),
           "WAFM_CA_FILE": str(pki.get("ca.crt", tmp_path / "ca.crt")),
           "WAFM_CLIENT_CERT": str(pki.get("client.crt", tmp_path / "client.crt")),
           "WAFM_CLIENT_KEY": str(pki.get("client.key", tmp_path / "client.key"))}
    env.update(over)
    return env


# ------------------------------------------------------------------ raspunsurile Manager-ului

@pytest.mark.parametrize("status,body,outcome", [
    (201, {"status": "accepted", "id": "m-1"}, C.Outcome.SENT),
    (202, {}, C.Outcome.SENT),
    (200, {"status": "duplicate", "id": "m-1"}, C.Outcome.DUPLICATE),
    (400, {"error": "schema_violation", "line": 1, "column": 9}, C.Outcome.DEAD),
    (409, {"error": "conflict", "id": "m-1"}, C.Outcome.DEAD),
    (413, {"error": "too_large"}, C.Outcome.DEAD),
    (415, {"error": "unsupported_media_type"}, C.Outcome.DEAD),
    (422, {"error": "invalid_decision", "fields": ["decision.decided_at: prea veche"]}, C.Outcome.DEAD),
    (401, {"error": "unauthorized"}, C.Outcome.AUTH),
    (403, {"error": "client_cert_mismatch"}, C.Outcome.AUTH),
    (403, {"error": "source_mismatch"}, C.Outcome.AUTH),
    (408, {"error": "body_timeout"}, C.Outcome.RETRY),
    (429, {}, C.Outcome.RETRY),
    (500, {}, C.Outcome.RETRY),
    (503, {"error": "store_unavailable"}, C.Outcome.RETRY),
    (404, {"error": "not_found"}, C.Outcome.CONFIG),
    (301, {}, C.Outcome.CONFIG),
])
def test_clasificarea_raspunsurilor(status, body, outcome):
    r = C.classify(status, json.dumps(body).encode())
    assert r.outcome is outcome and r.status == status
    if "error" in body:
        assert body["error"] in r.detail


def test_detaliile_refuzului_si_id_ul():
    r = C.classify(422, json.dumps({"error": "invalid_decision",
                                    "fields": ["a: x", "b: y", 3, "c" * 500]}).encode())
    assert r.detail.startswith("HTTP 422 invalid_decision: a: x; b: y") and len(r.detail) < 400
    assert C.classify(201, b'{"id":"m-7"}').manager_id == "m-7"
    assert C.classify(503, b"<html>nu e json</html>").outcome is C.Outcome.RETRY


def test_asteptarea_dintre_rulari_creste_si_are_plafon():
    assert [C.retry_delay_s(n) for n in (1, 2, 3, 4)] == [60, 120, 240, 480]
    assert C.retry_delay_s(30) == C.RETRY_MAX_S


def test_reincercarea_doar_pe_erorile_trecatoare():
    seq = [C.Result(C.Outcome.RETRY, 503), C.Result(C.Outcome.RETRY), C.Result(C.Outcome.SENT, 201)]
    sleeps: list[float] = []
    r = C.post_with_retry(lambda b: seq.pop(0), {}, sleep=sleeps.append, rnd=lambda: 0.5)
    assert r.outcome is C.Outcome.SENT and sleeps == [0.5, 1.5]

    for final in (C.Outcome.DEAD, C.Outcome.AUTH, C.Outcome.CONFIG):
        calls = []
        r = C.post_with_retry(lambda b: calls.append(1) or C.Result(final, 422), {}, sleep=lambda s: None)
        assert r.outcome is final and len(calls) == 1            # 4xx: niciodata reincercat

    calls = []
    r = C.post_with_retry(lambda b: calls.append(1) or C.Result(C.Outcome.RETRY, 503), {}, sleep=lambda s: None)
    assert r.outcome is C.Outcome.RETRY and len(calls) == C.IN_RUN_ATTEMPTS


# ------------------------------------------------------------------ configurarea

def test_configurarea_din_mediu(tmp_path):
    cfg = C.ClientConfig.from_env(_env(tmp_path, WAFM_URL="https://wafm.example.test:8443/", WAFM_TIMEOUT_S="500"))
    assert cfg.url == "https://wafm.example.test:8443" and cfg.timeout_s == 60.0


@pytest.mark.parametrize("url", ["http://wafm:8443", "https://u:p@wafm:8443", "https://wafm:8443/v1",
                                 "https://wafm:8443?x=1", "wafm:8443", "https://"])
def test_url_invalid(tmp_path, url):
    with pytest.raises(C.ConfigError):
        C.ClientConfig.from_env(_env(tmp_path, WAFM_URL=url))


def test_variabile_lipsa_numite_fara_valori(tmp_path):
    env = _env(tmp_path)
    del env["WAFM_CA_FILE"], env["WAFM_CLIENT_KEY"]
    with pytest.raises(C.ConfigError) as e:
        C.ClientConfig.from_env(env)
    assert "WAFM_CA_FILE" in str(e.value) and "WAFM_CLIENT_KEY" in str(e.value)


@pytest.mark.parametrize("mode,ok", [(0o600, True), (0o400, True), (0o640, True), (0o644, False), (0o666, False)])
def test_drepturile_fisierului_cheii(tmp_path, mode, ok):
    p = write_secret(tmp_path / "k", KEY, mode)
    if ok:
        assert C.read_key(p) == KEY
    else:
        with pytest.raises(C.ConfigError) as e:
            C.read_key(p)
        assert KEY not in str(e.value)


@pytest.mark.parametrize("text", ["scurta", "doua cuvinte " + "x" * 40, "x" * 300, KEY + "\n" + KEY])
def test_forma_cheii(tmp_path, text):
    with pytest.raises(C.ConfigError) as e:
        C.read_key(write_secret(tmp_path / "k", text))
    assert KEY not in str(e.value) and "x" * 40 not in str(e.value)


def test_verificarea_fara_retea(tmp_path):
    pki = make_pki(tmp_path / "pki")
    assert C.ClientConfig.from_env(_env(tmp_path, pki)).problems() == []
    # cheia de client a altui certificat: perechea nu se potriveste
    bad = C.ClientConfig.from_env(_env(tmp_path, pki, WAFM_CLIENT_KEY=str(pki["rogue.key"])))
    assert any("nu se incarca" in p for p in bad.problems())
    pki["client.key"].chmod(0o644)
    assert any("WAFM_CLIENT_KEY" in p for p in C.ClientConfig.from_env(_env(tmp_path, pki)).problems())
    missing = C.ClientConfig.from_env(_env(tmp_path, {}, WAFM_CA_FILE=str(tmp_path / "nu-exista")))
    assert any("WAFM_CA_FILE" in p for p in missing.problems())


# ------------------------------------------------------------------ sesiunea: mTLS + cheie

class _Resp:
    def __init__(self, status: int, body: dict):
        self.status_code, self.content = status, json.dumps(body).encode()


class _Session:
    def __init__(self, resp=None, exc=None):
        self.trust_env, self.verify, self.cert = True, True, None
        self.mounted, self.calls, self.resp, self.exc = {}, [], resp, exc

    def mount(self, prefix, adapter):
        self.mounted[prefix] = adapter

    def post(self, url, **kw):
        self.calls.append((url, kw))
        if self.exc:
            raise self.exc
        return self.resp


def test_sesiunea_are_ca_certificat_de_client_si_fara_proxy(tmp_path):
    env = _env(tmp_path)
    s = _Session(_Resp(201, {"status": "accepted", "id": "m-1"}))
    snd = C.Sender(C.ClientConfig.from_env(env), session=s)
    assert s.verify == env["WAFM_CA_FILE"]                               # nu True (CA-urile sistemului), nu False
    assert s.cert == (env["WAFM_CLIENT_CERT"], env["WAFM_CLIENT_KEY"])
    assert s.trust_env is False and s.mounted["https://"].max_retries.total == 0
    r = snd.post({"format": "waf-decision/1"})
    assert r.outcome is C.Outcome.SENT and r.manager_id == "m-1"
    url, kw = s.calls[0]
    assert url == "https://wafm.example.test:8443/v1/decisions" and kw["allow_redirects"] is False
    assert kw["headers"]["Authorization"] == f"Bearer {KEY}"
    assert kw["headers"]["Content-Type"] == "application/json"


def test_cheia_nu_apare_in_repr_jurnal_sau_erori(tmp_path, caplog):
    import requests
    caplog.set_level(logging.DEBUG)
    s = _Session(exc=requests.exceptions.ConnectionError("conexiune refuzata"))
    snd = C.Sender(C.ClientConfig.from_env(_env(tmp_path)), session=s)
    r = snd.post({"x": 1})
    assert r.outcome is C.Outcome.RETRY
    for text in (repr(snd), str(snd), r.detail, caplog.text, repr(r)):
        assert KEY not in text


def test_erorile_tls_si_de_retea_sunt_trecatoare(tmp_path):
    import requests
    for exc in (requests.exceptions.SSLError("[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed"),
                requests.exceptions.ConnectTimeout("t"), requests.exceptions.ReadTimeout("t"),
                requests.exceptions.ChunkedEncodingError("c")):
        r = C.Sender(C.ClientConfig.from_env(_env(tmp_path)), session=_Session(exc=exc)).post({})
        assert r.outcome is C.Outcome.RETRY
    r = C.Sender(C.ClientConfig.from_env(_env(tmp_path)), session=_Session(
        exc=requests.exceptions.SSLError("[SSL: CERTIFICATE_VERIFY_FAILED] x"))).post({})
    assert r.detail == "TLS: CERTIFICATE_VERIFY_FAILED"


def test_corpul_prea_mare_nu_pleaca(tmp_path):
    s = _Session(_Resp(201, {}))
    r = C.Sender(C.ClientConfig.from_env(_env(tmp_path)), session=s).post({"summary": "x" * (70 * 1024)})
    assert r.outcome is C.Outcome.DEAD and s.calls == []


def test_fisierele_tls_necitibile_la_trimitere_sunt_trecatoare(tmp_path):
    # requests ridica OSError (nu RequestException) cand CA-ul / certificatul de client lipsesc la
    # incarcare (ex. in clipa reinnoirii): decizia ramane in coada, nu exceptie neprinsa.
    exc = OSError("Could not find the TLS certificate file, invalid path: /etc/soc-wafm/client.crt")
    snd = C.Sender(C.ClientConfig.from_env(_env(tmp_path)), session=_Session(exc=exc))
    r = snd.post({})
    assert r.outcome is C.Outcome.RETRY and r.detail == "fisierele TLS: OSError"
    assert "/etc/soc-wafm" not in r.detail


def test_proba_cu_fisiere_tls_necitibile_e_trecatoare(tmp_path):
    class _S(_Session):
        def get(self, url, **kw):
            raise OSError("Could not find a suitable TLS CA certificate bundle")
    r = C.Sender(C.ClientConfig.from_env(_env(tmp_path)), session=_S()).health()
    assert r.outcome is C.Outcome.RETRY and r.detail.startswith("fisierele TLS")


@pytest.mark.parametrize("val", ["nan", "inf", "-inf"])
def test_timeout_nefinit_refuzat(tmp_path, val):
    with pytest.raises(C.ConfigError, match="WAFM_TIMEOUT_S"):
        C.ClientConfig.from_env(_env(tmp_path, WAFM_TIMEOUT_S=val))

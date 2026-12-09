"""Faza 33: integrare cu un WAF Manager FALS pe HTTPS local, cu certificat de client OBLIGATORIU.

PKI de unica folosinta (openssl, in tmp): CA-ul de test, serverul localhost, clientul `soc`
(CN / SAN DNS = soc, clientAuth) si un client `soc` semnat de alt CA. Serverul fals face ce face
Manager-ul cu mTLS (docs/format.md + instalare-api-mtls.md): handshake-ul cere certificat valid; la
cererea cu cheie, certificatul trebuie sa fie al rolului cheii, altfel 403 client_cert_mismatch; cheia
gresita 401; aceeasi cheie de idempotenta a doua oara -> 200 duplicate.
Dovedeste transportul real (requests + ssl), nu Manager-ul: acela e in test_wafm_wafmgr.py (optional).
"""
from __future__ import annotations

import hashlib
import json
import ssl
import threading
from datetime import timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from elasticlab.ops import wafm_client as C
from elasticlab.ops import wafm_emit as E
from elasticlab.ops import wafm_map as M
from wafm_fakes import ALERTS_INDEX, NOW, FakeES, make_pki, sqli_alert, verdict, write_secret

KEY = "soc-" + "Z" * 44


class FakeManager:
    def __init__(self, pki: dict):
        self.decisions: dict[str, dict] = {}
        self.statuses: list[int] = []            # coduri fortate (ex. 503) inaintea logicii normale
        self.requests: list[tuple[str, str, str | None]] = []
        mgr = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):          # fara zgomot in iesirea testelor
                pass

            def _send(self, code: int, body: dict) -> None:
                data = json.dumps(body).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def _cn(self) -> str | None:
                cert = self.connection.getpeercert() or {}
                for rdn in cert.get("subject", ()):
                    for k, v in rdn:
                        if k == "commonName":
                            return v
                return None

            def do_GET(self):
                mgr.requests.append(("GET", self.path, self._cn()))
                if self.path == "/v1/health":
                    return self._send(200, {"status": "ok"})
                return self._send(404, {"error": "not_found"})

            def do_POST(self):
                mgr.requests.append(("POST", self.path, self._cn()))
                if self.path != "/v1/decisions":
                    return self._send(404, {"error": "not_found"})
                if self.headers.get("Authorization") != f"Bearer {KEY}":
                    return self._send(401, {"error": "unauthorized"})
                if self._cn() != "soc":
                    return self._send(403, {"error": "client_cert_mismatch"})
                if self.headers.get("Content-Type") != "application/json":
                    return self._send(415, {"error": "unsupported_media_type"})
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                if mgr.statuses:
                    return self._send(mgr.statuses.pop(0), {"error": "store_unavailable"})
                d = body["decision"]
                k = hashlib.sha256("\x00".join((d["source"], d["job_id"], d["event_id"],
                                                d["decided_at"])).encode()).hexdigest()
                if k in mgr.decisions:
                    return self._send(200, {"status": "duplicate", "id": k[:16]})
                mgr.decisions[k] = body
                return self._send(201, {"status": "accepted", "id": k[:16]})

        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(pki["server.crt"], pki["server.key"])
        ctx.load_verify_locations(pki["ca.crt"])
        ctx.verify_mode = ssl.CERT_REQUIRED                      # mTLS: fara certificat, fara conexiune
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.httpd.socket = ctx.wrap_socket(self.httpd.socket, server_side=True)
        self.url = f"https://127.0.0.1:{self.httpd.server_address[1]}"
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *a):
        self.httpd.shutdown()
        self.httpd.server_close()


@pytest.fixture(scope="module")
def pki(tmp_path_factory):
    return make_pki(tmp_path_factory.mktemp("pki"))


@pytest.fixture
def manager(pki):
    with FakeManager(pki) as m:
        yield m


def _env(tmp_path, pki, url, **over) -> dict:
    kf = write_secret(tmp_path / "soc.key", KEY + "\n")
    return {"WAFM_URL": url, "WAFM_KEY_FILE": str(kf), "WAFM_CA_FILE": str(pki["ca.crt"]),
            "WAFM_CLIENT_CERT": str(pki["client.crt"]), "WAFM_CLIENT_KEY": str(pki["client.key"]),
            "WAFM_TIMEOUT_S": "5", **over}


def _decision() -> dict:
    al = {"a-sqli-1": (ALERTS_INDEX, sqli_alert())}
    return M.build(verdict(), "vid-1", al, kind="system", now=NOW)[0].decision.body()


def test_trimitere_reala_cu_mtls_si_duplicat(tmp_path, pki, manager):
    snd = C.Sender(C.ClientConfig.from_env(_env(tmp_path, pki, manager.url)))
    body = _decision()
    r1, r2 = snd.post(body), snd.post(body)
    assert (r1.outcome, r1.status) == (C.Outcome.SENT, 201)
    assert (r2.outcome, r2.status) == (C.Outcome.DUPLICATE, 200)
    assert list(manager.decisions.values()) == [body]
    assert manager.requests[0] == ("POST", "/v1/decisions", "soc")
    assert snd.health().outcome is C.Outcome.SENT


def test_fara_certificat_de_client_nu_exista_conexiune(tmp_path, pki, manager):
    import requests
    with pytest.raises(requests.exceptions.SSLError):
        requests.get(manager.url + "/v1/health", verify=str(pki["ca.crt"]), timeout=5)
    # transportul nostru: aceeasi situatie (certificat de la alt CA) = eroare TLS trecatoare, nu 4xx
    env = _env(tmp_path, pki, manager.url, WAFM_CLIENT_CERT=str(pki["rogue.crt"]),
               WAFM_CLIENT_KEY=str(pki["rogue.key"]))
    r = C.Sender(C.ClientConfig.from_env(env)).post(_decision())
    assert r.outcome is C.Outcome.RETRY and r.detail.startswith("TLS:")
    assert manager.decisions == {}
    assert all(p != "/v1/decisions" for _, p, _ in manager.requests)     # nicio cerere HTTP n-a ajuns


def test_serverul_e_verificat_cu_ca_ul_laboratorului(tmp_path, pki, manager):
    env = _env(tmp_path, pki, manager.url, WAFM_CA_FILE=str(pki["rogue-ca.crt"]))
    r = C.Sender(C.ClientConfig.from_env(env)).post(_decision())
    assert r.outcome is C.Outcome.RETRY and "CERTIFICATE_VERIFY_FAILED" in r.detail
    assert manager.decisions == {}


def test_cheie_gresita_401_nu_se_reincearca(tmp_path, pki, manager):
    env = _env(tmp_path, pki, manager.url)
    write_secret(tmp_path / "alta.key", "alta-" + "Y" * 40)
    env["WAFM_KEY_FILE"] = str(tmp_path / "alta.key")
    calls = []
    snd = C.Sender(C.ClientConfig.from_env(env))
    r = C.post_with_retry(lambda b: calls.append(1) or snd.post(b), _decision(), sleep=lambda s: None)
    assert (r.outcome, r.status, len(calls)) == (C.Outcome.AUTH, 401, 1)


def test_rularea_completa_coada_supravietuieste_managerului_cazut(tmp_path, pki, manager):
    """Emitatorul cap-coada pe serverul fals: 503 -> ramane in coada cu next_at; rularea urmatoare
    (dupa asteptare) o trimite; a treia rulare nu mai trimite nimic (deja trimisa)."""
    es = FakeES({"vid-1": verdict()}, {"a-sqli-1": sqli_alert()})
    env = _env(tmp_path, pki, manager.url, WAFM_EMIT="on", WAFM_OUTBOX=str(tmp_path / "ob"),
               WAFM_KILL_FILE=str(tmp_path / "off"))
    sender = C.Sender(C.ClientConfig.from_env(env))
    metrics: list[dict] = []
    deps = E.Deps(reader=es, post=sender.post, audit=lambda d, i: None, metric=metrics.append)
    manager.statuses = [503] * C.IN_RUN_ATTEMPTS
    assert E.run(env=env, now=NOW, deps=deps) == 1
    assert manager.decisions == {} and metrics[-1]["wafm"]["queue"]["pending"] == 1
    assert E.run(env=env, now=NOW + timedelta(seconds=30), deps=deps) == 0       # inca asteapta
    assert manager.decisions == {}
    assert E.run(env=env, now=NOW + timedelta(minutes=2), deps=deps) == 0
    assert len(manager.decisions) == 1 and metrics[-1]["wafm"]["sent"] == 1
    assert metrics[-1]["wafm"]["queue"] == {"pending": 0, "sent": 1, "dead": 0, "shadow": 0}
    n = len(manager.requests)
    assert E.run(env=env, now=NOW + timedelta(minutes=3), deps=deps) == 0
    assert len(manager.requests) == n

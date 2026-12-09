"""Faza 33 (optional): deciziile emise trec validatorul REAL al WAF Manager-ului (`wafmgr validate`).

Ruleaza doar cu WAFMGR_BIN = calea spre o COPIE a binarului (ex. copiat din waf-manager/target/release
intr-un director temporar; testul nu porneste nimic din depozitul Manager-ului). Fara variabila: sarit.
`validate` e validarea completa a Manager-ului (serde cu campuri necunoscute / null refuzate + regulile
din decision.rs: forme, ferestrele de timp cu --now), fara retea si fara MongoDB.

    cp ~/src/waf-manager/target/release/wafmgr /tmp/x/ && WAFMGR_BIN=/tmp/x/wafmgr pytest tests/test_wafm_wafmgr.py
"""
from __future__ import annotations

import json
import os
import subprocess
from datetime import timedelta
from pathlib import Path

import pytest

from elasticlab.contracts import waf_decision as WD
from elasticlab.ops import wafm_map as M
from wafm_fakes import ALERTS_INDEX, NOW, human_label, modsec_alert, sqli_alert, verdict

BIN = os.environ.get("WAFMGR_BIN")
pytestmark = pytest.mark.skipif(not BIN or not Path(BIN).is_file(), reason="WAFMGR_BIN nu e setat (optional)")


def _variants() -> list[dict]:
    al = {"a-sqli-1": (ALERTS_INDEX, sqli_alert()), "a-ms": (ALERTS_INDEX, modsec_alert(blocked=True)),
          "a-ms2": (ALERTS_INDEX, modsec_alert(blocked=False)),
          "a-bf": (ALERTS_INDEX, {"@timestamp": (NOW - timedelta(minutes=3)).isoformat(),
                                  "kibana.alert.rule.rule_id": "soc-http-auth-bruteforce",
                                  "host": {"name": "srv-web1"},
                                  "kibana.alert.threshold_result.terms": [{"field": "source.ip",
                                                                           "value": "2001:db8::7"}]})}
    ids = tuple(al)
    vs = [("system", verdict(alerts=ids)),
          ("system", verdict(alerts=ids, classification="benign", action="close", path="hunt", confidence=97)),
          ("system", verdict(alerts=ids, classification="undetermined", path="correlate", bucket=None)),
          ("system", verdict(alerts=ids, classification="benign", action="close",
                             cascade={"applied": True, "outlier": True})),
          ("human", human_label(verdict(alerts=ids), "benign", NOW - timedelta(seconds=30)))]
    out = []
    for i, (kind, v) in enumerate(vs):
        out += [b.decision.body() for b in M.build(v, f"-vid_{i}", al, kind=kind, now=NOW) if b.decision]
    return out


def test_deciziile_emise_trec_validatorul_managerului(tmp_path):
    bodies = _variants()
    assert len(bodies) == 20
    for i, body in enumerate(bodies):
        f = tmp_path / f"d{i}.json"
        f.write_text(json.dumps(body, ensure_ascii=False), encoding="utf-8")
        r = subprocess.run([BIN, "validate", "--now", WD.format_date(NOW), str(f)],
                           capture_output=True, text=True, timeout=30)
        assert r.returncode == 0, (body["decision"], r.stderr)
        assert "valid (soc," in r.stdout


def test_validatorul_managerului_refuza_ce_refuza_si_soc_ul(tmp_path):
    body = _variants()[0]
    bad = json.loads(json.dumps(body))
    bad["decision"]["extra"] = 1
    old = json.loads(json.dumps(body))                           # mai veche decat max_age_h
    for name, doc, now in (("extra", bad, NOW), ("old", old, NOW + timedelta(days=8))):
        f = tmp_path / f"{name}.json"
        f.write_text(json.dumps(doc))
        r = subprocess.run([BIN, "validate", "--now", WD.format_date(now), str(f)],
                           capture_output=True, text=True, timeout=30)
        assert r.returncode != 0, name


# ------------------------------------------------------------------ cap-coada: wafmgr serve + mongo:8.0

E2E = os.environ.get("WAFMGR_E2E") == "1"


def _sh(*args: str, check: bool = True, timeout: int = 60) -> subprocess.CompletedProcess:
    return subprocess.run(list(args), capture_output=True, text=True, timeout=timeout, check=check)


def _wait(fn, what: str, tries: int = 60) -> None:
    import time
    for _ in range(tries):
        if fn():
            return
        time.sleep(1)
    raise AssertionError(f"timeout: {what}")


@pytest.fixture
def mongo():
    """mongo:8.0 de aruncat: replica set rs0, keyFile, autentificare (ca pe Srv-Mgmt, fara TLS spre mongo)."""
    import secrets
    import shutil
    if not E2E or shutil.which("docker") is None:
        pytest.skip("WAFMGR_E2E=1 si docker cer testul cap-coada (optional)")
    name = f"soc-wafm-e2e-{os.getpid()}"
    pw = secrets.token_hex(16)
    _sh("docker", "run", "-d", "--rm", "--name", name, "-p", "127.0.0.1::27017", "--entrypoint", "sh", "mongo:8.0",
        "-c", "head -c 756 /dev/urandom | base64 -w0 > /tmp/kf && chown mongodb /tmp/kf && chmod 400 /tmp/kf && "
              "exec gosu mongodb mongod --replSet rs0 --bind_ip_all --keyFile /tmp/kf --auth")
    try:
        msh = ("docker", "exec", name, "mongosh", "--quiet")
        _wait(lambda: "1" in _sh(*msh, "--eval", "db.runCommand({ping:1}).ok", check=False).stdout, "mongod")
        _sh(*msh, "--eval", 'rs.initiate({_id: "rs0", members: [{_id: 0, host: "localhost:27017"}]})')
        _wait(lambda: "true" in _sh(*msh, "--eval", "db.hello().isWritablePrimary", check=False).stdout, "primar")
        _sh(*msh, "--eval", f'db.getSiblingDB("admin").createUser({{user: "wafmgr", pwd: "{pw}", roles: ["root"]}})')
        port = _sh("docker", "port", name, "27017/tcp").stdout.strip().splitlines()[0].rsplit(":", 1)[1]
        auth = (*msh, "-u", "wafmgr", "-p", pw, "--authenticationDatabase", "admin")
        yield {"port": int(port), "password": pw, "mongosh": auth}
    finally:
        _sh("docker", "rm", "-f", name, check=False)


def test_cap_coada_emitator_wafmgr_mongo(tmp_path, mongo):
    """Emitatorul real (requests + mTLS + cheie) -> `wafmgr serve` real (copie, cu certificat de client
    obligatoriu) -> MongoDB: decizia SQLi Escalate (0.93) devine reguli shadow ale sursei soc; retrimiterea
    e `duplicate`; un certificat de la alt CA nu ajunge la HTTP."""
    import socket
    import time

    from elasticlab.ops import wafm_client as C
    from elasticlab.ops import wafm_emit as E
    from wafm_fakes import FakeES, make_pki, write_secret

    pki = make_pki(tmp_path / "pki")
    nk = _sh(BIN, "new-key", "--role", "soc")          # cheia pe stdout, linia `soc:<sha256>` pe stderr
    key, keyline = nk.stdout.strip(), nk.stderr.strip().splitlines()[-1]
    assert keyline.startswith("soc:")
    keys = write_secret(tmp_path / "api-keys", keyline + "\n")
    pw = write_secret(tmp_path / "mongo.pass", mongo["password"] + "\n")
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        api_port = s.getsockname()[1]
    cfg = tmp_path / "wafmgr.toml"
    cfg.write_text(f"""
[api]
listen = "127.0.0.1:{api_port}"
keys_file = "{keys}"
[api.tls]
cert = "{pki['server.crt']}"
key = "{pki['server.key']}"
client_ca = "{pki['ca.crt']}"
[mongo]
hosts = ["127.0.0.1:{mongo['port']}"]
direct_connection = true
user = "wafmgr"
password_file = "{pw}"
database = "waf"
[policy]
worker_interval_s = 1
[sources.soc]
min_confidence = 0.90
id_min = 9290000
id_max = 9295999
[sources.arcanna]
min_confidence = 0.90
id_min = 9296000
id_max = 9297999
[network]
never_block = ["127.0.0.1"]
own_nets = ["192.168.10.0/24"]
[[targets]]
name = "srv-web1"
host_names = ["srv-web1"]
engine = "modsecurity2"
folder = "srv1"
ip = "192.168.10.170"
""")
    cfg.chmod(0o600)
    chk = _sh(BIN, "check", "--config", str(cfg), "--mongo", check=False)
    assert chk.returncode == 0, chk.stderr[-2000:]
    log = open(tmp_path / "wafmgr.log", "w")
    proc = subprocess.Popen([BIN, "serve", "--config", str(cfg)], stdout=log, stderr=subprocess.STDOUT)
    try:
        env = {"WAFM_EMIT": "on", "WAFM_URL": f"https://localhost:{api_port}",
               "WAFM_KEY_FILE": str(write_secret(tmp_path / "soc.key", key + "\n")),
               "WAFM_CA_FILE": str(pki["ca.crt"]), "WAFM_CLIENT_CERT": str(pki["client.crt"]),
               "WAFM_CLIENT_KEY": str(pki["client.key"]), "WAFM_OUTBOX": str(tmp_path / "ob"),
               "WAFM_KILL_FILE": str(tmp_path / "off")}
        sender = C.Sender(C.ClientConfig.from_env(env))
        _wait(lambda: proc.poll() is None and sender.health().outcome is C.Outcome.SENT, "wafmgr serve", 30)

        # timpul real (Manager-ul are ceasul lui): verdict si alerta de acum cateva minute
        from datetime import datetime, timezone
        now = datetime.now(timezone.utc)
        es = FakeES({"vid-e2e": verdict(at=now - timedelta(minutes=1))},
                    {"a-sqli-1": sqli_alert(at=now - timedelta(minutes=3))})
        audits: list[dict] = []
        metrics: list[dict] = []
        deps = E.Deps(reader=es, post=sender.post, audit=lambda d, i: audits.append(d), metric=metrics.append)
        assert E.run(env=env, now=now, deps=deps) == 0, metrics
        assert [a["wafm"]["outcome"] for a in audits] == ["sent"] and audits[0]["wafm"]["http_status"] == 201

        # aceeasi decizie, retrimisa direct (ca dupa o coada pierduta): 200 duplicate
        built = M.build(es.verdicts["vid-e2e"], "vid-e2e", {"a-sqli-1": (ALERTS_INDEX, es.alerts["a-sqli-1"])},
                        kind="system", now=now)[0]
        r = sender.post(built.decision.body())
        assert (r.outcome, r.status) == (C.Outcome.DUPLICATE, 200)

        # certificat de client de la alt CA: handshake refuzat, eroare trecatoare (nu 4xx)
        rogue = dict(env, WAFM_CLIENT_CERT=str(pki["rogue.crt"]), WAFM_CLIENT_KEY=str(pki["rogue.key"]))
        assert C.Sender(C.ClientConfig.from_env(rogue)).post(built.decision.body()).outcome is C.Outcome.RETRY

        # worker-ul Manager-ului: reguli shadow ale sursei soc pentru srv-web1
        q = ('EJSON.stringify(db.getSiblingDB("waf").rules.find({}, {_id: 0, rule_id: 1, mode: 1, '
             'target: 1, kind: 1, template: 1, sources: 1, status: 1, state: 1}).toArray())')
        rules: list = []
        for _ in range(30):
            out = _sh(*mongo["mongosh"], "--eval", q, check=False).stdout.strip()
            rules = json.loads(out) if out.startswith("[") else []
            if rules:
                break
            time.sleep(1)
        assert rules, (tmp_path / "wafmgr.log").read_text()[-3000:]
        txt = json.dumps(rules)
        assert "shadow" in txt and "srv-web1" in txt
        print("reguli:", txt[:1500])
    finally:
        proc.terminate()
        proc.wait(timeout=10)
        log.close()

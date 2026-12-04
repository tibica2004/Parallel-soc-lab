"""deploy/install.sh pe un Elasticsearch/Kibana SIMULAT (server HTTP local), intr-un checkout temporar.

Agentii nu au nici contul elastic, nici sudo pe es-node-1, deci pasii fara sudo ai instalarii
(admin, config, rollback, verify) se verifica aici: idempotenta, drepturile fisierului soc.env,
faptul ca niciun secret nu ajunge pe ecran si ca `verify` nu modifica nimic. Pasul systemd (sudo)
NU e acoperit: il ruleaza omul."""
from __future__ import annotations

import base64
import fnmatch
import hashlib
import re
import json
import os
import shutil
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import pytest

from elasticlab.paths import REPO_ROOT

INSTALL = REPO_ROOT / "deploy" / "install.sh"
PASSWORD = "parola-elastic-de-test-9f3a"
pytestmark = pytest.mark.skipif(shutil.which("bash") is None or shutil.which("curl") is None,
                                reason="cere bash si curl")


class FakeStack:
    """Starea minima a unui Elasticsearch + Kibana: indici cu mapping, chei API cu roluri."""

    def __init__(self) -> None:
        self.indices: dict[str, dict] = {}
        self.keys: dict[str, dict] = {}          # id -> {name, encoded, role_descriptors, valid}
        self.requests: list[tuple[str, str]] = []
        self.tag_calls = 0
        self.status_bodies: list[dict] = []      # faza 29 (autoinchidere): proba cheii de inchidere
        self.lock = threading.Lock()

    def add_key(self, name: str, role_descriptors: dict) -> dict:
        kid = f"id{len(self.keys) + 1:03d}"
        secret = hashlib.sha256(f"{name}{kid}".encode()).hexdigest()[:22]
        key = {"id": kid, "name": name, "valid": True, "role_descriptors": role_descriptors,
               "encoded": base64.b64encode(f"{kid}:{secret}".encode()).decode()}
        self.keys[kid] = key
        return key

    def key_by_encoded(self, encoded: str) -> dict | None:
        return next((k for k in self.keys.values() if k["encoded"] == encoded and k["valid"]), None)

    @staticmethod
    def index_privs(key: dict, index: str) -> set[str]:
        out: set[str] = set()
        for role in key["role_descriptors"].values():
            for grant in role.get("indices", []):
                if any(fnmatch.fnmatch(index, pat) for pat in grant["names"]):
                    out |= set(grant["privileges"])
        return out

    @staticmethod
    def field_type(mappings: dict, dotted: str) -> str | None:
        node: dict = mappings
        for part in dotted.split("."):
            node = (node.get("properties") or {}).get(part) or {}
        return node.get("type")


def _merge(dst: dict, src: dict) -> None:
    for k, v in src.items():
        if isinstance(v, dict) and isinstance(dst.get(k), dict):
            _merge(dst[k], v)
        else:
            dst[k] = v


def _handler(stack: FakeStack) -> type[BaseHTTPRequestHandler]:
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a) -> None:  # fara zgomot in iesirea testelor
            pass

        def _send(self, code: int, body: object) -> None:
            raw = json.dumps(body).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _auth(self) -> tuple[str, dict | None]:
            h = self.headers.get("Authorization", "")
            if h.startswith("Basic "):
                ok = base64.b64decode(h[6:]).decode() == f"elastic:{PASSWORD}"
                return ("elastic" if ok else "nimeni", None)
            if h.startswith("ApiKey "):
                key = stack.key_by_encoded(h[7:])
                return ("key" if key else "nimeni", key)
            return ("nimeni", None)

        def _handle(self, method: str) -> None:
            url = urlparse(self.path)
            path, qs = url.path.strip("/"), parse_qs(url.query)
            n = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(n) if n else b""
            try:
                body = json.loads(raw) if raw else {}
            except ValueError:
                body = {}
            who, key = self._auth()
            with stack.lock:
                stack.requests.append((method, path))
                if who == "nimeni":
                    return self._send(401, {"error": "unauthorized"})
                # ---- Kibana ----
                if path == "api/features":
                    return self._send(200, [{"id": "siem"}, {"id": "siemV3"}, {"id": "securitySolutionAlertsV2"}])
                if path == "api/detection_engine/signals/status":      # faza 29 (autoinchidere)
                    stack.status_bodies.append(body)
                    return self._send(200, {"updated": 0, "total": 0, "failures": []})
                if path == "api/detection_engine/signals/tags":
                    stack.tag_calls += 1
                    return self._send(200, {"updated": 0})
                # ---- securitate ----
                if path == "_security/_authenticate":
                    return self._send(200, {"username": who, "api_key": {"id": key["id"]} if key else None})
                if path == "_security/api_key" and method == "POST" and who == "elastic":
                    k = stack.add_key(body["name"], body["role_descriptors"])
                    return self._send(200, {"id": k["id"], "name": k["name"], "encoded": k["encoded"]})
                if path == "_security/api_key" and method == "GET" and who == "elastic":
                    k = stack.keys[qs["id"][0]]
                    return self._send(200, {"api_keys": [{"id": k["id"], "role_descriptors": k["role_descriptors"]}]})
                if path.startswith("_security/api_key/") and method == "PUT" and who == "elastic":
                    stack.keys[path.rsplit("/", 1)[1]]["role_descriptors"] = body["role_descriptors"]
                    return self._send(200, {"updated": True})
                if path == "_security/api_key" and method == "DELETE" and who == "elastic":
                    hit = [k for k in stack.keys.values()
                           if k["valid"] and (k["name"] == body.get("name") or k["id"] in body.get("ids", []))]
                    for k in hit:
                        k["valid"] = False
                    return self._send(200, {"invalidated_api_keys": [k["id"] for k in hit]})
                if path == "_security/user/_has_privileges" and key:
                    out: dict[str, dict[str, bool]] = {}
                    for item in body["index"]:
                        for name in item["names"]:
                            have = stack.index_privs(key, name)
                            out.setdefault(name, {}).update({p: p in have for p in item["privileges"]})
                    return self._send(200, {"index": out})
                if path == "_cluster/health":
                    mon = key and any("monitor" in r.get("cluster", []) for r in key["role_descriptors"].values())
                    return self._send(200 if (who == "elastic" or mon) else 403, {"status": "green"})
                # ---- indici ----
                parts = path.split("/")
                idx = parts[0]
                if key and "read" not in stack.index_privs(key, idx) and not (
                        len(parts) > 1 and parts[1] == "_mapping"
                        and "view_index_metadata" in stack.index_privs(key, idx)):
                    return self._send(403, {"error": "forbidden"})
                if len(parts) == 1 and method == "GET":
                    return self._send(200 if idx in stack.indices else 404, {})
                if len(parts) == 1 and method == "PUT" and who == "elastic":
                    if idx in stack.indices:
                        return self._send(400, {"error": "resource_already_exists_exception"})
                    stack.indices[idx] = body.get("mappings", {})
                    return self._send(200, {"acknowledged": True})
                if idx not in stack.indices:
                    return self._send(404, {"error": "index_not_found_exception"})
                if parts[1:] == ["_mapping"] and method == "PUT" and who == "elastic":
                    _merge(stack.indices[idx], body)
                    return self._send(200, {"acknowledged": True})
                if parts[1:] == ["_count"]:
                    return self._send(200, {"count": 0})
                if len(parts) == 4 and parts[1:3] == ["_mapping", "field"]:
                    got = {}
                    for f in parts[3].split(","):
                        t = stack.field_type(stack.indices[idx], f)
                        if t:
                            got[f] = {"full_name": f, "mapping": {f.rsplit(".", 1)[-1]: {"type": t}}}
                    return self._send(200, {idx: {"mappings": got}})
                return self._send(400, {"error": f"nesimulat: {method} {path}"})

        def do_GET(self) -> None:
            self._handle("GET")

        def do_PUT(self) -> None:
            self._handle("PUT")

        def do_POST(self) -> None:
            self._handle("POST")

        def do_DELETE(self) -> None:
            self._handle("DELETE")

    return H


@pytest.fixture
def lab(tmp_path):
    """Un 'checkout de productie' gol + stiva simulata, cu indicii si cheia de citire de baza."""
    stack = FakeStack()
    for idx in ("verdicts-history", "soc-metrics"):
        stack.indices[idx] = {"properties": {"@timestamp": {"type": "date"}}}
    reader = stack.add_key("soc-reader", {"r": {"indices": [
        {"names": ["logs-*", "verdicts-history", "soc-audit", "soc-incidents", "soc-metrics", "soc-buckets",
                   "soc-learning-audit", "static-findings"],
         "privileges": ["read", "view_index_metadata"]}]}})
    server = ThreadingHTTPServer(("127.0.0.1", 0), _handler(stack))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{server.server_address[1]}"

    root = tmp_path / "lab"
    (root / "elasticlab").mkdir(parents=True)
    (root / "elasticlab" / "__init__.py").write_text("")
    (root / "shim.py").write_text("X = 1\n")
    (root / ".env").write_text(f'ELASTIC_PASSWORD="{PASSWORD}"\n')
    env_file = root / "soc.env"
    env_file.write_text(f"ES_URL={url}\nES_READER_API_KEY={reader['encoded']}\nES_STATIC_WRITER_API_KEY=CHANGE_ME\n")
    env_file.chmod(0o644)
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(tmp_path / "home"), "LANG": "C.UTF-8",
           "LAB": str(root), "SOC_PYTHON": sys.executable, "ES_URL_ADMIN": url, "KIBANA_URL_ADMIN": url,
           "SYSTEMD_DIR": str(tmp_path / "systemd"), "SOC_BIN_DIR": str(tmp_path / "bin"),
           "ES_API_KEY": "x"}
    (tmp_path / "home").mkdir()
    (tmp_path / "systemd").mkdir()

    def run(*args: str, **extra: str) -> subprocess.CompletedProcess:
        return subprocess.run(["bash", str(INSTALL), *args], env={**env, **extra}, capture_output=True,
                              text=True, timeout=120)

    yield type("Lab", (), {"root": root, "env_file": env_file, "stack": stack, "run": staticmethod(run),
                           "reader": reader, "tmp": tmp_path})
    server.shutdown()
    server.server_close()


def _env(path: Path) -> dict[str, str]:
    return dict(line.split("=", 1) for line in path.read_text().splitlines() if "=" in line)


def test_sintaxa_si_ajutor():
    assert subprocess.run(["bash", "-n", str(INSTALL)], capture_output=True).returncode == 0
    r = subprocess.run(["bash", str(INSTALL)], capture_output=True, text=True)
    assert r.returncode == 2 and "admin" in r.stderr and "verify" in r.stderr
    head = INSTALL.read_text().splitlines()[:60]
    assert any(line.startswith("set -euo pipefail") for line in head)


def test_admin_creeaza_indici_chei_si_e_idempotent(lab):
    r = lab.run("admin")
    assert r.returncode == 0, r.stdout + r.stderr
    for idx in ("soc-buckets", "soc-learning-audit", "soc-cases", "static-findings", "benign-ground-truth"):
        assert idx in lab.stack.indices
    # campurile de care depinde codul nou, cu tipul asteptat
    assert FakeStack.field_type(lab.stack.indices["verdicts-history"], "cascade.step") == "keyword"
    assert FakeStack.field_type(lab.stack.indices["soc-metrics"], "pipeline") == "keyword"
    assert FakeStack.field_type(lab.stack.indices["soc-metrics"], "intake.citite") == "long"
    env = _env(lab.env_file)
    names = {k["name"]: k for k in lab.stack.keys.values()}
    for var, name in (("ES_LEARNING_WRITER_API_KEY", "soc-learning-writer"), ("KIBANA_ALERT_TAGS_API_KEY", "soc-alert-tags"),
                      ("ES_CASES_WRITER_API_KEY", "soc-cases-writer"), ("ES_STATIC_WRITER_API_KEY", "soc-static-writer"),
                      ("ES_FP_READER_API_KEY", "soc-fp-reader"), ("ES_MONITOR_API_KEY", "soc-monitor"),
                      ("ES_BENIGN_WRITER_API_KEY", "soc-benign-writer")):
        assert env[var] == names[name]["encoded"], var      # si substituentul CHANGE_ME a fost inlocuit
    # nicio cheie nu are delete/manage; cheia de invatare nu scrie in verdicte
    for k in lab.stack.keys.values():
        for role in k["role_descriptors"].values():
            assert not {"manage", "all"} & set(role.get("cluster", []))
            for grant in role.get("indices", []):
                assert not {"delete", "delete_index", "manage", "all"} & set(grant["privileges"]), k["name"]
    assert "write" not in FakeStack.index_privs(names["soc-learning-writer"], "verdicts-history")
    # cheia de citire a primit indicii noi, cu aceeasi valoare
    assert "read" in FakeStack.index_privs(lab.reader, "soc-cases")
    assert env["ES_READER_API_KEY"] == lab.reader["encoded"]
    assert lab.stack.tag_calls == 1                          # proba cheii de etichete, o singura data
    assert oct(lab.env_file.stat().st_mode & 0o777) == "0o600"
    # niciun secret pe ecran
    out = r.stdout + r.stderr
    assert PASSWORD not in out
    assert not [k["name"] for k in lab.stack.keys.values() if k["encoded"] in out]

    before, n_keys, n_idx = lab.env_file.read_bytes(), len(lab.stack.keys), len(lab.stack.indices)
    lab.stack.requests.clear()
    r2 = lab.run("admin")
    assert r2.returncode == 0, r2.stdout + r2.stderr
    assert lab.env_file.read_bytes() == before
    assert (len(lab.stack.keys), len(lab.stack.indices)) == (n_keys, n_idx)
    assert ("POST", "_security/api_key") not in lab.stack.requests
    assert not [m for m, p in lab.stack.requests if m == "PUT" and p.startswith("_security/api_key/")]


def test_admin_fara_parola_sau_cu_parola_gresita_nu_schimba_nimic(lab):
    (lab.root / ".env").write_text("ELASTIC_PASSWORD=gresita\n")
    before = lab.env_file.read_bytes()
    r = lab.run("admin")
    assert r.returncode == 1 and "nu se autentifica" in r.stderr
    (lab.root / ".env").unlink()
    r = lab.run("admin")
    assert r.returncode == 1 and "ELASTIC_PASSWORD lipsa" in r.stderr
    assert lab.env_file.read_bytes() == before
    assert set(lab.stack.indices) == {"verdicts-history", "soc-metrics"}


def test_admin_pe_gazda_fara_soc_metrics_creeaza_indexul_cu_campurile_cerute(lab):
    lab.stack.indices["soc-buckets"] = {}                    # existent: nu se recreeaza
    del lab.stack.indices["soc-metrics"]
    r = lab.run("admin")
    assert r.returncode == 0, r.stdout + r.stderr
    assert FakeStack.field_type(lab.stack.indices["soc-metrics"], "cascade.mode") == "keyword"
    assert ("PUT", "soc-buckets") not in lab.stack.requests


def test_config_pune_doar_ce_lipseste(lab):
    r = lab.run("config", TARGET_HOSTS="absent")
    assert r.returncode == 0, r.stdout + r.stderr
    env = _env(lab.env_file)
    assert env["T1_CASCADE"] == "shadow" and env["SOC_BUS"] == "inprocess"
    assert env["CASCADE_KILL_FILE"] == str(lab.root / "data" / "cascade-off")
    assert (lab.root / "data" / "models").is_dir() and (lab.root / "data" / "targets-absent").exists()
    assert oct(lab.env_file.stat().st_mode & 0o777) == "0o600"
    assert (lab.tmp / "home" / "lab-backups" / "soc.env.pre-install").exists()
    assert list((lab.root / "elasticlab").glob("__pycache__/*.pyc"))
    secret = env["LABEL_UI_SECRET"]                          # generat o data, lung, neafisat
    assert len(secret) >= 32 and secret != "CHANGE_ME" and secret not in r.stdout + r.stderr

    # alegerea omului nu se rescrie, iar `on` nu e pus niciodata de script
    lab.env_file.write_text(lab.env_file.read_text().replace("T1_CASCADE=shadow", "T1_CASCADE=on"))
    before = lab.env_file.read_bytes()
    r = lab.run("config", TARGET_HOSTS="present")
    assert r.returncode == 0, r.stdout + r.stderr
    assert lab.env_file.read_bytes() == before
    assert not (lab.root / "data" / "targets-absent").exists()
    assert "set_env T1_CASCADE" in INSTALL.read_text() and "'on' | set_env" not in INSTALL.read_text()

    lab.env_file.write_text(before.decode().replace("T1_CASCADE=on", "T1_CASCADE=altceva"))
    assert lab.run("config").returncode == 1


def test_rollback_opreste_cascada_fara_sudo(lab):
    assert lab.run("config").returncode == 0
    r = lab.run("rollback")
    assert r.returncode == 0, r.stdout + r.stderr
    assert (lab.root / "data" / "cascade-off").exists()
    assert _env(lab.env_file)["T1_CASCADE"] == "off"
    assert lab.stack.requests == []                          # fara contul elastic, fara nicio cerere
    assert "rollback --systemd" in r.stdout and "rollback --chei" in r.stdout


def _tree(root: Path) -> dict[str, tuple[int, str]]:
    return {str(p.relative_to(root)): (p.stat().st_mode, hashlib.sha256(p.read_bytes()).hexdigest())
            for p in sorted(root.rglob("*")) if p.is_file()}


def test_verify_e_doar_citire_si_raporteaza_ce_lipseste(lab):
    assert lab.run("admin").returncode == 0
    assert lab.run("config").returncode == 0
    before = _tree(lab.tmp)
    lab.stack.requests.clear()
    r = lab.run("verify", VERIFY_SKIP_TESTS="1")
    out = r.stdout + r.stderr
    assert r.returncode == 1, out                            # unitatile nu sunt instalate in directorul de test
    assert "soc-orchestrator.service nu e instalat" in out
    assert "NU forteaza SHADOW_MODE=true" in out
    assert "indexul soc-audit nu exista" in out              # index de baza absent din stiva simulata
    assert "mapping-urile cascadei si ale intrarii sunt la locul lor" in out
    assert _tree(lab.tmp) == before                          # nimic scris, nimic sters
    assert {m for m, p in lab.stack.requests if not p.endswith("_has_privileges")} == {"GET"}
    assert PASSWORD not in out and lab.reader["encoded"] not in out


def test_unitatile_din_depozit():
    """Ce instaleaza pasul systemd: orchestratorul cu shadow fortat, intarirea comuna, carligul OnFailure."""
    units = sorted((REPO_ROOT / "deploy").glob("soc-*.service"))
    names = {u.name for u in units}
    assert {"soc-orchestrator.service", "soc-llm-tunnel.service", "soc-notify-failure@.service"} <= names
    orch = (REPO_ROOT / "deploy" / "soc-orchestrator.service").read_text()
    assert "\nExecStart=/usr/bin/env SHADOW_MODE=true /home/tiberiu/lab/venv/bin/python orchestrator.py --loop " in orch
    for u in units:
        text = u.read_text()
        if "WorkingDirectory=/home/tiberiu/lab" not in text:
            continue
        assert "NoNewPrivileges=yes" in text and "ProtectSystem=strict" in text, u.name
        assert "ReadWritePaths=/home/tiberiu/lab/data" in text, u.name
        assert "ProtectHome=yes" not in text and "ProtectHome=tmpfs" not in text, u.name   # aplicatia sta in /home
        if u.name != "soc-notify-failure@.service":
            assert "OnFailure=soc-notify-failure@%n.service" in text, u.name
    # orchestratorul: refuzurile de pornire (2 configurare, 3 prompturi, 4 SOC_PIPELINE) nu se reiau in
    # bucla; 5 (pozitia necitibila, ES inca nepornit) ramane cu repornire. O singura linie ExecStart.
    assert "\nRestartPreventExitStatus=2 3 4\n" in orch and "\nRestart=on-failure\n" in orch
    assert len(re.findall(r"^ExecStart=", orch, re.M)) == 1
    pre = "\nExecStartPre=/home/tiberiu/lab/venv/bin/python -B deploy/soc-syntax-check.py\n"
    assert pre in orch and orch.index(pre) < orch.index("\nExecStart=")
    ui = (REPO_ROOT / "deploy" / "soc-label-ui.service").read_text()
    assert pre in ui and "\nRestartPreventExitStatus=2\n" in ui
    assert "\nExecStart=/usr/bin/env SHADOW_MODE=true /home/tiberiu/lab/venv/bin/python label_ui.py\n" in ui
    # unitatile care cer gazda-tinta se sar curat cand omul o declara absenta
    for name in ("soc-backup-pull.service", "soc-backup-restore-test.service", "soc-static.service"):
        assert "ConditionPathExists=!/home/tiberiu/lab/data/targets-absent" in (REPO_ROOT / "deploy" / name).read_text()
    # fiecare timer are serviciul lui
    for t in (REPO_ROOT / "deploy").glob("soc-*.timer"):
        assert t.with_suffix(".service").exists(), t.name


def test_backup_pull_sare_cand_gazda_e_declarata_absenta(tmp_path):
    marker = tmp_path / "targets-absent"
    marker.touch()
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(tmp_path),
           "SOC_TARGETS_ABSENT_FILE": str(marker), "SOC_BACKUP_DEST": str(tmp_path / "dest"),
           "SOC_BACKUP_SRC": "nimeni@127.0.0.1"}
    r = subprocess.run(["bash", str(REPO_ROOT / "deploy" / "soc-backup-pull.sh")], env=env,
                       capture_output=True, text=True, timeout=60)
    assert r.returncode == 0 and "SARIT" in r.stderr
    assert not (tmp_path / "dest").exists()                  # nimic copiat, nimic creat


def test_soc_env_example_fara_comentarii_la_sfarsit_de_linie():
    """systemd (EnvironmentFile) nu cunoaste comentarii la sfarsitul liniei: `CHEIE=valoare  # text` ar
    pune si textul in valoare (cheie API respinsa, URL stricat) dupa `cp soc.env.example soc.env`."""
    import re
    bad = [line for line in (REPO_ROOT / "soc.env.example").read_text().splitlines()
           if re.match(r"^(# ?)?[A-Z][A-Z0-9_]*=.*\s#", line)]
    assert bad == []
    assert not re.search(r"^SHADOW_MODE=", (REPO_ROOT / "soc.env.example").read_text(), re.M)


def test_tier3_ruleaza_toti_pasii_dar_esecul_unuia_se_vede(tmp_path):
    """Inainte: patru linii `ExecStart=-...` — unitatea nu putea esua, deci un Tier 3 stricat era invizibil."""
    text = (REPO_ROOT / "deploy" / "soc-tier3.service").read_text()
    assert not re.search(r"^ExecStart=-", text, re.M) and len(re.findall(r"^ExecStart=", text, re.M)) == 1
    py = "/usr/bin/env SHADOW_MODE=true /home/tiberiu/lab/venv/bin/python tier3.py --once "
    assert text.count(py) == 5 and text.count("python tier3.py") == 5          # fiecare pas cu shadow fortat
    m = re.search(r"^ExecStart=/bin/sh -c '(.*?)'$", text, re.M | re.S)
    assert m and "$$f" in m.group(1) and "$f" not in m.group(1).replace("$$f", "")
    # semantica: acelasi script, cu pasii inlocuiti de un martor care isi noteaza rularea
    script = m.group(1).replace("\\\n", " ").replace("$$", "$")
    stub = tmp_path / "pas"
    stub.write_text('#!/bin/sh\necho "$3" >> "$LOG"\n[ "$3" != "$FAIL" ]\n')
    stub.chmod(0o755)
    script = script.replace("/usr/bin/env SHADOW_MODE=true /home/tiberiu/lab/venv/bin/python", str(stub))
    for fail, rc in (("", 0), ("--ciclu-reguli", 1), ("--vanatoare", 1), ("--waf", 1)):
        log = tmp_path / f"log{rc}{fail}"
        r = subprocess.run(["/bin/sh", "-c", script], env={"LOG": str(log), "FAIL": fail, "PATH": "/usr/bin:/bin"},
                           capture_output=True, text=True, timeout=30)
        assert r.returncode == rc, r.stderr
        assert log.read_text().split() == ["--ciclu-reguli", "--ore", "--reguli", "--vanatoare", "--waf"]   # toti cinci (faza 29: --waf)


def test_verificarea_de_sintaxa_nu_scrie_nimic_si_prinde_editarea_gresita(tmp_path):
    check = REPO_ROOT / "deploy" / "soc-syntax-check.py"
    # depozitul real trece
    r = subprocess.run([sys.executable, "-B", str(check), str(REPO_ROOT)], capture_output=True, text=True, timeout=120)
    assert r.returncode == 0, r.stderr
    app = tmp_path / "lab"
    (app / "elasticlab" / "apps").mkdir(parents=True)
    (app / "orchestrator.py").write_text("x = 1\n")
    (app / "elasticlab" / "apps" / "bun.py").write_text("def f():\n    return 1\n")
    before = sorted(str(p.relative_to(app)) for p in app.rglob("*"))
    for d in [app, *[p for p in app.rglob("*") if p.is_dir()]]:
        d.chmod(0o555)                                       # ca sub ProtectSystem=strict: nimic de scris
    try:
        env = {k: v for k, v in os.environ.items() if k != "PYTHONDONTWRITEBYTECODE"}
        r = subprocess.run([sys.executable, "-B", str(check)], cwd=app, env=env, capture_output=True, text=True, timeout=60)
        assert r.returncode == 0, r.stderr
        assert sorted(str(p.relative_to(app)) for p in app.rglob("*")) == before      # niciun __pycache__
    finally:
        for d in [app, *[p for p in app.rglob("*") if p.is_dir()]]:
            d.chmod(0o755)
    (app / "elasticlab" / "apps" / "rau.py").write_text("def f():\n\treturn 1\n        return 2\n")
    (app / "elasticlab" / "apps" / "rau2.py").write_text("if x ==:\n    pass\n")
    r = subprocess.run([sys.executable, "-B", str(check), str(app)], capture_output=True, text=True, timeout=60)
    assert r.returncode == 1 and "rau.py:" in r.stderr and "rau2.py:1:" in r.stderr and "NU porneste" in r.stderr
    assert not list(app.rglob("__pycache__"))
    r = subprocess.run([sys.executable, "-B", str(check), str(tmp_path)], capture_output=True, text=True, timeout=60)
    assert r.returncode == 1 and "nu e radacina aplicatiei" in r.stderr           # director gresit: nu trece tacut


def test_admin_cheia_de_inchidere_faza29(lab):
    """faza 29 (autoinchidere): cheia proprie, doar indicii de alerte + functia Alerts, probata cu o
    inchidere restransa la un id inexistent; idempotenta; rollback --chei o invalideaza."""
    r = lab.run("admin")
    assert r.returncode == 0, r.stdout + r.stderr
    env = _env(lab.env_file)
    key = next(k for k in lab.stack.keys.values() if k["name"] == "soc-alert-close")
    assert env["KIBANA_ALERT_CLOSE_API_KEY"] == key["encoded"]
    role = key["role_descriptors"]["close"]
    assert "cluster" not in role or role["cluster"] == []
    assert [g["names"] for g in role["indices"]] == [[".alerts-security.alerts-default",
                                                      ".internal.alerts-security.alerts-default-*"]]
    assert set(role["indices"][0]["privileges"]) == {"read", "write", "view_index_metadata", "maintenance"}
    # doar functia Alerts (cea mai noua), fara Security / Rules / Exceptions
    assert role["applications"][0]["privileges"] == ["feature_securitySolutionAlertsV2.all"]
    assert role["applications"][0]["resources"] == ["space:default"]
    assert len(lab.stack.status_bodies) == 1
    probe = lab.stack.status_bodies[0]
    assert probe["status"] == "closed"
    assert probe["query"]["bool"]["filter"][0] == {"ids": {"values": ["soc-proba-inexistent"]}}
    assert key["encoded"] not in r.stdout + r.stderr
    assert "AUTONOMY_AUTO_CLOSE" not in env                  # admin nu porneste nimic
    r2 = lab.run("admin")
    assert r2.returncode == 0 and len(lab.stack.status_bodies) == 1
    r3 = lab.run("rollback", "--chei")
    assert r3.returncode == 0, r3.stdout + r3.stderr
    assert key["valid"] is False and "KIBANA_ALERT_CLOSE_API_KEY" not in _env(lab.env_file)
    assert (lab.root / "data" / "autonomy-auto-close.disabled").exists()

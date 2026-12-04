"""Faza 30 (operare): `deploy/install.sh checkout` reluat dupa o oprire la jumatate.

Un depozit sursa (worktree-ul revizuit, cu install.sh-ul real) si o clona de "productie" pe un
commit vechi, cu modificari locale; un Elasticsearch simulat raspunde doar la verificarea
mapping-urilor (pasul 0). Prima rulare se opreste DUPA stash (fisier neurmarit diferit la pasul 3);
reluarea trebuie sa refoloseasca aceeasi copie, sa pastreze starea de dinainte si stash-ul, iar
la capat sa stearga nota. Fara retea in afara de 127.0.0.1, fara sudo."""
import json
import os
import shutil
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
INSTALL = ROOT / "deploy" / "install.sh"

MAPPINGS = {
    "verdicts-history": {"cascade.pipeline": "keyword", "cascade.step": "keyword", "bucket_id": "keyword"},
    "soc-metrics": {"cascade.mode": "keyword", "pipeline": "keyword", "model_hash": "keyword"},
}


class _Mappings(BaseHTTPRequestHandler):
    def do_GET(self):
        idx = self.path.strip("/").split("/")[0]
        fields = MAPPINGS.get(idx)
        body = json.dumps({idx: {"mappings": {f: {"mapping": {f.split(".")[-1]: {"type": t}}}
                                              for f, t in (fields or {}).items()}}}).encode()
        self.send_response(200 if fields else 404)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


def _git(cwd, *args):
    return subprocess.run(["git", "-C", str(cwd), *args], check=True, capture_output=True, text=True,
                          env={**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t",
                               "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@t"}).stdout.strip()


@pytest.fixture
def scena(tmp_path):
    if shutil.which("git") is None:
        pytest.skip("git lipsa")
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Mappings)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{server.server_address[1]}"

    src = tmp_path / "src"
    (src / "deploy").mkdir(parents=True)
    (src / "elasticlab" / "apps").mkdir(parents=True)
    shutil.copy(INSTALL, src / "deploy" / "install.sh")
    (src / "elasticlab" / "__init__.py").write_text("")
    (src / "elasticlab" / "apps" / "__init__.py").write_text("")
    (src / "elasticlab" / "apps" / "orchestrator.py").write_text("X = 1\n")
    (src / "orchestrator.py").write_text(
        "import sys\nimport elasticlab.apps.orchestrator as m\nsys.modules[__name__] = m\n")
    (src / "conf.txt").write_text("v1\n")
    (src / ".gitignore").write_text("soc.env\n")
    _git(src.parent, "init", "-q", "-b", "main", str(src))
    _git(src, "add", "-A")
    _git(src, "commit", "-q", "-m", "vechi")
    old = _git(src, "rev-parse", "HEAD")
    (src / "conf.txt").write_text("v2\n")
    (src / "nou.txt").write_text("de pe tinta\n")
    _git(src, "add", "-A")
    _git(src, "commit", "-q", "-m", "tinta")
    target = _git(src, "rev-parse", "HEAD")

    lab = tmp_path / "lab"
    _git(tmp_path, "clone", "-q", str(src), str(lab))
    _git(lab, "checkout", "-q", "-b", "productie", old)
    (lab / "soc.env").write_text(f"ES_URL={url}\nES_READER_API_KEY=cheie-citire\n")
    (lab / "conf.txt").write_text("v1 + editare locala\n")          # modificare locala urmarita
    home = tmp_path / "home"
    (home).mkdir()
    (tmp_path / "systemd").mkdir()
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(home), "LANG": "C.UTF-8",
           "LAB": str(lab), "SOC_PYTHON": sys.executable, "ES_URL_ADMIN": url,
           "SYSTEMD_DIR": str(tmp_path / "systemd"), "ES_API_KEY": "x"}

    def run():
        return subprocess.run(["bash", str(src / "deploy" / "install.sh"), "checkout"], env=env,
                              capture_output=True, text=True, timeout=120)

    yield type("Scena", (), {"src": src, "lab": lab, "old": old, "target": target, "run": staticmethod(run),
                             "bkdir": home / "lab-backups"})
    server.shutdown()
    server.server_close()


def test_reluarea_dupa_oprirea_de_dupa_stash_pastreaza_starea_si_stash_ul(scena):
    (scena.lab / "nou.txt").write_text("ALT continut, neurmarit\n")   # opreste pasul 3
    r1 = scena.run()
    assert r1.returncode == 1 and "nou.txt e neurmarit" in r1.stderr, r1.stdout + r1.stderr
    (bk,) = [p for p in scena.bkdir.iterdir() if p.is_dir()]
    assert (scena.bkdir / "checkout-in-curs.txt").read_text().strip() == str(bk)
    stash = (bk / "stash.txt").read_text().strip()
    assert stash and _git(scena.lab, "rev-parse", "HEAD") == scena.old
    assert _git(scena.lab, "status", "--porcelain", "--untracked-files=no") == ""     # stash-ul a curatat

    (scena.lab / "nou.txt").unlink()                     # omul decide; reia aceeasi comanda
    r2 = scena.run()
    assert r2.returncode == 0, r2.stdout + r2.stderr
    assert "RELUARE" in r2.stdout and stash in r2.stdout
    assert [p for p in scena.bkdir.iterdir() if p.is_dir()] == [bk]                    # aceeasi copie
    head_txt = (bk / "HEAD.txt").read_text()
    assert f"head={scena.old}" in head_txt and "ref=productie" in head_txt and "reluare=" in head_txt
    assert (bk / "stash.txt").read_text().strip() == stash
    # instructiunea de revenire: ramura de dinainte + stash-ul primei rulari (nu HEAD-ul detasat de acum)
    assert f"git -C {scena.lab} checkout productie && git -C {scena.lab} stash apply {stash}" in r2.stdout
    assert not (scena.bkdir / "checkout-in-curs.txt").exists()
    assert _git(scena.lab, "rev-parse", "HEAD") == scena.target


def test_reluarea_dupa_oprirea_de_dupa_checkout_nu_spune_nimic_de_facut(scena):
    (scena.lab / "nou.txt").write_text("ALT continut, neurmarit\n")
    assert scena.run().returncode == 1
    (bk,) = [p for p in scena.bkdir.iterdir() if p.is_dir()]
    stash = (bk / "stash.txt").read_text().strip()
    (scena.lab / "nou.txt").unlink()
    _git(scena.lab, "checkout", "-q", "--detach", scena.target)   # oprit intre pasul 4 si 5
    r = scena.run()
    assert r.returncode == 0, r.stdout + r.stderr
    assert "nimic de facut" not in r.stdout and "checkout 5/5" in r.stdout
    assert f"checkout productie && git -C {scena.lab} stash apply {stash}" in r.stdout
    assert not (scena.bkdir / "checkout-in-curs.txt").exists()
    # a doua oara, fara nota: chiar nimic de facut
    r = scena.run()
    assert r.returncode == 0 and "nimic de facut" in r.stdout


def test_reluarea_refuza_un_head_mutat_de_mana(scena):
    (scena.lab / "nou.txt").write_text("ALT continut, neurmarit\n")
    assert scena.run().returncode == 1
    (scena.lab / "nou.txt").unlink()
    (scena.lab / "alt.txt").write_text("x\n")
    _git(scena.lab, "add", "alt.txt")
    _git(scena.lab, "commit", "-q", "-m", "de mana")
    r = scena.run()
    assert r.returncode == 1 and "checkout-in-curs.txt" in r.stderr and "de mana" in r.stderr


def test_rulare_fara_oprire_nu_lasa_nota(scena):
    r = scena.run()
    assert r.returncode == 0, r.stdout + r.stderr
    assert not (scena.bkdir / "checkout-in-curs.txt").exists()
    (bk,) = [p for p in scena.bkdir.iterdir() if p.is_dir()]
    assert (bk / "stash.txt").read_text().strip() in r.stdout and "RELUARE" not in r.stdout

"""Faza 30: tier3.tier3 nu mai importa apps.orchestrator; punctul de intrare apps/tier3_cli.py (pornit de
`python tier3.py`) ii da clientul de scriere si HuntRunner-ul orchestratorului, lenes."""
from __future__ import annotations

import subprocess
import sys
import types

import pytest

from elasticlab.apps import orchestrator, tier3_cli
from elasticlab.paths import REPO_ROOT
from elasticlab.tier3 import tier3


@pytest.fixture
def unwired(monkeypatch):
    monkeypatch.setattr(tier3, "WRITER_HOOK", None)
    monkeypatch.setattr(tier3, "HUNT_RUNNER_HOOK", None)


def test_nelegat_eroare_clara(unwired):
    with pytest.raises(RuntimeError, match="python tier3.py"):
        tier3._orch_writer()
    with pytest.raises(RuntimeError, match="HuntRunner"):
        tier3._orch_hunt_runner()


def test_legat_da_exact_obiectele_orchestratorului(unwired, monkeypatch):
    w = types.SimpleNamespace()
    monkeypatch.setattr(orchestrator, "WRITER", w)
    tier3_cli.wire()
    assert tier3._orch_writer() is w                       # citit la folosire, nu la legare
    monkeypatch.setattr(orchestrator, "WRITER", None)
    assert tier3._orch_writer() is None                    # fara cheie: ca inainte
    assert isinstance(tier3._orch_hunt_runner(), orchestrator.HuntRunner)


def test_nday_foloseste_clientul_legat(unwired, monkeypatch, capsys):
    monkeypatch.setattr(orchestrator, "WRITER", None)
    tier3_cli.wire()
    assert tier3.run_nday_hunts(True, REPO_ROOT / "nu-exista.json") == []
    assert "fara cheie ES" in capsys.readouterr().out


def test_main_leaga_si_ruleaza_tier3(unwired, monkeypatch):
    seen = []
    monkeypatch.setattr(tier3, "main", lambda: seen.append((tier3.WRITER_HOOK, tier3.HUNT_RUNNER_HOOK)) or 7)
    assert tier3_cli.main() == 7
    assert seen == [(tier3_cli._writer, tier3_cli._hunt_runner)]


def test_fisierul_subtire_porneste_punctul_de_intrare():
    """`python tier3.py` (ExecStart) trece prin apps/tier3_cli.py; o rulare fara --scrie nu incarca
    orchestratorul (importul lui ramane lenes)."""
    code = ("import runpy, sys; sys.argv = ['tier3.py', '--help']\n"
            "try:\n    runpy.run_path('tier3.py', run_name='__main__')\nexcept SystemExit:\n    pass\n"
            "import elasticlab.tier3.tier3 as t\n"
            "assert t.WRITER_HOOK is not None and t.HUNT_RUNNER_HOOK is not None\n"
            "assert 'elasticlab.apps.orchestrator' not in sys.modules\n")
    env = {"ES_URL": "http://127.0.0.1:1", "ES_API_KEY": "test", "PATH": "/usr/bin:/bin"}
    r = subprocess.run([sys.executable, "-c", code], cwd=REPO_ROOT, env=env, capture_output=True, text=True,
                       timeout=120)
    assert r.returncode == 0, r.stderr[-2000:]

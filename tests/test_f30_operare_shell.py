"""Faza 30 (operare): toate scripturile shell din deploy/ (inclusiv web-prod, benign-gen,
targets/waf) trec verificarea de sintaxa in dialectul din shebang; shellcheck, daca e instalat
(in CI e: .github/workflows/ci.yml ruleaza acelasi set)."""
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


def _scripts() -> dict[str, list[Path]]:
    out: dict[str, list[Path]] = {"bash": [], "sh": []}
    for p in sorted((ROOT / "deploy").rglob("*")):
        if not p.is_file():
            continue
        try:
            first = p.read_text(encoding="utf-8").split("\n", 1)[0]
        except (UnicodeDecodeError, IndexError):
            continue
        if first.startswith(("#!/bin/sh", "#!/usr/bin/env sh")):
            out["sh"].append(p)
        elif first.startswith("#!") and "bash" in first:
            out["bash"].append(p)
    return out


def test_scripturile_sunt_gasite_pe_dialect():
    s = _scripts()
    rel = {str(p.relative_to(ROOT)) for p in s["sh"]}
    assert "deploy/targets/waf/install.sh" in rel
    names = {str(p.relative_to(ROOT)) for p in s["bash"]}
    assert {"deploy/install.sh", "deploy/web-prod/soc-sbom.sh", "deploy/benign-gen/setup.sh",
            "deploy/web-prod/soc-reader/soc-reader-gate"} <= names
    # orice *.sh din deploy/ are un shebang recunoscut (altfel CI nu l-ar verifica)
    assert {str(p.relative_to(ROOT)) for p in (ROOT / "deploy").rglob("*.sh")} <= names | rel


@pytest.mark.parametrize("dialect", ["bash", "sh"])
def test_sintaxa_in_dialectul_shebang_ului(dialect):
    sh = shutil.which("dash") if dialect == "sh" else shutil.which("bash")
    if sh is None:
        pytest.skip(f"{dialect} lipsa")
    for p in _scripts()[dialect]:
        r = subprocess.run([sh, "-n", str(p)], capture_output=True, text=True)
        assert r.returncode == 0, (p, r.stderr)


def test_shellcheck_daca_exista():
    sc = shutil.which("shellcheck")
    if sc is None:
        pytest.skip("shellcheck nu e instalat local (ruleaza in CI)")
    for dialect, files in _scripts().items():
        r = subprocess.run([sc, "-s", dialect, *map(str, files)], capture_output=True, text=True)
        assert r.returncode == 0, r.stdout

"""Fiecare fisier .py urmarit de git se compileaza (fara import, fara retea).

Pe 2026-11-27 copia de productie a intrat in bucla de reporniri dintr-un TabError lasat de o
editare de mana; niciun test nu compila toate fisierele (cele neimportate de teste treceau
nevazute). Echivalentul lui `python -m compileall`, fara sa scrie .pyc."""
from __future__ import annotations

import subprocess
import warnings
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SKIP_DIRS = {"venv", ".venv", ".git", "__pycache__", "node_modules"}


def _tracked() -> list[Path]:
    try:
        out = subprocess.run(["git", "-C", str(ROOT), "ls-files", "-z", "--", "*.py"],
                             capture_output=True, timeout=30, check=True).stdout.decode()
        files = [ROOT / p for p in out.split("\0") if p]
    except (OSError, subprocess.SubprocessError):
        files = []
    if not files:        # fara git (arhiva, copie de productie): tot arborele, fara venv
        files = [p for p in ROOT.rglob("*.py") if not SKIP_DIRS & set(p.relative_to(ROOT).parts)]
    return sorted(p for p in files if p.is_file())


def test_toate_fisierele_python_se_compileaza():
    files = _tracked()
    assert len(files) > 100, "lista de fisiere e suspect de scurta"
    bad = []
    for p in files:
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("error", SyntaxWarning)     # ex. secvente de escape invalide
                compile(p.read_bytes(), str(p), "exec", dont_inherit=True)
        except (SyntaxError, ValueError) as e:                    # TabError e un SyntaxError
            bad.append(f"{p.relative_to(ROOT)}: {type(e).__name__}: {e}")
    assert not bad, "fisiere care nu se compileaza:\n" + "\n".join(bad)

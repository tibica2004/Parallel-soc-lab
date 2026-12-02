#!/usr/bin/env python3
"""Verificarea de sintaxa dinaintea pornirii (ExecStartPre al soc-orchestrator si soc-label-ui).

Compileaza IN MEMORIE fiecare fisier .py al aplicatiei (radacina + pachetul elasticlab/) si iese cu
1 la prima eroare de sintaxa, cu fisierul si linia in jurnal. O editare de mana gresita pe host se
vede astfel inaintea pornirii, cu un mesaj clar, nu ca un traceback de import la jumatatea pornirii.

NU scrie nimic: foloseste compile() din interpretor, nu py_compile / compileall (care scriu
__pycache__ si ar esua sub ProtectSystem=strict + ProtectHome=read-only). Nu importa nimic din
aplicatie si nu citeste mediul (nici soc.env): doar textul surselor.

Folosire: python -B deploy/soc-syntax-check.py [RADACINA]   (implicit: directorul curent)
"""
from __future__ import annotations

import sys
from pathlib import Path


def sources(root: Path) -> list[Path]:
    return sorted(root.glob("*.py")) + sorted((root / "elasticlab").rglob("*.py"))


def check(root: Path) -> list[str]:
    """Erorile gasite, cate una pe fisier: "cale:linie: mesaj". Lista goala = totul se compileaza."""
    bad: list[str] = []
    files = sources(root)
    if not (root / "elasticlab").is_dir() or not files:
        return [f"{root}: nu e radacina aplicatiei (lipseste elasticlab/)"]
    for path in files:
        try:
            compile(path.read_bytes(), str(path), "exec", dont_inherit=True)
        except SyntaxError as e:          # include IndentationError si TabError
            bad.append(f"{path}:{e.lineno or 0}: {type(e).__name__}: {e.msg}")
        except (OSError, ValueError) as e:   # fisier necitibil, octeti nuli
            bad.append(f"{path}:0: {type(e).__name__}: {e}")
    return bad


def main(argv: list[str]) -> int:
    root = Path(argv[1]) if len(argv) > 1 else Path.cwd()
    bad = check(root)
    for line in bad:
        sys.stderr.write(f"EROARE de sintaxa: {line}\n")
    if bad:
        sys.stderr.write(f"{len(bad)} fisier(e) nu se compileaza: serviciul NU porneste\n")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

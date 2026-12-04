"""Punctul de intrare al Tier 3 (faza 30): `python tier3.py ...` (ExecStart-urile soc-tier3, soc-learn*,
soc-exposure) ruleaza acest modul ca __main__.

Pana in faza 30, tier3.tier3 importa direct apps.orchestrator (singura exceptie listata la regula de
importuri, docs/faza-24-importuri.md). Acum doar punctul de intrare (apps) leaga modulele: aici se
dau Tier 3 clientul de scriere al orchestratorului si HuntRunner, apoi ruleaza tier3.main(), neschimbat.
Orchestratorul se importa tot LENES, la primul folos (ca inainte): o rulare fara --scrie nu-l incarca.
"""
from __future__ import annotations

import sys

from elasticlab.tier3 import tier3


def _writer():
    from elasticlab.apps import orchestrator
    return orchestrator.WRITER


def _hunt_runner():
    from elasticlab.apps import orchestrator
    return orchestrator.HuntRunner()


def wire() -> None:
    tier3.WRITER_HOOK = _writer
    tier3.HUNT_RUNNER_HOOK = _hunt_runner


def main() -> int:
    wire()
    return tier3.main()


if __name__ == "__main__":
    sys.exit(main())

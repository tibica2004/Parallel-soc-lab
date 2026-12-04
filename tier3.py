"""Cale veche (faza 24): modulul e acum elasticlab/tier3/tier3.py.

Fisier subtire: `python tier3.py ...` (ExecStart) ruleaza punctul de intrare elasticlab/apps/tier3_cli.py
(faza 30: leaga Tier 3 de orchestrator, apoi tier3.main()), iar `import tier3` da ACELASI obiect de
modul ca `elasticlab.tier3.tier3` (elasticlab/_compat.py)."""
from elasticlab._compat import alias, run_main

if __name__ == "__main__":
    run_main("elasticlab.apps.tier3_cli")
else:
    alias(__name__, "elasticlab.tier3.tier3")

"""Vechile cai ale modulelor mutate in faza 24 (docs/plan-refactorizare.md), cele care mai au un folosit.

La fiecare cale veche ramasa (`orchestrator.py` in radacina) e un fisier subtire care cheama `alias()`:
`import orchestrator` intoarce ACELASI obiect de modul ca `elasticlab.apps.orchestrator` (nu o copie si
nu `import *`), deci starea la nivel de modul si `importlib.reload` se comporta ca inainte. Scripturile
rulate direct (`python orchestrator.py`, ExecStart) trec prin `run_main()`, care executa modulul nou ca
`__main__`, exact cum se executa inainte fisierul vechi.

Faza 30: testele, experiments/, deploy/kibana/honeytoken_rules.py, deploy/poarta.sh si
core/prompts.REGISTRY importa doar pe `elasticlab.*`; cele 40 de fisiere subtiri fara alt folosit au
fost sterse. Raman 15, toate scripturi pornite pe nume (motivul e langa fiecare intrare din MOVED).
Cod NOU importa din `elasticlab.*`; o comanda noua pentru om foloseste `python -m elasticlab.<...>`.
"""
from __future__ import annotations

import importlib.util
import runpy
import sys
from types import ModuleType

# cale veche (nume de modul in radacina) -> modulul nou. Sursa unica pentru fisierele subtiri si teste.
# Fiecare intrare are un folosit in afara testelor (verificat 2026-12-04, faza 30):
MOVED: dict[str, str] = {
    # ExecStart in deploy/soc-*.service (unitatile instalate pe es-node-1; nu se schimba)
    "orchestrator": "elasticlab.apps.orchestrator",   # soc-orchestrator; deploy/install.sh checkout
    "label_ui": "elasticlab.apps.label_ui",           # soc-label-ui; `python3 label_ui.py --hash-parola`
    "tier3": "elasticlab.tier3.tier3",                # soc-tier3, soc-learn*, soc-exposure; README
    "absence_check": "elasticlab.ops.absence_check",  # soc-absence
    "fp_rate": "elasticlab.ops.fp_rate",              # soc-fp-rate
    "llm_probe": "elasticlab.ops.llm_probe",          # soc-llm-probe
    "readiness": "elasticlab.ops.readiness",          # soc-readiness
    "nday_watch": "elasticlab.extras.nday_watch",     # soc-nday
    "static_triage": "elasticlab.extras.static_triage",  # soc-static
    # Makefile, CI, deploy/install.sh, deploy/poarta.sh
    "prompts": "elasticlab.core.prompts",             # `prompts.py --check` (CI, make, install.sh verify)
    "regression": "elasticlab.eval.regression",       # make golden / regression / determinism
    "prompt_injection": "elasticlab.eval.prompt_injection",  # make injection, deploy/poarta.sh
    "harness": "elasticlab.eval.harness",             # deploy/poarta.sh, CLAUDE.md (portile)
    # comenzi documentate pentru om
    "coverage": "elasticlab.eval.coverage",           # docs/pasi/etapa-8-lista-art.md (dupa fiecare test ART)
    "wp_inventory": "elasticlab.extras.wp_inventory",  # docs/migrare.md (`python3 wp_inventory.py arata`)
}

# Ce ruleaza `python <cale veche>.py` cand difera de MOVED. Faza 30: `python tier3.py` trece prin
# punctul de intrare din apps (leaga Tier 3 de orchestrator), `import tier3` ramane tier3.tier3.
RUN: dict[str, str] = {"tier3": "elasticlab.apps.tier3_cli"}


def alias(old: str, new: str) -> ModuleType:
    """Leaga numele vechi de modulul nou. Daca modulul nou nu e inca incarcat, il inregistreaza sub
    AMBELE nume inainte sa-l execute: un import circular care trece prin numele vechi primeste
    modulul real (partial initializat, ca la orice import circular), nu fisierul subtire."""
    mod = sys.modules.get(new)
    if mod is None:
        spec = importlib.util.find_spec(new)
        if spec is None or spec.loader is None:
            raise ModuleNotFoundError(f"lipseste modulul {new} (aliasat de {old})", name=new)
        mod = importlib.util.module_from_spec(spec)
        sys.modules[new] = mod
        sys.modules[old] = mod
        try:
            spec.loader.exec_module(mod)
        except BaseException:
            sys.modules.pop(new, None)
            raise
        parent, _, child = new.rpartition(".")
        setattr(sys.modules[parent], child, mod)
    sys.modules[old] = mod
    return mod


def run_main(new: str) -> None:
    """`python <cale veche>.py ...`: ruleaza modulul nou ca `__main__` (blocul lui `if __name__ ==
    "__main__"` decide codul de iesire, ca inainte). sys.argv[1:] raman neschimbate."""
    runpy.run_module(new, run_name="__main__", alter_sys=True)

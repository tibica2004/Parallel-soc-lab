# Faza 24 — regula de importuri: incalcari listate (nereparate)

**Actualizare 2026-11-27 (faza 24 Arcanna, `faza-24-decizie-invatata`):** cele 3 incalcari tier1 <->
tier2 de mai jos sunt REPARATE fara schimbare de logica: constantele in `core/facts.py`, delimitarea
telemetriei in `core/untrusted.py`, clientul ES de citire in `store/esread.py` (vechile nume raman in
hunt_path, l1_agent, elastic_tools). import-linter: 8/8 contracte (2 noi: store; tier1/tier2 nu importa
straturile de deasupra). Regula e verificata si de `tests/test_importuri_faza24.py` (AST, cu importurile
lenese), cu O SINGURA exceptie listata: `tier3.tier3 -> apps.orchestrator` (HuntRunner/WRITER).

**Actualizare 2026-12-04 (faza 30, `faza-30-curatenie`):** exceptia `tier3.tier3 -> apps.orchestrator` e
scoasa, fara schimbare de comportament: tier3.tier3 primeste clientul de scriere si HuntRunner prin doua
carlige (`WRITER_HOOK`, `HUNT_RUNNER_HOOK`), legate de punctul de intrare `elasticlab/apps/tier3_cli.py`;
`python tier3.py` (ExecStart-urile, neschimbate) trece prin el, iar orchestratorul se importa tot lenes.
`LEGACY` din test e goala; contractul `verdict-fara-intrare` verifica si importurile indirecte.
`core.prompts.REGISTRY` numeste modulele pe caile din pachet (`elasticlab.tier1.fast_path`, ...).

Regula e in `.importlinter` (import-linter 2.17). **Stare 2026-12-02:** 8 contracte, 0 incalcate; regula e
obligatorie in CI (`.github/workflows/ci.yml`, `make lint`). Restul documentului e istoricul listarii din faza 24.

Rulare (import-linter NU e in venv-ul de productie; se instaleaza separat):

    python3 -m venv /tmp/lint && /tmp/lint/bin/pip install import-linter
    cd ~/lab-refactor && PYTHONPATH=. /tmp/lint/bin/lint-imports --no-cache

Rezultat pe `faza-24-structura-pachet` (70 de fisiere, 147 de dependente):

| Contract | Stare |
|---|---|
| contracts nu importa din restul pachetului | pastrat |
| core importa doar din contracts | pastrat |
| tier1 si tier2 nu se importa intre ele | INCALCAT (3 importuri) |

## Incalcari

| De la | La | Ce se importa | Nota pentru faza 33 |
|---|---|---|---|
| `tier1.fast_path` (l.36) | `tier2.elastic_tools` | `ES`, `_esql` | clientul ES si executorul ES\|QL sunt comune; locul lor e in core (sau in uneltele din faza 26) |
| `tier1.fast_path` (l.37) | `tier2.hunt_path` | `GUIDES_DIR`, `SENSITIVE_CHILD`, `SENSITIVE_CMD`, `TEMP_DIRS`, `WEB_SVC_USERS` | constante de domeniu folosite de ambele cai; de mutat in core |
| `tier2.hunt_path` (l.487, l.577) | `tier1.l1_agent` | `HUNT_EXEC_TEXT_FIELDS`, `wrap_execution`, `UNTRUSTED_OPEN/CLOSE`, `strip_delimiters` | delimitarea continutului neincrezator (principiul 10) e comuna; de mutat in core |

## Dependente intre straturi permise de regula, dar de stiut

Nu incalca niciun contract de azi; le notez ca sa nu fie o surpriza cand structura se strange:

- ~~`tier3.tier3` -> `apps.orchestrator`~~ (importuri lenese: `orchestrator.WRITER`,
  `orchestrator.HuntRunner`): scoasa in faza 30 (punctul de intrare `apps/tier3_cli.py`).
- `ops.readiness` -> `eval.labeling` si `apps.label_ui` -> `eval.labeling`: logica de etichetare e
  folosita in productie, nu doar la evaluare.
- `tier3.tier3` -> `extras.exposure`, `tier3.tier3` -> `tier2.elastic_tools`.
- `core.prompts.REGISTRY` numeste module din tier1/tier2/tier3 ca SIRURI (`importlib.import_module`),
  deci import-linter nu le vede: `core` le citeste prompturile la `--check`. Faza 30: sirurile sunt pe
  caile din pachet (nu mai trec prin fisierele subtiri).

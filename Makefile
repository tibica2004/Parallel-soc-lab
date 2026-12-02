# Comenzile de lucru, intr-un singur loc. Pe es-node-1 `make` nu e instalat implicit: fiecare tinta e
# o singura comanda, care se poate rula si de mana. PY = interpretorul (implicit venv-ul din depozit).
#
#   make check        tot ce ruleaza si CI: compilare, teste unitare, regula de importuri, prompturi
#   make test         doar testele unitare (fara model, fara Elasticsearch)
#   make lint         regula de importuri (.importlinter); cere `pip install import-linter`
#   make audit        vulnerabilitati cunoscute in requirements.lock; cere `pip install pip-audit`
#   make verify       starea instalarii pe es-node-1, doar citire (deploy/install.sh verify)
#
# Portile de reproductibilitate (cer Elasticsearch + modelul prin tunel, cu GPU-ul liber; ruleaza pe
# es-node-1, cu soc.env si env.sh): `make regression` inainte de orice bump de prompt sau schimbare de
# model; `make test-prompts` la orice schimbare de prompt. Portile harness-ului (atacuri reale) NU
# sunt aici: cer gazdele-tinta (deploy/poarta.sh, README.md "Limitari").
SHELL := /bin/bash
PY ?= venv/bin/python
ENV := set -a; . ./soc.env; set +a; source env.sh >/dev/null 2>&1;
# Valori inofensive: modulele creeaza clientii ES la import (ca in tests/conftest.py).
DUMMY := ES_URL=http://127.0.0.1:1 ES_API_KEY=test

.PHONY: check compile test test-prompts lint audit verify golden regression determinism injection
check: compile test lint test-prompts
compile:
	$(PY) -m compileall -q elasticlab tests deploy experiments ./*.py
test:
	$(DUMMY) $(PY) -m pytest -q -p no:cacheprovider tests
test-prompts:
	$(DUMMY) $(PY) prompts.py --check && $(DUMMY) $(PY) -m pytest -q -p no:cacheprovider tests/test_prompts_manifest.py tests/test_untrusted_context.py tests/test_prompt_injection.py
lint:
	$(dir $(PY))lint-imports
audit:
	$(dir $(PY))pip-audit -r requirements.lock --no-deps --disable-pip
verify:
	bash deploy/install.sh verify
golden:
	$(ENV) $(PY) -u regression.py export
regression:
	$(ENV) $(PY) -u regression.py run
determinism:
	$(ENV) $(PY) -u regression.py determinism --n 40
injection:
	$(ENV) $(PY) -u prompt_injection.py

# DE_FACUT — singura lista de puncte deschise

Stare la 2026-12-02. Aici ajunge tot ce nu e terminat; istoricul (ce s-a facut, cand si de ce) e in
`docs/faze.md`, `docs/pasi/stare.md` si `docs/pasi/de-facut-2026-11.md` (lista veche, inghetata).
Se bifeaza pe masura ce se termina. Regulile raman cele din `CLAUDE.md`: orice regresie la poarta =
oprire si raport; comenzile pe hosturi le ruleaza sau le aproba omul; shadow mode ramane pornit.

## 1. Punerea in productie a versiunii finale (omul, pe es-node-1)

Productia ruleaza inca un checkout vechi (faza 22). Pasii sunt in `README.md`, "Instalare"; agentii
nu au sudo si nici contul elastic, deci nimic de mai jos nu a fost rulat pe gazda reala.

- [ ] `deploy/install.sh admin` (contul elastic): indicii `soc-buckets` / `soc-learning-audit`,
      mapping-urile cascadei, cheile `ES_LEARNING_WRITER_API_KEY` si `KIBANA_ALERT_TAGS_API_KEY`.
      Id-ul functiei Security din Kibana 9.5.1 pentru cheia de etichete NU e verificat: scriptul il ia din
      `/api/features`, probeaza cheia si o invalideaza daca e refuzata.
- [ ] `deploy/install.sh checkout`, apoi `TARGET_HOSTS=absent bash deploy/install.sh config`.
- [ ] Venv-ul de productie adus la `requirements.lock` (trei actualizari de securitate fata de ce e
      instalat: certifi, langgraph-sdk, opentelemetry-api); apoi testele pe gazda (Python 3.12).
- [ ] `deploy/install.sh systemd` (sudo), apoi `deploy/install.sh verify` fara nicio linie LIPSA.
      Unitatile au intarire noua (ProtectSystem=strict, ProtectHome=read-only s.a.) si carligul
      OnFailure: de urmarit jurnalul fiecarui timer la prima rulare.
- [ ] Modificarile locale din `~/lab` (stash + patch in `~/lab-backups/`, vezi `docs/pasi/pas-24.md`,
      "Aplicarea in productie"): omul decide care se pastreaza (scoaterea `sdnotify.ready()`, a ordonarii
      restantei si a `stats["backlog"]` schimba comportamentul si pica un test).
- [ ] Interfata de etichetare sub systemd (`deploy/soc-label-ui.service`): opresti intai procesul pornit de mana.
      Daca `LABEL_UI_USERS` e setata, verifica-i intrarile inainte (o intrare gresita opreste acum pornirea,
      cod 2); daca `ABSENCE_SERVICES` e setata explicit in soc.env, adauga `soc-label-ui`.
- [x] `absence_check` si gazdele sterse: cu `data/targets-absent` (pus de `TARGET_HOSTS=absent ... config`)
      verificarile web-prod nu mai pagineaza (faza 28). De verificat pe gazda dupa instalare.
- [ ] Faza 28, de verificat pe gazda (nimic din ea nu a rulat acolo; `docs/pasi/pas-28.md`, "Ce are de
      facut omul"): prima ora a unitatilor `soc-tier3` (esueaza acum vizibil daca un pas esueaza),
      `soc-learn*`, liniile `unitatea ...: reusita acum` din `journalctl -u soc-absence`, un caz inchis de
      proba in `/cases` (documentul din `soc-cases` ramane `closed`, cu verdictele neschimbate).
- [ ] Faza 28, dupa prima zi de rulare: in `soc-metrics type=cycle` nu trebuie sa apara
      `side_errors.trace` (mapping-ul lui `soc-traces` respinge campurile noi ale urmelor),
      `record_fallback`, `record_abandoned` sau `side_errors.record_stall` (o scriere de verdict esueaza).
      `SOC_DISCORD_WEBHOOK` trebuie sa fie o adresa https reala (cu `CHANGE_ME` nu pleaca nicio pagina).
- [ ] Faza 28, gasite la verificarea finala si NEREPARATE (`docs/pasi/pas-28.md`, "Gasit si
      NEREPARAT"): verdict dublat cand cade scrierea auditului (cere identificatori deterministi);
      `tier2="investigated"` scris inainte ca Tier 2 sa termine (SIGTERM la mijloc); variabilele
      numerice din mediu citite la import; `soc-exposure` cu `ExecStart=-` (esec invizibil);
      `install.sh checkout` reluat la jumatate; asteptarea fara limita a lacatului de model in interfata.
- [ ] `KIBANA_TIER3_API_KEY`: `deploy/kibana/tier3_access.py` o scrie in `env.sh`; serviciile citesc
      `soc.env`. Pe es-node-1 e deja in ambele; pe o gazda noua se copiaza de mana.

## 2. Blocate pana la refacerea gazdelor-tinta (web-prod, benign-gen, lab-sink; sterse 2026-11-26)

Refacerea: `docs/migrare.md`, `deploy/web-prod/README.md`, `deploy/benign-gen/setup.sh`, `docs/pasi/pas-00.md` ... `pas-13-completari.md`.

- [ ] **Poarta pe codul final.** Ultima poarta trecuta e din 2026-11-17, pe faza 22 (commit 80a867c).
      De atunci au intrat, FARA poarta, schimbari care ating verdictul: `action_target` invalid -> `None` +
      escaladare; pragurile `isolate_host` / `rotate_credentials` la 101; timpul alertei (faza 25);
      intrarea cu grupare (faza 26, oprita implicit: `SOC_PIPELINE=legacy`); cascada (faza 24, in umbra).
      De rulat de 3 ori (`deploy/poarta.sh fast dev validation injection suita`), FP raportat ca interval.
- [ ] Atomic Red Team: 1 din 20 de tehnici rulate (`docs/pasi/etapa-8-lista-art.md`).
- [ ] Fals pozitivele zilnice: `lsb_release` (regula Reverse shell), `soc-wp-update.py` la 02:00,
      sendmail in regula nativa RCE. Decizia omului, apoi harness.
- [ ] Regulile comportamentale e/f/g in Kibana (`deploy/kibana/honeytoken_rules.py verifica`, apoi
      `aplica`) + 7 zile de shadow-review; Custom Logs `soc.benign_actions` in Fleet.
- [ ] `rm ~/lab/data/targets-absent` dupa refacere: repornesc backup-pull, restore-test si analiza statica.
- [ ] `make determinism` (cere si benign-gen oprit, GPU liber).

## 3. Cer etichete umane (interfata de etichetare)

- [ ] Setul de aur: cel putin 50 attack + 50 benign etichetate de om (2 la ultima numaratoare,
      2026-11-17), dupa `docs/standard-investigatie.md`; apoi `make golden` si `make regression` de 3 ori.
- [ ] Fara set de aur, regresia `soc-learn-gold` nu trece, deci controlorul nu activeaza niciun model:
      cascada ramane in umbra (comportament intentionat). `T1_CASCADE=on` il pune doar omul, dupa ce
      `soc-metrics type=cascade_metrics` arata `"blockers": []` pentru un pipeline.
- [ ] `experiments/direct_baseline.py` (linia de baza fara pipeline), nerulat: cere etichetele si GPU-ul.
- [ ] Cifrele pentru lucrare (precizie / recall cu interval Wilson) si sectiunile "Domeniu" / "Limitari" in lucrare.

## 4. Igiena pe gazda (omul)

- [ ] Chei API duplicate active (3x soc-reader, 4x chei de scriere din 2026-10-29): de invalidat cu contul elastic.
- [ ] Rotatia cheilor: prima pe 2027-01-06 (`SOC_KEYS_ROTATED_ON` in soc.env).
- [ ] Copie off-host: backup-ul si snapshot-ul SLM stau pe discul lui es-node-1.
- [ ] `deploy/install.sh admin-extra` (replici 0, retentie ILM, politica de snapshot cu indicii noi) si
      `deploy/install.sh snapshot-test`.
- [ ] `/var/run/reboot-required` pe es-node-1; copiile `.pre-*`, `~/lab-gate`, `/tmp/ab-old`;
      credentialul OpenStack `debian-cli` fara expirare.

## 5. Datorii de cod (nu blocheaza productia)

- [ ] Intrarile vechi din `LABEL_UI_USERS` (`nume:sare:hash`, 200 000 de iteratii) merg in continuare, dar
      nu se re-hash-uiesc singure: de regenerat cu `python3 label_ui.py --hash-parola NUME` (600 000).
- [ ] Timpul pana la prima privire pe caz, impartit pe severitate, cu p95 si numarul de termene depasite
      (`ops/metrics.py`): coada din `/cases` arata termenul, dar metrica zilnica nu il masoara inca.
- [ ] `ops/readiness.py`, criteriul c5, nu numara alertele noi `orchestrator_failing` / `unit_stale`.
- [ ] `soc-state` (cursorul) se scrie fara control de concurenta: o singura instanta de orchestrator.
- [ ] Fisierele subtiri din radacina (`orchestrator.py`, `fast_path.py`, ... 55 in total,
      `elasticlab/_compat.py`): toate au inca un folosit (ExecStart, Makefile sau teste care importa pe
      numele vechi). Se scot cand testele trec pe `elasticlab.*`.
- [ ] O exceptie listata la regula de importuri: `tier3.tier3 -> apps.orchestrator`
      (`tests/test_importuri_faza24.py`, `docs/faza-24-importuri.md`).
- [ ] Fazele ramase din `docs/plan-refactorizare.md` (cozi si workeri pe RabbitMQ, lantul de audit al
      scriitorului, poarta de inferenta, agregatele pe entitate) NU sunt facute si nu sunt planificate:
      versiunea finala e monolitul modular cu magistrala in proces.
- [ ] Scripturile din `deploy/web-prod/` au cateva observatii shellcheck de nivel info/avertisment
      (nereparate: gazda nu exista, nu se pot proba).
- [ ] Experimente cu alte modele (Qwen 3.5 9B, Qwen 3.6 27B, Gemma 4 12B): pe GPU exista doar qwen3:14b.

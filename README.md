# elastic-lab: SOC agentic Blue Team pe Elastic Stack + un model local

Un SOC cu trei niveluri (triaj, investigatie, proactiv) construit pe Elastic Stack 9.5.1, cu un model
local (qwen3:14b prin Ollama) si cod determinist in jurul lui. EXCLUSIV DEFENSIV: shadow mode permanent,
nicio actiune automata pe hosturi. Proiect de licenta (CTI, AC Iasi) + stagiu. Documentatia si
comentariile sunt in romana, fara diacritice.

Acest fisier e punctul de intrare si descrie sistemul asa cum e ACUM (2026-12-02). Istoricul celor 28
de faze e in `docs/faze.md` si `docs/pasi/` (ultima, pregatirea pentru productie: `docs/pasi/pas-28.md`);
ce a ramas de facut e in `DE_FACUT.md`.

## Starea de azi, pe scurt

- **Gazde:** exista doar `es-node-1` (SOC-ul: Elasticsearch + Kibana 9.5.1 in Docker, Fleet Server,
  serviciile de mai jos) si `atacator`. Gazdele-tinta `web-prod`, `benign-gen` si `lab-sink` au fost
  sterse pe 2026-11-26. Tot ce le priveste (`deploy/web-prod/`, `deploy/benign-gen/`, harness-ul,
  scenariile) e pastrat ca sa poata fi refacute, dar NU se poate rula pana atunci.
- **Productia** (`~/lab` pe es-node-1) ruleaza inca un checkout vechi (faza 22). Versiunea din acest
  depozit se pune cu `deploy/install.sh` (mai jos); pasul `admin` nu a fost inca aplicat (indicii
  `soc-buckets` / `soc-learning-audit` si doua chei API nu exista inca).
- **Plasa de siguranta automata** sunt testele unitare (`make check`, CI). Portile cu atacuri reale nu
  au rulat pe codul final: vezi "Limitari".

## Arhitectura, intr-un ecran

```
senzori pe gazda-tinta (Defend eBPF, auditd, Suricata, Apache, momeli) -> Elastic Agent -> Elasticsearch
  -> reguli Kibana -> .alerts-security.alerts-*          (+ sweep-uri de raritate, in cod)
  -> soc-orchestrator (ciclu 120 s, SHADOW fortat in ExecStart)
       intrare    grupare, potop, clase critice notificate la citire      elasticlab/intake   (SOC_PIPELINE=intake; implicit legacy)
       cascada    fapte -> clasa critica/podea -> grupul cu consens uman
                  -> modelul pipeline-ului -> pasul 4                     elasticlab/tier1/cascade.py  (T1_CASCADE=off|shadow|on)
       Tier 1     triaj cu modelul, podele, should_escalate()             elasticlab/tier1/fast_path.py
       Tier 2     investigatie cu unelte (max 12), coroborare, decide()   elasticlab/tier2/hunt_path.py, core/policy.py
       scriere    verdicte, audit, urme, cazuri, grupuri: un singur modul elasticlab/store/writer.py
  -> Tier 3 (timere): incidente, reguli EQL proprii in shadow, vanatoare ATT&CK,
                      antrenarea pe etichete umane + controlorul modelelor  elasticlab/tier3/
  -> omul: interfata de etichetare (label_ui, :8088), dashboard-uri Kibana, Discord
```

Pachetul `elasticlab/` e un monolit modular; cine are voie sa importe pe cine e verificat de
`.importlinter` (8 contracte) si descris in `docs/arhitectura-monolit-modular.md`:

| Strat | Rol |
|---|---|
| `contracts/` | granita Pydantic: verdicte, cazuri, actiuni, mesaje (enumerari inchise, `extra="forbid"`) |
| `core/` | cod determinist comun: politici, escaladare, executor dry-run, prompturi, puncte de decizie, clasificator, controlor |
| `intake/` | adaptorul de intrare: grupare, potop, clase critice |
| `tier1/`, `tier2/`, `tier3/` | triaj + cascada; investigatie; programat (incidente, reguli, vanatoare, invatare) |
| `store/`, `bus/` | scriitorul unic si citirea ES; magistrala (in proces; RabbitMQ optional) |
| `ops/` | sanatate si metrici: absenta/integritate, sonda LLM, rata FP, readiness, notificari, etichete Kibana |
| `extras/` | N-day, analiza statica, expunere WordPress, generatorul benign |
| `eval/` | harness, scenarii, regresie, ablatie, suita de injectie, constructia etichetelor umane |
| `apps/` | punctele de intrare: `orchestrator`, `label_ui` |

Fisierele `*.py` din radacina (`orchestrator.py`, `tier3.py`, `label_ui.py`, ...) sunt fisiere subtiri:
ruleaza sau aliaza modulul din pachet cu acelasi nume (`elasticlab/_compat.py`). Le folosesc
ExecStart-urile, Makefile-ul si testele.

## Principiile nenegociabile

Textul complet e in `CLAUDE.md`; regulile R1-R16 / G1-G9 in `docs/reguli.md`.

1. **Codul decide, modelul judeca.** Escaladarea, podelele, politicile, bugetele, rutarea sunt cod determinist.
2. **Granita Pydantic** (`extra="forbid"`) pentru tot ce merge spre o actiune.
3. **Interogari parametrizate**; niciun camp din telemetrie interpolat in textul unei interogari.
4. **Shadow mode**: nimic nu se executa pe hosturi. `SHADOW_MODE=true` e fortat in ExecStart.
5. **`ground_truth` / `label_source=human`** le scrie doar interfata de etichetare, la actiunea unui om.
6. **Ireversibilul ramane la om** (prag 101 in politici).
7. **Tier 2 nu primeste verdictul Tier 1**, doar fapte, dovezi si motivele escaladarii.
8. **Esecul escaladeaza, nu inchide**: parsare esuata, model cazut, timeout -> `undetermined` + `escalate_human`.
9. **Criticul din Tier 2 ramane scos** (masurat ca daunator la 14B).
10. **Continutul din telemetrie e DATE, nu instructiuni** (delimitat si marcat neincrezator in prompturi).

## Instalare pe es-node-1

Un singur punct de intrare: `deploy/install.sh <pas>`. Fiecare pas e idempotent si se poate rula separat;
`bash deploy/install.sh help` ii descrie. Scriptul nu iese niciodata din shadow mode, nu pune
`T1_CASCADE=on`, nu sterge indici si nu afiseaza secrete. Pasii `admin` si `systemd` ii ruleaza OMUL
(contul elastic, respectiv sudo); agentii nu au niciunul dintre ele, deci scriptul NU a fost rulat pe
gazda reala (pasii fara sudo sunt acoperiti de `tests/test_deploy_install.py`, pe un Elasticsearch simulat).

Premise pe gazda: Ubuntu 24.04, Docker, `docker compose up -d` cu `.env` completat (`.env.example`),
tunelul spre GPU posibil (cheia SSH a lui `tiberiu` acceptata pe 172.30.6.231), depozitul in `~/lab`.

```
# 0. o singura data: mediul Python si secretele
cd ~/lab && python3 -m venv venv
venv/bin/pip install -r requirements.txt -r requirements-test.txt -c requirements.lock
cp soc.env.example soc.env && chmod 600 soc.env        # completezi cheile de baza si LABEL_UI_*

# 1. (a) OMUL, contul elastic (ELASTIC_PASSWORD din ~/lab/.env): indici, mapping-uri, chei API
bash deploy/install.sh admin
bash deploy/install.sh admin-extra                     # optional: replici 0, retentie, snapshot, dashboard-uri

# 2. (b) fara sudo: setarile lipsa din soc.env, data/, bytecode
TARGET_HOSTS=absent bash deploy/install.sh config      # absent = web-prod nu exista (starea de azi)

# 3. (c) OMUL, cu sudo: unitatile, timerele, repornirea orchestratorului
bash deploy/install.sh systemd

# 4. (d) doar citire: servicii, timere, shadow fortat, indici, chei, prompturi, teste
bash deploy/install.sh verify
```

Pe o gazda care ruleaza deja o versiune veche (cazul productiei de azi), codul nou se aduce dintr-un alt
worktree, DUPA pasul `admin` (mapping-urile trebuie sa existe inainte ca orchestratorul sa porneasca pe
codul nou):

```
LAB=~/lab bash ~/lab-final/deploy/install.sh admin
LAB=~/lab bash ~/lab-final/deploy/install.sh checkout  # copie de siguranta in ~/lab-backups/, stash, checkout detasat
cd ~/lab && TARGET_HOSTS=absent bash deploy/install.sh config && bash deploy/install.sh systemd && bash deploy/install.sh verify
```

**Revenire.** `bash deploy/install.sh rollback` opreste cascada fara sudo (`data/cascade-off` +
`T1_CASCADE=off`) si afiseaza comenzile pentru rest: `rollback --systemd` (opreste `soc-learn*`,
reporneste orchestratorul), `rollback --chei` (invalideaza cele doua chei ale cascadei) si pasii de mana
pentru codul vechi (ramura, stash-ul si unitatile de dinainte sunt in `~/lab-backups/checkout-<data>/` si
`~/lab-backups/systemd-<data>/`). Indicii si mapping-urile adaugate raman: codul vechi le ignora.

Neacoperit de script (ramane de mana): firewall-ul (`deploy/soc-fw-apply.sh`, cu stergere automata dupa
10 minute daca nu confirmi), regulile Kibana ale omului (`deploy/kibana/honeytoken_rules.py`), accesul
Tier 3 la Kibana (`deploy/kibana/tier3_access.py`), gazdele-tinta (`deploy/web-prod/README.md`,
`deploy/benign-gen/setup.sh`).

## Teste si verificari

```
make check                  # compilare + teste unitare + regula de importuri + prompturi (ce ruleaza si CI)
make test                   # doar testele unitare: fara model, fara Elasticsearch, ~30 s
make audit                  # vulnerabilitati cunoscute in requirements.lock (cere pip-audit)
```

Fara `make`: `ES_API_KEY=x venv/bin/python -m pytest -q tests`, `venv/bin/lint-imports`,
`ES_API_KEY=x venv/bin/python prompts.py --check`. CI (`.github/workflows/ci.yml`, Python 3.12) ruleaza
aceleasi comenzi plus `shellcheck` pe scripturile de instalare, fara niciun secret.

**Dezvoltare.** Uneltele care nu intra in venv-ul de productie: `pip install import-linter==2.17 pip-audit`.
Dependintele directe sunt in `requirements.txt`, inchiderea tranzitiva fixata in `requirements.lock`;
o versiune se schimba in ambele, apoi `make check` si `make audit`. Prompturile sunt versionate
(`prompts/MANIFEST.json`, sha256): orice schimbare de prompt cere `make test-prompts` si `make regression`.

## Operare

**Servicii si timere** (toate `soc-*`, instalate din `deploy/`; `systemctl list-timers 'soc-*'`):

| Unitate | Cand | Ce face |
|---|---|---|
| `soc-orchestrator` | permanent (watchdog 900 s) | ciclul de triaj si investigatie, shadow fortat |
| `soc-llm-tunnel` | permanent | tunelul autossh spre Ollama (localhost:11434) |
| `soc-label-ui` | permanent | interfata de etichetare (:8088) |
| `soc-absence`, `soc-llm-probe` | la minut | absenta/integritate (si paza celorlalte unitati, vezi mai jos); sonda modelului |
| `soc-learn-guard` | la 5 minute | garda controlorului: retrogradeaza modelele la un declansator |
| `soc-exposure` | la 15 minute | corelatia de expunere WordPress |
| `soc-tier3`, `soc-learn` | orar | incidente, reguli, vanatoare; antrenare + controlor |
| `soc-fp-rate` | la 6 ore | rata de fals pozitive per regula |
| `soc-nday` 04:00, `soc-learn-gold` 05:30, `soc-readiness` 06:15 | zilnic | N-day; regresia pe setul de aur; readiness |
| `soc-backup-pull` 02:15, `soc-static` dum. 05:00, `soc-backup-restore-test` lunar | cer web-prod | sarite cat timp exista `data/targets-absent` |
| `soc-notify-failure@` | la esecul oricarei unitati | un mesaj pe Discord, cel mult unul pe ora per unitate |

Jurnal: `journalctl -u soc-orchestrator -f`. Stare de ansamblu: `bash deploy/install.sh verify`.

**Ce se intampla la o pornire gresita.** `soc-orchestrator` si `soc-label-ui` verifica intai sintaxa
codului (`ExecStartPre`, `deploy/soc-syntax-check.py`, nu scrie nimic): o editare de mana gresita apare
in jurnal cu fisierul si linia, iar unitatea reincearca singura pana e reparata. Orchestratorul NU mai
reporneste in bucla cand refuza sa porneasca: cod 2 = configurare gresita, 3 = prompturi schimbate fara
versiune, 4 = `SOC_PIPELINE` invalid (unitatea ramane "failed", vine un mesaj pe Discord; dupa reparatie:
`sudo systemctl restart soc-orchestrator`). Codul 5 (Elasticsearch inca nepornit) reporneste singur.
Interfata iese cu 2 la configurare invalida, inclusiv la o intrare gresita in `LABEL_UI_USERS`.

**Cine pazeste ce** (`soc-absence`, la minut; fiecare problema = mesaj pe Discord + `integrity_alert` in
`soc-incidents`): serviciile permanente (`soc-orchestrator`, `soc-llm-tunnel`, `soc-label-ui`); unitatile
programate `soc-tier3`, `soc-learn`, `soc-learn-guard`, `soc-learn-gold` (alerta `unit_stale` cand ultima
rulare REUSITA e mai veche de 180 / 180 / 20 / 1560 de minute, `ABSENCE_TIMER_UNITS`); ciclurile
orchestratorului (lipsa, lente, sau esuate: `orchestrator_failing` la 3 esecuri la rand); sonda modelului;
sanatatea clusterului; rotatia cheilor. `soc-tier3` esueaza acum vizibil daca oricare din cei patru pasi
ai lui esueaza (toti patru ruleaza oricum).

**Gazdele-tinta lipsesc.** `touch ~/lab/data/targets-absent` (sau `TARGET_HOSTS=absent` la pasul `config`)
face ca `soc-backup-pull`, `soc-backup-restore-test` si `soc-static` sa fie sarite curat (jurnal:
"skipped, unmet condition") in loc sa esueze, iar `soc-absence` sa nu mai pagineze pentru backup, canar,
fluxurile de telemetrie, agentul si hash-urile de pe web-prod (o linie informativa in jurnal pe rulare).
Dupa refacerea web-prod: `rm ~/lab/data/targets-absent`.
Un web-prod care exista dar nu raspunde ramane esec vizibil.

**Interfata de etichetare** (`http://<LABEL_UI_HOST>:8088`, prin tunel SSH; autentificare cu
`LABEL_UI_PASSWORD` sau `LABEL_UI_USERS`):
`/` verdicte de etichetat (ground truth), `/cases` cazurile deschise (le inchide doar omul; coada "la om"
e ordonata de cod dupa severitate, motive critice, nivel si varsta, cu varsta si starea termenului pe
fiecare caz: `SOC_SLA_CRITICAL_MIN=30`, `SOC_SLA_HIGH_MIN=120`, `SOC_SLA_MEDIUM_MIN=480`,
`SOC_SLA_LOW_MIN=1440` minute de la deschidere), `/buckets`
grupurile cascadei (votul omului), `/pipelines` si `/p/<id>` starea modelelor, acuratetea, antrenarea la
cerere si revenirea (administratori: `LABEL_UI_ADMINS`). Un utilizator nou: `python3 label_ui.py --hash-parola NUME`;
un token de API: `python3 label_ui.py --token-nou NUME`. Criteriile de etichetare: `docs/standard-investigatie.md`.
Intrarile din `LABEL_UI_USERS` au forma `nume:iteratii:sare:hash` (pbkdf2-sha256, 600 000 de iteratii); cele
vechi, `nume:sare:hash`, raman valabile. `GET /healthz` (fara autentificare, fara date) raspunde
`{"status": "ok", "es": true|false}`: procesul traieste si daca Elasticsearch ii raspunde. In spatele unui
proxy TLS: `LABEL_UI_HTTPS=1` (cookie Secure + HSTS), `LABEL_UI_FORWARDED_ALLOW_IPS=<ip-ul proxy-ului>`,
`LABEL_UI_ORIGINS=https://<numele public>`. Inchiderea unui caz si votul pe grup se vad imediat in liste
(scriere cu `refresh=wait_for`) si nu se pot pierde sub o scriere simultana a orchestratorului.

**Opriri de urgenta** (fara sudo, cu efect de la ciclul urmator):

```
touch ~/lab/data/cascade-off                 # cascada invatata -> off (verdictele: Tier 1 / Tier 2, ca inainte de ea)
rm ~/lab/data/cascade-off                    # o reporneste in modul din soc.env
python3 tier3.py --once --model-revenire PIPELINE HASH      # un pipeline inapoi la un model anterior
python3 tier3.py --once --opreste-reguli --scrie-kibana     # dezactiveaza toate regulile create de Tier 3
```

Cu sudo: `sudo systemctl stop soc-orchestrator` (alertele raman in Kibana; la repornire se reiau de la
cursor). Modelul cazut nu cere interventie: tot ce e in curs escaladeaza la om.

**Unde sta starea**

| Unde | Ce |
|---|---|
| Elasticsearch | `verdicts-history`, `soc-audit`, `soc-traces`, `soc-state` (cursor), `soc-cases`, `soc-incidents`, `soc-metrics`, `soc-hunts`, `soc-buckets` (grupuri + voturi), `soc-learning-audit`, `asset-vulns`, `static-findings`, `benign-ground-truth`; snapshot zilnic SLM `soc-daily` (30 de zile, pe acelasi disc) |
| `~/lab/soc.env` (600) | cheile API scoped si setarile serviciilor; lista completa: `soc.env.example`. `~/lab/.env`: parolele docker-compose |
| `~/lab/data/` | singurul loc in care scriu serviciile: `models/` (artefactele modelelor + MANIFEST + audit), `tier3/`, dedup-ul notificarilor, starea sondelor, cache-uri, `cascade-off`, `targets-absent` |
| `~/lab-backups/` | copiile facute de `deploy/install.sh` (soc.env, unitati, patch-ul modificarilor locale) |
| `/var/backups/web-prod/` | ultimele copii trase de pe web-prod (cat a existat) |

## Limitari cunoscute

- **Portile cu atacuri reale nu au rulat pe codul final si nu pot rula** pana cand `web-prod` (si
  `benign-gen`, `lab-sink`) sunt refacute. Ultima poarta trecuta: 2026-11-17, pe faza 22 (fast 4/4, dev
  recall 8/8 cu 1-2 FP, validare 8/8, injectie 4/4, suita 48/48; `results/README.md`). Schimbarile de dupa
  (lista in `DE_FACUT.md`, sectiunea 2) sunt acoperite doar de teste unitare.
- **Instalarea e neverificata pe gazda reala** (fara sudo si fara contul elastic pentru agenti). La fel
  intarirea din faza 28 (unitatile schimbate, paza unitatilor programate, scrierea conditionata pe
  `soc-cases`, masuratorile noi din urme si metrici): verificata doar prin teste unitare si printr-un
  ciclu al orchestratorului rulat capat la capat pe un Elasticsearch FALS (`tests/test_capat_la_capat.py`);
  lista exacta, inclusiv defectele gasite si nereparate, in `docs/pasi/pas-28.md`.
- **Scrierea verdictului e "cel putin o data"**: daca scrierea auditului cade dupa cea a verdictului,
  cazul se reia si `verdicts-history` ramane cu un document in plus pentru el. Un caz care nu se poate
  inregistra deloc primeste, dupa `RECORD_MAX_RETRIES` incercari, un verdict minim scris de cod
  (undetermined + escalate_human).
- **Indicii si cheile de baza nu se creeaza din script**: `ES_API_KEY`, `ES_READER_API_KEY`,
  `ES_WRITER_API_KEY`, cheile nday (`ES_VULNS_/INCIDENTS_/METRICS_WRITER_API_KEY`), `KIBANA_TIER3_API_KEY`
  si indicii `verdicts-history`, `soc-audit`, `soc-traces`, `soc-state`, `soc-incidents`, `soc-hunts`,
  `asset-vulns` au fost create de mana in fazele timpurii si exista pe es-node-1. Pe o gazda goala se
  refac dupa `docs/pasi/pas-01.md` si `deploy/kibana/tier3_access.py`; `install.sh verify` spune ce lipseste.
- **Cascada invatata nu a vazut date reale** si nu poate activa niciun model fara setul de aur (cel putin
  50 + 50 etichete umane); ramane in umbra.
- **Un singur model, pe un GPU administrat de altcineva**; **fara copie off-host** (backup si snapshot pe
  discul lui es-node-1); **un singur host monitorizat si un set mic de scenarii** (14 + 8 + 4).
- **Notele umane ajung in contextul Tier 1** in afara blocului de telemetrie neincrezatoare
  (`docs/pasi/REZUMAT.md`, sectiunea 7, cu ce compenseaza fiecare limitare).

**Domeniu.** Acopera: un host web Linux (Apache + PHP + WordPress), detectia, triajul, investigatia,
vanatoarea programata si un plan de raspuns propus omului. Nu acopera: executia raspunsului si
recuperarea, identitatea (AD / IdP / SSO), emailul, cloud-ul, Windows, mai multe hosturi monitorizate.

## Harta depozitului si a documentatiei

| Unde | Ce |
|---|---|
| `elasticlab/`, `*.py` din radacina | codul (vezi "Arhitectura") si fisierele subtiri |
| `config/pipelines.yml`, `prompts/`, `kb/`, `detections/`, `static/semgrep/`, `templates/` | pipeline-urile cascadei; prompturile versionate; baza de cunostinte; fisele detectiilor; regulile Semgrep; sablonul interfetei |
| `deploy/` | `install.sh`, unitatile systemd ale es-node-1, `kibana/`, `es-node-1/soc-fw.nft`; `web-prod/` si `benign-gen/` pentru refacerea gazdelor-tinta; `poarta.sh` (portile, cand exista tinte) |
| `scenarios*.yml` | scenariile harness-ului (cer web-prod) |
| `tests/` | teste unitare pytest |
| `results/`, `experiments/` | rezultatele de referinta (`results/README.md`); experimente masurate |
| `CLAUDE.md` | contextul, principiile si regulile de lucru pentru agenti |
| `DE_FACUT.md` | singura lista de puncte deschise |
| `docs/arhitectura.md`, `docs/arhitectura-monolit-modular.md` | fluxul de verdict (diagrama); modulele si regulile de import |
| `docs/reguli.md`, `docs/standard-investigatie.md`, `docs/detectii-oprite.md` | regulile R/G; ce inchide si ce escaladeaza o alerta; detectiile oprite |
| `docs/faze.md`, `docs/pasi/` | ISTORIC: fazele, rapoartele pe pasi, jurnalul (`stare.md`), rezumatul din noiembrie (`REZUMAT.md`) |
| `docs/plan-0day.md`, `docs/plann.md`, `docs/plan-refactorizare.md`, `docs/faza-2{4,5,6}-*.md`, `docs/migrare.md`, `docs/roadmap-intelegere.md` | ISTORIC: planuri implinite sau inlocuite si ghiduri scrise pentru infrastructura cu cinci gazde; fiecare are in antet starea lui |

## Secrete

`env.sh`, `soc.env`, `.env` nu sunt in depozit (vezi `*.example`). Cheile ES sunt scoped, fara
delete/manage; codul nu foloseste contul elastic; gazda-tinta nu detine niciun secret al SOC-ului (R16).

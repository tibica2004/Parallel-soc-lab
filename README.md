# elastic-lab: SOC agentic Blue Team pe Elastic Stack + un model local

Un SOC cu trei niveluri (triaj, investigatie, proactiv) construit pe Elastic Stack 9.5.1, cu un model
local (qwen3:14b prin Ollama, DOAR local) si cod determinist in jurul lui. EXCLUSIV DEFENSIV: shadow mode
implicit; actiunile autonome reversibile ale fazei 29 (inchiderea alertelor false in Kibana, reguli WAF
pe tinte) au comutatoare cu implicit off si cer decizia omului pentru efect real. Proiect de licenta (CTI, AC Iasi) + stagiu. Documentatia si
comentariile sunt in romana, fara diacritice.

Acest fisier e punctul de intrare si descrie sistemul asa cum e ACUM (2026-12-04). Istoricul celor 29
de faze e in `docs/faze.md` si `docs/pasi/` (ultima, autonomia castigata + WAF + LLM local fiabil:
`docs/pasi/pas-29.md`);
ce a ramas de facut e in `DE_FACUT.md`.

## Starea de azi, pe scurt

- **Gazde:** `Srv-AISOC` 192.168.40.10 (SOC-ul: serviciile de mai jos, din 2026-12-07), `es-node-1`
  (Elasticsearch + Kibana 9.5.1 in Docker, Fleet Server), `atacator` si, din 2026-12-04, tintele noi Srv-Web1 192.168.10.170 (flotant 172.30.6.249,
  WordPress, ModSecurity DetectionOnly), Srv-DB 192.168.20.108, Srv-CA 192.168.30.209 (step-ca), inca
  NEintegrate in SOC (Srv-Web2/3 planificate). Vechile tinte `web-prod`, `benign-gen` si `lab-sink` au
  fost sterse pe 2026-11-26; tot ce le priveste (`deploy/web-prod/`, `deploy/benign-gen/`, harness-ul,
  scenariile) e pastrat, dar NU se poate rula pana la integrarea unei tinte.
- **Productia** (`~/lab` pe Srv-AISOC) ruleaza faza 30 (main @ 59ce66c) din 2026-12-07, in shadow mode, cu
  toate comutatoarele de autonomie oprite (`docs/pasi/pas-31-mutare-aisoc.md`). Vechea productie de pe
  es-node-1 (faza 28, ac2ff41) e oprita si pastrata ca revenire. Pe 2026-12-02 (vechea productie) s-a gasit orchestratorul in bucla `TabError` din 2026-11-18
  (`~/lab/orchestrator.py` editat de mana; ultimul ciclu bun 2026-11-21 06:48); la repornire, restanta
  de 268 de alerte, iar 214 din cele 220 de verdicte `no_model` au fost alerte critice escaladate prin
  proiectare (`docs/pasi/pas-29-llm-fiabil.md`). Nu se editeaza `~/lab` de mana.
- **Plasa de siguranta automata** sunt testele unitare (`make check`, CI; 2851 trecute, 2 sarite la faza
  30) si proba ModSecurity in Docker (`deploy/targets/waf/proba-docker.sh`). Portile cu atacuri reale nu
  au rulat pe codul final (nici pe faza 28, 29 sau 30): vezi "Limitari".
- **Faza 30** (curatenie si datorii, `docs/pasi/pas-30.md`): 40 de fisiere subtiri sterse, regula de
  importuri fara exceptii, gazdele monitorizate din `config/targets.yml` (`monitored:`),
  `WAF_BLOCKABLE_NETS`, lacatul GPU intre procese, eticheta `de-investigat`, retentia `data/tier3/`,
  metrica "prima privire pe caz", shellcheck pe toate scripturile, langgraph 1.2.14.

## Arhitectura, intr-un ecran

```
senzori pe gazda-tinta (Defend eBPF, auditd, Suricata, Apache, momeli) -> Elastic Agent -> Elasticsearch
  -> reguli Kibana -> .alerts-security.alerts-*          (+ sweep-uri de raritate, in cod)
  -> soc-orchestrator (ciclu 120 s, SHADOW fortat in ExecStart)
       LLM        doar local: principal + rezerva optionala, circuit, poarta
                  spre GPU, amanare cat modelul e cazut                    elasticlab/core/llm.py, core/deferral.py
       intrare    grupare, potop, clase critice notificate la citire      elasticlab/intake   (SOC_PIPELINE=intake; implicit legacy)
       cascada    fapte -> clasa critica/podea -> grupul cu consens uman
                  -> modelul pipeline-ului -> pasul 4                     elasticlab/tier1/cascade.py  (T1_CASCADE=off|shadow|on)
       Tier 1     triaj cu modelul, podele, should_escalate()             elasticlab/tier1/fast_path.py
       Tier 2     investigatie cu unelte (max 12), coroborare, decide()   elasticlab/tier2/hunt_path.py, core/policy.py
       scriere    verdicte, audit, urme, cazuri, grupuri: un singur modul elasticlab/store/writer.py
       autoinchidere  benign clar -> alerta closed in Kibana (AUTONOMY_AUTO_CLOSE) elasticlab/ops/kibana_close.py
  -> Tier 3 (timere): incidente, reguli EQL proprii in shadow, vanatoare ATT&CK,
                      antrenarea pe etichete umane + controlorul modelelor,
                      reguli WAF propuse din catalog -> soc-waf-rules        elasticlab/tier3/
  -> soc-waf-push (5 min): pachet per tinta -> ssh soc-waf@tinta -> soc-waf-apply (ModSecurity)
                                                                          elasticlab/ops/waf_push.py
  -> omul: interfata de etichetare (label_ui, :8088; /approvals, /waf), dashboard-uri Kibana, Discord
     autonomia castigata (comuna): off/shadow/on + SHADOW_MODE=false + Wilson >= 0.95 pe >= 50 etichete
                                   + fara fisier de oprire                 elasticlab/core/autonomy.py
```

Pachetul `elasticlab/` e un monolit modular; cine are voie sa importe pe cine e verificat de
`.importlinter` (8 contracte) si descris in `docs/arhitectura-monolit-modular.md`:

| Strat | Rol |
|---|---|
| `contracts/` | granita Pydantic: verdicte, cazuri, actiuni, mesaje, autonomie, reguli WAF (enumerari inchise, `extra="forbid"`) |
| `core/` | cod determinist comun: politici, escaladare, executor dry-run, prompturi, puncte de decizie, clasificator, controlor, autonomia castigata, amanarea, lantul LLM local si lacatul GPU, gazdele monitorizate |
| `intake/` | adaptorul de intrare: grupare, potop, clase critice |
| `tier1/`, `tier2/`, `tier3/` | triaj + cascada; investigatie; programat (incidente, reguli, vanatoare, invatare, reguli WAF) |
| `store/`, `bus/` | scriitorul unic si citirea ES (inclusiv `soc-waf-rules`); magistrala (in proces; RabbitMQ optional) |
| `ops/` | sanatate si metrici: absenta/integritate, sonda LLM, rata FP, readiness, notificari, etichete Kibana; inchiderea alertelor, tintele, livrarea WAF |
| `extras/` | N-day, analiza statica, expunere WordPress, generatorul benign |
| `eval/` | harness, scenarii, regresie, ablatie, suita de injectie, constructia etichetelor umane |
| `apps/` | punctele de intrare: `orchestrator`, `label_ui` (+ paginile `waf_ui`, `label_ui_approvals`), `tier3_cli` |

Cele 15 fisiere `*.py` ramase in radacina (`orchestrator.py`, `tier3.py`, `label_ui.py`, ...) sunt
fisiere subtiri pentru scripturile pornite pe nume (ExecStart, Makefile, CI, `poarta.sh`, comenzi
documentate); lista si motivul in `elasticlab/_compat.py`. Restul modulelor se pornesc cu
`python -m elasticlab.<...>`; codul si testele importa doar din `elasticlab.*`.

## Principiile nenegociabile

Textul complet e in `CLAUDE.md`; regulile R1-R16 / G1-G9 in `docs/reguli.md`.

1. **Codul decide, modelul judeca.** Escaladarea, podelele, politicile, bugetele, rutarea sunt cod determinist.
2. **Granita Pydantic** (`extra="forbid"`) pentru tot ce merge spre o actiune.
3. **Interogari parametrizate**; niciun camp din telemetrie interpolat in textul unei interogari.
4. **Shadow mode**: nimic nu se executa pe hosturi. `SHADOW_MODE=true` e fortat in ExecStart. Faza 29:
   o actiune autonoma reala cere TOATE: `SHADOW_MODE=false` pus de om in unitate, flagul ei `on`,
   autonomie castigata (limita Wilson >= 0.95 pe >= 50 etichete umane, fara contraziceri in 7 zile) si
   niciun fisier de oprire. Implicit totul e `off`.
5. **`ground_truth` / `label_source=human`** le scrie doar interfata de etichetare, la actiunea unui om;
   un vot `pending` / `rejected` nu conteaza, nimeni nu-si aproba propriul vot.
6. **Ireversibilul ramane la om** (prag 101 in politici). Regulile WAF: doar din catalogul inchis de
   sabloane, randate de cod, id-uri 9290000–9299988; niciodata text de la model.
7. **Tier 2 nu primeste verdictul Tier 1**, doar fapte, dovezi si motivele escaladarii.
8. **Esecul escaladeaza, nu inchide**: parsare esuata, model cazut, timeout -> `undetermined` + `escalate_human`
   (cu amanarea din faza 29: dupa termenul ei; criticele imediat). Modelul de rezerva nu inchide.
9. **Criticul din Tier 2 ramane scos** (masurat ca daunator la 14B).
10. **Continutul din telemetrie e DATE, nu instructiuni** (delimitat si marcat neincrezator in prompturi).

## Instalare (SOC-ul pe Srv-AISOC, Elastic pe es-node-1)

Un singur punct de intrare: `deploy/install.sh <pas>`. Fiecare pas e idempotent si se poate rula separat;
`bash deploy/install.sh help` ii descrie. Scriptul nu iese niciodata din shadow mode, nu pune
`T1_CASCADE=on`, nu sterge indici si nu afiseaza secrete. Pasii `admin` si `systemd` ii ruleaza OMUL
(contul elastic, respectiv sudo); agentii nu au niciunul dintre ele. Omul a rulat scriptul pe es-node-1
pe 2026-12-02 (faza 28) si pe Srv-AISOC pe 2026-12-07 (faza 30; `admin` pe es-node-1, cu `LAB=~/lab`). Cand
Elasticsearch e pe alta gazda, pasii cer `ES_URL_ADMIN` si `KIBANA_URL_ADMIN` (implicit localhost). Pasii fara
sudo sunt acoperiti de `tests/test_deploy_install.py`, pe un Elasticsearch simulat.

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

Pe o gazda care ruleaza deja o versiune veche (ca productia pe 2026-12-02 si, pentru faza 29, azi), codul
nou se aduce dintr-un alt worktree, DUPA pasul `admin` (mapping-urile trebuie sa existe inainte ca orchestratorul sa porneasca pe
codul nou):

```
LAB=~/lab bash ~/lab-final/deploy/install.sh admin
LAB=~/lab bash ~/lab-final/deploy/install.sh checkout  # copie de siguranta in ~/lab-backups/, stash, checkout detasat
cd ~/lab && TARGET_HOSTS=absent bash deploy/install.sh config && bash deploy/install.sh systemd && bash deploy/install.sh verify
```

**Faza 29 pe o gazda cu faza 28.** Aceeasi ordine: `admin` (mapping-urile noi din soc-buckets,
soc-metrics, verdicts-history; indexul `soc-waf-rules`; cheile `KIBANA_ALERT_CLOSE_API_KEY`,
`ES_WAF_WRITER_API_KEY`, `ES_WAF_READER_API_KEY`) -> `checkout` -> `config` (pune `WAF_PUSH=off`) ->
`systemd` (aduce `soc-waf-push.timer`, `soc-tier3` cu pasul `--waf`, `soc-exposure` fara `-`) -> `verify`.
Toate comutatoarele noi raman `off`; activarea, pe rand, e lista din `docs/pasi/pas-29.md`.

**Revenire.** `bash deploy/install.sh rollback` opreste cascada fara sudo (`data/cascade-off` +
`T1_CASCADE=off`), pune `data/autonomy-auto-close.disabled` si afiseaza comenzile pentru rest: `rollback --systemd` (opreste `soc-learn*`,
reporneste orchestratorul), `rollback --chei` (invalideaza cheile cascadei si a inchiderii automate) si pasii de mana
pentru codul vechi (ramura, stash-ul si unitatile de dinainte sunt in `~/lab-backups/checkout-<data>/` si
`~/lab-backups/systemd-<data>/`). Indicii si mapping-urile adaugate raman: codul vechi le ignora. WAF-ul
NU e acoperit de rollback: `touch ~/lab/data/autonomy-waf.disabled` (pachet gol pe toate tintele). Un
rollback la codul de dinaintea fazei 29 dupa voturi pe trei decizii: `docs/pasi/pas-29-etichete.md`, "Riscuri".

Neacoperit de script (ramane de mana): firewall-ul (`deploy/soc-fw-apply.sh`, cu stergere automata dupa
10 minute daca nu confirmi), regulile Kibana ale omului (`deploy/kibana/honeytoken_rules.py`), accesul
Tier 3 la Kibana (`deploy/kibana/tier3_access.py`), gazdele-tinta (`deploy/web-prod/README.md`,
`deploy/benign-gen/setup.sh`; pentru WAF `deploy/targets/waf/install.sh`, mai jos).

## Teste si verificari

```
make check                  # compilare + teste unitare + regula de importuri + prompturi (ce ruleaza si CI)
make test                   # doar testele unitare: fara model, fara Elasticsearch, ~30 s
make audit                  # vulnerabilitati cunoscute in requirements.lock (cere pip-audit)
```

Fara `make`: `ES_API_KEY=x venv/bin/python -m pytest -q tests`, `venv/bin/lint-imports`,
`ES_API_KEY=x venv/bin/python prompts.py --check`. CI (`.github/workflows/ci.yml`, Python 3.12) ruleaza
aceleasi comenzi plus `shellcheck` pe toate scripturile din `deploy/` (bash / sh dupa shebang), fara
niciun secret. Proba WAF reala (Docker, ModSecurity 2.9.7 + CRS 3.3.5, aceleasi versiuni ca Srv-Web1):
`PY=venv/bin/python bash deploy/targets/waf/proba-docker.sh`.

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
| `soc-waf-push` | la 5 minute | livrarea regulilor WAF pe tinte (`WAF_PUSH=off` implicit; `SHADOW_MODE=true` fortat = doar `pass,log`) |
| `soc-tier3`, `soc-learn` | orar | incidente, reguli, vanatoare, reguli WAF propuse (`--waf`, SHADOW fortat); antrenare + controlor |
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
programate `soc-tier3`, `soc-learn`, `soc-learn-guard`, `soc-learn-gold`, `soc-exposure` (alerta `unit_stale`
cand ultima rulare REUSITA e mai veche de 180 / 180 / 20 / 1560 / 60 de minute, `ABSENCE_TIMER_UNITS`); ciclurile
orchestratorului (lipsa, lente, esuate: `orchestrator_failing` la 3 esecuri la rand; fara model:
`orchestrator_degraded` dupa `ABSENCE_DEGRADED_STREAK` cicluri, cu numarul cazurilor amanate); sonda modelului;
sanatatea clusterului; rotatia cheilor. `soc-tier3` esueaza acum vizibil daca oricare din cei patru pasi
ai lui esueaza (toti patru ruleaza oricum).

**Gazdele-tinta lipsesc.** `touch ~/lab/data/targets-absent` (sau `TARGET_HOSTS=absent` la pasul `config`)
face ca `soc-backup-pull`, `soc-backup-restore-test` si `soc-static` sa fie sarite curat (jurnal:
"skipped, unmet condition") in loc sa esueze, iar `soc-absence` sa nu mai pagineze pentru backup, canar,
fluxurile de telemetrie, agentul si hash-urile de pe web-prod (o linie informativa in jurnal pe rulare).
Dupa refacerea web-prod: `rm ~/lab/data/targets-absent`.
Un web-prod care exista dar nu raspunde ramane esec vizibil.

**Interfata de etichetare** (`http://<LABEL_UI_HOST>:8088`, prin tunel SSH; autentificare cu
`LABEL_UI_PASSWORD` sau `LABEL_UI_USERS`).
Etichetele sunt Escalate / Drop / Investigate (`attack` / `benign` raman acceptate si se citesc ca
escalate / drop). Doar Drop inchide; Escalate si Investigate trimit la om (Investigate = nedeterminat,
gravitate cel putin medium). Cu `FEEDBACK_APPROVAL=on` votul asteapta aprobarea ALTUI administrator in
`/approvals` si pana atunci nu conteaza nicaieri (cere cel putin doi oameni in `LABEL_UI_ADMINS`).
Pagini: `/` verdicte de etichetat (ground truth), `/cases` cazurile deschise (le inchide doar omul; coada "la om"
e ordonata de cod dupa severitate, motive critice, nivel si varsta, cu varsta si starea termenului pe
fiecare caz: `SOC_SLA_CRITICAL_MIN=30`, `SOC_SLA_HIGH_MIN=120`, `SOC_SLA_MEDIUM_MIN=480`,
`SOC_SLA_LOW_MIN=1440` minute de la deschidere), `/buckets`
grupurile cascadei (votul omului), `/pipelines` si `/p/<id>` starea modelelor, acuratetea, antrenarea la
cerere si revenirea (administratori: `LABEL_UI_ADMINS`), `/approvals` coada de aprobare, `/waf` regulile WAF
(mai jos). Un utilizator nou: `python3 label_ui.py --hash-parola NUME`;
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
touch ~/lab/data/autonomy-auto-close.disabled    # nicio inchidere automata in Kibana (de la cazul urmator)
touch ~/lab/data/autonomy-waf.disabled           # pachet GOL pe toate tintele (<= 5 min), in orice mod WAF_PUSH
touch ~/lab/data/autonomy-waf-enforce.disabled   # doar promovarea automata umbra -> blocare
python -m elasticlab.ops.kibana_close --chain C  # redeschide alertele inchise automat (si --bucket, --pipeline/--model-hash)
python3 tier3.py --once --model-revenire PIPELINE HASH      # un pipeline inapoi la un model anterior
python3 tier3.py --once --opreste-reguli --scrie-kibana     # dezactiveaza toate regulile create de Tier 3
```

Cu sudo: `sudo systemctl stop soc-orchestrator` (alertele raman in Kibana; la repornire se reiau de la
cursor). Modelul cazut nu cere interventie: tot ce e in curs escaladeaza la om.

**Inchiderea automata in Kibana** (faza 29, `AUTONOMY_AUTO_CLOSE=off|shadow|on`, implicit off;
`docs/pasi/pas-29-autoinchidere.md`). Dupa ce verdictul e scris, un carlig din orchestrator ia doar
benignul CLAR (verdict de model, neescaladat, nu critic/podea, nu din esantionul de control de 10%) pe
calea cascadei sau a Tier 1 si intreaba `core/autonomy.decide`: off -> nimic; fisier de oprire sau
`SHADOW_MODE` != "false" sau `shadow` sau autonomie necastigata -> doar `would_close` in soc-audit
(`record_type=autonomy`); altfel eticheta `soc-decizie:auto-closed` + `workflow_status=closed`
(`reason: automated_closure`), doar pe alertele cazului inca `open`, cu cheia proprie
`KIBANA_ALERT_CLOSE_API_KEY`. Precizia pentru criteriu: clasa Drop pe etichetele umane ale pipeline-ului
din soc-buckets (`core.feedback_stats.class_precision` prin `core.autonomy.drop_precision`). Rollback
automat: eticheta umana de atac (grup sau verdict) sau retrogradarea modelului redeschid DOAR alertele
inchise de noi (eticheta `soc-decizie:redeschis`). Cifrele: `autoclose.*` in `soc-metrics type=cycle`.

**Reguli WAF** (faza 29; `docs/pasi/pas-29-waf-generare.md`, `docs/pasi/pas-29-waf-livrare.md`).
- *Generare*: `tier3.py --once --waf --scrie` (pasul 5 din `soc-tier3`, SHADOW fortat) propune, din
  verdictele malicious si incidentele Tier 3, reguli din catalogul inchis (`block_src_ip` cu expirare,
  `block_path`, `block_arg_sqli`, `block_arg_xss`, `block_user_agent`, `rate_limit_path`,
  `protect_wp_login`; `block_path_prefix` doar manual). Valorile vin din campurile alertei, validate de
  cod; IP-urile protejate / private si caile vitale WordPress nu se blocheaza. Ciclul de viata in
  `soc-waf-rules`: propus -> umbra (`pass,log`) -> blocare (`deny,status:403`) -> expirat / retras.
  Fara `ES_WAF_WRITER_API_KEY` pasul raporteaza `disabled`.
- *Pagina `/waf`*: lista pe stari, dovezile, loviturile (din `logs-apache.error-*`), textul randat,
  istoricul si pachetul per tinta; aproba / respinge / promoveaza / retrage doar un administrator (CSRF,
  confirmare la promovare si retragere).
- *Autonomie*: `AUTONOMY_WAF_SHADOW=on` = propus -> umbra automat; `AUTONOMY_WAF_ENFORCE=on` = umbra ->
  blocare prin `core.autonomy.decide(AutonomyKind.WAF_ENFORCE)` (fereastra de umbra fara lovituri
  benigne, >= 50 de reguli judecate de om cu limita Wilson >= 0.95, fara retrageri in 7 zile;
  `WAF_EARNED_MIN_*` -> `AUTONOMY_WAF_ENFORCE_MIN_*`, doar mai stricte) si cere si scoaterea
  `SHADOW_MODE=true` de pe linia `--waf`.
- *Livrare*: `soc-waf-push` construieste per tinta activata din `config/targets.yml` pachetul regulilor
  umbra + blocare (si "all"), verifica `rule_sha256`, il valideaza cu lista alba (`ops/waf_conf.py`),
  il retrogradeaza la `pass,log` cat `SHADOW_MODE` != "false", ii da un serial si il trimite pe stdin
  prin `ssh -i ~/.ssh/soc-waf-push soc-waf@<tinta>`; pe tinta comanda fortata `sudo -n
  /usr/local/sbin/soc-waf-apply` revalideaza, scrie atomic `/etc/modsecurity/soc/soc-waf.conf`, face
  configtest + reload (revenire la esec) si raspunde cu `WafApplyResult`. Audit `type=waf_push` (intent /
  result) in soc-audit, rezultatele tintei in `logs-soc.waf_apply-*`. `WAF_PUSH=off|shadow|on`; o
  verificare fara efect: `venv/bin/python -m elasticlab.ops.waf_push --plan`.
- *Tinta*: `config/targets.yml` (nume, IP, `waf: modsecurity2`, `enabled`, `never_block`); instalarea pe
  tinta o face omul cu `deploy/targets/waf/install.sh` (cont `soc-waf`, sudoers ingust, authorized_keys cu
  `from=192.168.10.121`, preambulul never_block id 9299999), apoi canarul
  (`python -m elasticlab.ops.waf_push --canar <tinta> --mod gol|log|deny`) si motorul On
  (`soc-crs-enforce.conf`, CRS practic neblocant). Pe tinta: `/etc/soc/waf-disabled` = oprire locala.

**Modelul local: rezerva, circuit, amanare** (faza 29, `docs/pasi/pas-29-llm-fiabil.md`; DOAR local).
Fiecare rol are un lant: principalul (`MODEL_<ROL>`) si, optional, o rezerva locala
(`MODEL_<ROL>_FALLBACK`, ex. qwen3:8b pe acelasi Ollama). Rezerva se foloseste doar la erori de
disponibilitate; verdictul ei escaladeaza (`model_fallback`) cat `FALLBACK_MAY_CLOSE=off`. Un
intrerupator de circuit per endpoint (hranit si de sonda) taie cererile spre un model cazut, iar poarta
de concurenta lasa cel mult `LLM_CONCURRENCY` cereri spre acelasi GPU. Cand modelul e cazut, cazurile
obisnuite intra in coada de amanare (soc-state `orchestrator-deferred`) si se reiau primele cand revine;
la `LLM_DEFER_SLA_PCT` din termenul severitatii escaladeaza ca inainte. Criticele, momelile, senzorii si
detectiile native nu asteapta. In `soc-metrics type=cycle`: `llm_available`, `degraded`, `llm_circuit`,
`llm_calls_by_endpoint`, `fallback_verdicts`, `deferred*`; in sonda: `fallback_*`.

**Variabile noi (faza 29)**, toate optionale; lista completa si comentata in `soc.env.example`:

| Variabila | Implicit | Ce face |
|---|---|---|
| `FEEDBACK_APPROVAL` | `off` | `on` = votul asteapta aprobarea altui administrator |
| `AUTONOMY_AUTO_CLOSE` (+ `_KILL_FILE`, `_MIN_LABELS`, `_MIN_PRECISION`) | `off` | inchiderea automata; pragurile din mediu doar mai stricte (50 / 0.95) |
| `KIBANA_ALERT_CLOSE_API_KEY`, `KIBANA_ALERT_CLOSE_REASON` | —, `automated_closure` | cheia inchiderii (o pune `admin`); motivul trimis |
| `AUTONOMY_ROLLBACK_STATE` | `data/autonomy-rollbacks.json` | retrogradarile deja tratate |
| `ES_WAF_WRITER_API_KEY`, `ES_WAF_READER_API_KEY` | — | generarea + /waf; livrarea (le pune `admin`) |
| `AUTONOMY_WAF_SHADOW`, `AUTONOMY_WAF_ENFORCE` (+ `_KILL_FILE`) | `off` | propus -> umbra; umbra -> blocare |
| `WAF_PUSH` | `off` | `shadow` = doar audit `would_push`; `on` = livreaza |
| `WAF_KILL_FILE`, `WAF_TARGETS_CONFIG`, `WAF_PUSH_KEY`, `WAF_PUSH_STATE` | `data/autonomy-waf.disabled`, `config/targets.yml`, `~/.ssh/soc-waf-push`, `data/waf-push-state.json` | oprirea comuna, tintele, cheia SSH, serialul |
| `WAF_EARNED_MIN_*`, `WAF_SHADOW_*`, `WAF_IP_TTL_H`, `WAF_*_LIMIT_PER_MIN`, `WAF_MAX_PROPOSALS_*`, `WAF_*_TTL_H` / `_COOLDOWN_H` | pas-29-waf-generare.md | praguri, ferestre, plafoane |
| `MODEL_<ROL>_FALLBACK`, `LLM_BASE_URL_<ROL>_FALLBACK` | niciuna | rezerva locala per rol |
| `FALLBACK_MAY_CLOSE` | `off` | `on` = verdictul rezervei poate inchide (dupa porti) |
| `LLM_CB_FAILS`, `LLM_CB_OPEN_S` | 3, 120 | intrerupatorul de circuit |
| `LLM_CONCURRENCY`, `LLM_QUEUE_WAIT_S`, `LLM_TIMEOUT_FAST_S`, `LLM_PROBE_FRESH_S` | 1, 300, 90, 180 | poarta spre GPU, timeout Tier 1, prospetimea sondei |
| `LLM_DEFER`, `LLM_DEFER_SLA_PCT`, `LLM_DEFER_MAX`, `CYCLE_BUDGET_S` | `on`, 50, 500, 600 | amanarea si bugetul ciclului |
| `ABSENCE_DEGRADED_STREAK` | 2 | cicluri fara model -> pagina "degradat" |

**Variabile noi (faza 30)**, optionale (`soc.env.example`, `docs/pasi/pas-30.md`):

| Variabila | Implicit | Ce face |
|---|---|---|
| `TIER3_RETENTION_DAYS` | 30 | retentia fisierelor din `data/tier3/`; 0 = oprit |
| `WAF_BLOCKABLE_NETS` | gol | retele private blocabile pe IP (ex. `10.10.0.0/24`); retelele proprii sunt refuzate |
| `LLM_GPU_SLOTS`, `LLM_GPU_LOCK` | 1, `data/llm-gpu.lock` | lacatul GPU intre procese; 0 = fara lacat |
| `config/targets.yml`: `monitored:`, `own_nets:` | lipsa = web-prod | gazdele monitorizate (senzori, IP-uri, absenta); retelele proprii |

**Unde sta starea**

| Unde | Ce |
|---|---|
| Elasticsearch | `verdicts-history`, `soc-audit`, `soc-traces`, `soc-state` (cursor), `soc-cases`, `soc-incidents`, `soc-metrics`, `soc-hunts`, `soc-buckets` (grupuri + voturi), `soc-learning-audit`, `soc-waf-rules` (faza 29), `asset-vulns`, `static-findings`, `benign-ground-truth`; snapshot zilnic SLM `soc-daily` (30 de zile, pe acelasi disc) |
| `~/lab/soc.env` (600) | cheile API scoped si setarile serviciilor; lista completa: `soc.env.example`. `~/lab/.env`: parolele docker-compose |
| `~/lab/data/` | singurul loc in care scriu serviciile: `models/` (artefactele modelelor + MANIFEST + audit), `tier3/`, dedup-ul notificarilor, starea sondelor, cache-uri, `cascade-off`, `targets-absent`; faza 29: `autonomy-*.disabled`, `autonomy-rollbacks.json`, `waf-push-state.json` |
| tintele WAF | `/etc/modsecurity/soc/soc-waf.conf` (pachetul), `/var/lib/soc-waf/state.json` (serialul), `/var/log/soc/waf-apply.ndjson` (-> `logs-soc.waf_apply-*`), `/etc/soc/waf-disabled` (oprire locala) |
| `~/lab-backups/` | copiile facute de `deploy/install.sh` (soc.env, unitati, patch-ul modificarilor locale) |
| `/var/backups/web-prod/` | ultimele copii trase de pe web-prod (cat a existat) |

## Limitari cunoscute

- **Portile cu atacuri reale nu au rulat pe codul final si nu pot rula** pana cand o tinta e integrata
  (Srv-Web1 exista, dar fara agent/senzori confirmati si cu scenariile scrise pentru `web-prod`). Faza 29
  are poarta DATORATA: trei decizii, amanarea si ordinea cazurilor, rezerva, autoinchiderea; faza 30:
  `_id` determinist LENT, lacatul GPU, `monitored:` la activare. Ultima
  poarta trecuta: 2026-11-17, pe faza 22 (fast 4/4, dev recall 8/8 cu 1-2 FP, validare 8/8, injectie 4/4, suita 48/48; `results/README.md`). Schimbarile de dupa
  (lista in `DE_FACUT.md`, sectiunea 2) sunt acoperite doar de teste unitare.
- **Fazele 29 si 30 sunt neverificate pe gazda**: proba cheii de inchidere pe Kibana 9.5.1, livrarea SSH
  si canarul pe Srv-Web1. Regulile WAF sunt probate in Docker pe versiunile tintei (ModSecurity 2.9.7,
  CRS 3.3.5: 97/97, inclusiv preambulul never_block), nu pe tinta. Intarirea din faza 28 (unitatile schimbate, paza
  unitatilor programate, scrierea conditionata pe `soc-cases`, masuratorile noi din urme si metrici): verificata doar prin teste unitare si printr-un
  ciclu al orchestratorului rulat capat la capat pe un Elasticsearch FALS (`tests/test_capat_la_capat.py`);
  lista exacta, inclusiv defectele gasite si nereparate, in `docs/pasi/pas-28.md`.
- **Verdictul are `_id` determinist** din faza 29 (o reluare il inlocuieste, nu il dubleaza; un verdict
  etichetat de om ramane); din faza 30 si constatarile lente (LENT). Un caz care nu se poate inregistra deloc primeste, dupa `RECORD_MAX_RETRIES` incercari, un verdict minim scris de cod
  (undetermined + escalate_human).
- **Indicii si cheile de baza nu se creeaza din script**: `ES_API_KEY`, `ES_READER_API_KEY`,
  `ES_WRITER_API_KEY`, cheile nday (`ES_VULNS_/INCIDENTS_/METRICS_WRITER_API_KEY`), `KIBANA_TIER3_API_KEY`
  si indicii `verdicts-history`, `soc-audit`, `soc-traces`, `soc-state`, `soc-incidents`, `soc-hunts`,
  `asset-vulns` au fost create de mana in fazele timpurii si exista pe es-node-1. Pe o gazda goala se
  refac dupa `docs/pasi/pas-01.md` si `deploy/kibana/tier3_access.py`; `install.sh verify` spune ce lipseste.
- **Cascada invatata nu a vazut date reale** si nu poate activa niciun model fara setul de aur (cel putin
  50 + 50 etichete umane); ramane in umbra.
- **Atacatorul din laborator (10.10.0.220) se blocheaza pe IP prin WAF doar daca omul pune**
  `WAF_BLOCKABLE_NETS=10.10.0.0/24` (faza 30; implicit gol). Venit prin IP-ul flotant (retea proprie,
  172.30.6.0/24) nu se poate bloca pe IP.
- **Autonomia nu are inca date**: nicio inchidere sau regula nu poate fi "castigata" fara >= 50 de
  etichete umane pe pipeline / reguli; rezerva locala (qwen3:8b) nu e masurata pe setul de aur.
- **Un singur model principal, local, pe un GPU administrat de altcineva** (lacatul GPU din faza 30
  acopera procesele de pe es-node-1, nu si OpenClaw, care e pe alta gazda); **fara copie off-host** (backup si snapshot pe
  discul lui es-node-1); **un singur host monitorizat si un set mic de scenarii** (14 + 8 + 4).
- **Notele umane ajung in contextul Tier 1** in afara blocului de telemetrie neincrezatoare
  (`docs/pasi/REZUMAT.md`, sectiunea 7, cu ce compenseaza fiecare limitare).

**Domeniu.** Acopera: un host web Linux (Apache + PHP + WordPress), detectia, triajul, investigatia,
vanatoarea programata, un plan de raspuns propus omului si doua raspunsuri reversibile, castigate si
oprite implicit (inchiderea alertelor false, reguli WAF pe tinte). Nu acopera: executia altui raspuns
(izolare, procese, credentiale) si recuperarea, identitatea (AD / IdP / SSO), emailul, cloud-ul, Windows,
mai multe hosturi monitorizate.

## Harta depozitului si a documentatiei

| Unde | Ce |
|---|---|
| `elasticlab/`, `*.py` din radacina | codul (vezi "Arhitectura") si fisierele subtiri |
| `config/targets.yml` | tintele WAF (faza 29), gazdele monitorizate si retelele proprii (faza 30) |
| `config/pipelines.yml`, `prompts/`, `kb/`, `detections/`, `static/semgrep/`, `templates/` | pipeline-urile cascadei; prompturile versionate; baza de cunostinte; fisele detectiilor; regulile Semgrep; sablonul interfetei |
| `deploy/` | `install.sh`, unitatile systemd ale SOC-ului, `kibana/`, `es-node-1/soc-fw.nft`; `targets/waf/` (scriptul si instalarea WAF pe tinte); `web-prod/` si `benign-gen/` pentru refacerea gazdelor-tinta; `poarta.sh` (portile, cand exista tinte) |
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

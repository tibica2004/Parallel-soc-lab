# Pas 30 — curatenie si datorii de cod (2026-12-04)

Ramura `faza-30-integrare`, pornita din main @ aa055b5 (faza 29). Cerinta omului: "fa tot ce mai poti si
curata proiectul". Cinci parti, fiecare pe ramura ei (`faza-30-curatenie`, `-metrici`, `-waf`, `-tinte`,
`-operare`), integrate aici. Nimic nu s-a aplicat pe hosturi; productia (`~/lab` pe es-node-1) ruleaza
inca faza 28 (ac2ff41).

Verificari pe ramura integrata: 2851 de teste trec, 2 sarite (al doilea: testul shellcheck, care se sare
cand shellcheck nu e instalat); import-linter 8/8, FARA exceptii listate; `prompt_set=23664c93b9cd`
neschimbat; compileall; shellcheck (koalaman/shellcheck:stable, in Docker) pe toate cele 20 de scripturi
din `deploy/` (19 bash, 1 sh), exact pasul din CI.

## 1. Curatenie (`faza-30-curatenie`)

- **40 de fisiere subtiri din radacina sterse** (34 doar alias, 6 scripturi fara comanda documentata:
  ablation, benign_gen, build_whitelists, check_scenarios, metrics, notify -> `python -m elasticlab...`).
  Testele, `experiments/`, `deploy/kibana/honeytoken_rules.py`, `deploy/poarta.sh` si
  `core/prompts.REGISTRY` importa doar `elasticlab.*`. Raman 15, pornite pe nume: ExecStart
  (orchestrator, label_ui, tier3, absence_check, fp_rate, llm_probe, readiness, nday_watch, static_triage),
  prompts (CI, Makefile, `install.sh verify`), regression (Makefile), prompt_injection (Makefile,
  poarta.sh), harness (poarta.sh, CLAUDE.md), coverage, wp_inventory (comenzi documentate). Lista si
  motivul: `elasticlab/_compat.py` (MOVED); un test cere ca fiecare sa aiba un folositor in afara testelor.
- **Exceptia de importuri `tier3.tier3 -> apps.orchestrator` scoasa**: `tier3.tier3` are doua carlige
  (`WRITER_HOOK`, `HUNT_RUNNER_HOOK`) legate de punctul de intrare nou `elasticlab/apps/tier3_cli.py`;
  `python tier3.py` trece prin el, ExecStart-urile raman neschimbate. Contractul `verdict-fara-intrare`
  verifica acum si importurile indirecte.
- Cod mort: 25 de importuri nefolosite; `elastic_tools.build_context_pack` cu cele 4 cautari chemate doar
  de ea si `schemas.ContextPack`; constantele `BASELINE_IDX`, `SEEN_BY_MODEL`, `CVE_SOURCES`, `CVSS_UNKNOWN`.
- Risc (dedus): un script, cron sau obicei manual de pe gazda care cheama un nume sters (ex.
  `python3 notify.py "test"` din pas-00) nu mai merge: `python -m elasticlab.ops.notify "test"`.

## 2. Metrici si datorii (`faza-30-metrici`)

- **Eticheta Kibana `soc-decizie:de-investigat`** pentru motivele investigate (`bucket_labeled_investigate`,
  `model_investigate_likely`; lista din `store/cases.INVESTIGATE_REASONS`); amestecate cu un motiv de atac
  raman `atac-probabil`. Fiecare cerere scoate celelalte etichete `soc-decizie:` ale cascadei.
- **`_id` determinist pentru verdictele LENT** (`orchestrator.finding_doc_key`: cheia finding-ului +
  fereastra `SEEN_TTL_HOURS` a lui `observed_at` + rezultatul): o reluare dupa un audit cazut inlocuieste
  verdictul orfan. **Poarta datorata.** Efect secundar: reluarile cu modelul cazut se strang intr-un singur
  document, deci `no_model` din metrici scade fata de faza 29.
- **Prima privire pe caz** (`ops/metrics.py`, documentul `tier=all`): `case_first_look_<sev>_{n,looked,
  pending,breached,sla_min,s_p50,s_p95}` + totaluri; severitatea si termenul din `cases.queue_priority` /
  `sla_minutes` (aceeasi sursa ca `/cases`). "Privire" = prima eticheta umana pe un verdict al cazului sau
  inchiderea de catre om. Citeste soc-cases cu `ES_READER_API_KEY`; daca nu poate:
  `case_first_look_available=false`.
- **readiness c5** numara si `unit_stale` (`orchestrator_failing` / `_degraded` erau deja numarate).
  Atentie: c5 pica si pe o unitate din `ABSENCE_TIMER_UNITS` neinstalata.
- **Retentia `data/tier3/`** (`elasticlab/tier3/retention.py`, `TIER3_RETENTION_DAYS=30`, 0 = oprit):
  doar fisierele `<prefix>-AAAA-LL-ZZ-HHMM.json` cu prefixe cunoscute, nerecursiv, fara legaturi simbolice
  si fara fisierele de stare; doar cand `--iesire` e `data/tier3`. Prima rulare pe gazda sterge restanta
  (~8800 de fisiere): `journalctl -u soc-tier3 | grep retentie`.

## 3. WAF: retele blocabile si proba ModSecurity (`faza-30-waf`)

- **`WAF_BLOCKABLE_NETS`** (implicit gol = faza 29: niciun IP privat nu se blocheaza). Lista explicita de
  retele private blocabile (ex. `10.10.0.0/24`, reteaua atacatorului). Refuzate la incarcare, cu motiv:
  mai largi de /16 (IPv4) sau /48 (IPv6), ne-private, care ating loopback / link-local / multicast /
  rezervat, sau care ating o adresa proprie (`soc_host`, IP-urile tintelor, `own_nets` din
  `config/targets.yml`, IP-urile gazdelor din `monitored:`, `HOST_IP`, `WP_SELF_IPS`). never_block
  castiga mereu. Contractul primeste lista prin contextul Pydantic (fara importuri din pachet). Se aplica la
  generare, in ciclul de viata (reteaua scoasa din lista -> regula retrasa / respinsa), la livrare (regula
  exclusa din pachet, `excluded_ids`) si in /waf. Verificare: `python -m elasticlab.ops.targets retele`.
- **Proba reala** `deploy/targets/waf/proba-docker.sh` (Ubuntu 24.04: apache2 2.4.58, ModSecurity 2.9.7,
  CRS 3.3.5 — aceleasi versiuni ca Srv-Web1): 97 de verificari, 0 picate — configtest pe toate cele 8
  sabloane (enforce, shadow, retrogradat de SHADOW_MODE), 403 / 200 + jurnal pe fiecare, cererile benigne
  trec, `ctl:ruleRemoveById` din preambul, senzorul 9299998, `SecRuleUpdateActionById`, block_src_ip,
  revenirea `soc-waf-apply` la un pachet invalid, `rejected_serial`, kill switch-ul local, toate
  `CRS_SCANNER_TOKENS`. Rulare: `PY=venv/bin/python bash deploy/targets/waf/proba-docker.sh`.
- **Defect gasit si reparat**: CRS 913100 doar aduna scorul (5), deci cu pragul de anomalie implicit nu
  blocheaza singur un scanner; generatorul refuza totusi `block_user_agent` ca "acoperit de CRS". Refuzul
  se aplica acum doar cu `WAF_CRS_ANOMALY_THRESHOLD <= 5`; `CRS_SCANNER_TOKENS` + gobuster, nuclei,
  wfuzz, zgrab. Atinge doar generarea.
- Pe Ubuntu, `/etc/modsecurity/*.conf` se incarca INAINTE de CRS (pas-29 presupunea dupa); merge corect.

## 4. Tintele din config, nu `web-prod` fix (`faza-30-tinte`)

- **Locul unic: `elasticlab/core/monitored.py`**, sectiunea `monitored:` din `config/targets.yml`
  (`host_name`, `role` web/db/ca, `ips`, `sensors` dintr-o lista inchisa, `waf_target`, `absent`).
  Sectiunea lipsa/goala = implicitul LEGACY (web-prod, 192.168.10.138 + 172.30.6.249, toti senzorii):
  comportamentul de azi, dovedit prin teste. Variabilele vechi din mediu (`MONITORED_HOST`,
  `WP_SELF_IPS`, ...) au prioritate cand sunt puse. Fisier invalid -> orchestratorul refuza pornirea
  (codul 2), absence_check pagineaza `check_failed:targets_config`.
- Consumatori trecuti pe config: `store/cases.MONITORED_HOST`, `tier2/risk.fetch_events` (term / terms),
  `sweep_sbom_drift`, regula EQL `soc-webprod-new-outbound` (exclude si IP-urile celorlalte gazde
  monitorizate), `honeytokens.known_own_ips`, `tier3.WP_SELF_IPS`, `run_exposure`, `ops/reader.TARGET`,
  `static_triage`, `nday_watch`, `wp_inventory`, `build_whitelists`, `eval/coverage`, `absence_check`
  (fiecare gazda doar pe senzorii ei; `absent: true` per gazda, `data/targets-absent` ramane global).
- **Poarta datorata** la activarea `monitored:` (honeytokens, regula comportamentala, sweep-urile).
- Ramane `web-prod`: ipoteza din `tier3/hunt.py` (prompt, neatins), harness-ul si scenariile,
  `benign_gen`, backup-ul (`/var/backups/web-prod`), descrierile regulilor Kibana, comentarii.

## 5. Operare (`faza-30-operare`)

- **Lacat GPU intre procese** (`core/llm.py`): `flock` pe `data/llm-gpu.lock.<i>`, `LLM_GPU_SLOTS=1`
  (0 = faza 29), asteptare marginita de `LLM_QUEUE_WAIT_S` -> `LLMBusy` (calea poartei pline: cazul
  escaladeaza, circuitul nu se deschide). Acopera orchestratorul / harness-ul, Tier 3, triajul static si
  sonda (care sare generarea cu `gen_skipped=gpu_busy`). Metrici `llm_gpu_lock_ms`, `_ms_max`, `_busy`,
  `_error`. OpenClaw (alta gazda) ramane neacoperit. **Poarta datorata** (doar timpul de asteptare).
- **`install.sh checkout`** reluat dupa o oprire: nota `~/lab-backups/checkout-in-curs.txt`, aceeasi copie
  si toate stash-urile in instructiunea de revenire; HEAD mutat de mana -> oprire cu mesaj.
- **docker-compose.yml**: json-file `max-size: 50m`, `max-file: 5`, comprimat (es01, kibana).
- **shellcheck**: observatiile din `deploy/web-prod/*` si `install.sh` reparate (SC2337 — `grep -q` la
  capatul unei conducte cu pipefail — in 6 locuri, SC2046, SC2012, SC2028, SC2011); CI verifica toate
  scripturile din `deploy/` dupa shebang (bash / sh).
- **label_ui**: avertisment la pornire si banda pentru administratori cu utilizatorii care au hash vechi
  in `LABEL_UI_USERS` (+ comanda de regenerare); tokenurile API comparate cu `hmac.compare_digest`; timpul
  login-ului egalizat (nu mai arata ce nume exista).
- **requirements.lock** consistent cu requirements*.txt (si pe Python 3.12, in Docker); **langgraph
  1.2.12 -> 1.2.14** (actualizare de securitate, GHSA-3fx2-cqw9-xr3c, gasita de pip-audit cu OSV).

## Variabile noi (toate optionale; `soc.env.example`)

| variabila | implicit | efect |
|---|---|---|
| `TIER3_RETENTION_DAYS` | 30 | retentia `data/tier3/`; 0 = oprit |
| `WAF_BLOCKABLE_NETS` | gol | retele private blocabile pe IP (ex. `10.10.0.0/24`) |
| `LLM_GPU_SLOTS` | 1 | locuri GPU intre procese; 0 = fara lacat (faza 29) |
| `LLM_GPU_LOCK` | `data/llm-gpu.lock` | prefixul fisierelor de lacat |
| `config/targets.yml` `monitored:` | lipsa = web-prod | gazdele monitorizate |
| `config/targets.yml` `own_nets:` | retelele laboratorului | retele proprii, neblocabile |

## Ce are de facut omul (pe langa pas-29)

1. Odata cu codul nou: `install.sh checkout` (sterge si fisierele subtiri scoase), `config`, `systemd`,
   `verify`. Daca are scripturi/cron proprii care cheama nume din radacina sterse, le trece pe
   `python -m elasticlab.<...>`.
2. Intr-o fereastra planificata: `cd ~/lab && docker compose up -d --force-recreate es01 kibana`, apoi
   `docker inspect -f '{{.HostConfig.LogConfig}}' es01 kibana`.
3. Utilizatorii cu hash vechi: `python3 label_ui.py --hash-parola NUME`, in `LABEL_UI_USERS`.
4. Kibana: cautarile / dashboard-urile pe `soc-decizie:atac-probabil` sa includa si `de-investigat`.
5. Decizia: `WAF_BLOCKABLE_NETS=10.10.0.0/24` in soc.env (apoi `python -m elasticlab.ops.targets retele`);
   de verificat in OpenStack prefixele /24 presupuse pentru Srv-DB / Srv-CA din `own_nets`. Atacatorul
   venit prin IP-ul flotant (172.30.6.0/24, retea proprie) nu se poate bloca pe IP.
6. La integrarea Srv-Web1: `host.name` real din Fleet in `monitored:`, `python -m elasticlab.ops.targets`,
   scoaterea `MONITORED_HOST` / `WP_SELF_IPS` / ... din soc.env (altfel castiga), reimportul regulii
   `soc-webprod-new-outbound` (`deploy/kibana/honeytoken_rules.py`), apoi poarta.
7. Venv-ul de productie: `pip install -r requirements.txt -c requirements.lock` (langgraph 1.2.14).

## Poarta datorata (se adauga la lista din DE_FACUT, sectiunea 2)

`_id` determinist LENT; lacatul GPU (asteptare intre procese); `monitored:` la activare. Logica
verdictului nu s-a schimbat altfel; prompturile sunt neschimbate.

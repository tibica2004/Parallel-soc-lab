# DE_FACUT — singura lista de puncte deschise

Stare la 2026-12-09 (faza 30 instalata pe Srv-AISOC; faza 33, emitatorul spre WAF Manager, pe ramura `faza-33-emitator-waf`, neinstalata). Aici ajunge tot ce nu e terminat; istoricul (ce s-a facut, cand si de ce) e in
`docs/faze.md`, `docs/pasi/stare.md` si `docs/pasi/de-facut-2026-11.md` (lista veche, inghetata).
Se bifeaza pe masura ce se termina. Regulile raman cele din `CLAUDE.md`: orice regresie la poarta =
oprire si raport; comenzile pe hosturi le ruleaza sau le aproba omul; shadow mode ramane pornit.

Productia (`~/lab` pe Srv-AISOC 192.168.40.10) ruleaza faza 30 (main @ 59ce66c) din 2026-12-07, in shadow
mode, cu toate comutatoarele de autonomie off: omul a rulat `install.sh admin` (pe es-node-1, cu `LAB=~/lab`),
apoi `config`, `systemd` si `verify` pe Srv-AISOC (`docs/pasi/pas-31-mutare-aisoc.md`). Pe es-node-1 raman
Elasticsearch, Kibana si Fleet; vechea productie (faza 28, ac2ff41) e oprita si pastrata ca revenire.
Activarea fazei 29: `docs/pasi/pas-29.md`. In fiecare sectiune, punctele sunt in ordinea prioritatii.

## 1. Securitate si igiena pe gazda (omul, es-node-1 si Srv-AISOC)

- [ ] **Curatenia dupa mutarea pe Srv-AISOC** (2026-12-07), dupa 1-2 zile fara probleme: cheia lui
      es-node-1 scoasa din `~/.ssh/authorized_keys` pe Srv-AISOC (pusa doar pentru rsync); regula `soc-app`
      22 din security group-ul `server-web1` stearsa (SSH ramane prin es-node-1). `tiberiu` pe Srv-AISOC nu
      vede tot jurnalul: `sudo usermod -aG systemd-journal tiberiu`.
- [ ] `deploy/es-node-1/soc-fw.nft` si `/etc/soc/soc-fw.nft` difera inca: depozitul are `192.168.62.206`
      (laptopul) in `admin_v4` si nu are regula TEMPORAR de SSH. De reconciliat la urmatoarea aplicare.
- [ ] Traficul Srv-AISOC -> es-node-1 (9200, 5601, 8220) trece intre subretele in clar, cu cheile API:
      inca un motiv pentru TLS (punctul de mai jos).
- [ ] **Regula temporara din firewall**: `/etc/soc/soc-fw.nft` are "TEMPORAR 2026-11-25" =
      `tcp dport 22 accept` de oriunde. De scos (SSH ramane doar din `admin_v4`), cu
      `deploy/soc-fw-apply.sh` (stergere automata dupa 10 minute daca nu confirmi).
- [ ] **Interfata de etichetare cu o singura parola comuna** (`LABEL_UI_PASSWORD`): de trecut pe
      `LABEL_UI_USERS` (un cont per om, `python3 label_ui.py --hash-parola NUME`) si `LABEL_UI_ADMINS`.
      Conditie si pentru `FEEDBACK_APPROVAL=on` (cel putin doi administratori).
- [ ] **Fara TLS** pe Elasticsearch, Kibana, Fleet Server (HTTP pe 8220, agentii cu `--insecure`) si
      label-ui. Srv-CA (step-ca, 192.168.30.209) poate emite certificatele; label-ui are deja
      `LABEL_UI_HTTPS` / `LABEL_UI_FORWARDED_ALLOW_IPS` / `LABEL_UI_ORIGINS` pentru un proxy TLS.
- [ ] **Repornire in asteptare din 2026-11-25** (`/var/run/reboot-required`): o fereastra planificata,
      apoi `bash deploy/install.sh verify`.
- [x] `soc-backup-pull` / `soc-static` raman "failed" de dinainte de `data/targets-absent`: nu mai
      conteaza, unitatile de pe es-node-1 sunt dezactivate din 2026-12-07.
- [ ] **ES galben**: un singur nod, dar replicile nu sunt 0. `deploy/install.sh admin-extra` (replici 0,
      retentie ILM, politica de snapshot cu indicii noi) si `deploy/install.sh snapshot-test`.
- [ ] `es_clients_v4` din `soc-fw.nft` listeaza inca IP-urile masinilor sterse (192.168.10.138, .150):
      de inlocuit cu tintele reale (Srv-Web1 192.168.10.170) la onboarding; 8220 e deschis doar pentru
      192.168.10.0/24 (Srv-DB si Srv-CA sunt pe alte subretele).
- [ ] Jurnalele Docker `json-file` fara `max-size`: `docker-compose.yml` are rotatia din faza 30 (50 MB x 5,
      comprimat); ramane recrearea containerelor intr-o fereastra planificata:
      `cd ~/lab && docker compose up -d --force-recreate es01 kibana`.
- [x] `data/tier3/` nu se curata niciodata: retentie in cod din faza 30 (`TIER3_RETENTION_DAYS`, implicit 30;
      prima rulare soc-tier3 sterge restanta, ~8800 de fisiere).
- [ ] Fisiere neurmarite in `~/lab`: `*.bak*`, `orchestrator.py.save` (din editarea de mana care a dus
      la bucla TabError), `soc.env.pre-3c`. Omul decide; copiile cu secrete se muta in `~/lab-backups/`
      (600) sau se sterg. Tot atunci: stash-ul pus de `install.sh checkout` (`~/lab-backups/checkout-<data>/`).
- [ ] Chei API duplicate active (3x soc-reader, 4x chei de scriere din 2026-10-29): de invalidat cu contul elastic.
- [ ] Rotatia cheilor: prima pe 2027-01-06 (`SOC_KEYS_ROTATED_ON` in soc.env); din faza 29 si
      `KIBANA_ALERT_CLOSE_API_KEY`; din faza 33 si cheia API `soc` a WAF Manager-ului (`WAFM_KEY_FILE`;
      certificatul de client `soc` se reinnoieste singur, `wafm-client-renew.timer`).
- [ ] Copie off-host: backup-ul si snapshot-ul SLM stau pe discul lui es-node-1.
- [ ] Copiile `.pre-*`, `~/lab-gate`, `/tmp/ab-old`; credentialul OpenStack `debian-cli` fara expirare.
- [ ] `KIBANA_TIER3_API_KEY`: `deploy/kibana/tier3_access.py` o scrie in `env.sh`; serviciile citesc
      `soc.env`. Pe es-node-1 e deja in ambele; pe o gazda noua se copiaza de mana.

## 2. Validare (porti, setul de aur, etichete)

- [ ] **Faza 34 (corelarea Defend <-> cererea HTTP), dupa Elastic**: campurile din
      `docs/pasi/pas-34-corelare-defend-http.md` sectiunea 2 in pipeline-uri; `read` pe `logs-*` pentru
      `ES_READER_API_KEY` si `ES_API_KEY`; `soc-web-exec-correlated` -> `Rce` in WAF Manager
      (`src/catalog.rs::rule_name_kind`); proba cu `wafm_emit --plan` dupa un atac prin VPN; ferestrele
      (15 s / 5 s) masurate pe atacuri reale.

- [ ] **Poarta pe codul final (DATORATA, si pentru faza 29).** Ultima poarta trecuta e din 2026-11-17,
      pe faza 22 (commit 80a867c). De atunci au intrat, FARA poarta, schimbari care ating verdictul:
      `action_target` invalid -> `None` + escaladare; pragurile `isolate_host` / `rotate_credentials` la
      101; timpul alertei (faza 25); intrarea cu grupare (faza 26, oprita implicit: `SOC_PIPELINE=legacy`);
      cascada (faza 24, in umbra); faza 29: trei decizii (pasii 2-3 ai cascadei, motive noi, gravitatea
      cazului), amanarea si ordinea cazurilor (severitate, apoi varsta: alt acces la locurile Tier 2),
      rezerva locala, `_id` determinist, inchiderea automata; faza 30: `_id` determinist LENT, lacatul GPU
      intre procese, `monitored:` la activare; 2026-12-10: conturile si parintii web ai Srv-Web2 / Srv-Web3
      (`WEB_SVC_USERS`, `WEB_EXEC_PARENTS`, `WEB_EXEC_PARENTS_BY_USER`); faza 34: `web_request` in contextul
      Tier 2 (doar cu `WEB_CORRELATION_T2=on`, implicit off). Nu poate rula pana nu exista o tinta integrata
      (sectiunea 4). De rulat de 3 ori (`deploy/poarta.sh fast dev validation injection suita`), FP raportat
      ca interval; inainte de orice `on` din sectiunea 3.
- [ ] Setul de aur: cel putin 50 attack + 50 benign (= 50 Escalate + 50 Drop) etichetate de om, deci
      100 de etichete (2 la ultima numaratoare, 2026-11-17), dupa `docs/standard-investigatie.md`; apoi
      `make golden` si `make regression` de 3 ori.
- [ ] Fara set de aur, regresia `soc-learn-gold` nu trece, deci controlorul nu activeaza niciun model:
      cascada ramane in umbra (comportament intentionat). `T1_CASCADE=on` il pune doar omul, dupa ce
      `soc-metrics type=cascade_metrics` arata `"blockers": []` pentru un pipeline. Harness-ul si pe un
      model antrenat pe trei decizii (`nb-categorical-v2`) inainte de `on`.
- [ ] Rezerva locala (`qwen3:8b`): setul de aur, determinismul si suita de injectie cu `MODEL_FAST=qwen3:8b`
      (`docs/pasi/pas-29-llm-fiabil.md`, sectiunea 4) inainte de `FALLBACK_MAY_CLOSE=on`.
- [ ] Pe gazda, dupa instalarea din 2026-12-02 (neconfirmate in documente): prima ora a unitatilor
      `soc-tier3` / `soc-learn*`, liniile `unitatea ...: reusita acum` din `journalctl -u soc-absence`,
      `systemctl cat soc-orchestrator | grep ExecStartPre`, un caz inchis de proba in `/cases`; in
      `soc-metrics type=cycle` sa lipseasca `side_errors.trace`, `record_fallback`, `record_abandoned`,
      `side_errors.record_stall`; `SOC_DISCORD_WEBHOOK` o adresa https reala; venv-ul de productie la
      `requirements.lock` (certifi, langgraph-sdk, opentelemetry-api) si testele pe gazda (Python 3.12).
- [ ] Faza 29 pe gazda: id-ul functiei Alerts din Kibana 9.5.1 si acceptarea `reason: automated_closure`
      (proba din `admin_close_key`), `.keyword` pe campurile `autonomy.*` din soc-audit.
- [ ] Atomic Red Team: 1 din 20 de tehnici rulate (`docs/pasi/etapa-8-lista-art.md`).
- [ ] `make determinism` (cere generatorul benign oprit, GPU liber).
- [ ] `experiments/direct_baseline.py` (linia de baza fara pipeline), nerulat: cere etichetele si GPU-ul.
- [ ] Cifrele pentru lucrare (precizie / recall cu interval Wilson) si sectiunile "Domeniu" / "Limitari" in lucrare.

## 3. Faza 29 pe gazda si activarea autonomiei (omul; lista ordonata in `docs/pasi/pas-29.md`)

Implicit totul ramane off: codul nou fara niciun flag schimbat se comporta ca faza 28, cu doua
exceptii voite (amanarea `LLM_DEFER=on` si ordinea cazurilor).

- [x] (2026-12-07, odata cu mutarea pe Srv-AISOC) `deploy/install.sh admin` (contul elastic) INAINTE de codul nou: mapping-urile noi (soc-buckets,
      soc-metrics, verdicts-history), indexul `soc-waf-rules`, cheile `KIBANA_ALERT_CLOSE_API_KEY`,
      `ES_WAF_WRITER_API_KEY`, `ES_WAF_READER_API_KEY`; apoi `checkout`, `config`, `systemd` (sudo, aduce
      `soc-waf-push.timer`, `soc-exposure` fara `-`), `verify`.
- [ ] Trei decizii: automat, odata cu codul. Aprobarea: `FEEDBACK_APPROVAL=on` doar cu cel putin doi
      administratori in `LABEL_UI_ADMINS`.
- [ ] Inchiderea automata: `AUTONOMY_AUTO_CLOSE=shadow` -> cel putin 7 zile si 100 `would_close` pe
      pipeline, `decision.earned=true`, 30 de `would_close` alese la intamplare etichetate fara niciun
      atac, rollback probat o data pe o alerta de laborator, poarta trecuta -> `on`
      (`docs/pasi/pas-29-autoinchidere.md`, sectiunea 4).
- [x] ~~Regulile WAF din SOC~~: scoase in faza 33 (sectiunea 3b); regulile le face WAF Manager-ul.
- [ ] **Decizia omului: `SHADOW_MODE=false`** in ExecStart-ul unitatilor care trebuie sa actioneze
      (`soc-orchestrator` pentru inchidere — efect GLOBAL, `action_result` devine "executat" in audit), cu verificarile
      din `deploy/install.sh` (`want_execstart`, `step_verify`, `rollback --systemd`) schimbate in acelasi
      commit. Nefacuta: fara ea, orice `on` ramane umbra.
- [ ] Decizia omului pe regula restantei (`BACKLOG_THRESHOLD=20`): pe 2026-12-02 a dat 214 din cele 220
      `no_model` (critice escaladate fara model, prin proiectare). Lasata neschimbata.
- [ ] Rezerva locala optionala: `qwen3:8b` pe gazda GPU (`OLLAMA_MAX_LOADED_MODELS=2`, VRAM de verificat),
      `MODEL_FAST_FALLBACK` / `MODEL_HUNT_FALLBACK`; `FALLBACK_MAY_CLOSE` ramane off (sectiunea 2).

## 3b. Faza 33: emitatorul spre WAF Manager (omul; pasii in `docs/pasi/pas-33-emitator-waf.md`)

- [ ] Revizuirea si merge-ul ramurii `faza-33-emitator-waf`, apoi pe Srv-AISOC: `checkout`, `config`,
      `systemd` (opreste si sterge `soc-waf-push.*`, aduce `soc-wafm-emit.timer`), `verify`.
- [ ] Certificatul de client `soc` in `/etc/soc-wafm/` (agentul Srv-AISOC / waf-manager, cu
      `wafm-client-renew.timer`) si cheia API `soc` mutata de pe Debian (`~/.config/wafm/soc.key`) pe
      Srv-AISOC, 0600; caile in soc.env; `--verifica`, `--proba`.
- [ ] `WAFM_EMIT=shadow` cand Elastic revine: `--plan`, auditul `would_emit` comparat cu verdictele si
      alertele reale (mai ales faptele ModSecurity si tipurile de atac); apoi `WAFM_EMIT=on`.
- [ ] Curatenia fazei 29 (contul elastic / sudo): cheile `soc-waf-writer` / `soc-waf-reader`
      invalidate, indexul `soc-waf-rules` si fluxul `logs-soc.waf_apply-*` sterse (dupa o copie, daca
      se vrea istoricul), `WAF_PUSH` / `ES_WAF_*` / `AUTONOMY_WAF_*` / `WAF_*` scoase din soc.env,
      `~/.ssh/soc-waf-push*` sterse pe Srv-AISOC; pe tinte (daca s-a instalat ceva): contul `soc-waf`,
      `/usr/local/sbin/soc-waf-apply`, sudoers-ul si `/etc/modsecurity/soc/`.
- [ ] Decizii deschise: voturile omului pe GRUPURI (soc-buckets) nu pleaca inca spre Manager (doar
      etichetele pe verdicte); `bucket_state` nu se trimite; formatele de jurnal Srv-Web2 (ModSecurity 3)
      si Srv-Web3 (Coraza) nu sunt mapate (doar ModSecurity 2 din jurnalul de erori Apache).

## 4. Tinte (Srv-Web1 / Srv-DB / Srv-CA; web-prod, benign-gen, lab-sink sterse 2026-11-26)

Tintele noi exista (2026-12-04) dar nu sunt integrate in SOC. Refacerea vechilor tinte, ca referinta:
`docs/migrare.md`, `deploy/web-prod/README.md`, `deploy/benign-gen/setup.sh`, `docs/pasi/pas-00.md` ... `pas-13-completari.md`.

- [ ] **Onboarding Srv-Web1** (192.168.10.170, flotant 172.30.6.249): Elastic Agent 9.5.1 cu jurnalele
      Apache (inclusiv jurnalul de erori, de unde vin faptele ModSecurity ale alertelor `soc-modsec-anomaly`),
      tuning-ul CRS. Regulile WAF pe tinta le duce WAF Manager-ul (convertor + agent), nu SOC-ul (faza 33).
- [x] **Atacatorul pe IP**: din faza 33 decizia e in configul WAF Manager-ului (`[network] blockable_nets`).
- [x] Numele / IP-urile `web-prod` din cod vin din `config/targets.yml` (faza 30: `monitored:`,
      `elasticlab/core/monitored.py`; implicit web-prod, variabilele vechi din mediu au prioritate);
      `absent: true` per gazda, `data/targets-absent` ramane global.
- [ ] Activarea `monitored:` la integrarea Srv-Web1: `host.name` real din Fleet, senzorii instalati efectiv,
      scoaterea `MONITORED_HOST` / `WP_SELF_IPS` / `CANARY_HOST` din soc.env, reimportul regulii
      `soc-webprod-new-outbound`, apoi poarta. Raman pe web-prod: gate-ul soc-reader, backup-ul
      (`/var/backups/web-prod`), harness-ul (`WEB_PROD_HOST`, scenariile), ipoteza din `tier3/hunt.py`
      (prompt). Senzorii (Suricata, AIDE, YARA, auditd, canar, SBOM, honeytokens) de reluat pe Srv-Web1..3.
- [x] ModSecurity 2.9.7 / CRS 3.3.5 probat in Docker (faza 30, 97/97); proba si livrarea au fost scoase in
      faza 33 (istoricul in git si in `docs/pasi/pas-29-waf-livrare.md`).
- [ ] Onboarding Srv-Web2 / Srv-Web3 (exemplele comentate din `config/targets.yml`); Srv-DB si Srv-CA:
      ce senzori si ce telemetrie (nu au WAF).
- [x] Podeaua "serverul web a pornit un proces" pe Srv-Web2 / Srv-Web3 (2026-12-10, conturile si procesele
      verificate pe gazde): `WEB_SVC_USERS` += caddy, dvwa, drupal, dvna, vampi; `WEB_EXEC_PARENTS` +=
      php-fpm7.2, nginx, caddy; interpretoarele (python / python3 / python3.12, node) doar pentru contul
      aplicatiei lor (`WEB_EXEC_PARENTS_BY_USER`: vampi, dvna), ca un python3 ca www-data sa nu declanseze.
      Poarta datorata (sectiunea 2). Raman doar pe www-data (de extins la onboarding, in Kibana, de om):
      regulile comportamentale c / e / f / g (`tier1/behavioral_rules.py`, `extras/build_whitelists.py`) si
      `EXCLUDED_USERS` din `tier2/risk.py`. Fals pozitiv posibil: `mail()` din PHP (sendmail prin `sh`) pe
      pool-urile dvwa / drupal, ca pe web-prod.
- [ ] Fals pozitivele zilnice: `lsb_release` (regula Reverse shell), `soc-wp-update.py` la 02:00,
      sendmail in regula nativa RCE. Decizia omului, apoi harness.
- [ ] Regulile comportamentale e/f/g in Kibana (`deploy/kibana/honeytoken_rules.py verifica`, apoi
      `aplica`) + 7 zile de shadow-review; Custom Logs `soc.benign_actions` in Fleet.
- [ ] `rm ~/lab/data/targets-absent` dupa integrarea unei tinte: repornesc backup-pull, restore-test si analiza statica.

## 5. Datorii de cod (nu blocheaza productia)

- [x] **Cazurile pierd legatura cu alertele (gasit in faza 33, REPARAT 2026-12-10)**: `apps/orchestrator.py`
      (`alert_ids` pentru `cases.upsert_from_verdict`) filtra `evidence_refs` cu `startswith(".alerts")`,
      dar `_index`-ul real al alertelor e cel concret, `.internal.alerts-security.alerts-default-*`, deci
      cazurile ramaneau fara alerte si inchiderea automata (care ia alertele din caz) nu inchidea nimic.
      Acum `case_alert_ids` accepta ambele prefixe (`ALERT_INDEX_PREFIXES`, aceleasi ca in
      `ops/kibana_close.py` si `ops/wafm_map.py`); regresia in `tests/test_orchestrator_alert_ids.py`.
      Verdictul nu se schimba (doar ce se scrie in caz); poarta pe gazda ramane cea datorata (sectiunea 2).
- [ ] Implicitele din cod indica inca es-node-1 (mediul / configul le suprascriu, deci productia merge):
      `--host` in `label_ui.py` (192.168.10.121), mesajul
      `pe es-node-1` / `host='es-node-1'` din `deploy/soc-notify-failure@.service` (Discord). De schimbat
      odata cu testele lor; unitatea cere `install.sh systemd`, altfel `verify` o vede diferita.
- [x] Eticheta Kibana separata pentru motivele `investigate`: `soc-decizie:de-investigat` (faza 30).
- [x] `_id` determinist si pentru constatarile LENT (faza 30; poarta datorata, sectiunea 2).
- [x] Lacat GPU intre procese (faza 30: `LLM_GPU_SLOTS=1`, `data/llm-gpu.lock.<i>`); OpenClaw ramane
      neacoperit (alta gazda: nu-l rula in timpul harness-ului).
- [ ] Migrarea optionala a etichetelor vechi `attack` / `benign` din soc-buckets (nu e necesara: se citesc cu traducere).
- [x] `install.sh checkout` reluat dupa o oprire la jumatate (faza 30: `~/lab-backups/checkout-in-curs.txt`).
- [ ] Intrarile vechi din `LABEL_UI_USERS` (200 000 de iteratii): din faza 30 semnalate la pornire si
      administratorilor; regenerarea ramane la om: `python3 label_ui.py --hash-parola NUME` (600 000).
- [x] Timpul pana la prima privire pe caz pe severitate, p50/p95, termene depasite (faza 30:
      `case_first_look_*` in soc-metrics `tier=all`).
- [x] `ops/readiness.py` c5 numara si `unit_stale` (faza 30).
- [x] Fisierele subtiri: 40 sterse in faza 30 (testele importa din `elasticlab.*`); raman 15, scripturi
      pornite pe nume (ExecStart, Makefile/CI, poarta.sh, comenzi documentate), lista in `elasticlab/_compat.py`.
- [x] Exceptia `tier3.tier3 -> apps.orchestrator`: scoasa in faza 30 (punctul de intrare `apps/tier3_cli.py`).
- [ ] Fazele ramase din `docs/plan-refactorizare.md` (cozi si workeri pe RabbitMQ, lantul de audit al
      scriitorului, poarta de inferenta, agregatele pe entitate) NU sunt facute si nu sunt planificate:
      versiunea finala e monolitul modular cu magistrala in proces.
- [x] shellcheck pe toate scripturile din `deploy/` (si subdirectoare, bash / sh dupa shebang), in CI din faza 30.
- [ ] Discutabile, neatinse la curatenie: `honeytokens.WP_DECOY_LOGIN`, `sensor_rules.YARA_PROC` / `AIDE_PROC`,
      `synthetic.HOSTS`, `maintenance.describe`, Protocol-ul `DecisionSource`.
- [ ] Venv-ul de productie la `requirements.lock` (faza 30: langgraph 1.2.14, actualizare de securitate).
- [ ] Experimente cu alte modele (Qwen 3.5 9B, Qwen 3.6 27B, Gemma 4 12B): pe GPU exista doar qwen3:14b.

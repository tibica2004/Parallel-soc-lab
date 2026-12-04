# DE_FACUT — singura lista de puncte deschise

Stare la 2026-12-04. Aici ajunge tot ce nu e terminat; istoricul (ce s-a facut, cand si de ce) e in
`docs/faze.md`, `docs/pasi/stare.md` si `docs/pasi/de-facut-2026-11.md` (lista veche, inghetata).
Se bifeaza pe masura ce se termina. Regulile raman cele din `CLAUDE.md`: orice regresie la poarta =
oprire si raport; comenzile pe hosturi le ruleaza sau le aproba omul; shadow mode ramane pornit.

Productia (`~/lab` pe es-node-1) ruleaza codul final al fazei 28 (main @ ac2ff41) din 2026-12-02: omul a
rulat `deploy/install.sh`, inclusiv `admin` (`soc-buckets`, `soc-learning-audit`,
`ES_LEARNING_WRITER_API_KEY`, `KIBANA_ALERT_TAGS_API_KEY` exista). Faza 29 (ramura `faza-29-integrare`)
NU e inca pe gazda: ordinea pasilor si activarea sunt in `docs/pasi/pas-29.md`. In fiecare sectiune,
punctele sunt in ordinea prioritatii.

## 1. Securitate si igiena pe gazda (omul, es-node-1)

- [ ] **Regula temporara din firewall**: `/etc/soc/soc-fw.nft` are "TEMPORAR 2026-11-25" =
      `tcp dport 22 accept` de oriunde. De scos (SSH ramane doar din `admin_v4`), cu
      `deploy/soc-fw-apply.sh` (stergere automata dupa 10 minute daca nu confirmi).
- [ ] **Interfata de etichetare cu o singura parola comuna** (`LABEL_UI_PASSWORD`): de trecut pe
      `LABEL_UI_USERS` (un cont per om, `python3 label_ui.py --hash-parola NUME`) si `LABEL_UI_ADMINS`.
      Conditie si pentru `FEEDBACK_APPROVAL=on` (cel putin doi administratori) si pentru /waf.
- [ ] **Fara TLS** pe Elasticsearch, Kibana, Fleet Server (HTTP pe 8220, agentii cu `--insecure`) si
      label-ui. Srv-CA (step-ca, 192.168.30.209) poate emite certificatele; label-ui are deja
      `LABEL_UI_HTTPS` / `LABEL_UI_FORWARDED_ALLOW_IPS` / `LABEL_UI_ORIGINS` pentru un proxy TLS.
- [ ] **Repornire in asteptare din 2026-11-25** (`/var/run/reboot-required`): o fereastra planificata,
      apoi `bash deploy/install.sh verify`.
- [ ] `soc-backup-pull` / `soc-static` raman "failed" de dinainte de `data/targets-absent`:
      `sudo systemctl reset-failed soc-backup-pull soc-static`.
- [ ] **ES galben**: un singur nod, dar replicile nu sunt 0. `deploy/install.sh admin-extra` (replici 0,
      retentie ILM, politica de snapshot cu indicii noi) si `deploy/install.sh snapshot-test`.
- [ ] `es_clients_v4` din `soc-fw.nft` listeaza inca IP-urile masinilor sterse (192.168.10.138, .150):
      de inlocuit cu tintele reale (Srv-Web1 192.168.10.170) la onboarding; 8220 e deschis doar pentru
      192.168.10.0/24 (Srv-DB si Srv-CA sunt pe alte subretele).
- [ ] Jurnalele Docker `json-file` fara `max-size` (Elasticsearch, Kibana): de pus `max-size` /
      `max-file` in `docker-compose.yml` sau in `/etc/docker/daemon.json`, apoi recrearea containerelor.
- [ ] `data/tier3/` nu se curata niciodata (8848 de fisiere): o retentie (ex. 30 de zile) in cod sau
      un timer de curatenie.
- [ ] Fisiere neurmarite in `~/lab`: `*.bak*`, `orchestrator.py.save` (din editarea de mana care a dus
      la bucla TabError), `soc.env.pre-3c`. Omul decide; copiile cu secrete se muta in `~/lab-backups/`
      (600) sau se sterg. Tot atunci: stash-ul pus de `install.sh checkout` (`~/lab-backups/checkout-<data>/`).
- [ ] Chei API duplicate active (3x soc-reader, 4x chei de scriere din 2026-10-29): de invalidat cu contul elastic.
- [ ] Rotatia cheilor: prima pe 2027-01-06 (`SOC_KEYS_ROTATED_ON` in soc.env); din faza 29 si
      `KIBANA_ALERT_CLOSE_API_KEY`, `ES_WAF_WRITER_API_KEY`, `ES_WAF_READER_API_KEY`, `~/.ssh/soc-waf-push`.
- [ ] Copie off-host: backup-ul si snapshot-ul SLM stau pe discul lui es-node-1.
- [ ] Copiile `.pre-*`, `~/lab-gate`, `/tmp/ab-old`; credentialul OpenStack `debian-cli` fara expirare.
- [ ] `KIBANA_TIER3_API_KEY`: `deploy/kibana/tier3_access.py` o scrie in `env.sh`; serviciile citesc
      `soc.env`. Pe es-node-1 e deja in ambele; pe o gazda noua se copiaza de mana.

## 2. Validare (porti, setul de aur, etichete)

- [ ] **Poarta pe codul final (DATORATA, si pentru faza 29).** Ultima poarta trecuta e din 2026-11-17,
      pe faza 22 (commit 80a867c). De atunci au intrat, FARA poarta, schimbari care ating verdictul:
      `action_target` invalid -> `None` + escaladare; pragurile `isolate_host` / `rotate_credentials` la
      101; timpul alertei (faza 25); intrarea cu grupare (faza 26, oprita implicit: `SOC_PIPELINE=legacy`);
      cascada (faza 24, in umbra); faza 29: trei decizii (pasii 2-3 ai cascadei, motive noi, gravitatea
      cazului), amanarea si ordinea cazurilor (severitate, apoi varsta: alt acces la locurile Tier 2),
      rezerva locala, `_id` determinist, inchiderea automata. Nu poate rula pana nu exista o tinta integrata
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

- [ ] `deploy/install.sh admin` (contul elastic) INAINTE de codul nou: mapping-urile noi (soc-buckets,
      soc-metrics, verdicts-history), indexul `soc-waf-rules`, cheile `KIBANA_ALERT_CLOSE_API_KEY`,
      `ES_WAF_WRITER_API_KEY`, `ES_WAF_READER_API_KEY`; apoi `checkout`, `config`, `systemd` (sudo, aduce
      `soc-waf-push.timer`, `soc-exposure` fara `-`), `verify`.
- [ ] Trei decizii: automat, odata cu codul. Aprobarea: `FEEDBACK_APPROVAL=on` doar cu cel putin doi
      administratori in `LABEL_UI_ADMINS`.
- [ ] Inchiderea automata: `AUTONOMY_AUTO_CLOSE=shadow` -> cel putin 7 zile si 100 `would_close` pe
      pipeline, `decision.earned=true`, 30 de `would_close` alese la intamplare etichetate fara niciun
      atac, rollback probat o data pe o alerta de laborator, poarta trecuta -> `on`
      (`docs/pasi/pas-29-autoinchidere.md`, sectiunea 4).
- [ ] Regulile WAF: aprobare din /waf (umbra = `pass,log`) -> `AUTONOMY_WAF_SHADOW=on` -> `WAF_PUSH=shadow`
      -> `on` (cu SHADOW_MODE fortat: tot `pass,log`) -> motorul On pe tinta -> deny.
- [ ] **Decizia omului: `SHADOW_MODE=false`** in ExecStart-ul unitatilor care trebuie sa actioneze
      (`soc-orchestrator` pentru inchidere — efect GLOBAL, `action_result` devine "executat" in audit;
      linia `--waf` din `soc-tier3` pentru blocarea automata; `soc-waf-push` pentru deny), cu verificarile
      din `deploy/install.sh` (`want_execstart`, `step_verify`, `rollback --systemd`) schimbate in acelasi
      commit. Nefacuta: fara ea, orice `on` ramane umbra.
- [ ] Decizia omului pe regula restantei (`BACKLOG_THRESHOLD=20`): pe 2026-12-02 a dat 214 din cele 220
      `no_model` (critice escaladate fara model, prin proiectare). Lasata neschimbata.
- [ ] Rezerva locala optionala: `qwen3:8b` pe gazda GPU (`OLLAMA_MAX_LOADED_MODELS=2`, VRAM de verificat),
      `MODEL_FAST_FALLBACK` / `MODEL_HUNT_FALLBACK`; `FALLBACK_MAY_CLOSE` ramane off (sectiunea 2).

## 4. Tinte (Srv-Web1 / Srv-DB / Srv-CA; web-prod, benign-gen, lab-sink sterse 2026-11-26)

Tintele noi exista (2026-12-04) dar nu sunt integrate in SOC. Refacerea vechilor tinte, ca referinta:
`docs/migrare.md`, `deploy/web-prod/README.md`, `deploy/benign-gen/setup.sh`, `docs/pasi/pas-00.md` ... `pas-13-completari.md`.

- [ ] **Onboarding Srv-Web1** (192.168.10.170, flotant 172.30.6.249; `docs/pasi/pas-29-waf-livrare.md`,
      sectiunea 5): security group (SSH doar de la es-node-1), Elastic Agent 9.5.1 + Custom Logs
      `soc.waf_apply`, tuning-ul CRS, cheia `~/.ssh/soc-waf-push`, `deploy/targets/waf/install.sh`,
      known_hosts verificat, canarul (gol -> log -> deny), motorul On, apoi `enabled: true` in
      `config/targets.yml`.
- [ ] **Atacatorul nu se poate bloca pe IP**: `contracts/waf.py` refuza IP-urile private, deci si
      10.10.0.220. Decizia omului: propunerea `WAF_BLOCKABLE_NETS` (lista explicita de retele de laborator
      blocabile, implicit goala) sau acceptarea limitei (atunci WAF-ul blocheaza doar pe cale / argument /
      User-Agent in laborator).
- [ ] Ce presupune inca web-prod (`docs/pasi/pas-29-waf-livrare.md`, sectiunea 8): `data/targets-absent`
      (un singur comutator, nu per tinta), verificarile din `absence_check`, `WEB_PROD_HOST`,
      `SOC_READER_TARGET`, backup-ul, `WP_SELF_IPS`, numele fix `web-prod` (MONITORED_HOST, risk,
      sweep-uri, regula EQL comportamentala, N-day, inventarul WP, whitelist, acoperire) -> din mediu sau
      din `config/targets.yml`. Senzorii (Suricata, AIDE, YARA, auditd, canar, SBOM, honeytokens) de reluat
      pe Srv-Web1..3; scenariile harness-ului de adaptat.
- [ ] Pe tinta reala (Ubuntu: ModSecurity 2.9.7, CRS 3.3.5): configtest pe toate sabloanele,
      `ctl:ruleRemoveById=9290000-9299989` din preambul (alternativa `ruleRemoveByTag=soc-waf`), regula
      senzorului 9299998 (regula Kibana `soc-modsec-anomaly` sa nu taca), `CRS_SCANNER_TOKENS`,
      `SecDataDir`, includerea pachetului DUPA CRS, `SecRuleUpdateActionById 200002/200003/200004`.
- [ ] Onboarding Srv-Web2 / Srv-Web3 (exemplele comentate din `config/targets.yml`); Srv-DB si Srv-CA:
      ce senzori si ce telemetrie (nu au WAF).
- [ ] Fals pozitivele zilnice: `lsb_release` (regula Reverse shell), `soc-wp-update.py` la 02:00,
      sendmail in regula nativa RCE. Decizia omului, apoi harness.
- [ ] Regulile comportamentale e/f/g in Kibana (`deploy/kibana/honeytoken_rules.py verifica`, apoi
      `aplica`) + 7 zile de shadow-review; Custom Logs `soc.benign_actions` in Fleet.
- [ ] `rm ~/lab/data/targets-absent` dupa integrarea unei tinte: repornesc backup-pull, restore-test si analiza statica.

## 5. Datorii de cod (nu blocheaza productia)

- [ ] `deploy/install.sh rollback` nu pune `data/autonomy-waf.disabled` si `--chei` nu invalideaza
      `soc-waf-writer` / `soc-waf-reader` (WAF-ul se opreste de mana: fisierul de oprire).
- [ ] Eticheta Kibana separata pentru motivele `investigate` (azi primesc "atac-probabil", `ops/kibana_tags.py`).
- [ ] `_id` determinist si pentru constatarile Tier 2 lente (LENT).
- [ ] Lacat GPU intre procese (orchestrator / harness / OpenClaw): poarta de concurenta e doar in orchestrator.
- [ ] Migrarea optionala a etichetelor vechi `attack` / `benign` din soc-buckets (nu e necesara: se citesc cu traducere).
- [ ] `install.sh checkout` reluat dupa o oprire la jumatate: stash-ul e notat doar in primul director de copii.
- [ ] Intrarile vechi din `LABEL_UI_USERS` (`nume:sare:hash`, 200 000 de iteratii) merg in continuare, dar
      nu se re-hash-uiesc singure: de regenerat cu `python3 label_ui.py --hash-parola NUME` (600 000).
- [ ] Timpul pana la prima privire pe caz, impartit pe severitate, cu p95 si numarul de termene depasite
      (`ops/metrics.py`): coada din `/cases` arata termenul, dar metrica zilnica nu il masoara inca.
- [ ] `ops/readiness.py`, criteriul c5, nu numara alertele `unit_stale` (faza 29 a adaugat
      `orchestrator_failing` si `orchestrator_degraded`).
- [ ] Fisierele subtiri din radacina (`orchestrator.py`, `fast_path.py`, ... 55 in total,
      `elasticlab/_compat.py`): toate au inca un folosit (ExecStart, Makefile sau teste care importa pe
      numele vechi). Se scot cand testele trec pe `elasticlab.*`.
- [ ] O exceptie listata la regula de importuri: `tier3.tier3 -> apps.orchestrator`
      (`tests/test_importuri_faza24.py`, `docs/faza-24-importuri.md`).
- [ ] Fazele ramase din `docs/plan-refactorizare.md` (cozi si workeri pe RabbitMQ, lantul de audit al
      scriitorului, poarta de inferenta, agregatele pe entitate) NU sunt facute si nu sunt planificate:
      versiunea finala e monolitul modular cu magistrala in proces.
- [ ] Scripturile din `deploy/web-prod/` au cateva observatii shellcheck de nivel info/avertisment
      (nereparate: gazda nu exista, nu se pot proba). `deploy/targets/waf/install.sh` verificat doar cu `sh -n`.
- [ ] Experimente cu alte modele (Qwen 3.5 9B, Qwen 3.6 27B, Gemma 4 12B): pe GPU exista doar qwen3:14b.

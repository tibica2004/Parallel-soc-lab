# Pas 33 — emitatorul deciziilor SOC spre WAF Manager (2026-12-09)

Ramura `faza-33-emitator-waf`, pornita din main @ 7f9adde (faza 31). Fara diacritice. NIMIC din acest
document nu a fost rulat pe gazde: comenzile de mai jos sunt pentru OM (sau pentru agentul care are
Srv-AISOC), cate un bloc, cu ce trebuie sa iasa.

Ce s-a schimbat, pe scurt: regulile WAF nu le mai face SOC-ul. Le face **WAF Manager-ul** (depozit
separat `waf-manager`, pe Srv-Mgmt 192.168.50.10, `https://wafm.licenta.dev:8443`): catalog inchis,
deduplicare, id-uri, tintele si never_block in configul lui, regulile DOAR in `shadow`; trecerea in
`enforce` o face omul, in Manager. SOC-ul doar spune ce a DECIS despre o alerta si ce s-a intamplat in ea,
in formatul comun `waf-decision/1` (acelasi pe care il trimite si puntea Arcanna).

Verificari pe ramura: **2724 de teste trec, 5 sarite** (3 sunt testele optionale pe `wafmgr` real, rulate
separat si trecute, sectiunea 6); import-linter 8/8; `prompt_set=23664c93b9cd` neschimbat; compileall;
`bash -n deploy/install.sh`. Commit-uri: 0164385 (scoaterea), d965c76 (emitatorul), 40d8ffa (testele),
plus documentatia.

## 1. Ce s-a scos (cerut de om; istoricul ramane in git, inainte de 0164385)

| Ce | Fisiere |
|---|---|
| generarea regulilor (`tier3.py --waf`, pasul 5 din `soc-tier3`) | `elasticlab/tier3/waf.py`, `waf_render.py`, `waf_autonomy.py`, `elasticlab/contracts/waf.py` |
| starea lor (`soc-waf-rules`) si pagina `/waf` | `elasticlab/store/waf_rules.py`, blocul WAF din `store/writer.py`, `elasticlab/apps/waf_ui.py`, `templates/waf_ui.html`, legatura din `label_ui` |
| livrarea pe tinte | `elasticlab/ops/waf_push.py`, `waf_conf.py`, `deploy/soc-waf-push.{service,timer}`, `deploy/targets/` (`soc-waf-apply`, `install.sh` de tinta, proba Docker, `soc-crs-enforce.conf`) |
| autonomia WAF | `AutonomyKind.WAF_ENFORCE`; `AUTONOMY_WAF_*`, `WAF_PUSH`, `WAF_KILL_FILE`, `WAF_PUSH_*`, `WAF_EARNED_MIN_*`, `WAF_SHADOW_*`, `WAF_BLOCKABLE_NETS`, ... |
| configul tintelor WAF | sectiunile `soc_host`, `never_block`, `own_nets`, `targets:` din `config/targets.yml` (acum: doar `schema_version` + `monitored:`; o cheie veche = eroare, nu se ignora) |
| testele lor | `tests/test_waf_*.py`, `tests/waf_fakes.py`, `tests/golden/waf/`, `tests/test_f30_waf_retele.py`, `tests/test_f30_integrare.py` |

Raman: `WAF_TARGETS_CONFIG` (numele vechi al caii spre `config/targets.yml`, folosit de `core/monitored.py`),
`waf_target` in `monitored:` (doar informativ: numele tintei in configul Manager-ului), retentia
rapoartelor vechi `data/tier3/waf-*.json` (`tier3/retention.py`, `LEGACY_PREFIXES`).

`deploy/install.sh`: `admin` nu mai creeaza `soc-waf-rules` si cheile `soc-waf-writer` / `soc-waf-reader`;
`systemd` opreste, dezactiveaza si sterge `soc-waf-push.{timer,service}` daca sunt instalate (copie in
`~/lab-backups/systemd-<data>/`); `verify` semnaleaza unitatile vechi ramase si `WAF_PUSH` / `ES_WAF_*`
ramase in soc.env; `soc-tier3` are patru pasi. CI: shellcheck nu mai cere cel putin un script `sh`.

**Curatenia pe care o face omul** (nimic din ea nu e automat; ordinea nu conteaza):

- cheile API `soc-waf-writer` si `soc-waf-reader` invalidate (contul elastic): `POST /_security/api_key`
  cu `DELETE` dupa nume, ca la `rollback --chei`;
- indexul `soc-waf-rules` si fluxul `logs-soc.waf_apply-*` sterse (dupa o copie, daca se vrea istoricul);
- din `~/lab/soc.env` pe Srv-AISOC: `WAF_PUSH`, `ES_WAF_WRITER_API_KEY`, `ES_WAF_READER_API_KEY`,
  `AUTONOMY_WAF_*`, `WAF_*` (afara de `WAF_TARGETS_CONFIG`); `verify` le numeste;
- `~/.ssh/soc-waf-push*` pe Srv-AISOC; pe tinte, DOAR daca s-a instalat ceva acolo (pe Srv-Web1 nu,
  onboarding-ul WAF al fazei 29 nu s-a facut): contul `soc-waf`, `/usr/local/sbin/soc-waf-apply`,
  sudoers-ul, `/etc/modsecurity/soc/`, `/etc/soc/waf-disabled`.

## 2. Ce trimite SOC-ul (`elasticlab/ops/wafm_map.py`, pura)

`soc-wafm-emit` (la minut) citeste cu `ES_READER_API_KEY`, cu interogari `term` / `range` / `ids`:

1. **verdictele noi** din `verdicts-history` (`@timestamp` dupa cursor) -> decizia SISTEMULUI;
2. **etichetele umane noi** pe verdicte (`label_source=human`, `labeled_at` dupa cursor) -> decizia OMULUI;
3. alertele din `evidence_refs` (`.alerts-security.alerts-*` sau indexul concret
   `.internal.alerts-security.alerts-*`), cu `ids`.

Pentru fiecare verdict, cate o decizie per **alerta web** din dovezi (o regula web a SOC-ului:
`soc-web-sqli-attempt`, `-xss-`, `-traversal-`, `soc-web-content-enum`, `soc-http-auth-bruteforce`,
`soc-suricata-webattack`, `soc-modsec-anomaly`; sau o alerta cu `url.*`), cel mult 10
(`WAFM_MAX_EVENTS_PER_VERDICT`). Un verdict fara alerta web nu priveste WAF-ul: nu pleaca nimic.

| Camp | De unde |
|---|---|
| `decision.result_label` | sistemul: `core.feedback_stats.system_decision` (aceeasi regula ca metricile pe trei decizii): cascada doar cand a lucrat EFECTIV (`applied` -> Drop; `applied_reasons` -> motivele ei), altfel verdictul scris: suspicious / malicious -> Escalate, undetermined sau benign care escaladeaza -> Investigate, benign care se inchide -> Drop. Un `would_close` din umbra NU e o decizie. Omul: `ground_truth` (attack -> Escalate, benign -> Drop, investigate -> Investigate) |
| `decision.job_id` | `soc-cascade`, `soc-tier1` (fast), `soc-tier2` (hunt), `soc-correlate`; omul: `soc-human` |
| `decision.result` | `escalate` / `drop` / `investigate`; omul: `human-<decizie>` |
| `decision.confidence_score` | `confidence / 100`; omul: 1.0 (pragul Manager-ului pentru `soc` e 0.85, sectiunea 8) |
| `decision.event_id` | `<_id verdict>:<_id alerta>` (stabil; un `_id` ES care incepe cu `-` / `_` primeste `v` in fata, unul prea lung / ciudat un rezumat sha256) |
| `decision.decided_at` | `@timestamp`-ul verdictului; omul: `labeled_at`. UTC, la milisecunda, deci acelasi text la orice reconstruire |
| `decision.bucket_id`, `decision.outlier` | grupul cascadei si `cascade.outlier`, cand sunt valide |
| `event.@timestamp` | `kibana.alert.original_time` (cererea), altfel `@timestamp`-ul alertei |
| `event.alert`, `event.rule.name` | `_id` + indexul alertei; `rule_id`-ul regulii SOC (Manager-ul recunoaste faptele de atac si dupa el), altfel numele din Kibana |
| `event.host.name` | `host.name`, litere mici; obligatoriu (fara gazda valida: nicio decizie) |
| `event.source.ip` | `source.ip`, altfel `kibana.alert.threshold_result.terms` (regulile de prag), altfel `[client ...]` din mesajul ModSecurity; forma canonica (IPv4-mapat -> IPv4) |
| `event.url`, `event.http`, `event.user_agent` | campurile ECS ale alertei; pentru `soc-modsec-anomaly`, calea din `[uri "..."]` |
| `event.waf` | doar ModSecurity 2 (jurnalul de erori Apache): `rule_ids` din `[id "..."]`, `blocked` = "Access denied with code" (true) / "ModSecurity: Warning." (false) |
| `event.attack` | tipul din regula SOC sau din familiile CRS (942 sqli, 941 xss, 930-931 lfi, 932-934 rce, 913 scanner); `arg` doar cand e NEAMBIGUU (ModSecurity a numit un singur `ARGS:x`, sau un singur argument are tokeni de injectie) |
| `event.threat.technique.id` | `mitre_techniques` ale verdictului |
| `summary` | text construit de COD din enumerari (`SOC: verdict malicious, cale fast -> escalate`) |

Ce NU pleaca: naratiunea modelului, notele omului, orice text liber. Fiecare camp trece prin aceleasi
forme ca la Manager (`contracts/waf_decision.py`: identificatori, RFC 3339 strict, fara caractere de
control / format Unicode, IP canonic, lungimi); un camp care nu trece e **omis**, nu reparat. Se
refuza (cu motivul in metrici, fara valori din telemetrie): gazda lipsa sau invalida, alerta fara moment,
decizia mai veche de 168 h (`max_age_h` al Manager-ului), din viitor (> 300 s) sau inaintea evenimentului,
gazda in afara `WAFM_HOSTS` (optional).

**Idempotenta.** Cheia locala = sha256(source, job_id, event_id, decided_at), ca la Manager. Aceeasi
decizie reconstruita (suprapunerea cursorului, o rulare repetata) are aceeasi cheie: intra in coada o
singura data, iar daca ajunge totusi de doua ori, Manager-ul raspunde `200 duplicate`. O reetichetare a
omului are alt `labeled_at`, deci e alta decizie (Manager-ul le ordoneaza dupa `decided_at`).

**Autonomia (decizia omului 2026-12-04).** Emitatorul are comutatorul lui, `WAFM_EMIT=off|shadow|on`,
implicit `off`, si fisierul de oprire `data/wafm-emit.disabled`. `SHADOW_MODE=true` ramane fortat in
ExecStart, ca la toate unitatile, dar NU opreste trimiterea: o decizie nu e o actiune pe gazda, iar
Manager-ul face din ea doar reguli `shadow` (`pass,log`); singurul pas care blocheaza ceva (enforce) e al
omului, in Manager. E acelasi lucru ca la livrarea fazei 29 cu SHADOW fortat ("pe tinta ajung doar
`pass,log`"). Etichetele omului pleaca doar cand le-a scris interfata (principiul 5); un vot pe GRUP
(soc-buckets, cu sau fara aprobare) nu pleaca deloc in aceasta faza (sectiunea 8).

## 3. Transportul (`elasticlab/ops/wafm_client.py`, `wafm_outbox.py`, `wafm_emit.py`)

`POST /v1/decisions` prin HTTPS (TLS 1.2 / 1.3), cu **certificatul de client** `soc` (mTLS: Manager-ul il
cere la handshake si verifica la fiecare cerere ca e al rolului cheii) si **cheia API** a rolului `soc`
(`Authorization: Bearer`). Sesiunea: `verify` = `WAFM_CA_FILE` (nu CA-urile sistemului), fara proxy /
netrc din mediu, fara redirectari, fara reincercarile ascunse ale bibliotecii. Cheia sta intr-un fisier
(0600 / 0400, sau 0640 / 0440 cu grupul serviciului), nu in soc.env, nu in argv; nu apare in jurnal, in
coada, in audit, in mesajele de eroare sau in `repr`.

| Raspuns | Ce face emitatorul |
|---|---|
| 201 / 202 `accepted`, 200 `duplicate` | trimisa (`sent/`), audit `sent` / `duplicate` cu id-ul Manager-ului |
| 400 / 409 / 413 / 415 / 422 | refuzata DEFINITIV (`dead/`, cu motivul: codul + campurile, Manager-ul nu reflecta valori); NU se reincearca; jurnal + audit `dead`; iesire 1 |
| 401 / 403 (`unauthorized`, `client_cert_mismatch`, `source_mismatch`) | trimiterea se opreste in rularea asta, decizia ramane in coada (nu e vina ei); iesire 1 |
| 408 / 429 / 5xx / retea / TLS (inclusiv handshake refuzat) | trecatoare: 3 incercari in rulare (0.5 s, 1.5 s, cu zgomot), apoi in coada cu `next_at` (1, 2, 4, ... min, cel mult 1 h); restul cozii asteapta rularea urmatoare; iesire 1 |
| alt cod (3xx, 404, 405) | configurare (URL gresit): ca 401 / 403 |

**Coada** (`data/wafm-outbox/`, 0700, fisiere 0600 scrise atomic): `pending/<cheie>.json` (decizia +
incercari + `next_at` + ultima eroare), `sent/<cheie>`, `dead/<cheie>.json`, `shadow/<cheie>` (ce s-a
inregistrat in umbra), `cursor.json`, `.lock` (un singur emitator; o a doua rulare iese cu 1). Supravietuieste
oricator rulari cat Manager-ul e cazut; o decizie care ajunge la 168 h fara sa plece e mutata in `dead`
("expirata local", audit `expired`), fiindca Manager-ul ar refuza-o oricum. Marcajele `sent` / `shadow`
se sterg dupa 8 zile, `dead` dupa 30. O intrare corupta e mutata deoparte, nu blocheaza coada; un cursor
corupt opreste citirea (nu se ghiceste), coada se goleste totusi.

**Cursorul**: cate unul pentru verdicte si pentru etichete; fiecare rulare reciteste de la cursor minus
`WAFM_OVERLAP_MIN` (10 min), ca un verdict indexat cu intarziere sa nu se piarda; prima rulare se uita
`WAFM_LOOKBACK_H` (24 h) in urma.

**Rularea**: off sau fisierul de oprire -> nimic (0). Altfel: lacatul, curatenia, citirea + construirea,
apoi `shadow` = un audit `would_emit` per decizie noua (o singura data, `data/wafm-outbox/shadow/`) sau
`on` = in coada + golirea ei (cel mult `WAFM_MAX_SEND_PER_RUN`). La sfarsit, `soc-metrics`
`type=wafm_emit` (contoarele, starea cozii, refuzurile pe motiv) si codul de iesire: 0 bine; 1 orice esec
(Elasticsearch, Manager, autentificare, refuz definitiv, audit, metrici) -> `soc-notify-failure@`; 2
configurare invalida. Elasticsearch cazut nu opreste golirea cozii.

**Audit**: `soc-audit` `record_type=wafm`, cu `_id` determinist `wafm-<rezultat>-<cheie>` (prin
`store.writer.index_audit`, cheia `ES_WRITER_API_KEY`); campurile sub `wafm.*`: rezultat, cheie, job,
event_id, eticheta, incredere, decided_at, grup, gazda, alerta, regula, tip de atac, verdict, cod HTTP,
id-ul Manager-ului, motivul. Metricile cu `ES_METRICS_WRITER_API_KEY`.

**Comenzi** (ca utilizatorul serviciului, cu `set -a; . ./soc.env; set +a` in `~/lab`):

```
venv/bin/python -m elasticlab.ops.wafm_emit --verifica   # configurarea + fisierele, FARA retea
venv/bin/python -m elasticlab.ops.wafm_emit --proba      # GET /v1/health cu certificatul (fara cheie, fara decizii)
venv/bin/python -m elasticlab.ops.wafm_emit --plan       # deciziile pe care le-ar construi acum (JSON pe linie); fara efecte, si cu WAFM_EMIT=off
venv/bin/python -m elasticlab.ops.wafm_emit --goleste    # doar golirea cozii, fara Elasticsearch
```

## 4. Instalarea pe Srv-AISOC (omul; agentul care are Srv-AISOC poate face 4a)

Presupune: WAF Manager-ul ruleaza cu mTLS (`waf-manager/docs/instalare-api-mtls.md`, 2026-12-09) si
Srv-AISOC ajunge la el (security group soc-app -> mgmt-sg pe 8443; `IPAddressAllow` din `wafmgr.service`
are deja 192.168.40.10).

**4a. Certificatul de client `soc`** (il instaleaza agentul care are Srv-AISOC, dupa
`waf-manager/docs/instalare-api-mtls.md`, pasii 4b-4e): `/etc/soc-wafm/` root:tiberiu 0750, cu
`client.crt` (0644), `client.key` (root:tiberiu 0640), `ca.crt` (0644), reinnoite zilnic de
`wafm-client-renew.timer` (30 de zile, acelasi fisier, aceeasi cale). Emitatorul citeste fisierele la
fiecare rulare (proces nou la fiecare minut), deci reinnoirea nu cere nicio repornire. Verificare, pe Srv-AISOC:

```
ls -la /etc/soc-wafm
openssl verify -CAfile /etc/soc-wafm/ca.crt -untrusted /etc/soc-wafm/client.crt -purpose sslclient /etc/soc-wafm/client.crt
```

Asteptat: cele trei fisiere cu drepturile de mai sus; `/etc/soc-wafm/client.crt: OK`. (`client.crt` are
doua certificate, al clientului si intermediarul step-ca; fara `-untrusted` verificarea pica cu `error 20`.)

**4b. Numele Manager-ului.** Certificatul serverului e pentru `wafm.licenta.dev`; pe Srv-AISOC trebuie sa
se rezolve (DNS-ul laboratorului, Srv-DNS) la 192.168.50.10:

```
getent hosts wafm.licenta.dev
```

Asteptat: `192.168.50.10  wafm.licenta.dev`. Daca nu iese nimic: resolverul lui Srv-AISOC spre Srv-DNS
(sau, provizoriu, o linie in `/etc/hosts`, cu sudo).

**4c. Mutarea cheii API `soc` de pe Debian pe Srv-AISOC.** Cheia e acum pe Debian in
`~/.config/wafm/soc.key` (generata la instalarea Manager-ului; pe Manager sta doar hash-ul ei). Se copiaza
fara sa fie afisata (fara `cat`, fara `echo`), direct in fisierul final, 0600:

```
# pe Debian (calea SSH spre Srv-AISOC: aliasul din ~/.ssh/config; din 2026-12-07 prin Srv-Web1)
ssh Srv-AISOC 'umask 077 && mkdir -p ~/.config/wafm && cat > ~/.config/wafm/soc.key' < ~/.config/wafm/soc.key
ssh Srv-AISOC 'stat -c "%a %U %s" ~/.config/wafm/soc.key; sha256sum < ~/.config/wafm/soc.key'
sha256sum < ~/.config/wafm/soc.key
```

Asteptat: `600 tiberiu <dimensiune>` si aceeasi amprenta sha256 pe ambele (amprenta nu e cheia). Dupa ce
emitatorul a trimis cu succes (4f), omul decide daca sterge copia de pe Debian (`shred -u
~/.config/wafm/soc.key`); pana atunci ramane, ca revenire. `ProtectHome=read-only` din unitate lasa
serviciul sa citeasca `~/.config/wafm/`.

**4d. soc.env** (pe Srv-AISOC, `~/lab/soc.env`, 600; doar CAI, nicio valoare secreta):

```
WAFM_EMIT=off          # shadow abia dupa ce revine Elastic (4f); --verifica / --proba merg si cu off
WAFM_URL=https://wafm.licenta.dev:8443
WAFM_KEY_FILE=/home/tiberiu/.config/wafm/soc.key
WAFM_CA_FILE=/etc/soc-wafm/ca.crt
WAFM_CLIENT_CERT=/etc/soc-wafm/client.crt
WAFM_CLIENT_KEY=/etc/soc-wafm/client.key
```

Optionale (implicitele in `soc.env.example`): `WAFM_HOSTS=srv-web1` (doar aceste gazde), ferestrele si
plafoanele `WAFM_LOOKBACK_H`, `WAFM_OVERLAP_MIN`, `WAFM_MAX_*`, `WAFM_TIMEOUT_S`.

**4e. Codul si unitatile** (dupa merge-ul ramurii in main; ca la faza 30, `install.sh` din alt worktree
pentru `checkout`):

```
LAB=~/lab bash ~/lab-final/deploy/install.sh checkout
cd ~/lab && TARGET_HOSTS=absent bash deploy/install.sh config     # pune WAFM_EMIT=off daca lipseste
bash deploy/install.sh systemd                                     # sudo: soc-waf-push.* oprite si sterse, soc-wafm-emit.timer pornit
bash deploy/install.sh verify
```

Asteptat la `verify`: `emitatorul WAF Manager: off`, nicio unitate retrasa ramasa. Cu `WAFM_EMIT=shadow`
/ `on` (4f), in plus: o ATENTIE `emitatorul WAF Manager: shadow (pus de om)`, nicio linie `LIPSA` pentru
`WAFM_*` si `ES_READER_API_KEY citeste alertele de securitate`.
Nu e nevoie de `admin`: emitatorul foloseste cheile existente (`ES_READER_API_KEY`, `ES_WRITER_API_KEY`,
`ES_METRICS_WRITER_API_KEY`). Unitatea: `deploy/soc-wafm-emit.service` (oneshot, `User=tiberiu`,
`EnvironmentFile=soc.env`, `ExecStart=/usr/bin/env SHADOW_MODE=true .../venv/bin/python -m
elasticlab.ops.wafm_emit`, aceeasi intarire ca celelalte, scrie doar sub `~/lab/data`, `OnFailure` ->
Discord) si `soc-wafm-emit.timer` (la minut, `RandomizedDelaySec=10s`).

**4f. Probele, apoi activarea:**

```
cd ~/lab && set -a && . ./soc.env && set +a
venv/bin/python -m elasticlab.ops.wafm_emit --verifica
venv/bin/python -m elasticlab.ops.wafm_emit --proba
journalctl -u soc-wafm-emit -n 20 --no-pager -o cat
```

Asteptat: `--verifica` iese cu 0 si o linie `WAFM_EMIT=off WAFM_URL=... schema=waf-manager@205d670:...`
(nicio `PROBLEMA`); `--proba`: `WAF Manager /v1/health: HTTP 200`; in jurnal `WAFM_EMIT=off: nimic de facut`.
Cat Elastic e oprit, cu `shadow` / `on` fiecare rulare ar iesi cu 1 (`citirea din Elasticsearch: ...`) si
ar pagina pe Discord o data pe ora: de aceea `WAFM_EMIT=shadow` se pune DUPA ce Elastic revine (sectiunea 7),
apoi `bash deploy/install.sh verify` si `journalctl -u soc-wafm-emit` (`gata: mod=shadow ...`).

Umbra: cateva zile cu verdicte reale; `--plan` si auditul `record_type=wafm`, `wafm.outcome=would_emit`
comparate cu verdictele si alertele (gazda, IP, tipul atacului, `blocked`); refuzurile in
`soc-metrics type=wafm_emit` (`wafm.refused`). Apoi `WAFM_EMIT=on` in soc.env (efect de la rularea
urmatoare, fara repornire) si, pe Manager, `GET /v1/review` + `GET /v1/rules` (omul, cu certificatul lui).

**Oprirea**: `touch ~/lab/data/wafm-emit.disabled` (nimic citit, nimic trimis; coada ramane si pleaca dupa
`rm`); `install.sh rollback` il pune si el. Regulile deja facute le retrage omul in Manager
(`POST /v1/rules/{id}/retire`). Revenirea la codul vechi nu readuce livrarea fazei 29 fara `admin`
(indexul si cheile ei).

## 5. Cerinte si alternative respinse

- **Emitator separat, nu carlig in orchestrator**: citeste ce s-a scris deja (verdicte, etichete) si nu
  atinge calea verdictului, deci nu cere poarta. Pretul: pana la un minut intarziere; un verdict care nu
  se scrie nu pleaca (corect: n-a existat).
- **O decizie per alerta web, nu per verdict**: `event` are o singura gazda, un IP, o cerere; Manager-ul
  isi face regulile din fapte, iar `event_id` diferit tine faptele separate.
- **Eticheta omului = decizie proprie** (`soc-human`, 1.0), nu o corectare a celei vechi: formatul nu are
  "inlocuieste"; Manager-ul ordoneaza dupa `decided_at`, iar un Drop retrage sustinerea pe grup / pereche
  gazda + IP.
- **Coada pe disc, nu in Elasticsearch**: deciziile trebuie sa supravietuiasca exact cand ceva e cazut;
  un index ar fi inca o dependenta. Discul e cel al serviciului (`data/`, `ReadWritePaths`).
- **Cheia in fisier, nu in soc.env**: soc.env ajunge in mediul tuturor proceselor serviciilor; fisierul il
  citeste doar emitatorul.

## 6. Testele (fara model, fara Elasticsearch; 139 noi)

| Fisier | Ce dovedeste |
|---|---|
| `tests/test_wafm_contract.py` (19) | copia schemei = sha256 declarat si = fisierul din `waf-manager` cand exista pe masina (deriva = test picat); exemplul SOC al Manager-ului trece si ramane identic; modelul refuza ce refuza Manager-ul (camp necunoscut, sursa, eticheta, incredere, identificatori, date, gazda, IP necanonic, bidi, control, tip de atac) |
| `tests/test_wafm_map.py` (31) | Escalate / Drop / Investigate pe clase, actiuni, cai si cascada (aplicata vs umbra), eticheta omului (trei valori), reetichetarea, stabilitatea cheii si a corpului, `event_id`, ModSecurity (blocata / DetectionOnly), IP din prag, omisiuni, argument ambiguu, alerte ne-web / lipsa / din alti indici, `WAFM_HOSTS`, plafonul, ferestrele de timp; FIECARE decizie validata si cu schema JSON (jsonschema + format checker) |
| `tests/test_wafm_outbox.py` (10) | o singura data in orice stare, supravietuirea, ordinea, refuzul definitiv, intrarea corupta, drepturile 0700 / 0600, lacatul, curatenia, cursorul |
| `tests/test_wafm_client.py` (42) | clasificarea fiecarui cod, reincercarea DOAR pe trecatoare (4xx o singura cerere), asteptarea, URL-ul, variabilele lipsa, drepturile si forma cheii, `--verifica` pe PKI real, optiunile sesiunii (CA, certificat, fara proxy, fara redirectari), cheia absenta din `repr` / jurnal / erori |
| `tests/test_wafm_mtls.py` (5) | Manager FALS pe HTTPS local cu `CERT_REQUIRED` si PKI de unica folosinta (openssl: CA, server, client `soc` cu SAN DNS + clientAuth, client de la alt CA): trimitere + duplicat, fara certificat / alt CA = nicio cerere HTTP, server verificat cu CA-ul laboratorului, 401 nereincercat, rularea completa cu Manager-ul cazut (503) si revenit |
| `tests/test_wafm_emit.py` (29) | off / oprire / configurare invalida (2), umbra o singura data, trimiterea, duplicatul, Manager cazut + asteptarea, oprirea golirii la prima eroare trecatoare, 422, 401 / 403, expirarea, plafonul, ES cazut cu golirea cozii, interogarile si fereastra, cursorul si suprapunerea, verdictul intarziat, paginarea, eticheta omului, refuzurile, audit / metrici cazute, lacatul, `--plan`, `--goleste`, `--verifica` |
| `tests/test_wafm_wafmgr.py` (3, optionale) | cu `WAFMGR_BIN` = o COPIE a binarului: 20 de decizii (toate tipurile, IPv6, ModSecurity, omul) trec `wafmgr validate --now`, iar validatorul refuza ce refuza si SOC-ul. Cu `WAFMGR_E2E=1` in plus: `wafmgr serve` real cu mTLS obligatoriu + mongo:8.0 de aruncat (replica set, autentificare): emitatorul trimite (201), retrimiterea e `duplicate` (200), certificatul de la alt CA nu ajunge la HTTP, iar worker-ul Manager-ului face din decizie regula `block_arg_sqli` pe `srv-web1`, `mode: shadow` |

Rulate local pe 2026-12-09 cu `target/release/wafmgr` copiat intr-un director temporar (binarul din
`dist/` nu exista in acel moment) si `mongo:8.0` din Docker: 3/3. Fara variabile se sar (CI le sare).
`jsonschema` 4.26.0 (+ inchiderea) a intrat in `requirements-test.txt` / `requirements.lock`, doar pentru teste.

## 7. Ce cere Elastic inapoi (neverificat pana atunci)

- verdicte si alerte REALE prin emitator: forma reala a alertelor web (campurile ECS ale regulilor SOC pe
  Srv-Web1, `kibana.alert.original_time`, `threshold_result`, mesajul ModSecurity 2 din jurnalul de erori
  Apache) — testele folosesc documente construite dupa regulile din `tier1/sensor_rules.py`;
- dreptul `ES_READER_API_KEY` pe `.alerts-security.alerts-*` si `verdicts-history` pe noul Elastic
  (`verify` il verifica cand `WAFM_EMIT` != off);
- `label_source.keyword` in mapping-ul `verdicts-history` (folosit deja de alte module);
- auditul `record_type=wafm` si metricile `type=wafm_emit` scrise efectiv; dashboard-ul lor nu exista;
- prima trimitere pe Manager-ul real (pana acum doar `wafmgr` copiat, local).

## 8. Intrebari deschise si riscuri

1. **Voturile pe grupuri** (soc-buckets, `/buckets`, cu sau fara aprobare) nu pleaca: doar etichetele pe
   verdicte. Un vot pe grup ar trebui sa devina o decizie per alerta a grupului sau una per grup? (formatul
   cere un `event` cu o gazda). De decis cu omul.
2. **SHADOW_MODE nu opreste emitatorul** (sectiunea 2). Daca omul vrea ca `SHADOW_MODE=true` sa insemne si
   "nimic spre Manager", e o linie in `wafm_emit.run`; `WAFM_EMIT=shadow` face deja asta.
3. **Cuplajul cu catalogul Manager-ului**: Manager-ul recunoaste atacurile dupa numele regulilor SOC
   (`soc-web-sqli-attempt`, ...) si dupa familiile CRS. O regula SOC redenumita sau una noua trebuie
   adaugata in ambele locuri (`RULE_ATTACK` aici, `catalog.rs` acolo).
4. **Srv-Web2 (ModSecurity 3) si Srv-Web3 (Coraza)**: formatele lor de jurnal nu sunt mapate; acolo pleaca
   doar campurile ECS, fara `event.waf`.
5. **`bucket_state`** nu se trimite (SOC-ul nu are inca o stare a grupului care sa insemne acelasi lucru ca
   la Arcanna).
6. **Schema copiata**: o schimbare a schemei in `waf-manager` pica `test_copia_schemei_identica_cu_depozitul_managerului`
   pe masina care are ambele depozite (in CI se sare); copia se actualizeaza cu SCHEMA_SOURCE / SCHEMA_SHA256.
7. **Gasit in faza 33, reparat la revizie (2026-12-10)**: `apps/orchestrator.py` filtra `alert_ids` ale
   cazurilor cu `startswith(".alerts")`, dar `_index`-ul real al alertelor e
   `.internal.alerts-security.alerts-default-*`, deci cazurile ramaneau fara alerte (si inchiderea automata
   fara ce inchide). Acum accepta ambele prefixe (`case_alert_ids`); `DE_FACUT.md`, sectiunea 5.
8. Manager-ul cazut mult (zile) inseamna un mesaj pe Discord pe ora; la 168 h deciziile expira in coada
   (auditul `expired`). Pe Manager, `Investigate` e doar pentru om (`skipped`).
9. **Pragul de incredere al sursei `soc` pe Manager: 0.85, nu implicitul 0.90** (`[sources.soc]
   min_confidence` in `wafmgr.toml`, pus la instalare 2026-12-10). Increderea Tier 2 e
   `min(97, 40 + 15 * suport)` (`tier2/hunt_path.py`): cu suport 3 iese 85, deci la 0.90 un Escalate al
   Tier 2 ar trece doar cu suport 4+ (95 / 97). 0.85 e acceptabil fiindca orice regula facuta de Manager
   incepe in `shadow` (pass,log); trecerea in `enforce` ramane a omului. Arcanna ramane la 0.90.

## 9. Fisierele

- noi: `elasticlab/contracts/waf_decision.py`, `elasticlab/contracts/waf-decision-v1.json`,
  `elasticlab/ops/wafm_{map,outbox,client,emit}.py`, `deploy/soc-wafm-emit.{service,timer}`,
  `tests/wafm_fakes.py`, `tests/test_wafm_{contract,map,outbox,client,mtls,emit,wafmgr}.py`, acest document;
- schimbate: `deploy/install.sh` (config / verify / rollback / unitatile retrase), `soc.env.example`
  (sectiunea faza 33), `requirements-test.txt`, `requirements.lock`, `config/targets.yml`,
  `elasticlab/ops/targets.py`, `elasticlab/tier3/{tier3,retention}.py`, `elasticlab/store/writer.py`,
  `elasticlab/contracts/autonomy.py`, `elasticlab/apps/label_ui.py`, `deploy/soc-tier3.service`, CI,
  testele atinse de scoatere, `README.md`, `CLAUDE.md`, `DE_FACUT.md`, `docs/faze.md`,
  `docs/arhitectura-monolit-modular.md`, nota de istoric din `docs/pasi/pas-29-waf-{generare,livrare}.md`;
- sterse: sectiunea 1.

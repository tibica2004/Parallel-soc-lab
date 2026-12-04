# Pasul 29 (autoinchidere) — inchiderea automata in Kibana a alertelor false + "autonomia castigata"

Ramura `faza-29-autoinchidere`, pornita din `faza-29-baza` (2026-12-04). Decizia omului din
2026-12-04: sistemul sa fie "cat mai autonom, ca Arcanna"; prima actiune autonoma dorita este
inchiderea automata in Kibana a alertelor false. Pas-27 ("Ce NU s-a adus") lasase asta deoparte;
decizia omului o aduce acum, in spatele unor comutatoare cu implicit `off`.

Nimic nu a rulat pe gazde. ExecStart (SHADOW_MODE=true fortat) NU s-a schimbat; prompturile nu s-au
schimbat (`prompt_set=23664c93b9cd`, la zi). Calea de verdict NU s-a schimbat (carligul ruleaza DUPA
ce verdictul e scris si nu il modifica), dar schimba starea alertelor in Kibana cand e pornit:
**poarta datorata** (harness-ul nu poate rula fara tinte).

## Pe scurt

```
verdict scris (persist)  ->  carligul faza 29 (orchestrator, dupa _record)
   close_path:  benign clar? neescaladat? nu critic/podea? nu esantion de control? modelul n-a esuat?
                -> cale "cascade" (inchis de cascada, pipeline activ, mod on) sau "tier1" (benign clar la Tier 1)
   decide (core/autonomy):  AUTONOMY_AUTO_CLOSE=off -> nimic
                            fisier de oprire        -> nimic (numarat)
                            SHADOW_MODE != "false"  -> soc-audit "would_close" (umbra globala)
                            AUTONOMY_AUTO_CLOSE=shadow -> soc-audit "would_close"
                            autonomie necastigata  -> soc-audit "would_close" (refuzat + motiv)
                            altfel                 -> eticheta soc-decizie:auto-closed + status closed
                                                      soc-audit "closed" (sau "close_failed")
   soc-metrics type=cycle: autoclose.{eligible, would_close, closed, alerts_closed, failed, refused.*, ...}
rollback:  eticheta umana de atac (grup sau verdict, label_ui) / retrogradarea modelului (MANIFEST)
           -> status open DOAR pe alertele inchise de noi -> soc-audit "reopened"
```

## Fisiere

| Fisier | Ce |
|---|---|
| `elasticlab/contracts/autonomy.py` (nou) | formele: `AutonomyKind` (auto_close, waf_enforce), `AutonomyMode`, `AutonomyDecision` (allowed / shadow / refused + `AutonomyReason`), `EarnedEvidence`, `AutonomyAuditRecord` (extra=forbid, id-uri validate) |
| `elasticlab/core/autonomy.py` (nou, pur) | `decide`, `earned` (Wilson), `mode_from_env`, `kill_switch_path/active`, `thresholds`; pentru auto_close: `close_path`, adaptorul de precizie `drop_precision` / `drop_evidence`, `recently_demoted`, `time_saved_cases` |
| `elasticlab/ops/kibana_close.py` (nou) | `KibanaCloser` (close / reopen), `AutoCloser` (carligul + verificarea retrogradarilor), `rollback`, `reopen_after_human_label`, `autoclose_counts`, comanda manuala `python -m elasticlab.ops.kibana_close` |
| `elasticlab/apps/orchestrator.py` | doua blocuri `# faza 29 (autoinchidere)`: apelul dupa verdict (`_autoclose`) si `autoclose` in documentul type=cycle |
| `elasticlab/apps/label_ui.py` | trei blocuri: rollback la votul / decizia asteptata de atac pe grup (inveleste `on_attack_label`), rollback la eticheta de atac pe verdict, timpul economisit |
| `elasticlab/ops/metrics.py` | inregistrarile `record_type=autonomy` din soc-audit nu se numara drept cazuri |
| `deploy/install.sh` | `admin`: cheia `soc-alert-close` (`admin_close_key`) + mapping `autoclose.*` in soc-metrics; `rollback`: fisierul de oprire si (cu `--chei`) invalidarea cheii |
| `soc.env.example` | variabilele noi, comentate (implicit off) |
| `tests/test_autonomie.py`, `tests/test_autoinchidere.py` (noi), `tests/test_deploy_install.py` (extins) | vezi "Teste" |

## Autonomia castigata (core/autonomy.py) — cadrul refolosit de WAF (agentul 3)

Pentru fiecare tip de actiune (`AutonomyKind`): `AUTONOMY_<KIND>=off|shadow|on` (implicit off,
valoare necunoscuta = off), fisierul de oprire `data/autonomy-<kind>.disabled` (cu `_` -> `-`; cale
configurabila `AUTONOMY_<KIND>_KILL_FILE`; o eroare la verificare = oprit), `SHADOW_MODE` (aceeasi
regula ca `policy.shadow_mode()`: umbra daca nu e exact "false"). Ordinea in `decide` e contractul:
off > oprire > umbra globala > umbra actiunii > criteriu. Criteriul se calculeaza MEREU, ca auditul
din umbra sa spuna daca actiunea AR fi fost permisa (`decision.earned`).

Criteriul (`earned`), pe numere date de apelant (`EarnedEvidence`): nicio contrazicere umana in
ultimele 7 zile si niciun model retrogradat in 7 zile; cel putin `MIN_LABELS` etichete umane; limita
inferioara Wilson (95%) a preciziei >= `MIN_PRECISION`. `MIN_LABELS` (50) si `MIN_PRECISION` (0.95)
sunt IMPORTATE din `core/executor.py` (absolvirea aprobata 2026-10-15; aceeasi valoare ca
`controller.MIN_CLOSURE_PRECISION`), nu copiate; testul `test_pragurile_sunt_ale_executorului_si_controlorului`
le leaga. Din mediu (`AUTONOMY_<KIND>_MIN_LABELS`, `_MIN_PRECISION`) se pot doar strange.

Pentru WAF (agentul 3): `decide(AutonomyKind.WAF_ENFORCE, os.environ, kill_switch=..., evidence=EarnedEvidence(...))`
sau `decide_from_os(...)`; inregistrarea in audit: `AutonomyAuditRecord(kind=WAF_ENFORCE, ...)`.
Evenimentele (`AutonomyEvent`) sunt azi ale inchiderii; un eveniment WAF nou = valoare noua in enum
(compatibil).

## Cand se inchide (close_path + carligul)

Doar un benign/Drop CLAR, dupa verdictul scris:

- clasificarea finala `benign`, actiune propusa `none` / `enrich_only`;
- verdict de MODEL (nu `model_id=none`, nu esec / timeout / model cazut / restanta);
- cazul NU e escaladat (deci nicio podea, honeytoken, senzor, detectie nativa, regula comportamentala,
  pereche nevazuta, incredere mica — toate escaladeaza in `should_escalate`);
- pasul cascadei nu e `critical`, `floor` sau `error`;
- NU e in esantionul de control: cazurile din esantion merg la om si raman deschise. Pe calea
  cascadei esantionul e al cascadei (`control_sample`); pe calea Tier 1 se aplica ACEEASI alegere
  (`core.cascade.in_control_sample`, cheia cazului, `control_sample_pct` al pipeline-ului, implicit 10%),
  deci acelasi caz e in esantion pe ambele cai;
- cazul are id-uri de alerta (`_soc_ref` din `.alerts-security.alerts-*` / `.internal.alerts-security.alerts-*`);
  se inchid TOATE alertele cazului (cel mult 500).

Caile: `cascade` = cascada a inchis (T1_CASCADE=on, pipeline cu model activ, controlorul); `tier1` =
calea rapida a dat benign clar si nu a escaladat (azi verdictul era "inchis la Tier 1", dar alerta
ramanea deschisa in Kibana). Pipeline-ul: din decizia cascadei sau, cu T1_CASCADE=off, din
`config/pipelines.yml` dupa numele regulii. Fara pipeline nu exista cifre -> refuz (`evidence_unavailable`).

## Precizia pentru criteriu (adaptorul) — UNDE SE LEAGA AGENTUL 1

Cifrele vin din etichetele UMANE ale pipeline-ului, din `soc-buckets` (`ops.kibana_close.bucket_evidence`:
`store.buckets.listing(view="decided")`, recitit cel mult o data la 10 minute) prin adaptorul
`core/autonomy.drop_precision(docs) -> (corecte, judecate)`:

- judecate = grupuri cu decizie umana finala pe care SISTEMUL le-a lasat drept benign (`system.decision`
  benign, `would_close` / `applied`, `cascade_closed > 0` sau verdictul final al celui mai nou caz din
  grup benign — calea Tier 1, fara model);
- corecte = cele cu consensul uman benign / Drop.

Adaptorul accepta deja ambele scheme de etichete: `benign|drop` si `attack|escalate|investigate`
(Investigate pe un caz lasat drept benign = contrazicere). **Punct de legare:** cand agentul 1 expune
functia de precizie pe clasa (Escalate/Drop/Investigate), corpul lui `drop_precision` devine apelul ei
pentru clasa Drop; semnatura (`docs -> (corecte, judecate)`) si restul (`drop_evidence`, criteriul)
raman. Contrazicerile recente (`drop_evidence`): grup lasat drept benign, etichetat atac de om in
ultimele 7 zile. Retrogradarea: o tranzitie `active -> *` a pipeline-ului in MANIFEST in ultimele 7 zile.

## Actiunea in Kibana (ops/kibana_close.py)

- `POST /api/detection_engine/signals/tags`: `soc-decizie:auto-closed` INAINTE de inchidere (rollback-ul
  redeschide doar ce poarta eticheta); daca inchiderea esueaza, eticheta e inlocuita cu `soc-decizie:redeschis`.
- `POST /api/detection_engine/signals/status`, forma cu interogare, `conflicts: proceed`:
  `{"status": "closed", "reason": "automated_closure", "query": {"bool": {"filter": [{"ids": {"values": [...]}},
  {"term": {"kibana.alert.workflow_status": "open"}}]}}}`. Doar id-urile cazului SI doar cele inca
  `open`: o alerta luata de om (acknowledged / in-progress / closed) nu se atinge; a doua rulare atinge 0.
- rollback: `status: open` doar pe id-urile date care sunt `closed` SI au eticheta noastra (o inchidere
  facuta de om nu se redeschide).
- cheia proprie `KIBANA_ALERT_CLOSE_API_KEY`; fara ea NU pleaca nicio cerere (refuz, `close_failed`
  cu "fara cheie"). Timeout 10 s pe cerere, fara redirectari, bucati de 50 de id-uri, erorile in
  jurnal/audit sunt doar "HTTP <cod>" sau numele exceptiei (niciun corp de raspuns, nicio cheie).
- motivul de inchidere `automated_closure` (lista din documentatia Kibana 9.x: false_positive,
  duplicate, true_positive, benign_positive, automated_closure, other); `KIBANA_ALERT_CLOSE_REASON=` (gol)
  nu il mai trimite, daca Kibana 9.5.1 nu-l accepta (proba din `admin` o arata cu HTTP 400).

## Auditul si metricile

- `soc-audit`: un document per caz candidat, `{"@timestamp", "record_type": "autonomy", "autonomy": {...}}`
  (scris prin `store/writer.index_audit`, cu ES_WRITER_API_KEY). `autonomy` = `AutonomyAuditRecord`:
  `event` (would_close / closed / close_failed / reopened / reopen_failed), `decision` intreaga
  (mod, rezultat, motiv, castigat, etichete, precizie, limita Wilson, praguri), `path`, `pipeline`,
  `bucket_id`, `model_hash` (calea cascadei), `chain_id`, `verdict_investigation_id`, `alert_ids`,
  `alerts_updated`, `error`, `trigger`/`actor` la rollback. Fara `investigation_id` la radacina: label_ui
  cauta auditul verdictului dupa acel camp. `ops/metrics.py` le exclude din numararea cazurilor.
- `soc-metrics type=cycle`: `autoclose` (doar cand modul nu e off): `mode`, `eligible`, `would_close`,
  `closed`, `alerts_closed`, `failed`, `refused.<motiv>`, `audit_errors`, `rollbacks`, `reopened_alerts`.
  Esecul carligului ca exceptie: `side_errors.autoclose`.
- **Timpul economisit** (pas-27, decizia 5): `time_saved_cases = inchiderile cascadei (ca inainte) +
  inchiderile automate REALE pe calea Tier 1 - cele redeschise`, x `SOC_MINUTES_PER_CASE`. In umbra
  termenul nou e 0 (nu se numara inchideri care n-au avut loc). Inchiderile automate pe calea cascadei
  sunt deja in primul termen (nu se numara de doua ori).

## Rollback

| Declansator | Unde | Ce redeschide |
|---|---|---|
| vot / decizie asteptata de atac (attack / Escalate / Investigate) pe un grup | label_ui, invelind `on_attack_label` (pe langa retrogradarea existenta) | inchiderile cu acel `bucket_id` (30 de zile) |
| eticheta de atac pe un verdict | label_ui, `/v/{id}/label`, dupa scrierea etichetei | inchiderile cu acel `chain_id` |
| retrogradarea modelului (`active -> *` in MANIFEST, de oriunde: controlor, garda, interfata) | orchestratorul, cel mult o data la 5 minute (`check_demotions`); ce s-a tratat in `data/autonomy-rollbacks.json` | inchiderile cascadei facute de acel `model_hash` (30 de zile) |
| omul, de mana | `python -m elasticlab.ops.kibana_close --bucket B` / `--chain C` / `--pipeline P --model-hash H` | idem |

Rollback-ul ruleaza indiferent de mod (inchiderile vechi raman de redeschis), dar cere cheia si clientul
de audit. Retrogradarea NU se leaga in `tier3/learning.py` (fisierul agentului 1): orchestratorul citeste
tranzitiile din MANIFEST, deci acopera orice sursa a retrogradarii.

## Decizii (si alternativa respinsa)

1. **Limita Wilson, nu precizia punctuala, trece pragul de 0.95.** Inseamna ~73 de grupuri judecate fara
   nicio eroare (50/50 da 0.929). Respins: precizia punctuala ca la controlor (o actiune reala in Kibana
   pe 50 de etichete ar fi o promisiune fara acoperire statistica).
2. **Pragurile importate din executor**, nu copiate; din mediu doar mai stricte. Respins: variabile
   libere (oricine ar putea cobori pragul fara schimbare de cod).
3. **Forma cu interogare (`ids` + starea de plecare)**, nu `signal_ids`. Cu `signal_ids` Kibana inchide
   si alertele luate deja de om, iar rollback-ul ar redeschide si inchiderile facute de om. Interogarea
   are mereu id-urile cazului ca prim filtru; o lista goala ridica eroare inainte de orice cerere.
4. **Eticheta inainte de inchidere**, scoasa daca inchiderea esueaza. Respins: inchidere apoi eticheta
   (o eticheta esuata ar face alerta nerecuperabila de rollback-ul filtrat pe eticheta).
5. **Auditul in soc-audit, sub `autonomy`, cu `record_type`.** Respins: index nou (cheie si mapping noi;
   sarcina cere soc-audit). Costul: `ops/metrics.py` le filtreaza (schimbare de doua randuri).
6. **Precizia din soc-buckets** (etichetele pe grup, singurul adevar al antrenarii, L3), nu din
   verdicts-history (etichetele pe verdict sunt rare si nu sunt pe pipeline). Respins si: din
   inregistrarile `would_close` + etichete (join intre indici, la fiecare ciclu).
7. **Esantionul de control al caii Tier 1 = al cascadei** (aceeasi cheie, acelasi procent). Respins: un
   esantion separat (ar fi trimis la om alte cazuri decat cele masurate de controlor).
8. **Retrogradarea citita din MANIFEST de orchestrator**, nu un apel din tier3/learning (zona agentului 1,
   si n-ar prinde revenirea din interfata). Costul: pana la 5 minute de intarziere si un fisier de stare.
9. **O cheie API proprie**, nu `KIBANA_ALERT_TAGS_API_KEY`: o pot invalida separat, iar post-decizia de
   etichete nu primeste dreptul de a inchide.
10. **Refuzul fara cheie se scrie ca `close_failed`** (zgomotos), nu ca umbra: `on` fara cheie e o
    greseala de configurare, nu o alegere.

## Teste

- `tests/test_autonomie.py` (pur, 239 de cazuri): tabelul de adevar complet mod x SHADOW_MODE x fisier
  de oprire x cifre (180 de combinatii), marginile Wilson (72/72 nu trece, 73/73 trece, 0 etichete,
  contrazicere, retrogradare), pragurile legate de executor/controlor si doar mai stricte din mediu,
  regula SHADOW_MODE = `policy.shadow_mode()`, `close_path` (16 cazuri "niciodata"), adaptorul de precizie,
  contrazicerile recente, granita inregistrarii de audit.
- `tests/test_autoinchidere.py` (36): `KibanaCloser` pe un Kibana fals cu stare (forma cererilor, bucati,
  idempotenta, alerta luata de om neatinsa, fara cheie = fara cerere, erori fara secrete, eticheta
  esuata = nicio inchidere, redirectari neurmate, spatiu); carligul pe ciclul ADEVARAT al
  orchestratorului (Elasticsearch fals din test_capat_la_capat.py; ambele intrari): umbra (doar
  would_close, nicio cerere, critic si esantion exclusi), on + SHADOW_MODE=true = umbra, on castigat
  (inchide doar benignul clar, cazul grupat intreg, ciclul urmator nu rejudeca), calea Tier 1 cu cascada
  in umbra, necastigat / fara cifre = would_close, inchidere esuata (ciclul merge, numarat), exceptie in
  carlig (side_errors), audit esuat (numarat), fisier de oprire, off fara urma; rollback la eticheta de
  atac pe grup si pe verdict (si idempotenta), la retrogradarea modelului (o singura data), fara cheie /
  fara audit = nimic; label_ui cheama rollback-ul la vot si la eticheta pe verdict; timpul economisit;
  metricile ignora inregistrarile autonomiei.
- `tests/test_deploy_install.py`: `admin` creeaza cheia (privilegiile exacte, proba restransa la un id
  inexistent, idempotent, fara secret pe ecran), `rollback --chei` o invalideaza si pune fisierul de oprire.

Cifre: inainte 2149 passed, 1 skipped; dupa **2425 passed, 1 skipped**; lint-imports 8 kept, 0 broken;
`prompts.py --check`: `prompt_set=23664c93b9cd; la zi`; `bash -n deploy/install.sh` curat.

## Ce trebuie sa faca OMUL (comenzi exacte, NEEXECUTATE)

Presupune ca ramura e integrata si adusa in `~/lab` (README.md, "Instalare": `checkout`, `config`).

### 1. Cheia (contul elastic, fara sudo)

```bash
cd ~/lab && bash deploy/install.sh admin
```

Creeaza doar ce lipseste: mapping-ul `autoclose.*` in soc-metrics si cheia `soc-alert-close` ->
`KIBANA_ALERT_CLOSE_API_KEY` in soc.env (neafisata), dupa o proba reala de inchidere pe un id
inexistent. Privilegiile EXACTE ale rolului:

| | |
|---|---|
| cluster | niciunul |
| index `.alerts-security.alerts-default`, `.internal.alerts-security.alerts-default-*` | `read`, `write`, `view_index_metadata`, `maintenance` (Kibana schimba starea prin update_by_query cu drepturile cheii) |
| Kibana, `space:default` | `feature_securitySolutionAlerts<cel mai nou>.all` (functia Alerts, din 9.4: "changing alert status, setting tags"); daca nu exista, `feature_siem<cel mai nou>.all` |
| NU | `.lists-*`, `.items-*`, Rules, Exceptions, alti indici, alte spatii |

Daca proba da 403: verifica id-ul functiei (`GET /api/features` cu contul elastic). Daca da 400 pe
`reason`: `echo 'KIBANA_ALERT_CLOSE_REASON=' >> ~/lab/soc.env`, sterge `"reason": "automated_closure", `
din proba din `admin_close_key` (deploy/install.sh) si ruleaza din nou. NEVERIFICAT pe Kibana 9.5.1:
id-ul functiei Alerts si acceptarea lui `reason` (documentatia citita e cea curenta 9.x).

### 2. Umbra (fara sudo pentru soc.env; restartul cere sudo)

```bash
cd ~/lab && grep -q '^AUTONOMY_AUTO_CLOSE=' soc.env || echo 'AUTONOMY_AUTO_CLOSE=shadow' >> soc.env
sudo systemctl restart soc-orchestrator soc-label-ui
```

In umbra nimic nu se schimba in Kibana. Se scriu `would_close` in soc-audit si `autoclose` in
type=cycle. De urmarit (cheia de citire larga sau Kibana Discover pe soc-audit):

```bash
source ~/lab/env.sh
curl -s -H "Authorization: ApiKey $ES_READER_API_KEY" "$ES_URL/soc-audit/_search?size=0" \
  -H 'Content-Type: application/json' -d '{"query": {"term": {"record_type.keyword": "autonomy"}},
  "aggs": {"e": {"terms": {"field": "autonomy.event.keyword"}},
           "earned": {"terms": {"field": "autonomy.decision.earned"}},
           "p": {"terms": {"field": "autonomy.pipeline.keyword"}}}}'
```

(ES_READER_API_KEY are citire pe soc-audit dupa README; daca nu, aceeasi cerere cu ES_WRITER_API_KEY.)
Omul eticheteaza in label_ui grupurile/verdictele din care provin `would_close` (cu prioritate).

### 3. SHADOW_MODE din ExecStart (NU l-am schimbat)

`deploy/soc-orchestrator.service` are `ExecStart=/usr/bin/env SHADOW_MODE=true ...`. Cat ramane asa,
`AUTONOMY_AUTO_CLOSE=on` se comporta ca umbra (`global_shadow` in audit). Ca inchiderea sa aiba efect,
omul trebuie, constient, sa:

1. schimbe in depozit `SHADOW_MODE=true` -> `SHADOW_MODE=false` in ExecStart (commit propriu, revizuit);
2. schimbe si verificarile care il pazesc in `deploy/install.sh` (`want_execstart`, `step_verify`,
   `step_rollback --systemd`: cauta `SHADOW_MODE=true`), altfel `install.sh systemd` refuza instalarea
   si `verify` pica — intentionat;
3. `bash deploy/install.sh systemd` (sudo) sau, temporar, un drop-in
   `sudo systemctl edit soc-orchestrator` cu `ExecStart=` gol + noul ExecStart, apoi restart.

Efectul lui SHADOW_MODE=false e GLOBAL (nu doar inchiderea): `policy.decide` marcheaza actiunile ca
"executate", dar executorul ramane dry-run (`block_guard` intoarce `not_implemented`), deci nicio
actiune pe hosturi; in audit, `action_result` devine "executat" si pe actiunile gratuite (cosmetic,
dar inselator). Revenire imediata: `touch ~/lab/data/autonomy-auto-close.disabled` (fara restart).

### 4. Criteriile pentru umbra -> on

Toate, masurate, nu estimate:

1. cel putin 7 zile in umbra (ca umbra modelelor, pas-24) si cel putin 100 de `would_close` pe pipeline;
2. `decision.earned=true` pe ultimele inregistrari ale pipeline-ului: >= 50 de grupuri judecate de om si
   limita Wilson >= 0.95 (practic >= 73 fara nicio eroare), 0 contraziceri in 7 zile, nicio retrogradare;
3. omul a etichetat cel putin 30 de cazuri `would_close` alese la intamplare (nu doar cele usoare) si
   NICIUN atac printre ele;
4. rollback-ul probat o data pe o alerta de laborator: o inchidere reala (cu on pe o fereastra scurta
   sau `KibanaCloser().close([...])` de mana), apoi `python -m elasticlab.ops.kibana_close --chain <chain_id>`
   si alerta redeschisa in Kibana cu eticheta `soc-decizie:redeschis`;
5. poarta datorata (harness dev / fast) trecuta cand tintele exista din nou — fara ea, decizia ramane a
   omului, cu riscul spus explicit.

Apoi: `sed -i 's/^AUTONOMY_AUTO_CLOSE=.*/AUTONOMY_AUTO_CLOSE=on/' ~/lab/soc.env`, pasul 3 de mai sus,
`sudo systemctl restart soc-orchestrator soc-label-ui`. Oprire: `touch ~/lab/data/autonomy-auto-close.disabled`
(de la cazul urmator) sau `bash deploy/install.sh rollback` (pune si fisierul de oprire).

## Riscuri

- **NEVERIFICAT pe gazda**: id-ul functiei Alerts din Kibana 9.5.1, acceptarea `reason`, forma cu
  interogare a API-ului de stare pe 9.5.1 (proba din `admin` le verifica la creare), `.keyword` pe
  campurile noi din soc-audit (mapping dinamic, ca restul codului care il citeste cu `.keyword`).
- **Audit nescris dupa o inchidere reala**: inchiderea ramane (numarata `audit_errors`), dar rollback-ul
  automat n-o gaseste. Plasa: eticheta `soc-decizie:auto-closed` in Kibana (filtru manual).
- **Volumul in soc-audit**: un `would_close` per benign clar candidat; `ops/metrics.py` le exclude, dar
  plafonul lui de 10 000 de documente pe fereastra se umple mai repede.
- **Adaptorul de precizie** foloseste si verdictul final al celui mai nou caz din grup ("sistemul l-a
  lasat benign"), inclusiv benignele escaladate; precizia e a clasei benign, nu strict a inchiderilor.
  Se inlocuieste cu functia agentului 1.
- **Precizia e per pipeline, nu per cale**: calea Tier 1 si calea cascadei pe acelasi pipeline folosesc
  aceleasi cifre.
- Cazurile vazute deja (`seen`) care primesc alerte noi in ciclurile urmatoare nu se inchid (sar ca
  duplicate) — prudent, dar mai putin timp economisit.
- `SHADOW_MODE=false` e global (vezi pasul 3).

## De adaugat in documentatie (nu am editat README / CLAUDE.md / DE_FACUT.md)

- README / CLAUDE.md, "Chei API": `KIBANA_ALERT_CLOSE_API_KEY` (faza 29: doar starea alertelor de
  securitate si etichetele soc-decizie:auto-closed / redeschis, pe spatiul default; optionala).
- CLAUDE.md, lista de variabile din soc.env: `AUTONOMY_AUTO_CLOSE=off|shadow|on`,
  `AUTONOMY_AUTO_CLOSE_KILL_FILE`, `AUTONOMY_AUTO_CLOSE_MIN_LABELS`, `AUTONOMY_AUTO_CLOSE_MIN_PRECISION`,
  `AUTONOMY_ROLLBACK_STATE`, `KIBANA_ALERT_CLOSE_REASON`.
- CLAUDE.md, "Indici": `soc-audit` contine si `record_type=autonomy` (actiunile autonome si rollback-ul);
  `.alerts-security.alerts-*`: pe langa etichetele `soc-decizie:*`, faza 29 schimba `workflow_status`
  (closed / open) DOAR prin ops/kibana_close.py, cu AUTONOMY_AUTO_CLOSE=on si SHADOW_MODE=false.
- docs/arhitectura-monolit-modular.md: `contracts.autonomy`, `core.autonomy`, `ops.kibana_close`.
- DE_FACUT.md: poarta datorata pentru faza 29 (autoinchidere); legarea adaptorului `drop_precision` de
  functia de precizie pe clasa a agentului 1; verificarea pe gazda a probei `admin_close_key`.
- docs/pasi/pas-27.md, "Ce NU s-a adus": post-decizia care inchide alerta e adusa in faza 29.

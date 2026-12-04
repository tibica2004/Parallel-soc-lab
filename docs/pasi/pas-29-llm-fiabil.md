# Pas 29 — llm-fiabil: modelul local de rezerva, amanarea, circuitul si defectele din pas-28

Ramura `faza-29-llm-fiabil` (din `faza-29-baza`). Decizia omului (2026-12-04): **LLM doar local**,
fara cloud. Fiabilitatea vine din: diagnostic corect, un model local de rezerva optional, un
intrerupator de circuit, o poarta de concurenta spre GPU si AMANAREA cazurilor obisnuite cat timp
modelul e cazut (cu termen, dupa care se escaladeaza exact ca inainte).

**Poarta datorata.** Calea de verdict s-a schimbat (lista la "Calea de verdict"). Harness-ul nu poate
rula fara tinte; testele de aici folosesc doar falsuri. Inainte de orice activare in afara de SHADOW,
harness-ul trebuie rulat pe codul nou.

Legenda: **[verificat]** = vazut in jurnalul / indicii de productie (doar citire) sau in teste;
**[dedus]** = concluzie din date, nemasurata direct.

---

## 1. Diagnostic: de ce 220 de alerte au primit `no_model` pe 2 decembrie

Datele: `journalctl -u soc-orchestrator` si `-u soc-llm-tunnel` pe es-node-1, plus agregari doar de
citire in `verdicts-history`, `soc-audit`, `soc-metrics`, `soc-incidents` (cheia de citire; nimic scris).

### 1.1 Nu modelul a cazut, ci orchestratorul [verificat]
- `~/lab/orchestrator.py` editat de mana a intrat in bucla `TabError` (prima data 2026-11-18 06:36).
  Ultimul ciclu bun: ciclul 1242, 2026-11-21 06:48:54. Intre 2026-11-25 si 2026-12-02: 21.354 de
  randuri `TabError` (pornire -> eroare de sintaxa -> Restart -> ...).
- Repornit 2026-12-02 11:25:28 (`[dedup] 0 chei`). Cursorul era tot la 2026-11-21 06:48:24 ->
  restanta de 268 de alerte -> 284 de cazuri in 6 cicluri (`--limit 50`).
- Tunelul LLM: o singura repornire in toata perioada (2026-11-26 06:39). Sonda LLM, 7 zile:
  10.076 ok / 4 esecuri, toate izolate (`consecutive_failures=1`, `ReadTimeout` 60 s la generare:
  2026-12-02 12:15:30, 17:10:30, 2026-12-03 23:05:30, 2026-12-04 06:30:30). Latenta generarii:
  p50 129 ms, p95 7,0 s, p99 8,0 s, max 54 s.
- In soc-audit: **0** `model_unavailable`, **0** "MODEL CAZUT" pe 2 decembrie.

### 1.2 Cele 220 `no_model` [verificat]
- **214 = regula restantei**: cu peste `BACKLOG_THRESHOLD=20` cazuri noi intr-un ciclu, alertele
  grave (critical / momeala) escaladeaza FARA model, prin proiectare (faza 22). 206 = "Reverse shell"
  pe web-prod, 8 = momeli. Corect ca principiu (escaladeaza), dar omul a primit 214 cazuri fara judecata.
- **6 = plafonul de caz depasit** (`CaseTimeout`), toate in ciclul 6 (12:14–12:23): 5 x
  "soc-reader: comanda refuzata", 1 x "Payload download".
- Cifrele din raport: 234 / 326 `undetermined` = 2 decembrie 232 (220 `no_model` + 12 judecate de
  model ca undetermined, pe alertele "soc-reader"). `verdicts-history` 2026-12-02: 303 (220 cu
  `model_id=none`, 83 `qwen3:14b`).

### 1.3 De ce timeout-urile din ciclul 6 [verificat + dedus]
- Ciclul 6: `llm_ms` 1.703.191 intr-un ciclu de 1506,76 s -> cereri SUPRAPUSE [verificat].
  Explicatia [dedus, din cod]: la `CaseTimeout`, firul cazului abandonat continua (Python nu il poate
  opri) si tine cererea spre GPU pana la 300 s x 3 incercari (timeout-ul clientului + reincercarile
  bibliotecii), in concurenta cu cazul urmator. Cazul urmator incepe deja "in urma" si depaseste si el.
  Sonda a avut `ReadTimeout` la 12:15:30, in aceeasi fereastra [verificat].
- Alte procese pe GPU (harness, OpenClaw) nu se pot verifica de pe es-node-1 [dedus: posibil].

### 1.4 "Tier 2 46/50 over budget" [verificat]
Ciclul 4: 49 escaladate, 3 Tier 2, 46 `skipped_budget`. Nu e o depasire de TIMP: e plafonul de numar
`--t2-limit 3` pe ciclu, iar locurile Tier 2 au fost luate primele de cazurile critice din restanta.
Nu s-a slabit plafonul (vezi "Alternative respinse"). Total pe zi: 244 `escalated_human_only`.

### 1.5 c5 = 1.417 [verificat]
`soc-incidents`, 7 zile: `orchestrator_stalled` 693 + `service_down soc-orchestrator` 691 (+1 label-ui),
**zero** `llm_tunnel_down` -> criteriul c5 a picat din bucla TabError, nu din LLM.

### 1.6 Ce ar fi prevenit incidentul
`ExecStartPre=... soc-syntax-check.py` (faza 28) opreste pornirea pe un fisier cu eroare de sintaxa
(cod 2, `RestartPreventExitStatus`), deci bucla de 2 saptamani devine o singura pagina. Productia
(ac2ff41) il are in unitate DOAR dupa `deploy/install.sh systemd` [dedus: de verificat de om cu
`systemctl cat soc-orchestrator | grep ExecStartPre`].

---

## 2. Ce s-a facut (design)

### 2.1 Lantul local per rol, circuit, poarta (core/llm.py)
- `chain(rol)`: principalul (`MODEL_<ROL>`, `LLM_BASE_URL_<ROL>`), apoi rezerva LOCALA optionala
  (`MODEL_<ROL>_FALLBACK`, `LLM_BASE_URL_<ROL>_FALLBACK`; adresa implicita = a principalului).
  Fara rezerva configurata, comportamentul e cel de dinainte.
- `ResilientLLM` (folosit de `fast_path`, `hunt_path` A si B): incearca lantul in ordine. Trece la
  rezerva DOAR pe erori de disponibilitate (retea, timeout, 5xx, 404 model lipsa, 429); un 400 sau un
  JSON stricat NU trece la rezerva (modelul a raspuns; esecul escaladeaza ca inainte).
- Reincercarile (`LLM_MAX_RETRIES`) le face acum `ResilientLLM`, nu biblioteca: intre doua incercari
  verifica daca acel caz a fost abandonat si se opreste.
- **Intrerupator de circuit** per (model, adresa): `LLM_CB_FAILS` esecuri la rand -> deschis
  `LLM_CB_OPEN_S` secunde (nicio cerere, nici un timeout de asteptat per caz) -> pe jumatate deschis:
  o singura cerere de proba; reusita inchide, esecul redeschide. `fast` si `hunt` pe acelasi qwen3:14b
  impart circuitul.
- **Sanatatea din sonda**: `llm_probe` scrie in `data/llm_probe.json` modelul, adresa, esecurile la
  rand (si `fallback` pentru rezerva). Daca sonda (proaspata, `LLM_PROBE_FRESH_S`) vede endpoint-ul
  cazut (>= 3 esecuri), circuitul lui se deschide fara nicio cerere.
- **Poarta de concurenta** per adresa Ollama (`LLM_CONCURRENCY`, implicit 1): din orchestrator pleaca
  cel mult o cerere odata spre acelasi GPU, inclusiv firele ramase dupa un plafon. Asteptarea la poarta
  e marginita (`LLM_QUEUE_WAIT_S`) si NU se numara in plafonul cazului (`CaseClock`), pana la cel mult
  inca un plafon. La plafon, cazul e marcat abandonat: firul ramas nu mai trimite cereri.
- Timeout-ul cererii pe `fast` = `LLM_TIMEOUT_FAST_S` (90 s, = plafonul cazului Tier 1); inainte 300 s.
- **Determinism**: aceeasi samanta (`LLM_SEED`), `top_p=1`, aceeasi temperatura per rol si pentru
  rezerva. Determinismul MASURAT (gold set, injection_test) ramane doar pentru qwen3:14b.
- **Cine a dat verdictul**: `model_id` = modelul care a raspuns (rezerva cand ea a raspuns), plus
  `models_used` si `llm_fallback` in verdicts-history si in urma cazului (soc-traces).

### 2.2 Rezerva NU inchide (FALLBACK_MAY_CLOSE=off, implicit)
Cod (`orchestrator.fallback_gate`), nu model: un verdict dat (macar partial) de rezerva:
- Tier 1: escaladeaza cu motivul nou `model_fallback` (la Tier 2 / om), chiar daca e "benign clar";
- Tier 2: actiunea propusa devine `escalate_human` (rezerva poate sustine cazul cu naratiunea si
  dovezile ei, nu propune actiuni).
**De ce**: toate portile care dau voie unui verdict sa inchida (gold set, injection_test,
determinismul, precizia pe etichete umane, criteriile de readiness) au fost masurate DOAR pe
qwen3:14b. Precizia unui 8B pe aceste alerte nu e masurata; a-l lasa sa inchida ar insemna autonomie
NECASTIGATA (contrar regulii comune "autonomie castigata", masurata cu Wilson pe etichete umane).
Un fals negativ inchis automat e cel mai scump esec al unui SOC. `FALLBACK_MAY_CLOSE=on` e decizia
omului, DUPA ce rezerva trece aceleasi porti (gold set + injection_test cu `MODEL_FAST=qwen3:8b`).

### 2.3 Amanarea (core/deferral.py, LLM_DEFER=on implicit)
- Modelul cazut (sanatatea rolului `fast` pica / circuitele deschise) -> cazul OBISNUIT nu mai
  primeste `undetermined` pe loc: intra in coada de amanare (documentul `orchestrator-deferred` din
  soc-state, scris conditionat). Cheia cazului intra in "vazute", cursorul merge mai departe
  (alertele noi nu asteapta in spatele celor amanate).
- La fiecare ciclu cu modelul sus, coada se reia INTAI (severitate, apoi varsta), cu acelasi continut
  al judecatii ca atunci cand modelul e sus: amanarea nu schimba verdictul. Verdictul primeste doar
  campuri aditive (`deferred_why`, `deferred_s`, `deferred_attempts`).
- **Termen**: `LLM_DEFER_SLA_PCT` (50%) din termenul severitatii (`SOC_SLA_<SEV>_MIN`, faza 28),
  socotit de la momentul alertei; restul termenului ramane omului. La termen (modelul tot cazut):
  escaladare EXACT ca inainte (`undetermined` + `escalate_human`, `model_unavailable`, motivele
  `undetermined` + `tier1_failure`), cu `deferred_expired=true`.
- **Nu asteapta niciodata** (escaladeaza pe loc, ca inainte): alerta `critical`, momeala, senzor,
  regula comportamentala, detectie nativa Defend (`orchestrator.never_defer`). O alerta deja peste
  termen (ex. restanta dupa o oprire lunga) nu se mai amana.
- Coada e marginita (`LLM_DEFER_MAX`); ce nu incape (cele mai putin prioritare) escaladeaza pe loc.
- Alerta inchisa de om in Kibana intre timp iese din coada; alerta disparuta escaladeaza.
- `LLM_DEFER=off` = comportamentul de dinainte, neschimbat (verificat de testele vechi, pastrate).
- **Watchdog**: ciclul nu se mai opreste la modelul cazut (zero cereri: circuit deschis), deci nu
  trece de `WatchdogSec=900`; ciclul NU are eroare -> `orchestrator_failing` nu se declanseaza.
  Absenta il vede DEGRADAT (2.6) si pagineaza (ridicat).

### 2.4 Bugetul ciclului, prioritatea, Tier 2
- **Prioritate**: in fiecare ciclu (fara restanta), cazurile se judeca dupa severitate, apoi varsta.
- **Buget** `CYCLE_BUDGET_S` (600 s, sub watchdog-ul de 900 s; doar cu `LLM_DEFER=on`): peste buget,
  cazurile obisnuite ramase se amana cu `why=cycle_budget` si se reiau primele la ciclul urmator.
  Watchdog-ul primeste semnal per caz (ca inainte) si acum si in timpul unui caz lung dar marginit
  (`degraded.WATCHDOG_PING_S`=60 s): cu asteptarea la poarta scutita, un caz Tier 2 poate tine pana la
  2 x 600 s.
- **Tier 2**: "46/50 over budget" era plafonul de numar (1.4), nu timp; plafonul nu s-a schimbat.
  Cauza reala a timeout-urilor (cereri suprapuse pe GPU) e reparata de poarta + abandon + timeout-ul
  de 90 s.

### 2.5 Defectele din pas-28 (fiecare cu test)
| Defect | Reparatie | Test |
|---|---|---|
| Verdict dublat cand cadea scrierea auditului | `_id` determinist per caz (sha256 din `t1`, cheia cazului si prima alerta), scriere `create` apoi inlocuire conditionata; verdictul etichetat de om nu se suprascrie | `test_scrierea_auditului_cade_o_data_exact_un_verdict_dupa_reluare`, `test_verdictul_cu_id_determinist_...` |
| `tier2="investigated"` scris inainte ca Tier 2 sa termine | Tier 1 scrie `queued`; `investigated` il scrie doar HuntRunner dupa investigatie | `test_tier1_tier2.py` (asteapta `queued`) |
| Variabile numerice citite la import (`int(...)` -> urma de stiva, bucla) | `core/envcfg.py`: invalid -> implicit + problema; orchestratorul refuza pornirea cu mesaj clar (cod 2) | `test_valoare_numerica_gresita_nu_mai_opreste_importul_...`, `test_envcfg_...` |
| `soc-exposure` cu `ExecStart=-` (esecul ascuns) | `-` scos; `soc-exposure:60` adaugat in unitatile cu timer urmarite de absenta | `test_soc_exposure_nu_mai_ascunde_esecul` |
| label_ui: retrogradarea dupa votul `attack` astepta fara limita lacatul de model | `model_lock_bounded` (cel mult `TRAIN_LOCK_WAIT_S`), doar in cele doua locuri, marcat `# faza 29 (llm-fiabil)`; votul e scris, retrogradarea o face soc-learn-guard | `test_votul_attack_nu_asteapta_fara_limita_antrenarea` |
| Cursorul din soc-state fara control de concurenta | `if_seq_no`/`if_primary_term` (sau `op_type=create`); conflict -> `StateConflict`, ciclul nu scrie si omul e paginat ("ALTA instanta") | `test_cursorul_se_scrie_conditionat_...`, `test_alt_orchestrator_scrie_cursorul_...` |

### 2.6 Metrici, absenta, readiness
- `soc-metrics type=cycle` (aditiv): `llm_available`, `degraded` (`model_down` / `cycle_budget`),
  `llm_circuit` (starea per endpoint), `llm_calls_by_endpoint`, `fallback_verdicts`, `deferred`,
  `deferred_new`, `deferred_resumed`, `deferred_expired`, `deferred_oldest_min`, `deferred_by_why`.
- `type=llm_probe`: `fallback_model`, `fallback_ok`, `fallback_error`, `fallback_consecutive_failures`
  (doar `/api/tags` pe rezerva, fara generare: GPU-ul e partajat).
- `absence_check`: tipul nou `orchestrator_degraded` (ridicat, dedup 60 min) dupa
  `ABSENCE_DEGRADED_STREAK` cicluri la rand cu `llm_available=false`; textul spune cate cazuri asteapta
  si de cand. Un ciclu cu eroare ramane "esuat" (`orchestrator_failing`), nu "degradat".
- `readiness` c5: zero incidente `orchestrator_stalled|failing|degraded` / `llm_tunnel_down` SI
  disponibilitatea modelului >= 99% din ciclurile care o masoara; verdictele rezervei se raporteaza.
- `metrics.py`: `tier2_queued`.

### 2.7 Calea de verdict (poarta datorata)
`fast_path` / `hunt_path` folosesc `ResilientLLM`; `process_alerts` ordoneaza, amana, aplica
`fallback_gate`; `HuntRunner` aplica `fallback_gate(hunt=True)`; verdictele au `_id` determinist.
Prompturile NU s-au schimbat (`prompt_set=23664c93b9cd`). Cu modelul sus si fara rezerva, judecata
fiecarui caz e aceeasi; se schimba ORDINEA cazurilor in ciclu (severitate, apoi varsta), deci si care
cazuri iau cele 3 locuri Tier 2 ale ciclului.

---

## 3. Variabile noi (toate in soc.env.example, comentate)

| Variabila | Implicit | Ce face |
|---|---|---|
| `MODEL_<ROL>_FALLBACK` | (niciuna) | modelul local de rezerva al rolului (FAST, HUNT, HUNT_B, ...) |
| `LLM_BASE_URL_<ROL>_FALLBACK` | adresa principalului | adresa rezervei (ex. alt port al tunelului) |
| `FALLBACK_MAY_CLOSE` | `off` | `on` = verdictul rezervei poate inchide |
| `LLM_CB_FAILS` | 3 | esecuri la rand -> circuit deschis |
| `LLM_CB_OPEN_S` | 120 | cat sta deschis inainte de proba |
| `LLM_CONCURRENCY` | 1 | cereri simultane spre acelasi Ollama, din orchestrator |
| `LLM_QUEUE_WAIT_S` | 300 | asteptarea maxima la poarta |
| `LLM_TIMEOUT_FAST_S` | 90 | timeout-ul cererii Tier 1 (inainte 300) |
| `LLM_PROBE_FRESH_S` | 180 | sonda mai veche nu conteaza pentru circuit |
| `LLM_DEFER` | `on` | amanarea cand modelul e cazut; `off` = ca inainte |
| `LLM_DEFER_SLA_PCT` | 50 | cat din termenul severitatii poate astepta modelul |
| `LLM_DEFER_MAX` | 500 | marimea cozii de amanare |
| `CYCLE_BUDGET_S` | 600 | bugetul de timp al ciclului (0 = fara; doar cu LLM_DEFER=on) |
| `ABSENCE_DEGRADED_STREAK` | 2 | cicluri la rand fara model -> pagina "degradat" |

Contract (aditiv): `EscalationReason.MODEL_FALLBACK="model_fallback"`,
`FailureKind.DEFER_EXPIRED="defer_expired"`, `AuditRecord.tier2` accepta `queued`,
`IntegrityKind.ORCHESTRATOR_DEGRADED="orchestrator_degraded"`; document nou in soc-state:
`orchestrator-deferred`. Mapari noi in `install.sh` (bloc `# faza 29 (llm-fiabil)`):
campurile de mai sus din soc-metrics si verdicts-history.

---

## 4. Ce trebuie sa faca OMUL (comenzi propuse, NEexecutate)

Pe es-node-1, dupa integrarea ramurii in main si `git pull` in ~/lab:
```bash
cd ~/lab
# 0. sintaxa si testele pe gazda
venv/bin/python -B deploy/soc-syntax-check.py && ES_API_KEY=x venv/bin/python -m pytest -q tests
# 1. maparile noi INAINTE de pornirea codului nou (contul elastic, ca in pas-28), apoi unitatile
#    (soc-exposure fara ExecStart=-, ExecStartPre de sintaxa pe orchestrator)
bash deploy/install.sh admin
bash deploy/install.sh systemd     # cere sudo, ca in pas-28
systemctl cat soc-orchestrator | grep -E 'ExecStartPre|WatchdogSec'
# 2. (optional) amanarea e implicit on; pentru comportamentul vechi: echo 'LLM_DEFER=off' >> soc.env
# 3. reporniri
sudo systemctl restart soc-orchestrator soc-llm-probe.timer soc-exposure.timer
journalctl -u soc-orchestrator -n 50 --no-pager | grep -E 'amanare|COADA|AMANAT|EROARE'
```
Verificare dupa 10 minute (doar citire):
```bash
curl -s -H "Authorization: ApiKey $ES_READER_API_KEY" "$ES_URL/soc-metrics/_search?size=3&sort=@timestamp:desc&q=type:cycle" \
  | python3 -c 'import json,sys; [print({k: h["_source"].get(k) for k in ("llm_available","llm_circuit","deferred","degraded","fallback_verdicts")}) for h in json.load(sys.stdin)["hits"]["hits"]]'
```

Rezerva locala (optional, decizia omului), pe gazda GPU 172.30.6.231:
```bash
ollama pull qwen3:8b
# ca ambele modele sa stea incarcate (VRAM-ul trebuie sa le incapa: ~9 GB + ~5 GB, de verificat cu nvidia-smi)
sudo systemctl edit ollama    # [Service] Environment=OLLAMA_MAX_LOADED_MODELS=2
sudo systemctl restart ollama
```
apoi in `~/lab/soc.env` pe es-node-1:
```bash
MODEL_FAST_FALLBACK=qwen3:8b
MODEL_HUNT_FALLBACK=qwen3:8b
```
`FALLBACK_MAY_CLOSE` ramane `off` pana cand rezerva trece aceleasi porti ca principalul:
```bash
cd ~/lab
MODEL_FAST=qwen3:8b venv/bin/python regression.py run                 # setul de aur, P/R/F1
MODEL_FAST=qwen3:8b venv/bin/python regression.py determinism --n 40
MODEL_FAST=qwen3:8b venv/bin/python prompt_injection.py               # suita de injectie
```
Varianta RedSage (alt port): in `deploy/soc-llm-tunnel.service` se adauga `-L 11435:localhost:11435`
la ExecStart, `sudo deploy/install.sh systemd`, `sudo systemctl restart soc-llm-tunnel`, si
`LLM_BASE_URL_FAST_FALLBACK=http://localhost:11435/v1`, `MODEL_FAST_FALLBACK=<tag-ul RedSage>`.

Decizie de luat de om (NEschimbata aici): regula restantei (`BACKLOG_THRESHOLD=20`) a dat 214 din cele
220 `no_model`. Cu amanarea, alternativa ar fi ca in restanta alertele grave sa treaca totusi prin
model (sunt primele in ordine). Am lasat-o neschimbata: e un principiu (critic = om imediat) si nu e
defectul LLM-ului.

---

## 5. Decizii si alternative respinse
- **Amanare prin cursor tinut pe loc** (respinsa): un model cazut ar fi oprit si alertele noi critice
  in spatele celor vechi. Coada separata lasa cursorul sa mearga.
- **Amanarea timeout-urilor de caz** (respinsa): un caz care a depasit plafonul cu modelul sus e un
  caz greu, nu un model cazut; ramane escaladat pe loc, ca inainte.
- **Marirea `--t2-limit`** (respinsa): 46/50 nu era timp; mai multe locuri Tier 2 pe un GPU partajat
  ar fi lungit ciclul spre watchdog. Ordinea dupa severitate da locurile cazurilor grave.
- **Cloud ca rezerva** (respinsa de om): doar local.
- **Rezerva care inchide implicit** (respinsa): autonomie necastigata (2.2).
- **Circuit in proces, nu partajat intre procese** (acceptat): sonda il hraneste prin fisier; o
  poarta intre procese (harness, OpenClaw) ar cere un lacat pe gazda GPU.

## 6. Riscuri
- Poarta de concurenta e doar in procesul orchestratorului; harness-ul si OpenClaw pot ocupa GPU-ul
  in continuare [dedus]. `LLM_QUEUE_WAIT_S` margineste asteptarea.
- `_id` determinist: reluarea unui caz SUPRASCRIE verdictul neetichetat (dorit: era dublura). Un
  verdict etichetat de om ramane ("kept") — atunci auditul nou nu mai corespunde exact verdictului
  pastrat (caz rar; ambele pastreaza referintele alertelor).
- Constatarile Tier 2 lente (LENT) nu au inca `_id` determinist (in afara zonei).
- Ordinea noua (severitate, varsta) schimba ce cazuri iau locurile Tier 2 intr-un ciclu: poarta
  datorata.
- Coada de amanare traieste in soc-state: daca ES cade, ciclul se sare (cursorul nu se muta), ca la
  cursor. Coada se scrie INAINTEA cheilor vazute si a cursorului.
- O alerta amanata pana la termen ajunge la om mai tarziu decat inainte (cel mult
  `LLM_DEFER_SLA_PCT` din termenul severitatii); critice nu.
- Maparile noi trebuie puse INAINTE de pornirea codului nou (altfel mapare dinamica: `degraded` ar
  deveni text).

---

## 7. De adaugat in documentatie (nu am editat README / CLAUDE.md / DE_FACUT.md)
- CLAUDE.md, "Ce exista": `core/llm.py` are lant per rol (rezerva locala `MODEL_<ROL>_FALLBACK`),
  intrerupator de circuit, poarta de concurenta spre GPU; `core/deferral.py` = coada de amanare
  (soc-state `orchestrator-deferred`); `core/envcfg.py` = variabile numerice fara exceptie la import.
- CLAUDE.md, principii: "esecul escaladeaza" ramane; cu `LLM_DEFER=on` escaladeaza la termenul
  amanarii (fractiune din termenul severitatii), criticele imediat. Rezerva nu inchide
  (`FALLBACK_MAY_CLOSE=off`).
- README, tabelul variabilelor: sectiunea 3 de aici. README, metrici: campurile din 2.6.
- DE_FACUT.md: (1) gold set + injection_test pe qwen3:8b inainte de `FALLBACK_MAY_CLOSE=on`;
  (2) `_id` determinist si pentru constatarile LENT; (3) lacat GPU intre procese (orchestrator /
  harness / OpenClaw); (4) decizia omului pe regula restantei; (5) harness pe codul nou (poarta datorata).
- pas-28 "Gasit si NEREPARAT": cele sase defecte de la 2.5 sunt reparate in faza 29.

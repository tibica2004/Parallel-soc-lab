# Pasul 28 — pregatirea pentru productie (intarire in doua valuri, apoi verificare)

Ramura `final`, 2026-12-02. Cererea omului: aplicatia sa poata fi pusa in productie. Nu s-a adaugat
nicio functie noua de detectie sau de verdict; s-au inchis golurile de operare gasite la revizuirea
codului: scrieri care se puteau pierde, erori care treceau drept "nu exista", porniri cu
configurare gresita, unitati care esuau fara sa se vada, verificari care paginau pentru gazde sterse.

Lucrul s-a facut in doua valuri de agenti, fiecare pe o zona de fisiere, cu integrare la sfarsit,
apoi o verificare a intregului arbore (valul 3). Documentul descrie rezultatul CONTOPIT:

- valul 1 (din mesajele si diferentele commit-urilor lui);
- valul 2, operare (cazuri, interfata, supraveghere, unitati);
- valul 2, masurare (trasare, metrici, statistica, invatare — doar inregistrare, niciun verdict schimbat);
- valul 3, verificarea finala: imbinarile dintre bucati, ciclul orchestratorului rulat capat la
  capat pe un Elasticsearch fals, defectele gasite si reparate, ce a ramas.

Starea la sfarsit: `2145 passed, 2 skipped` (cele doua sarite: `uvicorn` si `yara` lipsesc din
mediul de test), import-linter 8/8, `prompt_set=23664c93b9cd; la zi`, `bash -n` curat pe toate
scripturile din `deploy/`. `shellcheck` NU a rulat (nu e instalat pe masina de lucru; ruleaza in CI).

## Ce NU s-a schimbat

- prompturile (`prompt_set=23664c93b9cd`, la zi), pragurile, podelele, politicile;
- shadow mode: `ExecStart` al `soc-orchestrator` e acelasi, cu `SHADOW_MODE=true` fortat;
- `ground_truth` / `label_source=human` se scriu in continuare doar la actiunea unui om.

Doua schimbari ating totusi calea verdictului si calea de activare; amandoua merg spre "mai
prudent" si au teste (sectiunea "Valul 3"): verdictul MINIM scris de cod pentru un caz care nu se
poate inregistra (undetermined + escalate_human, in locul abandonului) si garda de invatare care
nu mai poate promova un model.

## Ce NU s-a verificat (important)

**Nimic din acest pas nu a rulat pe es-node-1.** Agentii nu au sudo, nu au contul `elastic` si nu au
facut ssh. Tot ce urmeaza e verificat doar prin teste unitare (cu Elasticsearch simulat) si, pentru
unitati, prin `systemd-analyze verify` pe o masina de lucru (systemd 257; singurele observatii au
fost caile `/home/tiberiu/lab/...` inexistente acolo). In mod explicit NU s-au verificat:

- ca indicii reali accepta campurile noi (lista mai jos; toate sunt optionale si aditive);
- ca cheile API existente au dreptul pentru `refresh=wait_for` si pentru scrierea conditionata
  (`if_seq_no`); dupa documentatia Elasticsearch ajunge dreptul de scriere pe index, dar pe gazda
  nu s-a probat;
- ca `systemctl show --timestamp=unix` raspunde la fel sub utilizatorul `tiberiu` in unitatea
  intarita `soc-absence` (systemd 255 pe Ubuntu 24.04 cunoaste optiunea; neprobat acolo);
- comportamentul noii unitati `soc-tier3` (vezi "Unitati") la prima rulare reala;
- portile cu atacuri reale: nu pot rula cat timp `web-prod` lipseste (DE_FACUT.md, sectiunea 2);
- `deploy/install.sh` pe gazda: pasii `admin`, `config`, `rollback` si `verify` au teste care ii
  EXECUTA pe un server HTTP fals (tests/test_deploy_install.py); pasii `checkout`, `admin-extra`,
  `snapshot-test` si `systemd` (sudo, systemctl) nu au fost executati niciodata, nicaieri: sunt
  doar cititi si trecuti prin `bash -n`;
- mapping-ul lui `soc-traces` de pe gazda (indexul a fost creat de mana in fazele timpurii): daca e
  strict, campurile noi ale urmelor sunt respinse; orchestratorul numara atunci `side_errors.trace`
  in `type=cycle` si merge mai departe (verdictul si auditul nu depind de urma);
- ssh-ul cititorului (`soc-reader`) sub `ProtectHome=read-only`, caile de cache ale Semgrep, tunelul;
- ciclul capat la capat a rulat doar pe un Elasticsearch FALS in memorie (tests/test_capat_la_capat.py):
  dovedeste logica (un verdict per alerta, reluari, oprire curata), nu comportamentul clientului
  real, al retelei sau al mapping-urilor.

## Valul 1 (rezumat din commit-uri)

| Zona | Ce s-a schimbat | Commit |
|---|---|---|
| orchestrator | oprire curata la SIGTERM/SIGINT (cazul in lucru se reia, cheile vazute se salveaza, cursorul nu se muta); un caz al carui verdict nu s-a putut scrie tine cursorul pe loc si se reia (`RECORD_MAX_RETRIES`, apoi era abandonat cu paginarea omului; schimbat in valul 3, vezi mai jos); la pornire asteapta Elasticsearch (`STATE_WAIT_S`) in loc sa porneasca cu memoria de deduplicare goala; refuz clar la configurare gresita (cod 2); cicluri esuate la rand -> paginare si campurile `error` / `consecutive_failures` in `type=cycle`; watchdog doar dupa un ciclu reusit | 3c85e15 |
| orchestrator | cursorul caii vechi nu mai ramane blocat pe o pagina cu acelasi `@timestamp`; reincercarile clientului LLM sunt explicite (`LLM_MAX_RETRIES`) | 24119ed |
| cazuri | o eroare de citire (timeout, 503) nu mai e luata drept "cazul nu exista" (se scria un caz nou peste cel inchis de om) | d4e6b88 |
| magistrala, notificari | erori marginite, RabbitMQ cu plafoane de timp; webhook-ul nu mai ajunge in jurnal | a52ad7b, ab6edd9 |
| invatare | manifestul modelelor cu lacat (`MANIFEST.lock`) si tranzitii verificate; porti de activare cu minime de cazuri; citiri care spun cand au fost trunchiate | 98ba532, 8d38d88 |
| interfata | sesiuni verificate la fiecare cerere si revocate la iesire, limitator de incercari, formulare refuzate de pe alt site, corp limitat, pagini de eroare curate, paginare, `/healthz`, antrenarea prin API doar pentru administratori | 669372c, 7c3d94d |
| instalare | o singura cale (`deploy/install.sh` pe pasi), unitati intarite, `OnFailure` -> `soc-notify-failure@`, unitate pentru interfata, unitatile care cer web-prod sarite cat exista `data/targets-absent` | 8ce5ef3, 75fb873, 8c37db9 |
| depozit | README / CLAUDE.md / DE_FACUT rescrise pe starea de azi, dependinte fixate, CI | 583a787 |

### Portile de activare ale controlorului (valul 1, `core/controller.py`)

Un model trece din umbra in activ doar daca masuratorile au destule cazuri; sub minim poarta
BLOCHEAZA (lipsa masuratorii nu e dovada). Pe langa conditiile din faza 24 (50 + 50 etichete,
precizia inchiderilor >= 0.95, 7 zile si 100 de decizii in umbra, cel mult 2% inchideri contrazise):

| Constanta | Valoare | Ce cere |
|---|---|---|
| `MIN_VALIDATION_CLOSURES` | 5 | atatea inchideri pe validare; sub ele precizia inchiderilor "nu e masurata" |
| `MIN_VALIDATION_ATTACKS` | 5 | atatea atacuri in validare; sub ele "nu inchide atacuri" nu e masurat |
| `MIN_SHADOW_CLOSURES` | 20 | atatea inchideri JUDECATE in umbra; sub ele rata de contrazise nu e masurata |

Sunt constante in cod, nu variabile de mediu (schimbarea lor e o schimbare de politica, cu test).
Motivul fiecarui blocaj apare in `soc-metrics type=cascade_metrics`, campul `blockers`, si in pagina
`/p/<pipeline>`. Limita inferioara Wilson a preciziei apare in motiv, informativ.

### Lacatul manifestului (valul 1, `store/models.py`)

`data/models/MANIFEST.json` are mai multi scriitori care pot rula deodata (soc-learn, soc-learn-guard,
soc-learn-gold, votul si butoanele din interfata). Orice scriere trece prin `update_manifest`:
citeste-modifica-scrie sub un lacat `fcntl` exclusiv pe `data/models/MANIFEST.lock` (asteptare cel
mult 30 s, apoi `ManifestLockTimeout`), calculul lung se face inainte de lacat, iar sub lacat se
aplica doar tranzitiile care mai corespund starii de pe disc (`ManifestConflict` altfel). Scrierea e
atomica (fisier temporar, fsync, rename). Lacatul se elibereaza singur daca procesul moare; fisierul
`MANIFEST.lock` ramane pe disc si nu se sterge de mana cat ruleaza serviciile.

## Valul 2, operare

### 1. `soc-cases` nu mai pierde scrieri

Inainte: `store/cases.save` -> `writer.write_case` era un `index` simplu. Omul care inchidea un caz in
interfata si orchestratorul care ii adauga un verdict citeau amandoi documentul, il modificau si il
scriau; ultimul castiga. O inchidere facuta de om putea disparea, iar un caz inchis putea reaparea
"escalated".

Acum (`store/cases._rmw`, `writer.write_case`): fiecare scriere e conditionata — `if_seq_no` /
`if_primary_term` din documentul citit sau, pentru un caz nou, `op_type=create`. La conflict
schimbarea se aplica din nou pe documentul PROASPAT, de cel mult 6 ori, cu pauza scurta. Urmari:

- inchiderea omului facuta intre citirea si scrierea orchestratorului ramane; verdictul se adauga
  pe cazul inchis, care ramane inchis (`record_verdict` nu redeschide);
- verdictul orchestratorului sosit intre citirea si scrierea omului ramane; se inchide cazul proaspat;
- `cases.save` (scrierea oarba) nu mai exista; `writer.write_case` fara `seq_no` scrie doar documente noi;
- un document vechi care nu mai trece validarea e inlocuit ca inainte, dar inchiderea omului din el
  se pastreaza; daca nici ea nu se poate citi, nu se scrie nimic (eroare numarata in `type=cycle`);
- conflict la toate cele 6 incercari: in interfata mesajul "inchiderea NU a fost scrisa. Incearca din
  nou"; in orchestrator o eroare de caz (auditul si verdictul sunt deja scrise).

Semnaturile chemate de orchestrator (`cases.client`, `cases.upsert_from_verdict`) sunt neschimbate.

### 2. Scrierile omului se vad imediat

Votul pe grup, decizia asteptata si inchiderea cazului se scriu cu `refresh="wait_for"`: cererea se
intoarce abia cand scrierea e vizibila la cautare (cel mult un interval de refresh, ~1 s). La votul
in bloc se asteapta o singura data, la ultimul grup. Calea de volum a orchestratorului
(`observe_bucket`, `upsert_from_verdict`) ramane fara. Plasa din interfata care tinea 10 s documentul
abia votat a RAMAS (e inofensiva si acopera cazul in care scrierea asteptata e a altui proces).

### 3. Cifrele de ansamblu nu mai citesc documente intregi

`store/buckets.listing_info(..., aggregate=True)` cere doar campurile cifrelor (fara exemple,
rezumatul Tier 2, valorile punctelor de decizie, notele voturilor) si intoarce `total`, `fetched`,
`limit`, `truncated`. Plafonul ramane 2000 de grupuri pe pipeline; cand e atins, pagina `/p/<id>`
spune cate grupuri sunt si ca cifrele sunt doar pe cele mai recente 2000.

### 4. Autentificarea interfetei e inchisa la greseala

- `LABEL_UI_USERS` cu o singura intrare gresita (hash scurtat, nume repetat, format gresit) opreste
  pornirea cu un mesaj care spune pozitia si numele, niciodata hash-ul. Inainte intrarile gresite
  erau sarite; daca toate erau gresite, interfata pornea pe parola comuna cu `operator` administrator.
- Procesul iese cu codul 2 la orice configurare invalida (si parola / cheia de sesiune prea scurta,
  `ES_WRITER_API_KEY` lipsa, adresa goala); unitatea are `RestartPreventExitStatus=2`.
- PBKDF2-HMAC-SHA256 la 600 000 de iteratii (cifra OWASP), cu numarul in intrare:
  `nume:iteratii:sare:hash`. Intrarile existente `nume:sare:hash` raman valabile si se verifica la
  200 000. Separatorul e `:` si nu `$`, pentru ca `soc.env` e incarcat si de bash. Nu exista
  re-hash automat la autentificare (interfata nu scrie in `soc.env`): intrarile vechi se inlocuiesc
  de mana cu `python3 label_ui.py --hash-parola NUME`.

### 5. Coada cazurilor are prioritate, varsta si termen

`/cases`, vederea "la om", nu mai e ordonata dupa ultima atingere. Ordinea o da codul
(`store/cases.queue_priority`, functie pura): severitate (critic intai), numarul de motive de
escaladare critice (honeytoken, senzor, detectie nativa, comportamentala), nivelul atins, varsta de
la deschidere (cel mai vechi intai). Severitatea ramane primul criteriu: un caz vechi de severitate
mica nu trece inaintea unuia critic; depasirea termenului se arata, nu rastoarna ordinea.

Fiecare caz arata varsta si starea termenului: in termen / aproape (de la 75%) / depasit. Termenele
(minute de la deschidere) vin din mediu, cu implicite alese de proiect (nu dintr-un standard):
`SOC_SLA_CRITICAL_MIN=30`, `SOC_SLA_HIGH_MIN=120`, `SOC_SLA_MEDIUM_MIN=480`, `SOC_SLA_LOW_MIN=1440`.
Coada se citeste intreaga pana la 500 de cazuri; peste, pagina spune ca lista e trunchiata.
Nu s-a schimbat nimic in felul in care se creeaza cazurile si nu se scrie niciun camp nou.
Nefacut: impartirea timpului pana la prima privire pe severitate in `ops/metrics.py` (alta zona).

### 6. Supravegherea (`ops/absence_check.py`)

- **Gazdele-tinta absente.** Cat exista `data/targets-absent`, verificarile care privesc web-prod
  (backup, canar, fluxuri, reguli Suricata, agentul din Fleet, hash-urile, testul de restore) nu
  ruleaza si nu pagineaza: o linie informativa in jurnal pe rulare si `targets_absent: true` in puls.
  Verificarile lui es-node-1 ruleaza in continuare.
- **Interfata de etichetare** e in lista serviciilor urmarite (`ABSENCE_SERVICES`).
- **Unitatile programate** `soc-tier3`, `soc-learn`, `soc-learn-guard`, `soc-learn-gold`: alerta
  `unit_stale` cand ultima rulare REUSITA e mai veche decat pragul (180, 180, 20, 1560 de minute;
  `ABSENCE_TIMER_UNITS`). Starea vine din `systemctl show` (fara sudo); pentru ca systemd tine doar
  ultima rulare, ultima reusita vazuta se tine in `data/absence-units.json`. O unitate abia
  instalata nu pagineaza pe loc, ci dupa un prag intreg fara nicio reusita; timpul cat masina a fost
  oprita nu se numara. O unitate neinstalata se raporteaza.
- **Cicluri esuate.** `orchestrator_failing` cand ultimul `type=cycle` are `consecutive_failures >= 3`
  (critic) sau cand cel putin 3 din ultimele 10 cicluri (30 de minute) au `error` (ridicat). In
  alerta ajunge doar clasa erorii, nu mesajul.

### 7. Unitati

- `soc-orchestrator`: `RestartPreventExitStatus=2 3 4` (2 configurare, 3 prompturi, 4 `SOC_PIPELINE`):
  refuzurile de pornire nu se mai reiau la 30 s la nesfarsit; unitatea ajunge "failed", `OnFailure`
  anunta. Codul 5 (pozitia din `soc-state` nu se poate citi) reporneste in continuare.
  `ExecStartPre=` ruleaza `deploy/soc-syntax-check.py`: compileaza in memorie fiecare `.py` al
  aplicatiei si NU scrie nimic (nici `__pycache__`; `py_compile` si `compileall` scriu, deci nu se
  folosesc sub `ProtectSystem=strict`). O editare de mana gresita se vede cu fisierul si linia.
  `ExecStart` e neschimbat.
- `soc-label-ui`: aceeasi verificare de sintaxa si `RestartPreventExitStatus=2`.
- `soc-tier3`: cei patru pasi ruleaza in continuare toti, dar unitatea iese cu 1 daca macar unul a
  esuat. Inainte fiecare pas era `ExecStart=-...`, deci unitatea nu putea ajunge niciodata "failed"
  si un Tier 3 care esua in fiecare ora era invizibil. **Urmare de asteptat:** daca un pas esueaza
  constant pe gazda (de exemplu fara cheia Kibana a spatiului tier3 sau cu modelul cazut), vine un
  mesaj pe Discord pe ora de la `soc-notify-failure@` si, dupa 3 ore, alerta `unit_stale`.

## Valul 2, masurare (doar inregistrare)

Nimic de aici nu schimba un verdict, o escaladare sau o poarta; testul
`tests/test_masurare.py` (34 de teste) verifica si ca verdictul e identic cu si fara inregistrare.
Cifrele exista ca sa se poata raspunde, pe date reale, la intrebari la care pana acum nu se putea.

- **Urmele cazului (`core/tracing.py`).** Fiecare apel de unealta are rezultat TIPIZAT (`outcome`:
  reusit / gol / esuat) si marimea rezultatului asa cum il primeste modelul (`result_chars`).
  Perimetrul cazului (hosturile si IP-urile din samanta data de cod) e declarat, iar un apel cu
  argumente din afara lui e marcat (`out_of_case`). Iesirea bruta a modelului e verificata fata de
  formatul cerut (`core/llm.output_violations`) si abaterile se numara (`output_checks`). La Tier 2,
  dovezile citate de model se compara cu ce au intors de fapt uneltele (`core/evidence_check.py`:
  `support_claimed`, `support_verified`). Tratarea existenta (parsare esuata -> undetermined +
  escaladare) e neschimbata.
- **Metrici (`ops/metrics.py`).** Verdictele benign inchise fara nicio regasire reusita, pe nivel
  (`benign_zero_success`, `benign_zero_success_rate`); suportul neacoperit (`support_unbacked_*`);
  rata rezultatelor goale si marimea lor; apelurile din afara cazului; limita superioara Wilson 95%
  a ratei de atacuri ratate (`missed_attack_rate_upper95`: "0 ratate din 5" inseamna cel mult 0.43,
  nu 0) si F-beta cu beta=3 (`f_beta3`), in care un atac ratat costa mai mult decat o alarma falsa.
- **Documentul ciclului.** `llm_observe` (observatiile de mai sus adunate pe ciclu) si identitatea
  modelului SERVIT: `ops/llm_probe.py` tine digestul modelului din raspunsul serverului si semnaleaza
  schimbarea lui (`model_digest_changed`); ciclul il copiaza in `model_digest`. `qwen3:14b` e o
  eticheta mutabila pe alta gazda; fara digest, un model re-tras arata la fel in toate cifrele.
  Doar inregistrare: nimic nu se blocheaza pe o nepotrivire.
- **Statistica (`core/stats.py`).** Intervalul Wilson are un singur loc (controlorul il foloseste de
  acolo), plus tabelul de fiabilitate pe cosuri de incredere (`reliability_benign`), afisat doar
  peste 5 cazuri pe cos.
- **Invatare (`tier3/learning.py`).** Esantionul de control nu mai numara ca "acord" grupurile pe
  care modelul a fost antrenat (masuratoare circulara): raportul le separa (`circular`) si da rata de
  dezacord cu limita superioara Wilson (`disagreement_upper95`). "Validarea de acum" a modelului din
  umbra se calculeaza doar pe grupuri pe care acel model NU le-a vazut la antrenare
  (`shadow_validation_now`: `validation`, `unseen`, `excluded_trained`). Regresia pe setul de aur
  raporteaza si `f3_attack`.

## Valul 3, verificarea finala

Un singur agent, pe tot arborele, dupa integrarea celor sase ramuri. A citit imbinarile dintre
bucati scrise separat, a rulat ciclul adevarat al orchestratorului pe un Elasticsearch fals cu stare
si a reparat ce a gasit.

### Ciclul capat la capat (`tests/test_capat_la_capat.py`, 30 de teste)

`run_positioned` (ciclul real) peste un Elasticsearch fals in memorie care respecta numerele de
secventa si conflictele (`op_type=create`, `if_seq_no`), cu un model de limbaj fals si un model
invatat REAL, antrenat si pus activ intr-un registru temporar. Reale: citirea ferestrei (calea veche
si intake, cu paginare), gruparea, cascada, `persist` (verdict, audit, caz, urma), scrierile
conditionate, pozitia si cheile vazute, `cursor_hold`, documentul ciclului. Scenarii: cele doua
intrari x `T1_CASCADE` off / shadow / on; `on` fara model activ (lipsa, doar in umbra, candidat,
registru corupt, fisierul de oprire); modelul cazut de la inceput, in mijlocul lotului si pe un
singur caz; scrierea verdictului, a auditului si a cazului cazuta o data; conflict la scrierea
cazului; citirea alertelor si a pozitiei cazuta o data; SIGTERM in mijlocul lotului si inaintea
primului caz. Dupa fiecare se verifica: fiecare alerta are exact un verdict (sau e reluata si apoi
are exact unul); cascada inchide doar cu mod `on` + model activ + caz necritic; esecul escaladeaza;
in umbra nu se executa nimic si nu se pune nicio eticheta Kibana; `ground_truth` ramane gol;
documentul ciclului se scrie cu campurile noi.

### Defecte gasite si reparate

1. **Garda de invatare putea activa un model pe langa poarta "validarea de acum".** Rularea fara
   antrenare (`soc-learn-guard`, la 5 minute) nu are set de validare, deci `shadow_validation_now`
   era `None` si controlorul cadea pe validarea de la antrenare: o activare refuzata de rularea
   orara trecea la garda urmatoare. Acum garda aplica DOAR retrogradari; promovarile raman ale
   rularii orare, iar raportul garzii spune cate a sarit (`guard_skipped_promotions`).
   `tier3/learning.py`; teste in `tests/test_verificare_finala.py`.
2. **Un caz care nu se putea inregistra era abandonat fara verdict.** Dupa `RECORD_MAX_RETRIES`
   cazul era marcat vazut si omul paginat; daca pagina nu pleca (webhook cazut sau nesetat), cazul
   disparea fara nicio urma in afara jurnalului. Acum, la epuizarea reincercarilor, CODUL scrie un
   verdict minim: undetermined + escalate_human, `failure=processing_error`, cu referintele alertelor
   si motivele critice (momeala, senzor) recalculate din alerta, fara naratiunea modelului. Cazul
   ajunge in coada omului ca orice esec. Doar daca nici verdictul minim nu se scrie se pagineaza si
   se abandoneaza, iar abandonul cere ca pagina sa fi plecat; altfel cazul e tinut pana la de 4 ori
   `RECORD_MAX_RETRIES`, apoi abandonat cu urma in documentul ciclului (`record_abandoned_unpaged`).
3. **Scrierea cazuta de tot tinea cursorul pe loc in liniste.** Cand nimic nu se poate scrie (index
   blocat, cheie revocata) nu se abandoneaza nimic, corect, dar nimeni nu afla: ciclurile nu erau
   "esuate" (`error` gol), deci nici paginarea de cicluri esuate, nici `soc-absence` nu vedeau.
   Acum, dupa 3 cicluri la rand in care nici verdictul minim nu se scrie, omul e paginat (apoi din
   ora in ora) si ciclul numara `side_errors.record_stall`. Un singur caz "otravit" intr-o perioada
   linistita nu se mai confunda cu pana scrierii: verdictul minim e proba.
4. **`LLM_BASE_URL=` gol** (linia din `soc.env.example` decomentata fara valoare) dadea clientului o
   adresa goala in loc de `OLLAMA_URL`; verificarea de pornire verifica `LLM_BASE_URL` chiar si cand
   adresa folosita era `OLLAMA_URL`. `core/llm.py`, `orchestrator.startup_problems`.
5. **Webhook-ul substituent** (`SOC_DISCORD_WEBHOOK=CHANGE_ME`) era tratat ca setat: fiecare
   notificare facea doua cereri esuate cu o pauza de 2 s. Acum orice valoare care nu e adresa
   http(s) inseamna "nesetat" (o linie de avertizare, nicio cerere). `ops/notify.py`.
6. **`install.sh verify` raporta fals "modelul nu raspunde"** cand `soc.env` avea doar
   `LLM_BASE_URL` (sau niciuna din cele doua): citea doar `OLLAMA_URL`. Acum rezolva adresa ca
   serviciul si avertizeaza cand webhook-ul lipseste sau nu e o adresa.

### Verificat si gasit in regula (fara schimbari)

- fiecare apelant al `store/cases` trateaza erorile: in orchestrator devin `side_errors.case`
  (verdictul si auditul sunt deja scrise), in interfata o pagina curata (503) sau mesajul de conflict;
- cheile create de `install.sh admin` au drepturile cerute de scrierile conditionate si de citirile
  interfetei (dupa descriptorii de rol din script; neprobat pe gazda);
- lacatul manifestului nu e tinut peste apeluri de retea, se elibereaza la exceptie si fisierul lui
  sta in `data/models`;
- toate caile scrise la rulare sunt implicit sub `data/` (singurul loc scriibil in unitatile
  intarite); un test tine acum lista din `soc.env.example` sub `data/`;
- fiecare variabila de mediu citita de cod e documentata in `soc.env.example` / `env.sh.example`
  (test nou, care pica la prima variabila nedocumentata);
- `install.sh systemd` instaleaza toate unitatile `soc-*` din `deploy/` (fara `soc-fw`), sablonul
  `soc-notify-failure@` nu e activat, verificarea de dinainte de instalare e chiar comanda de teste;
- campurile scrise in `type=cycle` si in urme sunt cele citite de `absence_check` si `ops/metrics`;
- o sesiune intreaga de analist (autentificare, pipeline-uri, coada in toate vederile, vot, decizie
  asteptata, inchidere de caz, iesire) in cele trei moduri (parola unica, administrator,
  ne-administrator), fara niciun 500.

### Gasit si NEREPARAT

> Actualizare 2026-12-04: cinci puncte de mai jos si cursorul fara control de concurenta (din "Riscuri
> ramase") sunt reparate in faza 29, fiecare cu test (`docs/pasi/pas-29-llm-fiabil.md`, sectiunea 2.5).
> Raman nereparate: cazul nescris intr-o perioada linistita, rularea orara fara grupuri de validare,
> `install.sh checkout` reluat la jumatate, ajutoarele de timp ISO.

- **Verdict dublat cand cade scrierea auditului.** **[REPARAT in faza 29, `docs/pasi/pas-29-llm-fiabil.md` 2.5]** (`_id` determinist per caz). `persist` scrie verdictul, apoi auditul. Daca
  auditul cade, cazul se reia si `verdicts-history` ramane cu un document in plus pentru el (fara
  audit pereche). Garantia e "cel putin o data", nu "exact o data"; testul
  `test_scrierea_auditului_cade_o_data_cel_putin_o_data_nu_cel_mult` o fixeaza ca limita cunoscuta.
  Repararea cere identificatori deterministi pe verdict si audit (schimbare de schema).
- **SIGTERM in timpul investigatiei Tier 2** **[REPARAT in faza 29, `docs/pasi/pas-29-llm-fiabil.md` 2.5]** (Tier 1 scrie `queued`; `investigated` doar dupa Tier 2): verdictul Tier 1 e deja scris cu
  `tier2="investigated"`, desi investigatia nu s-a terminat. Cazul ramane escaladat la om (nimic nu
  se inchide), dar auditul spune ca Tier 2 l-a investigat.
- **Un caz al carui verdict minim nu se scrie, singur intr-o perioada linistita**, tine cursorul pana
  apare alt caz care se scrie (omul e paginat dupa 3 cicluri). Alertele noi se judeca in continuare.
- **Interfata asteapta fara limita lacatul de model din proces** **[REPARAT in faza 29, `docs/pasi/pas-29-llm-fiabil.md` 2.5]** (`model_lock_bounded`) cat ruleaza o antrenare ceruta din
  interfata (votul care retrogradeaza); nu e blocaj reciproc, dar cererea sta pana se termina.
- **Rularea orara fara grupuri de validare nevazute** (sau cu antrenarea sarita) are tot
  `shadow_validation_now=None`: poarta cade pe validarea de la antrenare. Raman minimele de cazuri,
  cele 7 zile si 100 de decizii in umbra si regresia pe setul de aur.
- **Variabilele numerice din mediu se citesc la import** **[REPARAT in faza 29, `docs/pasi/pas-29-llm-fiabil.md` 2.5]** (`core/envcfg.py`) (`int(os.environ.get(...))`): o valoare
  gresita opreste serviciul la pornire cu o urma de stiva, nu cu un mesaj; unitatea reporneste in
  bucla pana e corectata (cu pagina de la `OnFailure`).
- **`install.sh checkout` reluat dupa o oprire la jumatate**: stash-ul facut de prima rulare e notat
  doar in primul director de copii de siguranta.
- **`soc-exposure.service`** **[REPARAT in faza 29, `docs/pasi/pas-29-llm-fiabil.md` 2.5]** avea `ExecStart=-...`: esecul lui nu se vede si nu e in
  `ABSENCE_TIMER_UNITS`.
- **Ajutoarele de timp ISO** (`_ts` / `_when` / `_parse_ts`, vreo 15) nu au fost contopite: au
  contracte diferite (ridica / None / float) si mutarea lor nu repara niciun defect.

## Campuri si valori noi in Elasticsearch (toate optionale, aditive)

| Index | Ce | Cine scrie |
|---|---|---|
| `soc-metrics` (`type=integrity_check`) | `targets_absent: true` (doar cand marcajul exista); chei noi in `ages_min`: `unit_<unitate>`, `cycle_fail_streak` | `absence_check` |
| `soc-incidents` (`type=integrity_alert`) | valori noi ale campului `kind`: `unit_stale`, `orchestrator_failing` | `absence_check` |

| `soc-metrics` (`type=cycle`) | `llm_observe` (obiect), `model_digest`, `model_digest_at`, `model_digest_tag`, `side_errors` (obiect, chei pe tip), `interrupted`, `consecutive_failures`; din valul 3: `record_fallback`, `record_abandoned`, `record_abandoned_unpaged` si cheile `side_errors.record_stall`, `side_errors.record_abandoned_unpaged` | orchestrator |
| `soc-metrics` (instantaneul `ops/metrics.py`) | `benign_judged`, `benign_zero_success`, `benign_zero_success_rate`, `benign_zero_tool_calls`, `success_per_case_benign`, `success_per_case_flagged`, `support_cases`, `support_claimed_cases`, `support_claimed_mean`, `support_verified_mean`, `support_unbacked_cases`, `support_unbacked_rate`, `tools_success`, `tools_empty`, `tools_failed`, `tool_empty_rate`, `tool_result_chars_per_case`, `tool_result_chars_max`, `tool_args_out_of_case`, `cases_out_of_case`, `output_checked`, `output_invalid`, `output_invalid_rate`, `typed_traces`, `missed_attack_rate_upper95`, `f_beta3` | orchestrator (`--metrics-every`) |
| `soc-metrics` (`type=cascade_metrics`) | `control_sample` (obiect: `labeled`, `unlabeled`, `circular`, `disagreements`, `disagreement_rate`, `disagreement_upper95`), `shadow_validation_now` (obiect), `reliability_benign`, `f_beta3` in metricile pe clasa | `soc-learn` |
| `soc-metrics` (sonda modelului) | `model_digest`, `model_digest_changed`, `model_digest_prev` | `soc-llm-probe` |
| `soc-traces` | pe eveniment de unealta: `outcome`, `result_chars`, `out_of_case`; in `totals`: `tools_success`, `tools_empty`, `tools_failed`, `tool_result_chars`, `tool_result_chars_max`, `tool_args_out_of_case`, `output_checked`, `output_invalid`; pe document: `output_checks`, `classification`, `model_id`, `support_claimed`, `support_verified` | orchestrator |

`soc-cases` si `soc-buckets` nu primesc campuri noi. `verdicts-history` si `soc-audit` nu primesc
campuri noi (verdictul minim foloseste campurile existente). `guard_skipped_promotions` exista doar
in raportul rularii de invatare (jurnal), nu in Elasticsearch. Mapping-urile de pe gazda nu au putut fi
citite de aici; daca `soc-metrics` are `ages_min` cu mapping strict, cheile noi trebuie adaugate.

## Ce are de facut omul

1. Pasii din README, "Instalare", in aceasta ordine (nimic din ei nu a rulat pe gazda):
   `bash deploy/install.sh admin` (contul elastic) -> `checkout` (doar pe o gazda cu versiune veche)
   -> `TARGET_HOSTS=absent bash deploy/install.sh config` -> `bash deploy/install.sh systemd` (sudo)
   -> `bash deploy/install.sh verify`. Revenirea: `bash deploy/install.sh rollback`.
2. Inainte de `systemd`: daca `LABEL_UI_USERS` e setata in `soc.env`, verifica intrarile
   (`venv/bin/python -c "import os, label_ui; label_ui.parse_users(os.environ['LABEL_UI_USERS'])"`
   dupa `source env.sh`); o intrare gresita opreste acum interfata la pornire.
3. `TARGET_HOSTS=absent bash deploy/install.sh config` (pune `data/targets-absent`): opreste si
   paginile de absenta pentru web-prod, nu doar unitatile de backup.
4. Daca `ABSENCE_SERVICES` e setata explicit in `soc.env`, adauga `soc-label-ui`.
5. Dupa `systemd`, in prima ora: `systemctl status soc-tier3 soc-learn soc-learn-guard`,
   `journalctl -u soc-orchestrator -n 30` (linia de la `ExecStartPre` nu trebuie sa apara: tace cand
   totul se compileaza), `journalctl -u soc-absence -n 30` (liniile `unitatea ...: reusita acum`).
6. In prima zi, in Kibana, pe `soc-metrics type=cycle`: `side_errors.trace` trebuie sa lipseasca
   (daca apare, mapping-ul lui `soc-traces` respinge campurile noi ale urmelor: se adauga campurile
   sau se relaxeaza mapping-ul); `record_fallback`, `record_abandoned` si `side_errors.record_stall`
   trebuie sa lipseasca (daca apar, o scriere de verdict esueaza: vezi `journalctl -u soc-orchestrator`).
7. `SOC_DISCORD_WEBHOOK` trebuie sa fie o adresa `https://` reala: cu substituentul `CHANGE_ME`
   nicio pagina nu pleaca (`install.sh verify` avertizeaza).
8. Un caz de proba in interfata: inchide un caz din `/cases` si verifica in Kibana ca documentul din
   `soc-cases` are `state=closed`, `closed_by=human` si verdictele neschimbate.

## Riscuri ramase

- tot ce e in "Ce NU s-a verificat";
- o intrare veche `nume:sare:hash` si utilizatorii inexistenti nu mai au acelasi timp de raspuns la
  autentificare (200 000 fata de 600 000 de iteratii): un nume cu intrare veche se poate deosebi de
  unul inexistent prin masurarea timpului, pana cand intrarea e regenerata;
- `soc-state` (cursorul) se scrie in continuare fara control de concurenta: o singura instanta de
  orchestrator (scris acum explicit in `store/state.py`); **[REPARAT in faza 29, `docs/pasi/pas-29-llm-fiabil.md` 2.5]** (`if_seq_no`; conflictul pagineaza omul)
- criteriul c5 din `ops/readiness.py` nu numara noile alerte `orchestrator_failing` (nemodificat).
  **[REPARAT in faza 29]** (c5 numara si `orchestrator_failing`, `orchestrator_degraded`)

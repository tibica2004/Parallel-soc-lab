# Pasul 28 — pregatirea pentru productie (intarire in doua valuri)

Ramura `final`, 2026-12-02. Cererea omului: aplicatia sa poata fi pusa in productie. Nu s-a adaugat
nicio functie noua de detectie sau de verdict; s-au inchis golurile de operare gasite la revizuirea
codului: scrieri care se puteau pierde, erori care treceau drept "nu exista", porniri cu
configurare gresita, unitati care esuau fara sa se vada, verificari care paginau pentru gazde sterse.

Lucrul s-a facut in doua valuri de agenti, fiecare pe o zona de fisiere, cu integrare la sfarsit.
Acest document descrie valul 1 (din mesajele si diferentele commit-urilor lui) si partea de OPERARE
a valului 2 (cazuri, interfata, supraveghere, unitati, documentatie). Partea de rulare si invatare a
valului 2 (orchestrator, tier1-3, core) a fost lucrata in paralel de alt agent si e descrisa de
commit-urile ei.

## Ce NU s-a schimbat

- prompturile (`prompt_set=23664c93b9cd`, la zi), pragurile, podelele, politicile;
- shadow mode: `ExecStart` al `soc-orchestrator` e acelasi, cu `SHADOW_MODE=true` fortat;
- `ground_truth` / `label_source=human` se scriu in continuare doar la actiunea unui om.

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
- portile cu atacuri reale: nu pot rula cat timp `web-prod` lipseste (DE_FACUT.md, sectiunea 2).

## Valul 1 (rezumat din commit-uri)

| Zona | Ce s-a schimbat | Commit |
|---|---|---|
| orchestrator | oprire curata la SIGTERM/SIGINT (cazul in lucru se reia, cheile vazute se salveaza, cursorul nu se muta); un caz al carui verdict nu s-a putut scrie tine cursorul pe loc si se reia (`RECORD_MAX_RETRIES`, apoi e abandonat cu paginarea omului); la pornire asteapta Elasticsearch (`STATE_WAIT_S`) in loc sa porneasca cu memoria de deduplicare goala; refuz clar la configurare gresita (cod 2); cicluri esuate la rand -> paginare si campurile `error` / `consecutive_failures` in `type=cycle`; watchdog doar dupa un ciclu reusit | 3c85e15 |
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

## Campuri si valori noi in Elasticsearch (toate optionale, aditive)

| Index | Ce | Cine scrie |
|---|---|---|
| `soc-metrics` (`type=integrity_check`) | `targets_absent: true` (doar cand marcajul exista); chei noi in `ages_min`: `unit_<unitate>`, `cycle_fail_streak` | `absence_check` |
| `soc-incidents` (`type=integrity_alert`) | valori noi ale campului `kind`: `unit_stale`, `orchestrator_failing` | `absence_check` |

`soc-cases` si `soc-buckets` nu primesc campuri noi. Mapping-urile de pe gazda nu au putut fi
citite de aici; daca `soc-metrics` are `ages_min` cu mapping strict, cheile noi trebuie adaugate.

## Ce are de facut omul

1. Pasii din README, "Instalare" (`admin`, `checkout`, `config`, `systemd`, `verify`), ca inainte.
2. Inainte de `systemd`: daca `LABEL_UI_USERS` e setata in `soc.env`, verifica intrarile
   (`venv/bin/python -c "import os, label_ui; label_ui.parse_users(os.environ['LABEL_UI_USERS'])"`
   dupa `source env.sh`); o intrare gresita opreste acum interfata la pornire.
3. `TARGET_HOSTS=absent bash deploy/install.sh config` (pune `data/targets-absent`): opreste si
   paginile de absenta pentru web-prod, nu doar unitatile de backup.
4. Daca `ABSENCE_SERVICES` e setata explicit in `soc.env`, adauga `soc-label-ui`.
5. Dupa `systemd`, in prima ora: `systemctl status soc-tier3 soc-learn soc-learn-guard`,
   `journalctl -u soc-orchestrator -n 30` (linia de la `ExecStartPre` nu trebuie sa apara: tace cand
   totul se compileaza), `journalctl -u soc-absence -n 30` (liniile `unitatea ...: reusita acum`).
6. Un caz de proba in interfata: inchide un caz din `/cases` si verifica in Kibana ca documentul din
   `soc-cases` are `state=closed`, `closed_by=human` si verdictele neschimbate.

## Riscuri ramase

- tot ce e in "Ce NU s-a verificat";
- o intrare veche `nume:sare:hash` si utilizatorii inexistenti nu mai au acelasi timp de raspuns la
  autentificare (200 000 fata de 600 000 de iteratii): un nume cu intrare veche se poate deosebi de
  unul inexistent prin masurarea timpului, pana cand intrarea e regenerata;
- `soc-state` (cursorul) se scrie in continuare fara control de concurenta: o singura instanta de
  orchestrator (scris acum explicit in `store/state.py`);
- criteriul c5 din `ops/readiness.py` nu numara noile alerte `orchestrator_failing` (nemodificat).

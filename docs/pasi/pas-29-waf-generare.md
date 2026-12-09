# Pasul 29 — generarea regulilor WAF (agentul 3, `waf-generare`)

> **Scos in faza 33 (2026-12-09).** Codul descris aici (generarea / livrarea regulilor WAF din SOC) a fost
> sters; regulile le face WAF Manager-ul, iar SOC-ul ii trimite decizii (`docs/pasi/pas-33-emitator-waf.md`).
> Documentul ramane ca istoric; codul e in git (inainte de commitul 0164385).

Ramura `faza-29-waf-generare` (din `faza-29-baza`), 2026-12-04. Partea de GENERARE a regulilor
ModSecurity: din verdictele malicious/attack si din incidentele Tier 3, codul propune reguli din
catalogul inchis de sabloane (`contracts/waf.py`), le randeaza determinist, le tine in indexul
`soc-waf-rules` si le duce prin ciclul de viata propus -> umbra -> blocare -> expirat / retras.
Livrarea pe tinta (pachet, serial, configtest, push) e a agentului 4 (`ops/waf_push`), care citeste
regulile active cu `ES_WAF_READER_API_KEY`.

Implicit NU se schimba nimic real: indexul si cheia nu exista pana la pasul admin, flagurile de
autonomie sunt `off`, iar pasul `--waf` din `soc-tier3` ruleaza cu `SHADOW_MODE=true` fortat.

## Ce s-a facut

| Fisier | Ce face |
|---|---|
| `elasticlab/tier3/waf_render.py` (nou) | Randatorul determinist: `render(template, params, rule_id, mode, proposal_id, expires_at)`; `sha256`, `bundle_text`. Doar operatori literali (`@streq`, `@beginsWith`, `@ipMatch`, `@contains`, `@detectSQLi`, `@detectXSS`); singurul `@rx` e constanta `WP_LOGIN_RX` din cod. |
| `elasticlab/tier3/waf.py` (nou) | Extragerea faptelor web din alerte (validate in cod), selectia propunerilor (dedup, plafoane, refuzuri), alocarea id-urilor, masurarea loviturilor, ciclul de viata, `run()` pentru `tier3.py --waf`, `human_action()` pentru pagina `/waf`. |
| `elasticlab/tier3/waf_autonomy.py` (nou) | Adaptorul subtire spre cadrul "autonomie castigata" (`core/autonomy.py`, agentul 2), cu implementare locala echivalenta pana la contopire. |
| `elasticlab/store/waf_rules.py` (nou) | Citiri: `load`, `list_rules`, `active_for_target`, `by_dedup`, `created_since`, `max_rule_id`. |
| `elasticlab/store/writer.py` | Bloc `# faza 29 (waf-generare)`: `waf_client`, `create_waf_rule` (op_type=create), `update_waf_rule` (if_seq_no/if_primary_term), `allocate_waf_rule_id` (contor conditionat), `index_waf_metrics`. |
| `elasticlab/apps/waf_ui.py` + `templates/waf_ui.html` (noi) | Pagina `/waf`; in `label_ui.py` doar apelul `waf_ui.register(...)`. |
| `elasticlab/tier3/tier3.py` | Argumentul `--waf`; erorile -> cod de iesire 1. |
| `deploy/soc-tier3.service` | Pasul 5: `tier3.py --once --waf --scrie` cu `SHADOW_MODE=true` fortat. |
| `deploy/install.sh` | Pasul admin: indexul `soc-waf-rules` si cheia `ES_WAF_WRITER_API_KEY`. |
| `soc.env.example` | Variabilele noi (tabelul de mai jos). |
| `tests/` | `test_waf_render.py` + `tests/golden/waf/*.conf` (16), `test_waf_generare.py`, `test_waf_ciclu.py`, `test_waf_ui.py`, `waf_fakes.py`; `waf_conf_livrare.py` = copie a validatorului agentului 4 (de sters la integrare). |

Contractul `contracts/waf.py` si prompturile NU s-au schimbat (`prompt_set=23664c93b9cd`).

## Decizii (si ce s-a respins)

- **Valorile vin din cod, nu din LLM.** Calea, argumentul, IP-ul si tokenul de User-Agent se scot
  din campurile alertei (`url.path`, `url.query`, faptele ModSecurity/YARA din `sensor_rules`) si
  trec prin expresii stricte. Cale necanonica (`..`, `%`, ghilimele, virgula, backslash, spatiu),
  argument ambiguu sau IP protejat -> nicio propunere (motivul apare in `refused`). Respins: sa
  ceara LLM-ului textul regulii; un singur caracter scapat intr-un SecRule poate opri Apache.
- **Tokenul de scanner vine dintr-o lista inchisa** (`SCANNER_TOKENS`), nu din User-Agent-ul
  observat; cele pe care CRS 913100 le prinde deja (`CRS_SCANNER_TOKENS`) nu se dubleaza.
- **Nu se blocheaza:** IP-urile `policy.is_protected` (NEVER_BLOCK_IPS, private, loopback, rezervate
  — deci si atacatorul din laborator), IP-urile cu etichete benigne, caile vitale WordPress
  (`PROTECTED_PATHS`). Daca un IP intra in never_block DUPA propunere, regula e respinsa / retrasa
  automat la urmatoarea rulare, iar aprobarea omului e refuzata ("protejat", nimic scris).
- **Dedup**: cheia `sha256(json(target, template, params))`; nu se repropune o regula deja activa,
  propusa, sau respinsa in ultimele `WAF_REJECT_COOLDOWN_H`. Plafoane: `WAF_MAX_PROPOSALS_PER_RUN`
  si `WAF_MAX_PROPOSALS_PER_DAY`.
- **Id-uri**: doar 9290000–9299988, alocate monoton dintr-un contor (`_id=rule-id-counter` in
  `soc-waf-rules`) cu scriere conditionata; nu se refolosesc nici dupa retragere. 9299989 e canarul
  livrarii, 9299990–9299999 sunt ale tintei (9299999 preambulul never_block, 9299998 senzorul).
  Respins: id derivat din hash (coliziuni, nemonoton).
- **Umbra = blocarea degradata.** Textul de umbra e EXACT textul de blocare cu `deny,status:403`
  inlocuit de `pass` (verificat in teste cu `downgrade()` al agentului 4). Toate textele trec
  `waf_conf.validate_conf` al agentului 4.
- **Un pas automat pe rulare**, scris conditionat (`if_seq_no`), cu audit `type=waf_transition` in
  `soc-audit`. Ce AR fi facut autonomia in modul `shadow` se scrie o singura data per regula.

## Catalogul de sabloane (exemple randate, modul enforce)

Exemplele sunt fisierele de aur din `tests/golden/waf/` (proposal_id de test
`w0123456789abcdef01234567`). In umbra, `deny,status:403,log` devine `pass,log`, restul identic.
Toate regulile au `phase`, `id`, `msg:'soc-waf <proposal_id>'`, `tag:'soc-waf'`,
`tag:'soc-waf/<sablon>'`, `ver:'soc-waf/1'`, `severity`.

### `block_src_ip`

IP sursa, cu expirare in regula (TIME_EPOCH, implicit 24 h: `WAF_IP_TTL_H`); se auto-dezactiveaza chiar daca pachetul nu se reimprospateaza. Propus pentru sqli/xss/brute-force/enumerare/traversal cu IP public.

```apache
SecRule REMOTE_ADDR "@ipMatch 185.220.101.4" "id:9290001,phase:1,deny,status:403,log,msg:'soc-waf w0123456789abcdef01234567',tag:'soc-waf',tag:'soc-waf/block_src_ip',ver:'soc-waf/1',severity:'CRITICAL',t:none,chain"
    SecRule TIME_EPOCH "@lt 1796472000" "t:none"
```

### `block_path`

Cale exacta (`@streq` dupa normalizare). Propus pentru webshell gasit de YARA (calea relativa la `WAF_WEBROOT`). Niciodata pe `PROTECTED_PATHS`.

```apache
SecRule REQUEST_FILENAME "@streq /wp-content/uploads/2026/12/s.php" "id:9290002,phase:1,deny,status:403,log,msg:'soc-waf w0123456789abcdef01234567',tag:'soc-waf',tag:'soc-waf/block_path',ver:'soc-waf/1',severity:'ERROR',t:none,t:urlDecodeUni,t:normalisePath"
```

### `block_path_prefix`

Prefix de cale. In catalog si randat, dar NU propus automat (ar bloca si resursele legitime de sub prefix).

```apache
SecRule REQUEST_FILENAME "@beginsWith /wp-content/plugins/vulnerabil/" "id:9290003,phase:1,deny,status:403,log,msg:'soc-waf w0123456789abcdef01234567',tag:'soc-waf',tag:'soc-waf/block_path_prefix',ver:'soc-waf/1',severity:'ERROR',t:none,t:urlDecodeUni,t:normalisePath"
```

### `block_arg_sqli`

SQLi prin libinjection pe argumentul atacat, doar pe calea respectiva. Argumentul trebuie sa fie unic identificabil.

```apache
SecRule REQUEST_FILENAME "@streq /index.php" "id:9290004,phase:2,deny,status:403,log,msg:'soc-waf w0123456789abcdef01234567',tag:'soc-waf',tag:'soc-waf/block_arg_sqli',ver:'soc-waf/1',severity:'CRITICAL',t:none,t:urlDecodeUni,t:normalisePath,chain"
    SecRule ARGS:id "@detectSQLi" "t:none,t:utf8toUnicode,t:urlDecodeUni,t:removeNulls"
```

### `block_arg_xss`

XSS prin libinjection, la fel.

```apache
SecRule REQUEST_FILENAME "@streq /" "id:9290005,phase:2,deny,status:403,log,msg:'soc-waf w0123456789abcdef01234567',tag:'soc-waf',tag:'soc-waf/block_arg_xss',ver:'soc-waf/1',severity:'CRITICAL',t:none,t:urlDecodeUni,t:normalisePath,chain"
    SecRule ARGS:s "@detectXSS" "t:none,t:utf8toUnicode,t:urlDecodeUni,t:htmlEntityDecode,t:jsDecode,t:cssDecode,t:removeNulls"
```

### `block_user_agent`

Token de scanner (lista inchisa, comparat lowercase). Propus pentru enumerare de continut / Suricata web.

```apache
SecRule REQUEST_HEADERS:User-Agent "@contains gobuster" "id:9290006,phase:1,deny,status:403,log,msg:'soc-waf w0123456789abcdef01234567',tag:'soc-waf',tag:'soc-waf/block_user_agent',ver:'soc-waf/1',severity:'WARNING',t:none,t:lowercase"
```

### `rate_limit_path`

Limita pe minut per IP pe o cale (colectia `ip.`, `expirevar` 60 s). Implicit `WAF_RATE_LIMIT_PER_MIN=30`. Propus doar pentru brute-force pe alta cale decat login-ul WP.

```apache
SecRule REQUEST_FILENAME "@streq /my-account/login" "id:9290007,phase:1,deny,status:403,log,msg:'soc-waf w0123456789abcdef01234567',tag:'soc-waf',tag:'soc-waf/rate_limit_path',ver:'soc-waf/1',severity:'WARNING',t:none,t:urlDecodeUni,t:normalisePath,initcol:ip=%{REMOTE_ADDR},setvar:ip.soc_waf_9290007=+1,expirevar:ip.soc_waf_9290007=60,chain"
    SecRule IP:SOC_WAF_9290007 "@gt 30" "t:none"
```

### `protect_wp_login`

POST pe `wp-login.php` / `xmlrpc.php` (acelasi contor), implicit 10/min (`WAF_WP_LOGIN_LIMIT_PER_MIN`). GET nu se numara.

```apache
SecRule REQUEST_FILENAME "@rx (?:^|/)(?:wp-login|xmlrpc)\.php$" "id:9290008,phase:1,deny,status:403,log,msg:'soc-waf w0123456789abcdef01234567',tag:'soc-waf',tag:'soc-waf/protect_wp_login',ver:'soc-waf/1',severity:'WARNING',t:none,t:urlDecodeUni,t:normalisePath,chain"
    SecRule REQUEST_METHOD "@streq POST" "t:none,initcol:ip=%{REMOTE_ADDR},setvar:ip.soc_waf_9290008=+1,expirevar:ip.soc_waf_9290008=60,chain"
    SecRule IP:SOC_WAF_9290008 "@gt 10" "t:none"
```

## Ciclul de viata

```mermaid
stateDiagram-v2
    [*] --> proposed: tier3 --waf (dedup, plafoane, refuzuri)
    proposed --> approved: om, /waf Aproba (admin + CSRF)
    approved --> shadow: imediat (aceeasi actiune)
    proposed --> shadow: AUTONOMY_WAF_SHADOW=on (soc-auto)
    proposed --> rejected: om / Drop pe dovezi / IP devenit protejat
    proposed --> expired: WAF_PROPOSAL_TTL_H fara aprobare
    shadow --> enforce: om Promoveaza (confirm)
    shadow --> enforce: AUTONOMY_WAF_ENFORCE=on + SHADOW_MODE=false + fereastra fara benigne + autonomie castigata + fara kill file (soc-auto)
    shadow --> rolled_back: om Retrage / Drop / IP protejat
    enforce --> rolled_back: om Retrage / lovitura benigna in enforce / Drop / IP protejat
    shadow --> expired: expires_at (regulile pe IP)
    enforce --> expired: expires_at (regulile pe IP)
    rejected --> [*]
    rolled_back --> [*]
    expired --> [*]
```

- Livrarea (agentul 4) ia doar `shadow` (randat `pass,log`) si `enforce` (randat `deny,status:403`).
  Retragerea / expirarea = regula lipseste din pachetul urmator (reversibil).
- Fiecare tranzitie: scriere conditionata in `soc-waf-rules`, intrare in `history`, document
  `type=waf_transition` in `soc-audit` (din, in, actor, motiv, rule_id, proposal_id, sha256).
  `approved_by="soc-auto"` la tranzitiile automate.
- O regula in umbra cu lovituri benigne NU se promoveaza si nici nu se retrage automat: ramane in
  umbra (nu blocheaza nimic) pana decide omul.
- Loviturile necunoscute (IP fara eticheta) peste `WAF_SHADOW_MAX_UNKNOWN_HITS` (implicit 0) sau
  o masurare trunchiata (peste 5000 de linii) opresc promovarea automata.
- Metrici in `soc-metrics` (`type=waf_cycle`, la fiecare rulare cu `--scrie`): propuneri, refuzuri,
  tranzitii reale si "ar fi facut", linii de lovituri, trunchiere, erori.

### Masurarea loviturilor

`fetch_hits` cauta in `logs-apache.error-*` (match_phrase `soc-waf`, interogare parametrizata, cel
mult 5000 de linii, cu semnal de trunchiere); `parse_hit` (pur) scoate `[id "..."]`, `[msg "soc-waf
w..."]` si `[client IP:port]`; se iau doar id-urile 9290000–9299988. `classify` (pur): benign daca
IP-ul are eticheta benigna (`benign-ground-truth`, verdicte etichetate benign) sau e in
NEVER_BLOCK_IPS; atac daca are verdicte malicious sau e IP-ul din dovezile regulii; altfel
necunoscut. Benign castiga.

### Autonomia (poarta)

`waf_autonomy.gate(kind, docs, env, now)`:

- `waf_shadow` (propus -> umbra): doar `AUTONOMY_WAF_SHADOW=on` si fara kill file; umbra nu
  blocheaza nimic.
- `waf_enforce` (umbra -> blocare): `AUTONOMY_WAF_ENFORCE=on`, `SHADOW_MODE` != true, niciun kill
  file (`WAF_KILL_FILE`, implicit `data/autonomy-waf.disabled`, ACELASI cu livrarea, si
  `AUTONOMY_WAF_ENFORCE_KILL_FILE`), autonomie castigata: limita Wilson a preciziei regulilor
  judecate de om >= 0.95 pe minim 50 de reguli, si nicio regula respinsa / retrasa in 7 zile.
  Variabilele `WAF_EARNED_*` pot doar inaspri pragurile.
- Cand `elasticlab.core.autonomy` exista (dupa contopirea cu agentul 2), decizia e a lui:
  `decide(AutonomyKind.WAF_ENFORCE, env, kill_switch=False, evidence=EarnedEvidence(labels=n,
  correct=s, recent_contradictions=r, source="soc-waf-rules"))`, permis daca
  `outcome == AutonomyOutcome.ALLOWED`. Pana atunci ruleaza implementarea locala, cu aceleasi praguri.

## Indexul `soc-waf-rules`

Un document per regula (`_id = proposal_id`) plus contorul id-urilor (`_id = rule-id-counter`,
`kind=counter`, `last_id`). Mapare `dynamic: false`; `state`, `target`, `template`, `dedup_key`,
`proposal_id`, `approved_by`, `rule_sha256` si `params.*` text sunt `keyword`; `rule_id` integer;
datele `date`; `rule_text` stocat, neindexat; `history` si `meta` neindexate. Mapping-ul complet e
in `deploy/install.sh` (pasul admin 2). Scris DOAR de `store/writer.py`.

Cheia `ES_WAF_WRITER_API_KEY` (rolul `waf`): read/create_doc/index pe `soc-waf-rules`; create_doc pe
`soc-audit`, `soc-metrics`; read pe `verdicts-history`, `soc-incidents`, `soc-buckets`,
`benign-ground-truth`, `.alerts-security.alerts-*`, `logs-apache.error-*`. Fara cheie (sau
`CHANGE_ME`), pasul `--waf` raporteaza `disabled` si iese cu 0; pagina `/waf` arata mesajul.

## Pagina `/waf`

- `GET /waf?state=proposed|active|closed|all`: lista, starea portilor de autonomie, legaturi la
  previzualizarea pachetului per tinta.
- `GET /waf/r/{proposal_id}`: parametri, dovezi (legaturi `/v/{id}`, `/b/{id}`), lovituri, textul
  randat (escapat, autoescape fortat, fara `|safe`), istoric.
- `POST /waf/r/{proposal_id}/{approve|reject|promote|rollback}`: doar administrator + CSRF;
  promote si rollback cer bifa `confirm=da`.
- `GET /waf/bundle/{target}`: text, doar citire, cu sha256; pachetul real il face `ops/waf_push`.

## Variabile noi (`soc.env`)

| Variabila | Implicit | Rol |
|---|---|---|
| `ES_WAF_WRITER_API_KEY` | `CHANGE_ME` (= dezactivat) | cheia generarii + paginii /waf |
| `AUTONOMY_WAF_SHADOW` | `off` | propus -> umbra automat (`off`/`shadow`/`on`) |
| `AUTONOMY_WAF_ENFORCE` | `off` | umbra -> blocare automat (`off`/`shadow`/`on`) |
| `WAF_KILL_FILE` | `data/autonomy-waf.disabled` | oprire comuna cu livrarea |
| `AUTONOMY_WAF_ENFORCE_KILL_FILE` | `data/autonomy-waf-enforce.disabled` | oprirea doar a blocarii automate |
| `WAF_EARNED_MIN_LABELS` / `WAF_EARNED_MIN_PRECISION` | 50 / 0.95 | doar mai stricte |
| `WAF_SHADOW_WINDOW_H` | 24 | fereastra minima de umbra |
| `WAF_SHADOW_MAX_UNKNOWN_HITS` | 0 | lovituri necunoscute tolerate |
| `WAF_IP_TTL_H` | 24 | expirarea regulilor pe IP |
| `WAF_WP_LOGIN_LIMIT_PER_MIN` / `WAF_RATE_LIMIT_PER_MIN` | 10 / 30 | limite pe minut |
| `WAF_MAX_PROPOSALS_PER_RUN` / `WAF_MAX_PROPOSALS_PER_DAY` | 10 / 30 | plafoane |
| `WAF_PROPOSAL_TTL_H` / `WAF_REJECT_COOLDOWN_H` | 168 / 168 | expirarea propunerii / nerepropunere |
| `WAF_HITS_LOOKBACK_H` | 168 | cat de departe se citesc loviturile |
| `WAF_CRS_ANOMALY_THRESHOLD` | 20 | pragul de anomalie CRS de pe tinta; daca e <= 5, CRS blocheaza deja SQLi/XSS libinjection (942100/941100) si nu se propun dubluri |
| `WAF_TARGETS` | gol | tinte afisate in /waf chiar fara reguli |
| `WAF_WEBROOT` | `/var/www/html` | radacina pentru caile YARA |

## Pasii omului (activare)

1. Pasul admin din `install.sh` (cu contul `elastic`): creeaza `soc-waf-rules` si cheia
   `ES_WAF_WRITER_API_KEY`; trece cheia in `soc.env`.
2. Reinstaleaza unitatea `soc-tier3` (pasul 5 `--waf`, cu `SHADOW_MODE=true`) si reporneste
   `label_ui` (pagina `/waf`).
3. Prima saptamana: flagurile raman `off`; omul aproba din `/waf` (umbra = `pass,log`, nu blocheaza).
4. Pe tinta: verifica `SecDataDir` (colectia `ip.` pentru limite; pe Debian/Ubuntu
   `modsecurity.conf-recommended` pune `/tmp/`) si ca includerea pachetului vine DUPA CRS.
   Tinta are acum `SecRuleEngine DetectionOnly`: pana la `On`, nici `enforce` nu blocheaza.
5. `AUTONOMY_WAF_SHADOW=on` doar dupa ce propunerile arata bine (umbra automata).
6. Blocare automata: `AUTONOMY_WAF_ENFORCE=on` SI scoaterea `SHADOW_MODE=true` de pe linia `--waf`
   din `deploy/soc-tier3.service` (decizie umana, nu a fost facuta). Pana la 50 de reguli judecate
   de om cu precizie mare, poarta ramane inchisa oricum.
7. Oprire de urgenta: `touch data/autonomy-waf.disabled` (opreste si livrarea).

## Verificat / neverificat

- Teste: 2242 passed, 1 skipped (baza 2149); lint-imports 8/8; `prompt_set=23664c93b9cd; la zi`.
- Configtest REAL intr-un container de unica folosinta (debian:stable-slim: apache2 2.4.71,
  libapache2-mod-security2 2.9.11, modsecurity-crs 3.3.7): `apache2ctl -t` -> `Syntax OK` pe toate
  sabloanele, in ambele moduri, cu CRS incarcat. Functional (CRS oprit, `SecRuleEngine On`):
  umbra -> 200 peste tot, fiecare id in jurnal; enforce -> 403 pe sqli (GET si POST), xss, cale
  (si `%2e`, `//`), prefix, UA (orice majuscule); SQLi pe alt argument -> 200; limita 3/min ->
  `200 200 200 403 403`; POST wp-login idem, xmlrpc pe acelasi contor, GET wp-login nenumarat; IP cu
  expirare viitoare -> 403, trecuta -> 200.
- NU s-a testat pe versiunea tintei (Ubuntu: ModSecurity 2.9.7, CRS 3.3.5) si nimic nu a rulat pe
  es-node-1 sau pe tinte. Indexul si cheia nu exista inca.

## Riscuri

- **Fals pozitive WordPress**: libinjection pe argumente care primesc legitim HTML/SQL (editor,
  comentarii, cautare) blocheaza utilizatori. Atenuare: regula e legata de cale + argument, umbra
  obligatorie, lovitura benigna opreste promovarea si retrage in enforce, `PROTECTED_PATHS`.
- **Interactiunea cu CRS**: regulile 901321 ale CRS fac si ele `initcol:ip=`; in ModSecurity 2 un
  al doilea `initcol` pe aceeasi colectie e ignorat, deci contoarele noastre traiesc in aceeasi
  colectie `ip` (nume de variabile unice `soc_waf_<id>`, fara coliziune; dedus, netestat cu CRS
  activ pe tinta). Ordinea includerii conteaza: pachetul se include dupa CRS. Regulile noastre de
  faza 1 blocheaza inaintea evaluarii scorului de anomalie CRS; cele de faza 2 (sqli/xss) pot fi
  precedate de blocarea CRS (949110), iar atunci lovitura apare sub id-ul CRS, nu al nostru.
- `CRS_SCANNER_TOKENS` e dedus din `scanners-user-agents.data` (CRS 3.3), neverificat pe tinta.
- `expirevar` e glisant: contorul expira la 60 s dupa ULTIMA cerere, nu e o fereastra fixa (mai
  strict decat "N pe minut").
- Loviturile sunt plafonate la 5000 de linii per rulare; trunchierea opreste promovarea automata.
- Alerte fara campuri web (`url.path`, `url.query`) nu dau propuneri de cale/argument, doar de IP.
- IP-urile necunoscute in umbra blocheaza promovarea automata (prudent, dar poate tine reguli bune
  in umbra la nesfarsit).
- Atacatorul din laborator are IP privat: nu se poate bloca pe IP (intentionat).

## De adaugat in documentatie (README / CLAUDE / DE_FACUT — nu s-au editat)

- README: sectiunea "Reguli WAF": `tier3.py --waf`, pagina `/waf`, indexul `soc-waf-rules`, cheia
  `ES_WAF_WRITER_API_KEY`, kill file-ul comun.
- CLAUDE.md: `soc-waf-rules` se scrie doar prin `store/writer.py`; id-urile 9290000–9299988;
  regulile se randeaza doar din catalog, niciodata text de la LLM.
- DE_FACUT: configtest pe versiunea tintei; verificarea `CRS_SCANNER_TOKENS`; scoaterea
  `SHADOW_MODE=true` de pe `--waf` (decizie umana); legatura `/waf` in meniul din `label_ui.html`.

## Note de integrare (faza 29)

- Sterge `tests/waf_conf_livrare.py` si fa testele sa importe `waf_conf` al agentului 4.
- Adaptorul (`tier3/waf_autonomy._framework`) foloseste `core.autonomy.decide(kind, env, *,
  kill_switch, evidence)`, `contracts.autonomy.AutonomyKind.WAF_ENFORCE`,
  `AutonomyOutcome.ALLOWED`, `EarnedEvidence(labels, correct, recent_contradictions, source)`,
  iar din rezultat `outcome`, `reason.value`, `wilson_lower`. Daca numele difera, se schimba doar
  `_framework()` / `gate()`.
- Agentul 4 citeste cu `ES_WAF_READER_API_KEY` (`store/waf_rules.active_for_target`).
- `deploy/install.sh`: blocul cheii e inaintea `soc-monitor` (ca sa nu se suprapuna cu agentul 4).

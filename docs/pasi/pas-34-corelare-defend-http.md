# Pas 34 — corelarea Elastic Defend <-> cererea HTTP (2026-12-10)

Ramura `faza-34-corelare-defend-http`, pornita din main @ 464facd (faza 33). Fara diacritice. NIMIC din
acest document nu a fost rulat pe gazde: Elastic nu exista inca (es-node-1 sters pe 2026-12-07), deci tot
ce urmeaza e verificat doar cu teste unitare pe documente sintetice in forma ECS.

Ce cere diagrama (`~/Arhitectura WAF Adaptiv.html`, pasul 3 din flux): "un eveniment Elastic Defend (de
exemplu `php-fpm -> sh`) e corelat cu request-ul HTTP care l-a produs, iar atacul care a trecut de WAF
devine o regula noua". Pana acum SOC-ul vedea procesul (podeaua "serverul web a pornit un proces",
`core/escalation.py`), dar decizia spre WAF Manager pleca doar din alertele WEB (cu `url.*`): un atac care
trecuse de WAF si pornise un shell nu ajungea niciodata la Manager, pentru ca alerta de proces nu are IP-ul
atacatorului si nici cererea.

## 1. Ce s-a facut

| Fisier | Ce |
|---|---|
| `elasticlab/core/web_correlation.py` | logica, PURA: declansatorul, interogarea, normalizarea cererilor, unirea audit + acces, scorul, decizia unique / ambiguous / none / no_logs |
| `config/web-correlation.yml` | gazdele, conturile -> domeniile si radacinile, motorul WAF, numele campurilor, ferestrele (identic cu `DEFAULT_CONFIG` din cod; un test le compara) |
| `elasticlab/ops/wafm_map.py` | `event_from_correlation`, `CORRELATED_RULE = soc-web-exec-correlated`; `build(..., correlations=)` |
| `elasticlab/ops/wafm_emit.py` | `correlations()`: o cautare per alerta de proces / fisier web din dovezi; `WAFM_CORRELATE`, `WAFM_MAX_CORRELATIONS_PER_RUN`, `WEB_CORRELATION_CONFIG` |
| `elasticlab/tier2/web_request.py` + `tier2/hunt_path.py` | faptele corelarii in contextul Tier 2 (`ctx["web_request"]`), cu `WEB_CORRELATION_T2=on` (implicit off) |
| `tests/test_web_correlation.py`, `tests/test_wafm_corelare.py` | 78 de teste noi |
| `soc.env.example` | variabilele noi |

### Declansatorii (alerta de proces sau de fisier, din dovezile verdictului)

- `exec`: procesul trece de aceeasi podea ca escaladarea, `web_exec_floor`: cont din `WEB_SVC_USERS`, nu
  prin sudo, parinte din `WEB_EXEC_PARENTS` (apache2, php-fpm8.3 / 7.2, nginx, caddy, sh / dash / bash) sau
  interpretorul aplicatiei doar pentru contul ei (`WEB_EXEC_PARENTS_BY_USER`: vampi -> python3.x,
  dvna -> node). Fara a doua lista de conturi: o schimbare in podea se vede si aici.
- `file_write`: un fisier de cod (`.php`, `.phtml`, `.phar`, `.js`, `.py`, `.sh`, ...) creat / modificat /
  redenumit de un cont web sub radacina unei aplicatii (`/var/www/wordpress`, `/var/www/dvwa`,
  `/var/www/drupal`, `/opt/dvna`, `/opt/vampi`): webshell scris in site.
- Doar gazdele din configurare (`srv-web1/2/3`): pe alte masini nu exista cereri HTTP de corelat.

### Corelarea

1. **Cautarea** (Query DSL, doar `term host.name` + `range @timestamp`, principiul 3): documentele HTTP ale
   gazdei in `[t - 15 s - 2 s, t + 5 s + 2 s]` (configurabil), cel mult 500 (`max_docs`). Calea, domeniul,
   User-Agent-ul nu intra in interogare: se filtreaza in cod.
2. **Normalizarea**: un document = o cerere (`url.path` sau `url.original` obligatoriu). Intervalul cererii:
   `event.start` / `event.end` daca exista; altfel `@timestamp` +- `event.duration` (nu stim daca motorul
   scrie inceputul, ca Apache, sau sfarsitul, ca Nginx / Caddy: intervalul le acopera pe amandoua).
3. **Unirea**: aceeasi cerere din auditul WAF si din logul de acces (acelasi IP, cale, interogare, domeniu,
   metoda, la cel mult 2 s) devine una: regulile din audit, codul din oricare, blocata daca oricare o arata
   blocata.
4. **Ce nu e plauzibil** (aplicatia nu a rulat-o sau nu e a ei): blocata de WAF (`waf.blocked`, sau 403 cu
   reguli lovite), 429 / 444 / 499, alt domeniu decat al contului / al radacinii fisierului, fisiere statice
   (GET fara interogare pe `.css`, `.js`, `.png`, ...). Contul serverului (www-data sub Nginx, caddy) serveste
   toate domeniile gazdei.
5. **Semnalele** (enumerari, ponderi in cod): `during` (+3, procesul a pornit in timpul cererii), `before`
   (+1), `write_method` (+2, POST / PUT / PATCH / DELETE), `upload` (+1; +3 la `file_write`),
   `shell_meta` (+3: `` ` ``, `$(`, `;`, `|`, `&&`, `\n` in valorile decodate), `code_inject` (+3:
   `system(`, `child_process`, `#post_render`, `<?php`, ...), `waf_rce_hits` (+3: CRS 932-934 lovite, dar
   cererea a trecut), `waf_hits` (+1), `status_2xx` / `status_5xx` (+1), `ip_burst` (+1: acelasi IP cu inca
   o cerere de scriere / tare), `domain_unknown` (-1). Tari: `shell_meta`, `code_inject`, `waf_rce_hits`,
   `upload` la `file_write`.
6. **Decizia** (codul, nu modelul):
   - o singura cerere plauzibila -> `unique` (cererea + IP-ul);
   - toate de la acelasi IP -> `unique` pe IP; cererea exacta doar daca e tare si are o marja de 3 fata de a
     doua (altfel IP-ul fara cerere);
   - IP-uri diferite: `unique` doar daca cea mai buna e tare, cea mai buna de la alt IP NU e tare, iar
     diferenta e >= 3 (o cerere obisnuita a unui utilizator nu poate fi facuta tare de atacator; IP-ul nu
     se poate falsifica pe TCP, iar `X-Forwarded-For` nu e de incredere in laborator);
   - altfel `ambiguous`; cautarea trunchiata (500 de documente) e tot `ambiguous`;
   - niciun document HTTP al gazdei in fereastra -> `no_logs` (agent / pipeline cazut?), documente dar
     nimic plauzibil -> `none`.

### Ce pleaca spre WAF Manager (emitatorul)

| Decizia verdictului (sau a omului) | unique | ambiguous | none / no_logs |
|---|---|---|---|
| Escalate | Escalate, `source.ip` + cererea (`url`, `http`, `user_agent`, `waf.engine`, `waf.blocked=false`, `waf.rule_ids`) | **Investigate**, `result=escalate-ambiguous`, fara IP si fara cerere | nicio decizie (motivul in metrici: `refused`) |
| Drop | Drop cu `source.ip` (Manager-ul retrage sustinerea `block_src_ip` pe gazda + IP) | Drop fara IP (retragere dupa `bucket_id`) | nicio decizie |
| Investigate | Investigate cu faptele | Investigate | nicio decizie |

In toate: `event.rule.name = soc-web-exec-correlated`, `event.attack.type = rce`, `event.@timestamp` =
momentul procesului, `event.alert` = alerta de proces, tehnicile verdictului + `T1190` + `T1059.004`
(exec) / `T1505.003` (fisier scris). `event_id = <verdict>:<alerta>` ca la faza 33 (alertele de proces nu
produceau decizii, deci nu exista coliziuni). Comanda procesului (`process.command_line`) NU pleaca.
`summary` e construit de cod din enumerari si numere.

### Tier 2 (`WEB_CORRELATION_T2=on`, implicit off)

Cand faptele de executie arata un proces web (podeaua), contextul Tier 2 primeste `web_request`:
`status`, `kind`, `candidates`, `distinct_ips`, `signals`, `attacker_ip_known` si, la `unique`,
`method`, `status_code`, `blocked_by_waf`, `waf_rules_hit`. **Nimic ales de atacator** (cale, interogare,
User-Agent, IP): proba de prompt injection din pasul 6.1 a aratat ca textul plantat muta verdictul.
Textul prompturilor nu s-a schimbat (`prompt_set=23664c93b9cd`); `HUNT_FACT_RULES` nu descrie inca noul
camp (o schimbare acolo cere poarta de versiune a prompturilor). Eroare ES -> `{"status": "error"}`.

Tier 3 nu s-a schimbat: incidentele grupeaza deja alertele pe gazda; cand exista date reale, legatura
proces -> IP atacator poate intra in gruparea incidentelor (faza urmatoare).

## 2. Campurile cerute din Elastic (pentru pipeline-uri si politica Fleet)

**Alertele de proces / fisier** (Elastic Defend + regulile EQL ale SOC-ului, in `.alerts-security.alerts-*`):
`host.name` (litere mici, ca in configurare: `srv-web1/2/3`), `user.name`, `process.name`,
`process.parent.name` (sau `process.parent.executable`), `user.Ext.real.name` (la sudo),
`event.category` (`process` / `file`), `event.type` / `event.action` (la fisiere: `creation`,
`modification`, `rename`, ...), `file.path`, `file.extension`, `kibana.alert.original_time` / `@timestamp`.
Politica Defend pe Web1-3: evenimente de **proces** si de **fisier** pornite (fisierele din radacinile de
mai sus; implicit Defend le are).

**Documentele HTTP** (in `logs-*`; auditul WAF si logul de acces, pe toate trei motoarele):

| Camp | Obligatoriu | Nota |
|---|---|---|
| `@timestamp` | da | momentul cererii (inceputul sau sfarsitul) |
| `host.name` | da | acelasi nume ca la Defend (agentul il pune) |
| `url.path` (sau `url.original`) | da | fara el documentul nu e o cerere |
| `url.domain` | da pe srv-web2 si srv-web3 | vhost-ul (`dvwa.licenta.dev`, ...): din antetul Host sau din numele fisierului de log; fara el gazdele cu doua aplicatii nu se pot separa (semnalul `domain_unknown`) |
| `source.ip` | da | IP-ul clientului de pe conexiune (nu `X-Forwarded-For`); IPv4 mapat in IPv6 e acceptat |
| `url.query` | recomandat | sau in `url.original` |
| `http.request.method`, `http.response.status_code` | da | |
| `waf.blocked` | da in audit | `true` cand WAF-ul a refuzat cererea (interventie / 403 de la motor) |
| `waf.rule_ids` | da in audit | lista de intregi: ModSecurity 2 din `[id "..."]`, ModSecurity 3 din `messages[].details.ruleId`, Coraza din `[id "..."]` din `messages[].error_message` |
| `user_agent.original` | recomandat | ajunge doar in decizie, ca fapt ECS |
| `http.request.mime_type` | recomandat | Content-Type-ul cererii; `multipart/form-data` = upload |
| `event.start` / `event.end` sau `event.duration` | optional | intervalul cererii (ns pentru `duration`) |
| `event.dataset` | optional | doar informativ |

Daca pipeline-urile pun valorile in alte campuri, se schimba `fields:` din `config/web-correlation.yml`
(nu codul). Aceeasi cerere poate aparea de doua ori (audit + acces): codul le uneste.

## 3. Ce trebuie si in WAF Manager

Manager-ul recunoaste faptele de atac dupa id-urile CRS si dupa numele regulilor SOC
(`src/catalog.rs::rule_name_kind`). `soc-web-exec-correlated` **nu e inca in lista**: fara el, un Escalate
corelat e `skipped` ("fara fapte de atac recunoscute") daca cererea nu are si id-uri CRS 932-934. Schimbarea
(depozitul `waf-manager`, o linie + test, apoi binarul nou pe Srv-Mgmt):

    "soc-web-exec-correlated" => Some(AttackKind::Rce),

Din catalog, un Escalate `rce` produce doar `block_src_ip` (in `shadow`, 24 h): exact raspunsul potrivit
pentru un atac care a trecut de WAF (nu exista o semnatura de continut sigura).

## 4. Activarea, dupa Elastic (omul)

1. Pipeline-urile si politica Fleet (lab-ops/elastic) produc campurile din sectiunea 2. Proba, din Kibana /
   Dev Tools: o cerere DVWA Command Injection trimisa prin VPN (peer-ul `redteam`) apare in `logs-*` cu
   `host.name`, `url.domain = dvwa.licenta.dev`, `source.ip = 10.8.0.x`; alerta Defend `php-fpm8.3 -> sh`
   apare in `.alerts-security.alerts-*` cu `user.name = dvwa`.
2. `ES_READER_API_KEY` (emitatorul) si `ES_API_KEY` (Tier 2) au `read` pe `logs-*` (pe noul Elastic cheile
   se creeaza din nou; `deploy/install.sh verify` nu verifica inca `logs-*` pentru cheia de citire).
3. Schimbarea din WAF Manager (sectiunea 3), instalata.
4. Emitatorul in `WAFM_EMIT=shadow` (corelarea e pornita implicit, `WAFM_CORRELATE=on`):
   `python -m elasticlab.ops.wafm_emit --plan` dupa un atac de proba trebuie sa arate decizia cu
   `rule.name = soc-web-exec-correlated` si `source.ip` = IP-ul peer-ului VPN. Refuzurile apar in
   `soc-metrics` (`type=wafm_emit`, `wafm.refused`): "fara loguri HTTP ale gazdei" = pipeline / agent.
5. `WEB_CORRELATION_T2=on` DOAR dupa poarta harness dev (atinge intrarea modelului Tier 2).

Oprirea: `WAFM_CORRELATE=off` (emitatorul revine la comportamentul fazei 33), `WEB_CORRELATION_T2=off`.

## 5. Verificari pe ramura

- **2818 teste trec, 5 sarite** (inainte 2740 + 78 noi); import-linter 8/8; `prompt_set=23664c93b9cd`
  neschimbat.
- Testele noi: declansatorii pe toate tintele (si negativele: root, sudo, interpretorul altei aplicatii,
  gazda care nu e tinta, fisier citit, fisier in afara radacinii); unirea audit + acces; cele trei motoare;
  blocate / 429 / statice / alt domeniu; unique, dominant, acelasi IP, ambiguu, trunchiat, fara loguri;
  decalajul de ceas si durata; prompt injection (text in URL / UA si un `client.ip` mincinos nu schimba
  starea, IP-ul sau faptele, iar faptele Tier 2 nu contin nimic ales de atacator); configurarea (fisierul
  din repo = implicitul, valori invalide refuzate); maparea spre `waf-decision/1` validata si cu schema JSON
  a Manager-ului; emitatorul pe un Elasticsearch fals (umbra, `off`, fara loguri, configurare invalida,
  eroare ES vizibila).

## 6. Riscuri ramase

- **Nimic nu e probat pe date reale**: formele exacte ale documentelor vin din pipeline-urile inca nescrise.
  Primul lucru dupa Elastic: pasul 4.1 + `--plan`.
- Corpul cererilor POST nu e in loguri (DVWA Command Injection trimite `ip=...;id` in corp): semnalele tari
  lipsesc atunci, iar cu doua IP-uri active in aceeasi fereastra rezultatul e `ambiguous` (Investigate).
  E alegerea conservatoare; un utilizator legitim nu poate fi blocat din greseala.
- Un atacator care trimite cereri de la mai multe IP-uri in aceeasi fereastra face corelarea ambigua
  (Investigate pentru om), nu o pacaleste sa blocheze alt IP.
- Ferestrele (15 s inainte, 5 s dupa) sunt alese, nu masurate. Se ajusteaza din configurare dupa primele
  atacuri reale.
- Poarta harness DATORATA pentru `WEB_CORRELATION_T2=on` (DE_FACUT.md, sectiunea 2).

# Pas 29 — livrarea regulilor WAF pe tinte (waf-livrare)

> **Scos in faza 33 (2026-12-09).** Codul descris aici (generarea / livrarea regulilor WAF din SOC) a fost
> sters; regulile le face WAF Manager-ul, iar SOC-ul ii trimite decizii (`docs/pasi/pas-33-emitator-waf.md`).
> Documentul ramane ca istoric; codul e in git (inainte de commitul 0164385).

Scris 2026-12-04, ramura `faza-29-waf-livrare` (pe `faza-29-baza`). Agentul 4 din 5. Fara diacritice.
NIMIC din acest document nu a fost rulat pe gazde: comenzile de mai jos sunt pentru OM.

Scopul omului: WAF-uri (ModSecurity 2 + OWASP CRS pe Apache) pe TOATE tintele, care primesc reguli
generate de SOC, ca atacatorii sa nu mai intre. Agentul 3 (waf-generare) produce regulile si ciclul
lor de viata in indexul `soc-waf-rules`; aici e LIVRAREA lor pe tinte, scriptul de pe tinta si
onboarding-ul lui Srv-Web1. Contractul comun: `elasticlab/contracts/waf.py`.

## 1. Ce s-a facut

| Fisier | Rol |
|---|---|
| `config/targets.yml` | tintele (nume, IP intern, cont SSH, `waf: modsecurity2`, `enabled`, `never_block`); srv-web1 cu `enabled: false`, srv-web2/3 exemple comentate |
| `elasticlab/ops/targets.py` | incarcatorul (Pydantic, extra=forbid): nume unic + TARGET_RE, IP valid, "all" rezervat; `expand()` = difuzarea "all" la tintele activate; CLI `never-block <tinta>` |
| `elasticlab/ops/waf_conf.py` | functii pure: lista ALBA a textului ModSecurity (`validate_conf`), retrogradarea validata la pass,log (`downgrade`), compunerea (`join_rules`) |
| `elasticlab/ops/waf_push.py` | livrarea: pachet per tinta, serial, sha, SSH cu comanda fortata, audit, metrici, kill switch, canarul de test |
| `deploy/soc-waf-push.service` + `.timer` | la 5 minute pe es-node-1; `SHADOW_MODE=true` fortat in ExecStart; OnFailure -> soc-notify-failure@ |
| `deploy/targets/waf/soc-waf-apply` | scriptul de pe tinta (Python 3 stdlib, root prin sudo, comanda fortata): validare, scriere atomica, configtest, reload, revenire, kill switch local, NDJSON |
| `deploy/targets/waf/install.sh` | instalarea pe tinta (POSIX sh, root, OMUL): copie de siguranta, cont soc-waf, sudoers, authorized_keys, fisierele SOC, preambulul never_block |
| `deploy/targets/waf/soc-crs-enforce.conf` | tranzitia la `SecRuleEngine On` cu CRS practic neblocant (prag 10000) si senzorul pastrat |
| `deploy/install.sh` | blocuri `faza 29 (waf-livrare)`: cheia `soc-waf-reader` la `admin`, `WAF_PUSH=off` la `config`, verificari la `verify` (unitatea si timerul se instaleaza deja de pasul `systemd`, care ia toate `deploy/soc-*.service/.timer`) |
| `soc.env.example` | sectiunea faza 29 (waf-livrare) |
| `elasticlab/contracts/waf.py` | EXTINS compatibil: `WafApplyResult.outcome` + `rejected_invalid`, `rejected_serial`, `rejected_target`; camp optional `detail`; `serial` `ge=0` (0 = pachet necitibil) |
| `tests/test_waf_targets.py`, `test_waf_conf.py`, `test_waf_push.py`, `test_waf_apply.py` | 118 teste noi |

### Fluxul

```
soc-waf-rules (agentul 3) --ES_WAF_READER_API_KEY--> waf_push (es-node-1, la 5 min)
   per tinta activata: reguli shadow+enforce ale ei + "all", neexpirate, rule_sha256 verificat
   conf_text = rule_text in ordinea rule_id, retrogradat pass,log (shadow mereu; tot, cat SHADOW_MODE)
   validat cu lista alba a tintei; serial (data/waf-push-state.json); bundle_sha256
   audit "intent" (soc-audit) -> ssh -i ~/.ssh/soc-waf-push soc-waf@<ip>  (stdin = WafBundle JSON)
        tinta: authorized_keys forteaza `sudo -n /usr/local/sbin/soc-waf-apply` (from=192.168.10.121)
        soc-waf-apply: schema, tinta, sha, lista alba, serial -> /etc/modsecurity/soc/soc-waf.conf
                       configtest -> reload (revenire la esec) -> /var/log/soc/waf-apply.ndjson (Fleet)
   <- WafApplyResult (o linie JSON) -> audit "result" + data/waf-push-state.json; metrici soc-metrics
```

## 2. Decizii (si alternativa respinsa)

- **Comanda fortata + sudo ingust**, nu root direct. Cont de sistem `soc-waf` (parola blocata);
  authorized_keys (al lui root, needitabil de cont) cu `command="/usr/bin/sudo -n /usr/local/sbin/soc-waf-apply",from="192.168.10.121",no-pty,...,restrict`;
  sudoers: `soc-waf ALL=(root) NOPASSWD: /usr/local/sbin/soc-waf-apply ""` (`""` = fara argumente).
  sudo reseteaza mediul, deci nici o variabila de la SOC nu ajunge la script. Respins: cheie in
  `/root/.ssh/authorized_keys` (cere `PermitRootLogin forced-commands-only`, schimbare in sshd_config).
- **Pachetul pe stdin, fara comanda SSH**: SOC-ul nu trimite nicio comanda; `SSH_ORIGINAL_COMMAND`
  e ignorat. Pachetul e date (JSON) validate pe tinta.
- **Scriptul tintei in Python 3 stdlib**, nu sh: validarea JSON + lista alba e mult mai sigura asa.
  Validatorul e COPIAT identic intre `ops/waf_conf.py` si `soc-waf-apply` (marcajele VALIDATOR); un
  test verifica identitatea caracter cu caracter (ca `reader.py` <-> `soc-reader-gate`). Respins:
  un modul comun instalat pe tinta (al doilea fisier de intretinut pe fiecare tinta).
- **Lista ALBA de actiuni si operatori**, mai stricta decat cerinta minima (doar SecRule/SecAction,
  id-uri in interval): fara `ctl`, `exec`, `allow`, `skip/skipAfter`, `setenv`, `redirect`, `proxy`;
  `setvar/expirevar` doar pe `ip|tx|global.soc_*`; `initcol` doar `ip=%{REMOTE_ADDR}`/`global=global`;
  operatori fara `@inspectFile`, `@rbl`, fisiere externe; `SecAction` nu poate bloca (ar bloca TOT
  traficul). Motiv: un SOC compromis sau un randator gresit nu poate opri CRS-ul, schimba pragurile
  lui, rula programe pe tinta sau bloca neconditionat. Respins: doar lista de directive (un
  `ctl:ruleEngine=Off` intr-un SecRule ar fi trecut).
- **Sub-intervalul tintei**: id-urile livrabile sunt 9290000–9299989. 9299990–9299999 sunt ale tintei
  (9299999 preambulul never_block, 9299998 regula senzorului din soc-crs-enforce.conf); 9299989 e
  canarul de test. Altfel un pachet ar putea lovi un id existent (configtest esuat la fiecare livrare).
- **Retrogradarea (SHADOW_MODE) ca transformare validata pe text**: API-ul randatorului agentului 3 nu
  exista in aceasta ramura, deci `waf_conf.downgrade` transforma `rule_text`: in regulile de inceput
  care blocheaza, deny/drop/block -> pass, scoate `status:`, nolog -> log (+ log daca lipseste);
  regulile care nu blocau raman EXACT cum sunt. Invariante verificate: aceleasi id-uri in aceeasi
  ordine, acelasi numar de directive, nicio regula care blocheaza, textul trece lista alba. Se aplica
  MEREU regulilor in starea shadow (plasa de siguranta) si TUTUROR cat SHADOW_MODE != "false".
  `rules[*].rule_text`/`rule_sha256` din pachet raman cele din soc-waf-rules (verificabile); doar
  `conf_text` e retrogradat. DE INTEGRAT cu agentul 3 (vezi sectiunea 6).
- **Serial**: creste doar cand se schimba continutul (sha256 al conf_text); se scrie in stare INAINTE
  de livrare (un serial nu se refoloseste pentru alt continut). Tinta: serial mai mic = respins;
  acelasi serial + alt continut = respins; acelasi serial + acelasi continut = `unchanged` (reluare).
- **Kill switch global** (`data/autonomy-waf.disabled`): pachet GOL pe tintele activate pe care SOC-ul
  a pus ceva, in ORICE mod (chiar `WAF_PUSH=off` sau `shadow`): retragerea propriilor reguli e directia
  sigura. Nu citeste Elasticsearch (merge si cu ES cazut); fara audit tot livreaza golul (si esueaza
  vizibil). Respins: kill switch doar in modul on (ar fi lasat reguli pe tinte dupa `WAF_PUSH=off`).
- **Fara audit nu se livreaza** (in afara golului): fiecare livrare are un document `intent` inainte si
  `result` dupa in soc-audit (type=waf_push). O livrare cu reguli care BLOCHEAZA aplicata cu succes
  trimite si un pointer pe Discord (cel mult unul pe ora per tinta).
- **Erorile nu se ascund**: hash gresit, text nepermis, document nevalid in soc-waf-rules, citire
  trunchiata (> 5000 reguli active), SSH, raspuns necitibil, rezultat respins, audit sau metrici
  nescrise -> cod 1 -> soc-notify-failure@. Un pachet refuzat lasa tinta pe pachetul ANTERIOR (nu
  livram pachete partiale). Kill switch-ul local al tintei NU e esec (e decizia omului acolo).
- **Regulile expirate** (`expires_at <= acum`) nu se livreaza, chiar daca starea din index n-a fost
  inca actualizata (blocarea pe IP are TTL obligatoriu).
- **Citirea**: o cheie NOUA, ingusta, `ES_WAF_READER_API_KEY` (cheia `soc-waf-reader`: `read` +
  `view_index_metadata` doar pe `soc-waf-rules`). Respins: extinderea `ES_READER_API_KEY` (citire larga).
  Interogare `terms` pe `state` (parametrizata, fara text din telemetrie). Campurile din document care
  nu sunt in WafRule (ex. `@timestamp`) sunt ignorate; restul trece prin `WafRule` (extra=forbid).
- **Preambulul never_block** e generat LA INSTALARE pe tinta (din `config/targets.yml`), nu livrat in
  pachete: `SecRule REMOTE_ADDR "@ipMatch <lista>" "id:9299999,phase:1,pass,nolog,t:none,ctl:ruleRemoveById=9290000-9299989"`,
  incarcat inaintea fisierului SOC. Un pachet nu poate scoate o sursa din never_block.
- **WAF_TARGETS_CONFIG** (nu `_FILE`): fisierul de configurare e doar citit, in afara data/ (testul
  `test_caile_de_stare_documentate_sunt_sub_data` cere ca `*_FILE` sa fie sub data/).

## 3. Variabile noi (soc.env)

| Variabila | Implicit | Rol |
|---|---|---|
| `WAF_PUSH` | `off` | off = nimic; shadow = construieste + audit `would_push`; on = livreaza |
| `ES_WAF_READER_API_KEY` | — | citire soc-waf-rules (o creeaza `deploy/install.sh admin`) |
| `WAF_TARGETS_CONFIG` | `config/targets.yml` | fisierul tintelor |
| `WAF_PUSH_KEY` | `~/.ssh/soc-waf-push` | cheia SSH dedicata |
| `WAF_KILL_FILE` | `data/autonomy-waf.disabled` | kill switch global (pachet gol) |
| `WAF_PUSH_STATE` | `data/waf-push-state.json` | serialul si ce a confirmat fiecare tinta |
| `SHADOW_MODE` | fortat `true` in ExecStart | `false` (schimbat de OM in unitate) = regulile enforce devin deny |

Pe tinta: `/etc/soc/waf-target` (numele), `/etc/soc/waf-disabled` (kill switch local),
`/var/lib/soc-waf/state.json` (ultimul serial), `/var/log/soc/waf-apply.ndjson` (rezultatele).

## 4. Activarea (ordinea)

O actiune reala (deny pe tinta) cere TOATE: `SHADOW_MODE=false` in ExecStart-ul unitatii (OMUL),
`WAF_PUSH=on`, regula in starea `enforce` (promovata de om sau de autonomia castigata, agentul 3),
fara `data/autonomy-waf.disabled`, fara `/etc/soc/waf-disabled` pe tinta, si `SecRuleEngine On` pe tinta.

1. **off** (implicit dupa `install.sh config`). Nimic nu se citeste, nimic nu pleaca.
2. **shadow**: `WAF_PUSH=shadow` in soc.env (timerul il citeste la rularea urmatoare, fara repornire).
   In Kibana, soc-audit `type:waf_push and action_result:would_push`: ce pachet AR pleca, cu
   `waf.rule_ids` si `waf.blocking_ids`. soc-metrics `type:waf_push` la fiecare rulare.
3. **on, cu SHADOW_MODE fortat** (unitatea asa cum e in depozit): regulile ajung pe tinta DOAR pass,log
   (masoara loviturile in error.log-ul Apache, fara blocare). Dupa testul capat la capat (sectiunea 5.8).
4. **Motorul On pe tinta** (sectiunea 5.9): CRS ramane neblocant (prag 10000), regulile SOC tot pass,log.
5. **deny**: OMUL schimba in `deploy/soc-waf-push.service` `SHADOW_MODE=true` -> `SHADOW_MODE=false`,
   commit, `bash deploy/install.sh systemd` (sau `sudo install -m 644 deploy/soc-waf-push.service /etc/systemd/system/ && sudo systemctl daemon-reload`).
   De acum regulile `enforce` sunt `deny`; fiecare pachet aplicat cu reguli care blocheaza trimite un
   pointer pe Discord.

## 5. Onboarding Srv-Web1 (comenzi pentru OM, NEexecutate)

Stare presupusa: Srv-Web1 192.168.10.170 (flotant 172.30.6.249), Ubuntu cu Apache + ModSecurity
DetectionOnly + WordPress, baza pe Srv-DB 192.168.20.108; cont de administrare cu sudo (mai jos `<admin>`).
Daca Srv-Web1 NU e Ubuntu 24.04, versiunile fixate din deploy/web-prod/modsecurity/install.sh nu se potrivesc.

### 5.1 Security group (de pe statia cu `openstack`, credentialul de aplicatie)

```
openstack server show Srv-Web1 -c security_groups -c addresses
# grupul tintei (mai jos <sg-web1>, ex. server-web1): SSH DOAR de la es-node-1
openstack security group rule create --ingress --ethertype IPv4 --protocol tcp --dst-port 22 \
    --remote-ip 192.168.10.121/32 --description "soc-waf-push de la es-node-1" <sg-web1>
openstack security group rule list <sg-web1>
# es-sg (es-node-1): agentul de pe Srv-Web1 trebuie sa ajunga la Fleet (8220) si ES (9200)
openstack security group rule list es-sg
# daca lipsesc (nu exista deja o regula pentru 192.168.10.0/24):
openstack security group rule create --ingress --protocol tcp --dst-port 8220 --remote-ip 192.168.10.170/32 es-sg
openstack security group rule create --ingress --protocol tcp --dst-port 9200 --remote-ip 192.168.10.170/32 es-sg
```

Si pe Srv-Web1, daca are firewall local (ufw/nft): `sudo ufw allow from 192.168.10.121 to any port 22 proto tcp`.

### 5.2 Elastic Agent pe Srv-Web1 (Fleet de pe es-node-1)

In Kibana -> Fleet -> Agent policies: politica web (cea a fostului web-prod; daca nu mai exista,
o politica noua `srv-web` cu integrarile System, Apache (access + error, care aduc mesajele
ModSecurity in `logs-apache.error-*`), Auditd Manager si Custom Logs). In politica, integrarea
**Custom Logs** pentru rezultatele livrarii:
- Log file path: `/var/log/soc/waf-apply.ndjson`
- Dataset name: `soc.waf_apply`
- Custom configurations: procesorul `decode_json_fields` pe `message`, target `""`, `add_error_key: true`
  (ca la `soc.sbom`, docs/pasi/pas-01.md). Rezultat: `logs-soc.waf_apply-default`.
Fleet -> Enrollment tokens -> tokenul politicii.

```
ssh <admin>@172.30.6.249
cd /tmp
curl -LO https://artifacts.elastic.co/downloads/beats/elastic-agent/elastic-agent-9.5.1-linux-x86_64.tar.gz
curl -LO https://artifacts.elastic.co/downloads/beats/elastic-agent/elastic-agent-9.5.1-linux-x86_64.tar.gz.sha512
sha512sum -c elastic-agent-9.5.1-linux-x86_64.tar.gz.sha512
tar xzf elastic-agent-9.5.1-linux-x86_64.tar.gz
cd elastic-agent-9.5.1-linux-x86_64
sudo ./elastic-agent install --url=http://192.168.10.121:8220 --enrollment-token=<TOKEN> --insecure
sudo elastic-agent status
exit
```

Agentul trebuie sa fie 9.5.1 (acelasi cu Fleet Server; un agent mai nou nu se inroleaza, docs/migrare.md).
In host.name va aparea numele gazdei (ex. `srv-web1`), NU `web-prod` (vezi sectiunea 8).

### 5.3 ModSecurity ca senzor (Srv-Web1 are deja DetectionOnly)

```
scp ~/lab/deploy/web-prod/modsecurity/soc-crs-tuning.conf <admin>@172.30.6.249:/tmp/
ssh -t <admin>@172.30.6.249 '
  sudo cp -a /etc/modsecurity /root/soc-pre-tuning-$(date -u +%Y%m%dT%H%M%SZ) &&
  grep -h "^SecRuleEngine\|^Include\|IncludeOptional" /etc/modsecurity/*.conf /etc/apache2/mods-enabled/security2.conf;
  sudo install -o root -g root -m 644 /tmp/soc-crs-tuning.conf /etc/modsecurity/soc-crs-tuning.conf &&
  sudo apachectl configtest && sudo systemctl reload apache2'
```

Verificare (dupa cateva minute): in Kibana `logs-apache.error-*` cu `host.name: srv-web1` si mesaje
`ModSecurity`. Daca `id:900000`/`900110` sunt deja definite in alt fisier, configtest spune "duplicate id":
scoate-le de acolo sau nu instala fisierul (si spune-mi).

### 5.4 Cheia SSH pe es-node-1 (contul tiberiu)

```
ssh-keygen -t ed25519 -N '' -C soc-waf-push@es-node-1 -f ~/.ssh/soc-waf-push
chmod 600 ~/.ssh/soc-waf-push
scp ~/.ssh/soc-waf-push.pub <admin>@172.30.6.249:/tmp/soc-waf-push.pub
```

Cheia PRIVATA ramane doar pe es-node-1 (R16: pe tinta ajunge doar cea publica).

### 5.5 Scriptul de aplicare pe Srv-Web1

```
cd ~/lab
python -m elasticlab.ops.targets never-block srv-web1      # ex.: 192.168.10.121,127.0.0.1,::1
scp -r deploy/targets/waf <admin>@172.30.6.249:/tmp/soc-waf
ssh -t <admin>@172.30.6.249 'sudo sh /tmp/soc-waf/install.sh srv-web1 /tmp/soc-waf-push.pub 192.168.10.121 "<lista de mai sus>" && rm -rf /tmp/soc-waf /tmp/soc-waf-push.pub'
```

Scriptul face intai copia `/root/soc-pre-waf-<data>` (apache2 + modsecurity), apoi contul, sudoers
(verificat cu `visudo -c`), authorized_keys, `/etc/modsecurity/soc/`, includerea, configtest si reload.
Nu schimba `SecRuleEngine`. Daca sshd are `AllowUsers`/`AllowGroups`, adauga `soc-waf` acolo.

### 5.6 known_hosts pe es-node-1 (StrictHostKeyChecking=yes: nicio cheie acceptata tacut)

```
# pe Srv-Web1 (consola OpenStack sau sesiunea de admin): amprenta reala
sudo ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
# pe es-node-1: aceeasi amprenta?
ssh-keyscan -t ed25519 192.168.10.170 2>/dev/null | tee /tmp/web1.key | ssh-keygen -lf -
cat /tmp/web1.key >> ~/.ssh/known_hosts && rm /tmp/web1.key     # DOAR daca amprentele coincid
```

### 5.7 Cheia de citire si modul shadow (es-node-1)

```
cd ~/lab
bash deploy/install.sh admin        # OMUL, contul elastic: creeaza soc-waf-reader -> ES_WAF_READER_API_KEY
bash deploy/install.sh config       # pune WAF_PUSH=off daca lipseste
bash deploy/install.sh systemd      # OMUL, sudo: instaleaza si porneste soc-waf-push.timer
```

Apoi in `config/targets.yml`: `enabled: true` la srv-web1 (commit; productia se aduce pe commit cu
`install.sh checkout`), si `WAF_PUSH=shadow` in soc.env. Verificare:

```
cd ~/lab && set -a && . ./soc.env && set +a              # aceleasi variabile ca serviciul
venv/bin/python -m elasticlab.ops.waf_push --plan        # ce AR livra acum (fara stare/audit/livrare)
journalctl -u soc-waf-push -n 20 --no-pager
```

### 5.8 Test capat la capat, sigur (cu WAF_PUSH=shadow, ca timerul sa nu suprascrie canarul)

Canarul = o singura regula pe calea inofensiva `/soc-waf-canar-test` (id 9299989), livrata prin
aceeasi cale (aceeasi stare/serial, audit cu `waf.canary: true`). E actiunea OMULUI din linia de
comanda: nu cere `WAF_PUSH=on` si nici `enabled: true`.

```
cd ~/lab && set -a && . ./soc.env && set +a
# 1) pachet gol (verifica SSH, sudo, scriptul, configtest, reload, raspunsul)
venv/bin/python -m elasticlab.ops.waf_push --canar srv-web1 --mod gol
# 2) canar pass,log
venv/bin/python -m elasticlab.ops.waf_push --canar srv-web1 --mod log
```

De pe o statie care NU e in never_block (ex. calculatorul omului, prin flotant):
`curl -s -o /dev/null -w '%{http_code}\n' http://172.30.6.249/soc-waf-canar-test` -> 404 (WordPress),
iar in `logs-apache.error-*`: `ModSecurity` + `id "9299989"` + `SOC WAF canar`. Acelasi curl de pe
es-node-1 (in never_block) NU trebuie sa produca linia (preambulul 9299999 functioneaza).
Pe tinta: `sudo tail -3 /var/log/soc/waf-apply.ndjson` (outcome applied) si in Kibana
`logs-soc.waf_apply-*`; in soc-audit `type:waf_push and waf.canary:true`.

```
# 3) canar deny: cere motorul On (5.9) — in DetectionOnly nici deny nu blocheaza
SHADOW_MODE=false venv/bin/python -m elasticlab.ops.waf_push --canar srv-web1 --mod deny
#    curl de pe statia omului -> 403; de pe es-node-1 -> 404 (never_block)
# 4) curatenie
venv/bin/python -m elasticlab.ops.waf_push --canar srv-web1 --mod gol
```

Fara `SHADOW_MODE=false`, `--mod deny` e livrat retrogradat (pass,log) si scriptul o spune.

### 5.9 Motorul On pe Srv-Web1 (CRS ramane neblocant)

`soc-crs-enforce.conf` INLOCUIESTE `/etc/modsecurity/soc-crs-tuning.conf` (aceleasi id-uri 900000/900110):
motorul On, pragurile CRS 10000 (CRS nu mai blocheaza WordPress), mesajul senzorului "Inbound Anomaly
Score Exceeded" pastrat de regula 9299998 (faza 5, pass, de la scorul 20, acelasi text pe care il
cauta regula Kibana soc-modsec-anomaly), iar regulile 200002/200003/200004 din modsecurity.conf (corp
neparsabil, multipart) trecute pe pass in tranzitie.

```
scp ~/lab/deploy/targets/waf/soc-crs-enforce.conf <admin>@172.30.6.249:/tmp/
ssh -t <admin>@172.30.6.249 '
  sudo cp -a /etc/modsecurity /root/soc-pre-engine-on-$(date -u +%Y%m%dT%H%M%SZ) &&
  sudo install -o root -g root -m 644 /tmp/soc-crs-enforce.conf /etc/modsecurity/soc-crs-tuning.conf &&
  sudo apachectl configtest && sudo systemctl reload apache2 &&
  grep -h "^SecRuleEngine" /etc/modsecurity/*.conf'
```

Ultima linie afisata trebuie sa fie `SecRuleEngine On` (fisierele se incarca alfabetic; ultima directiva
castiga). Verificare: navigarea normala pe WordPress (login, admin, incarcare media) merge; in
error.log apar in continuare avertismentele CRS, dar nicio cerere nu primeste 403 de la CRS.

### 5.10 Activarea

Dupa 5.8 + 5.9 (si cateva zile de `WAF_PUSH=on` cu SHADOW_MODE fortat, ca regulile sa-si masoare
loviturile): `WAF_PUSH=on` in soc.env; apoi, separat, decizia omului pentru deny (sectiunea 4, pasul 5).

## 6. Revenire

| Ce | Cum | Efect |
|---|---|---|
| Scoate TOATE regulile SOC de pe toate tintele | `touch ~/lab/data/autonomy-waf.disabled` | pachet gol la rularea urmatoare (<= 5 min); in orice mod |
| Opreste livrarea (regulile raman pe tinte!) | `WAF_PUSH=off` in soc.env | nimic nou nu pleaca |
| Doar deny -> pass,log | `SHADOW_MODE=true` inapoi in unitate + reinstalare | pachet nou retrogradat |
| Pe tinta, imediat, fara SOC | `sudo touch /etc/soc/waf-disabled && echo '{}' \| sudo /usr/local/sbin/soc-waf-apply` | fisierul SOC gol, reload; orice pachet ulterior e ignorat pana la `rm` |
| CRS/motor inapoi in DetectionOnly | `sudo install -m 644 <copia din /root/soc-pre-engine-on-*>/modsecurity/soc-crs-tuning.conf /etc/modsecurity/ && sudo apachectl configtest && sudo systemctl reload apache2` | nimic nu mai blocheaza |
| Dezinstalare completa pe tinta | `sudo rm /etc/modsecurity/soc-waf-include.conf && sudo apachectl configtest && sudo systemctl reload apache2 && sudo rm -r /etc/modsecurity/soc /etc/sudoers.d/soc-waf /usr/local/sbin/soc-waf-apply /etc/soc/waf-target && sudo userdel -r soc-waf` | tinta ca inainte (copia: /root/soc-pre-waf-*) |
| Cheia SOC | pe tinta `sudo rm /var/lib/soc-waf/.ssh/authorized_keys`; pe es-node-1 `rm ~/.ssh/soc-waf-push*` | livrarea imposibila |
| Dezactivarea unei tinte | INTAI pachet gol (`--canar <tinta> --mod gol` sau kill switch), APOI `enabled: false` | kill switch-ul global atinge doar tintele activate |

Serial pierdut (ex. `data/waf-push-state.json` sters) -> tinta raspunde `rejected_serial` ("serial N,
ultimul aplicat M"). Repara: in `data/waf-push-state.json`, la tinta, `"serial": M` si `"sha": null`
(urmatorul pachet ia M+1); sau, pe tinta, `sudo rm /var/lib/soc-waf/state.json` (anuleaza protectia la
reluare o data).

## 7. De integrat cu agentul 3 (waf-generare) — DE VERIFICAT la contopire

1. **Id-uri**: generarea aloca DOAR 9290000–9299988. 9299989 = canarul; 9299990–9299999 = ale tintei.
   Un `rule_text` cu mai multe directive (ex. PROTECT_WP_LOGIN: initcol + numarare + blocare) are nevoie
   de un id per regula de inceput; continuarile de `chain` nu au id. Toate trebuie sa fie unice in
   pachetul TINTEI (inclusiv cu regulile "all").
2. **Lista alba**: randatorul trebuie sa produca doar ce trece `ops/waf_conf.validate_conf`. In special:
   contoarele `setvar/expirevar` pe `ip.soc_*` (sau tx/global), `initcol:ip=%{REMOTE_ADDR}`; fara `ctl`,
   `skipAfter`, `allow`; `SecAction` doar pass. Un test simplu la integrare: pentru fiecare sablon,
   `validate_conf(randeaza(...))` si `downgrade(randeaza(..., mode=enforce))`.
3. **Retrogradarea**: aici e o transformare pe text (validata). Daca randatorul ofera `mode=shadow`,
   echivalenta trebuie verificata: `downgrade(randeaza(enforce))` ~ `randeaza(shadow)` (aceleasi id-uri,
   nicio blocare). Regulile in starea shadow trebuie randate deja pass,log (aici sunt retrogradate oricum).
4. **Indexul**: `soc-waf-rules`, un document per regula, campurile din `WafRule` (altele sunt ignorate);
   `state` mapat keyword (interogarea e `terms`), `rule_text` neanalizat (index: false e ok).
5. **Contractul**: `WafApplyResult` extins (sectiunea 1). Rezultatele tintei sunt in
   `logs-soc.waf_apply-*` (serial, sha, outcome per tinta): masurarea loviturilor pe reguli vine din
   `logs-apache.error-*` (`[id "929xxxx"]`), nu de aici.
6. **Autonomia castigata** (agentul 2, core/autonomy.py): aici deny cere starea `enforce`; criteriul
   (Wilson, minim N etichete) se aplica la promovarea shadow -> enforce in ciclul de viata (agentul 3).
   Daca agentul 2 defineste un nume comun de kill switch, `WAF_KILL_FILE` il poate prelua.

## 8. Ce din SOC presupune inca web-prod (lista pentru om / faza urmatoare; NErescris aici)

- `data/targets-absent` + `TARGET_HOSTS=absent|present` (deploy/install.sh `config`) si
  `ConditionPathExists=!.../targets-absent` in soc-backup-pull, soc-backup-restore-test, soc-static:
  un singur comutator pentru „web-prod exista”, nu per tinta.
- `ops/absence_check.py`: verificarile de backup, canar, fluxuri de telemetrie, reguli Suricata, agent
  Fleet, hash-uri sunt pentru host-ul `web-prod` (si se sar cat exista targets-absent).
- `WEB_PROD_HOST` (implicit `tiberiu@192.168.10.138`): eval/harness.py, eval/ablation.py, soc.env.example.
- `SOC_READER_TARGET` (implicit `soc-reader@192.168.10.138`): ops/reader.py, extras/static_triage.py;
  gate-ul soc-reader exista doar pentru web-prod (deploy/web-prod/soc-reader).
- Backup: deploy/soc-backup-pull.sh (`SOC_BACKUP_SRC=soc-backup@192.168.10.138`, `/var/backups/web-prod`),
  soc-backup-restore-test, deploy/web-prod/soc-backup.*.
- `WP_SELF_IPS` (implicit `192.168.10.138,172.30.6.249,...`): core/honeytokens.py, tier3/tier3.py — Srv-Web1
  are alt IP intern (192.168.10.170), acelasi flotant.
- Nume de host fixe `web-prod`: store/cases.py (`MONITORED_HOST`), tier2/risk.py (`fetch_events`),
  tier2/elastic_tools.py (`sweep_sbom_drift`), tier1/behavioral_rules.py (regula EQL cu
  `host.name == "web-prod"`), extras/nday_watch.py (`NDAY_HOST`), extras/wp_inventory.py (`WP_HOST`),
  extras/build_whitelists.py (`BWL_HOST`), eval/coverage.py (`COVERAGE_HOST`), tier3/tier3.py (`WP_HOST`).
  Pe Srv-Web1 host.name va fi alt nume: aceste valori trebuie puse prin mediu sau trecute pe
  config/targets.yml.
- Senzorii si pasii pe tinta (deploy/web-prod/**: Suricata, AIDE, YARA, auditd, canar, SBOM,
  honeytokens, soc-wp-update, https) sunt scrisi pentru web-prod; pentru Srv-Web1..3 trebuie reluati.
- Harness-ul si portile (scenarios*.yml) atacau web-prod; atacatorul (OpenClaw) avea doar web-prod ca tinta.

## 9. De adaugat in documentatie (README / CLAUDE.md / DE_FACUT.md; nu le-am editat)

- README, Servicii: `soc-waf-push.timer` (la 5 min; WAF_PUSH=off implicit; SHADOW_MODE fortat).
- README/CLAUDE, Chei: `ES_WAF_READER_API_KEY` (soc-waf-reader, read pe soc-waf-rules); cheia SSH
  `~/.ssh/soc-waf-push` (comanda fortata pe tinte, rotatie la 90 de zile ca celelalte).
- README/CLAUDE, Indici: `logs-soc.waf_apply-*` (rezultatele aplicarii pe tinte, Fleet).
- CLAUDE, Gazde: Srv-Web1 192.168.10.170 (flotant 172.30.6.249), Srv-DB 192.168.20.108; config/targets.yml.
- DE_FACUT: sectiunea 8 de mai sus (web-prod -> targets.yml); onboarding Srv-Web2/3; verificarea pe
  Apache real a `ctl:ruleRemoveById=<interval>` si a regulii 9299998 (sectiunea 10).

## 10. Riscuri si ce NU s-a verificat

- NIMIC nu a rulat pe o tinta reala: ModSecurity, sudo, sshd, Fleet sunt simulate in teste (apachectl
  si systemctl falsi). De verificat pe Srv-Web1 prin pasii 5.8–5.9.
- `ctl:ruleRemoveById=9290000-9299989` (interval) in preambul: dedus din sursa ModSecurity 2.9
  (`rule_id_in_range`), neprobat; testul de la 5.8 (curl de pe es-node-1) il verifica. Daca nu merge,
  alternativa e `ctl:ruleRemoveByTag=soc-waf` (cere eticheta in toate regulile randate).
- Regula senzorului 9299998 (faza 5, `TX:ANOMALY_SCORE`) e dedusa din CRS 3.3 (949060..949063 aduna
  scorul in `tx.anomaly_score`); neprobata. Daca regula Kibana soc-modsec-anomaly tace dupa 5.9,
  verifica error.log.
- `SecRuleUpdateActionById 200002/200003/200004`: daca versiunea instalata nu are unul din id-uri,
  configtest esueaza (comentariul din fisier spune ce linie se sterge).
- Lista alba poate respinge reguli legitime ale randatorului agentului 3 (sectiunea 7): esecul e
  vizibil (refuz + OnFailure), nu tacut.
- Cat timp WAF_PUSH=on si o tinta e oprita, fiecare rulare esueaza (SSH) -> o pagina pe ora. Dezactiveaz-o
  in targets.yml (dupa pachetul gol) daca lipseste mult.
- Un SOC compromis cu cheia soc-waf-push poate livra reguli care blocheaza cai (DoS pe aplicatie), dar
  nu poate opri CRS, schimba motorul, rula comenzi sau atinge never_block (lista alba + preambul + sudo
  fara argumente). Tinta are kill switch local.
- shellcheck nu e instalat pe aceasta masina: `install.sh` (tinta) verificat doar cu `sh -n` (dash);
  `deploy/install.sh` cu `bash -n` si testele existente.

## 11. Verificari (in clona agentului)

- `pytest tests`: 2267 passed, 1 skipped (baza: 2149 passed, 1 skipped; +118 noi).
- `lint-imports`: 8 contracte kept, 0 broken.
- `prompts.py --check`: `prompt_set=23664c93b9cd; la zi` (prompturile neatinse).

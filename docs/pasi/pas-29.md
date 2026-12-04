# Pasul 29 — autonomia castigata, WAF, LLM local fiabil, trei decizii (rezumat)

Ramura `faza-29-integrare` (din `faza-29-baza`), 2026-12-04. Cinci parti, lucrate in paralel pe ramuri
separate si integrate aici. Detaliile sunt in documentele fiecarei parti; acesta e rezumatul, legaturile
dintre ele, lista UNICA de activare pentru om si riscurile.

Stare: 2759 de teste trecute, 1 sarit; import-linter 8 contracte respectate; `prompt_set=23664c93b9cd`
(prompturile neschimbate). NIMIC nu a rulat pe gazde: productia ruleaza faza 28 (main @ ac2ff41, din
2026-12-02). **Poarta DATORATA**: calea de verdict s-a schimbat (trei decizii, amanarea si ordinea
cazurilor, rezerva, `_id` determinist); harness-ul nu poate rula pana nu exista o tinta integrata.

## Cererea si deciziile omului (2026-12-04)

- Sistemul "cat mai autonom, ca Arcanna": autonomie dorita pentru **inchiderea automata in Kibana** a
  alertelor false si pentru **reguli WAF pe toate tintele**.
- **LLM doar local** (fara cloud); fiabilitatea se obtine local.
- **Escalate / Drop / Investigate + aprobarea feedback-ului.** Anuleaza partial "Ce NU s-a adus" din
  `pas-27.md` (si post-decizia care inchide alerta).
- Raman: ExecStart-urile cu `SHADOW_MODE=true` (le schimba doar omul), ireversibilul la om, esecul
  escaladeaza, regulile si textele de actiune scrise de cod, nu de model.

## Cele cinci parti

| Parte | Ce face | Document |
|---|---|---|
| etichete | decizii `escalate` / `drop` / `investigate` (vechile `attack` / `benign` traduse la citire); consens, clasificator `nb-categorical-v2`, controlor si metrici 3x3 cu Wilson; `FEEDBACK_APPROVAL=on` = votul asteapta aprobarea altui administrator (/approvals) | `pas-29-etichete.md` |
| autoinchidere | cadrul comun `core/autonomy.py` (flag off/shadow/on, fisier de oprire, umbra globala, criteriul Wilson) + carligul care inchide in Kibana benignul clar, cu rollback automat | `pas-29-autoinchidere.md` |
| waf-generare | propuneri din verdicte si incidente, catalog inchis de 8 sabloane, randator determinist, `soc-waf-rules`, ciclul propus -> umbra -> blocare, pagina /waf | `pas-29-waf-generare.md` |
| waf-livrare | `config/targets.yml`, `soc-waf-push` (5 min), pachet validat cu lista alba, SSH cu comanda fortata spre `soc-waf-apply` pe tinta, kill switch, canar, onboarding Srv-Web1 | `pas-29-waf-livrare.md` |
| llm-fiabil | diagnosticul din 2026-12-02 (bucla TabError, nu modelul), rezerva locala optionala care nu inchide, circuit, poarta spre GPU, amanarea cu termen, cele sase defecte din pas-28 | `pas-29-llm-fiabil.md` |

## Cum se leaga

- **Un singur cadru de autonomie** (`core.autonomy.decide`): ordinea off > fisier de oprire >
  `SHADOW_MODE` != "false" > modul `shadow` > criteriu (limita Wilson a preciziei >= 0.95 pe >= 50 de
  etichete umane, fara contraziceri / retrogradari in 7 zile; pragurile vin din `core/executor.py`, din
  mediu doar mai stricte). Il folosesc inchiderea (`AutonomyKind.AUTO_CLOSE`) si promovarea WAF umbra ->
  blocare (`AutonomyKind.WAF_ENFORCE`; `WAF_EARNED_MIN_*` -> `AUTONOMY_WAF_ENFORCE_MIN_*`).
- **Etichete -> autoinchidere**: precizia Drop pentru criteriu = `core.feedback_stats.class_precision`
  prin `core.autonomy.drop_precision` (Investigate pe un caz lasat benign = greseala); un vot pending nu
  conteaza la precizie, dar un vot Escalate / Investigate (chiar pending) redeschide si retrogradeaza.
- **LLM -> autoinchidere**: verdictul rezervei escaladeaza (`model_fallback`), deci nu e "benign clar";
  amanarea nu schimba judecata, deci nici ce se poate inchide.
- **Generare -> livrare**: index comun `soc-waf-rules` (scris doar de `store/writer.py`); livrarea citeste
  cu cheia ingusta `ES_WAF_READER_API_KEY`, verifica `rule_sha256`, valideaza cu `ops/waf_conf.py`
  (copiat identic in `soc-waf-apply`); un test de integrare randeaza fiecare sablon si il trece prin
  validator si retrogradare. Id-uri: generare 9290000–9299988, canar 9299989, tinta 9299990–9299999.
  Fisierul de oprire `data/autonomy-waf.disabled` e comun (opreste promovarea si goleste tintele).

## Lista de activare (omul; in ordine; fiecare pas se poate opri aici)

Implicit, dupa instalare, totul e off: comportamentul e al fazei 28, cu doua schimbari voite
(`LLM_DEFER=on` si ordinea cazurilor dupa severitate, apoi varsta).

**0. Inainte** (`DE_FACUT.md`, sectiunea 1): scoate regula "TEMPORAR 2026-11-25" (ssh de oriunde) din
`/etc/soc/soc-fw.nft`; `LABEL_UI_USERS` cu cel putin doi administratori in `LABEL_UI_ADMINS`.

**1. Codul pe es-node-1** (README.md, "Instalare"; ordinea conteaza: mapping-urile inaintea codului):

```bash
LAB=~/lab bash <worktree>/deploy/install.sh admin     # contul elastic: mapping-uri, soc-waf-rules, 3 chei noi
LAB=~/lab bash <worktree>/deploy/install.sh checkout  # copie de siguranta + checkout
cd ~/lab && venv/bin/python -B deploy/soc-syntax-check.py && ES_API_KEY=x venv/bin/python -m pytest -q tests
TARGET_HOSTS=absent bash deploy/install.sh config     # pune WAF_PUSH=off
bash deploy/install.sh systemd                        # sudo: soc-waf-push.timer, soc-tier3 --waf, soc-exposure
bash deploy/install.sh verify
systemctl cat soc-orchestrator | grep -E 'ExecStartPre|WatchdogSec'
```

Cheile noi: `KIBANA_ALERT_CLOSE_API_KEY` (proba reala pe un id inexistent: 403 = id-ul functiei, 400 =
`KIBANA_ALERT_CLOSE_REASON=`), `ES_WAF_WRITER_API_KEY`, `ES_WAF_READER_API_KEY`.

**2. Trei decizii si aprobarea.** Deciziile: automat. Aprobarea: `FEEDBACK_APPROVAL=on` in soc.env,
`sudo systemctl restart soc-label-ui`. Etichetarea (Drop pe benign, Escalate / Investigate pe rest) e ce
hraneste toate criteriile de mai jos.

**3. LLM local.** Amanarea e on (revenire: `LLM_DEFER=off`). Rezerva, optional: `ollama pull qwen3:8b` pe
gazda GPU (`OLLAMA_MAX_LOADED_MODELS=2`, VRAM verificat), `MODEL_FAST_FALLBACK=qwen3:8b`,
`MODEL_HUNT_FALLBACK=qwen3:8b`. `FALLBACK_MAY_CLOSE=on` doar dupa setul de aur, determinism si suita de
injectie cu `MODEL_FAST=qwen3:8b`.

**4. Inchiderea automata.**
- off -> **shadow**: `AUTONOMY_AUTO_CLOSE=shadow`, restart `soc-orchestrator soc-label-ui`; se scriu doar
  `would_close` in soc-audit si `autoclose.*` in `type=cycle`.
- shadow -> **on**, doar cu TOATE: >= 7 zile si >= 100 `would_close` pe pipeline; `decision.earned=true`;
  30 de `would_close` alese la intamplare etichetate fara niciun atac; rollback probat o data
  (`python -m elasticlab.ops.kibana_close --chain <id>`); poarta trecuta. Apoi `AUTONOMY_AUTO_CLOSE=on`
  si `SHADOW_MODE=false` in ExecStart-ul `soc-orchestrator` (commit propriu + verificarile din
  `install.sh`; efect GLOBAL, vezi Riscuri).

**5. Tinta WAF** (`pas-29-waf-livrare.md`, sectiunea 5): security group, Elastic Agent 9.5.1 + Custom Logs
`soc.waf_apply`, tuning CRS, cheia `~/.ssh/soc-waf-push`, `deploy/targets/waf/install.sh`, known_hosts
verificat, `es_clients_v4` cu 192.168.10.170.

**6. Livrarea WAF.**
- off -> **shadow**: `WAF_PUSH=shadow` (fara repornire); `waf_push --plan`; canarul `--mod gol`, `--mod log`.
- shadow -> **on cu SHADOW fortat**: `enabled: true` pentru tinta in `config/targets.yml` (commit +
  `checkout`), `WAF_PUSH=on`: regulile ajung pe tinta doar `pass,log` si isi masoara loviturile.
- **motorul On** pe tinta (`soc-crs-enforce.conf`, CRS practic neblocant), canarul `--mod deny`.

**7. Regulile WAF (ciclul de viata).**
- off: omul aproba din /waf (umbra) si promoveaza (blocare) de mana.
- `AUTONOMY_WAF_SHADOW=on`: propus -> umbra automat (umbra nu blocheaza).
- `AUTONOMY_WAF_ENFORCE=on` + scoaterea `SHADOW_MODE=true` de pe linia `--waf` din `soc-tier3`: umbra ->
  blocare cand autonomia e castigata (>= 50 de reguli judecate de om, Wilson >= 0.95).
- **deny real**: `SHADOW_MODE=false` in `deploy/soc-waf-push.service` (commit + `install.sh systemd`).

**Opriri** (fara restart): `data/autonomy-auto-close.disabled`, `data/autonomy-waf.disabled` (pachet gol
pe toate tintele), `data/autonomy-waf-enforce.disabled`; pe tinta `/etc/soc/waf-disabled`;
`bash deploy/install.sh rollback` (cascada + inchiderea; NU si WAF-ul).

## Riscuri

- **Poarta datorata**: nimic din faza 29 nu a trecut prin harness; orice `on` inainte de poarta e
  decizia omului, cu riscul spus.
- **`SHADOW_MODE=false` in orchestrator e global**: `policy.decide` marcheaza actiunile "executate"
  (executorul ramane dry-run, dar auditul induce in eroare).
- **Neverificat pe gazda**: id-ul functiei Alerts si `reason` pe Kibana 9.5.1; ModSecurity 2.9.7 / CRS
  3.3.5 de pe tinta (configtest real doar in container 2.9.11 / 3.3.7); `ctl:ruleRemoveById` cu interval
  in preambul; regula senzorului 9299998; livrarea SSH.
- **Atacatorul din laborator (10.10.0.220) nu se poate bloca pe IP**: `contracts/waf.py` refuza IP-urile
  private. Propunere, de decis de om: `WAF_BLOCKABLE_NETS` (retele de laborator blocabile, implicit gol).
- **Fals pozitive WordPress** la sqli/xss pe argumente care primesc legitim HTML / SQL; atenuare: umbra
  obligatorie, lovitura benigna opreste promovarea si retrage in enforce.
- **Un SOC compromis cu cheia soc-waf-push** poate bloca cai (DoS pe aplicatie), dar nu poate opri CRS,
  rula comenzi sau atinge never_block. Gazda are inca goluri (fara TLS, parola unica, regula ssh
  temporara): de inchis inainte de `on`.
- **Rollback la codul de dinainte de faza 29** dupa voturi pe trei decizii: voturile noi nu sunt
  recunoscute, manifestul cu campuri noi e refuzat (directia sigura, dar cere revenirea manifestului).
- **Amanarea** intarzie un caz obisnuit cel mult `LLM_DEFER_SLA_PCT` din termenul severitatii; poarta de
  concurenta e doar in orchestrator (harness / OpenClaw pot ocupa GPU-ul).
- **Autonomia nu are date**: fara etichete umane (2 la ultima numaratoare), nimic nu e "castigat"; asta
  e comportamentul dorit, nu un defect.
- **Volumul in soc-audit** creste (un `would_close` per benign clar candidat).

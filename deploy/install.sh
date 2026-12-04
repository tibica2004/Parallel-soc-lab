#!/usr/bin/env bash
# =================================================================================================
# INSTALAREA SOC-ului pe es-node-1 — singurul punct de intrare (inlocuieste scripturile pe faze:
# install-tier3.sh, faza-24-apply/checkout/rollback.sh, deploy/es-node-1/*-setup.sh, pas*.sh).
#
#     bash deploy/install.sh <pas> [optiuni]
#
# Pasii se ruleaza separat, in ordinea de mai jos. Fiecare e idempotent (a doua rulare nu schimba
# nimic din ce exista deja) si se opreste la prima eroare (set -euo pipefail, fiecare apel HTTP
# verificat). Se ruleaza ca tiberiu, NU ca root; sudo il cere doar pasul `systemd`.
#
#   admin        (a) OMUL, cu contul elastic (ELASTIC_PASSWORD din $LAB/.env; fara sudo): indicii,
#                mapping-urile si cheile API pe care le defineste depozitul. Doar ADAUGA: nu sterge si
#                nu modifica nimic existent. Cheile noi merg direct in soc.env, neafisate.
#   admin-extra  OMUL, contul elastic: igiena clusterului (replici 0 pe nodul unic, retentia ILM a
#                logurilor, depozitul si politica de snapshot, dashboard-urile Kibana). Optional.
#   checkout     fara sudo, DINTR-UN ALT worktree: aduce checkout-ul de productie ($LAB, implicit
#                ~/lab) pe commitul acestui worktree, cu copie de siguranta (patch + stash).
#                Oprit la jumatate? Se reia cu aceeasi comanda (copia si stash-ul primei rulari,
#                notate in $BKDIR/checkout-in-curs.txt pana la capat).
#                    LAB=~/lab bash ~/lab-final/deploy/install.sh checkout [COMMIT]
#   config       (b) fara sudo, fara contul elastic: setarile lipsa din soc.env (T1_CASCADE=shadow
#                daca lipseste; niciodata `on`), directoarele data/, bytecode precompilat.
#                TARGET_HOSTS=absent|present pune/scoate data/targets-absent (vezi README.md).
#   systemd      (c) OMUL, cu sudo: toate unitatile si timerele soc-* din deploy/, scripturile de
#                backup in /usr/local/bin, repornirea orchestratorului si asteptarea primului ciclu.
#                Optiuni: --fara-repornire.
#   verify       (d) DOAR CITIRE, fara sudo, fara contul elastic: servicii active, timere programate,
#                shadow fortat in ExecStart-ul instalat, unitatile instalate = cele din depozit,
#                indici, mapping-uri, drepturile cheilor, prompturi, teste unitare. Cod != 0 daca o
#                verificare pica. VERIFY_SKIP_TESTS=1 sare testele unitare.
#   rollback     oprirea cascadei invatate (fara sudo): data/cascade-off + T1_CASCADE=off; afiseaza
#                comenzile omului pentru restul (unitati, chei, codul vechi). Optiuni: --systemd
#                (OMUL, sudo: opreste soc-learn* si reporneste orchestratorul), --chei (OMUL, contul
#                elastic: invalideaza cheile soc-learning-writer, soc-alert-tags, soc-alert-close,
#                soc-waf-writer si soc-waf-reader).
#   snapshot-test  OMUL, contul elastic: ruleaza politica soc-daily o data si restaureaza
#                verdicts-history intr-o copie temporara (stearsa la final). La cerere.
#
# Pe o gazda care ruleaza deja o versiune veche (productia: faza 22), ordinea e:
#     LAB=~/lab bash <worktree>/deploy/install.sh admin        # mapping-urile INAINTE de codul nou
#     LAB=~/lab bash <worktree>/deploy/install.sh checkout
#     cd ~/lab && bash deploy/install.sh config && bash deploy/install.sh systemd
#     cd ~/lab && bash deploy/install.sh verify
#
# Ce NU face niciodata: nu iese din shadow mode (SHADOW_MODE ramane fortat in ExecStart; pasul
# systemd refuza un ExecStart fara el), nu pune T1_CASCADE=on, nu activeaza niciun model, nu atinge
# firewall-ul (deploy/soc-fw-apply.sh, separat, cu plasa de siguranta), nu sterge indici, nu
# foloseste contul elastic in afara pasilor marcati OMUL. Indicii si cheile de baza dinaintea
# scripturilor (ES_API_KEY, ES_READER_API_KEY, ES_WRITER_API_KEY, cheile nday, KIBANA_TIER3_API_KEY)
# NU se creeaza aici: pe es-node-1 exista; pe o gazda goala vezi README.md, "Limitari".
#
# NEVERIFICAT pe o gazda reala de catre agenti (fara sudo si fara contul elastic): pasii admin si
# config sunt acoperiti de tests/test_deploy_install.py pe un Elasticsearch/Kibana simulat.
# =================================================================================================
# shellcheck disable=SC2015  # `A && ok || bad`: ramura a doua e doar un mesaj; ok/bad nu esueaza
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT=$(pwd)
ES="${ES_URL_ADMIN:-http://localhost:9200}"
KB="${KIBANA_URL_ADMIN:-http://localhost:5601}"
# LAB = checkout-ul de productie (soc.env, .env, venv, data/); implicit depozitul scriptului.
LAB=$(cd "${LAB:-$ROOT}" && pwd)
PY="${SOC_PYTHON:-$LAB/venv/bin/python}"
ENVF="$LAB/soc.env"
BKDIR="${SOC_BACKUP_DIR:-$HOME/lab-backups}"
SYSTEMD_DIR="${SYSTEMD_DIR:-/etc/systemd/system}"
BIN_DIR="${SOC_BIN_DIR:-/usr/local/bin}"
ABSENT_FILE="$LAB/data/targets-absent"
KILL_FILE="$LAB/data/cascade-off"

# Indicii fara de care codul nu porneste corect / nu are unde scrie (verificati la `verify`).
REQUIRED_INDICES=(verdicts-history soc-audit soc-traces soc-state soc-incidents soc-metrics
                  soc-hunts soc-cases soc-buckets soc-learning-audit static-findings
                  benign-ground-truth asset-vulns)
# Cheile din soc.env fara de care un serviciu nu merge (doar numele; valorile nu se afiseaza).
REQUIRED_KEYS=(ES_API_KEY ES_READER_API_KEY ES_WRITER_API_KEY ES_CASES_WRITER_API_KEY
               ES_METRICS_WRITER_API_KEY ES_INCIDENTS_WRITER_API_KEY ES_VULNS_WRITER_API_KEY
               ES_STATIC_WRITER_API_KEY ES_FP_READER_API_KEY ES_MONITOR_API_KEY
               ES_LEARNING_WRITER_API_KEY KIBANA_ALERT_TAGS_API_KEY KIBANA_TIER3_API_KEY)
# Scripturile instalate in /usr/local/bin (ExecStart-ul unitatilor de backup le cheama de acolo).
HELPER_SCRIPTS=(soc-backup-pull.sh soc-backup-restore-test.sh)
# Unitati din deploy/ care NU se instaleaza de aici: firewall-ul are calea lui, cu plasa de siguranta.
SKIP_UNITS=(soc-fw.service)

usage() { sed -n '2,52p' "$0" | sed 's/^# \{0,1\}//'; }
STEP="${1:-}"
[ $# -gt 0 ] && shift
case "$STEP" in
  admin|admin-extra|checkout|config|systemd|verify|rollback|snapshot-test) ;;
  -h|--help|help) usage; exit 0 ;;
  *) usage >&2; exit 2 ;;
esac
[ "$(id -u)" != 0 ] || { echo "nu rula ca root: ruleaza ca tiberiu (sudo se cere doar unde trebuie)" >&2; exit 2; }

say()  { printf '\n== %s\n' "$*"; }
ok()   { printf '   OK  %s\n' "$*"; }
note() { printf '   --  %s\n' "$*"; }
die()  { printf '   EROARE  %s\n' "$*" >&2; exit 1; }

# -------------------------------------------------------------------------------------------------
# Ajutoare: soc.env (valorile nu ajung niciodata in argv sau pe ecran)
# -------------------------------------------------------------------------------------------------
# set_env CHEIE: adauga sau inlocuieste linia CHEIE=... in soc.env (600). Valoarea vine pe stdin.
# Idempotent: aceeasi valoare -> fisierul ramane identic.
set_env() {
  "$PY" -c '
import os, sys
path, key = sys.argv[1], sys.argv[2]
val = sys.stdin.read().strip()
if not val or "\n" in val:
    sys.exit("valoare goala sau pe mai multe linii pentru " + key)
lines = open(path, encoding="utf-8").read().splitlines() if os.path.exists(path) else []
out, done = [], False
for l in lines:
    if l.split("=", 1)[0].strip() == key:
        if not done:
            out.append(f"{key}={val}")
            done = True
        continue
    out.append(l)
if not done:
    out.append(f"{key}={val}")
new = "\n".join(out) + "\n"
if not os.path.exists(path) or open(path, encoding="utf-8").read() != new:
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(new)
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)
' "$ENVF" "$1"
}
# del_env CHEIE: scoate linia CHEIE=... din soc.env. Idempotent.
del_env() {
  "$PY" -c '
import os, sys
path, key = sys.argv[1], sys.argv[2]
if not os.path.exists(path):
    sys.exit(0)
lines = open(path, encoding="utf-8").read().splitlines()
keep = [l for l in lines if l.split("=", 1)[0].strip() != key]
if keep != lines:
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write("\n".join(keep) + "\n")
    os.replace(tmp, path)
' "$ENVF" "$1"
}
# has_env CHEIE: exista, cu valoare nevida si alta decat substituentul din soc.env.example?
has_env() { grep -E "^$1=." "$ENVF" 2>/dev/null | grep -qvE "^$1=\"?CHANGE_ME"; }
# get_env CHEIE: valoarea, cum o vede systemd (EnvironmentFile: fara ghilimelele din jur; un
# comentariu la sfarsitul liniei NU e comentariu, face parte din valoare).
get_env() { grep -E "^$1=" "$ENVF" | tail -1 | cut -d= -f2- | sed -E 's/^"(.*)"$/\1/'; }
# set_default CHEIE VALOARE: pune valoarea doar daca cheia lipseste (alegerea omului nu se rescrie).
set_default() {
  if grep -qE "^$1=" "$ENVF"; then
    note "$1 exista in soc.env, neatins"
  else
    printf '%s' "$2" | set_env "$1"
    ok "$1=$2"
  fi
}

need_lab() {
  [ -f "$ENVF" ] || die "lipseste $ENVF (cp soc.env.example soc.env; chmod 600 soc.env; completeaza cheile)"
  [ -x "$PY" ] || die "lipseste interpretorul $PY (python3 -m venv venv && venv/bin/pip install -r requirements.txt)"
}

# -------------------------------------------------------------------------------------------------
# Ajutoare: HTTP. Antetul de autentificare vine dintr-un fisier de configurare curl (process
# substitution), nu din argv, deci nu apare in `ps`.
# -------------------------------------------------------------------------------------------------
# adm METODA URL [CORP] -> corpul in $ADM_BODY, codul HTTP in $ADM_CODE (globale: adm se cheama
# direct, NU in $(...)). Nu iese singur la un cod neasteptat: apelantul verifica $ADM_CODE.
ADM_B64="" ADM_BODY="" ADM_CODE=""
adm() {
  local method=$1 url=$2 data=${3:-} out
  local args=(-sS --max-time 120 -o - -w '\n%{http_code}' -X "$method" -H 'Content-Type: application/json' -H 'kbn-xsrf: soc')
  [ -z "$data" ] || args+=(--data-binary "$data")
  out=$(curl "${args[@]}" -K <(printf 'header = "Authorization: Basic %s"\n' "$ADM_B64") "$url") \
    || die "$method $url: conexiune esuata"
  ADM_CODE=${out##*$'\n'}
  ADM_BODY=${out%$'\n'*}
}
# Cu o cheie API (cheia nu apare in argv).
withkey() {
  local key=$1; shift
  curl -sS --max-time 30 -K <(printf 'header = "Authorization: ApiKey %s"\n' "$key") "$@"
}
adm_login() {
  local pw
  pw=$(grep -E '^ELASTIC_PASSWORD=' "$LAB/.env" 2>/dev/null | head -1 | cut -d= -f2- | tr -d '"'"'"'' || true)
  [ -n "$pw" ] || die "ELASTIC_PASSWORD lipsa in $LAB/.env: pasul acesta il ruleaza OMUL, cu contul elastic"
  ADM_B64=$(printf 'elastic:%s' "$pw" | base64 -w0)
  adm GET "$ES/_security/_authenticate"
  [ "$ADM_CODE" = 200 ] || die "contul elastic nu se autentifica (HTTP $ADM_CODE)"
  ok "contul elastic se autentifica"
}
# PUT/POST care trebuie sa dea 200: altfel oprire, cu motivul dat de server (fara secrete).
adm_must() {
  local method=$1 url=$2 body=$3 what=$4
  adm "$method" "$url" "$body"
  [ "$ADM_CODE" = 200 ] || die "$what: HTTP $ADM_CODE: ${ADM_BODY:0:400}"
  ok "$what"
}
# Indexul exista? (200 = da, 404 = nu; alt cod = oprire.)
adm_exists() {
  adm GET "$ES/$1"
  case "$ADM_CODE" in 200) return 0 ;; 404) return 1 ;; *) die "GET $1: HTTP $ADM_CODE" ;; esac
}
# ensure_index NUME CORP: creeaza indexul doar daca lipseste; unul existent nu se atinge.
ensure_index() {
  if adm_exists "$1"; then note "$1 exista, neatins"; else adm_must PUT "$ES/$1" "$2" "$1 creat"; fi
}
# ensure_fields NUME PROPRIETATI CE: adauga campuri la mapping (PUT _mapping doar ADAUGA; acelasi
# tip = fara efect; alt tip = Elasticsearch refuza si scriptul se opreste). Daca indexul lipseste
# (gazda goala), il creeaza cu aceste campuri si restul mapat dinamic, ca pe productie.
ensure_fields() {
  if adm_exists "$1"; then
    adm_must PUT "$ES/$1/_mapping" "{\"properties\": $2}" "$3"
  else
    adm_must PUT "$ES/$1" "{\"settings\": {\"number_of_replicas\": 0}, \"mappings\": {\"properties\": $2}}" "$1 creat ($3)"
  fi
}
# ensure_key NUME VARIABILA ROLE_DESCRIPTORS: creeaza cheia doar daca variabila lipseste din soc.env.
ensure_key() {
  if has_env "$2"; then note "$2 exista in soc.env, neatinsa"; return 0; fi
  adm POST "$ES/_security/api_key" "{\"name\": \"$1\", \"role_descriptors\": $3}"
  [ "$ADM_CODE" = 200 ] || die "cheia $1: HTTP $ADM_CODE: ${ADM_BODY:0:300}"
  printf '%s' "$ADM_BODY" | "$PY" -c 'import json,sys; print(json.load(sys.stdin)["encoded"])' | set_env "$2"
  ADM_BODY=""
  ok "$2 adaugata in soc.env (cheia $1; valoarea nu se afiseaza)"
}
# kcode CHEIE_ENV [argumente curl] -> codul HTTP al cererii facute cu cheia din soc.env.
kcode() {
  local var=$1 c; shift
  c=$(withkey "$(get_env "$var")" -o /dev/null -w '%{http_code}' "$@" 2>/dev/null) || c=000
  printf '%s\n' "$c"
}

# =================================================================================================
# (a) admin — indici, mapping-uri, chei (OMUL, contul elastic)
# =================================================================================================
step_admin() {
  need_lab
  say "admin 1/4. Contul elastic"
  adm_login

  say "admin 2/4. Indicii (se creeaza doar cei care lipsesc)"
  # soc-buckets: un document per grup (_id = bucket_id). Identificatorii si valorile punctelor de
  # decizie sunt keyword (interogari term); voturile si exemplele nu se indexeaza.
  ensure_index soc-buckets '{
    "settings": {"number_of_replicas": 0},
    "mappings": {"dynamic": false,
      "dynamic_templates": [{"dp_values": {"path_match": "values.*", "mapping": {"type": "keyword"}}}],
      "properties": {
      "bucket_id": {"type": "keyword"}, "pipeline": {"type": "keyword"}, "dp_version": {"type": "integer"},
      "values": {"type": "object", "dynamic": true},
      "count": {"type": "long"}, "first_seen": {"type": "date"}, "last_seen": {"type": "date"},
      "consensus": {"type": "keyword"}, "votes_attack": {"type": "integer"}, "votes_benign": {"type": "integer"},
      "labeled_at": {"type": "date"}, "cascade_closed": {"type": "long"}, "control_samples": {"type": "long"},
      "last_closed_at": {"type": "date"},
      "system": {"properties": {"step": {"type": "keyword"}, "decision": {"type": "keyword"},
        "confidence": {"type": "integer"}, "p_attack": {"type": "float"}, "outlier": {"type": "boolean"},
        "model_hash": {"type": "keyword"}, "model_state": {"type": "keyword"}, "mode": {"type": "keyword"},
        "would_close": {"type": "boolean"}, "applied": {"type": "boolean"}, "control_sample": {"type": "boolean"},
        "at": {"type": "date"}}},
      "votes": {"type": "object", "enabled": false}, "examples": {"type": "object", "enabled": false},
      "tier2_summary": {"type": "object", "enabled": false}
    }}}'
  adm_must PUT "$ES/soc-buckets/_mapping" '{
    "dynamic_templates": [{"dp_values": {"path_match": "values.*", "mapping": {"type": "keyword"}}}]}' \
    "soc-buckets: values.* keyword"
  # faza 29 (etichete): numaratorile pe trei decizii + voturile in asteptare (campuri noi, aditive;
  # coada de aprobare merge si fara ele, pe labeled_at, dar cu ele cauta direct grupurile cu voturi pending).
  adm_must PUT "$ES/soc-buckets/_mapping" '{"properties": {
    "votes_escalate": {"type": "integer"}, "votes_drop": {"type": "integer"},
    "votes_investigate": {"type": "integer"}, "pending_votes": {"type": "integer"}}}' \
    "soc-buckets: campurile faza 29 (etichete)"
  # soc-learning-audit: auditul buclei de invatare (tranzitiile modelelor), doar adaugare.
  ensure_index soc-learning-audit '{
    "settings": {"number_of_replicas": 0},
    "mappings": {"properties": {"@timestamp": {"type": "date"}, "type": {"type": "keyword"},
      "pipeline": {"type": "keyword"}, "model_hash": {"type": "keyword"}, "from_state": {"type": "keyword"},
      "to_state": {"type": "keyword"}, "actor": {"type": "keyword"}, "reason": {"type": "text"}}}}'
  # soc-cases: cazurile (orchestratorul le deschide/avanseaza, omul le inchide din label_ui).
  ensure_index soc-cases '{
    "settings": {"number_of_replicas": 0},
    "mappings": {"dynamic": false, "properties": {
      "case_id": {"type": "keyword"}, "host": {"type": "keyword"}, "state": {"type": "keyword"},
      "origin": {"type": "keyword"}, "opened_at": {"type": "date"}, "updated_at": {"type": "date"},
      "current_tier": {"type": "integer"}, "rule_names": {"type": "keyword"},
      "alert_ids": {"type": "keyword"}, "escalation_reasons": {"type": "keyword"},
      "severity": {"type": "keyword"}, "closed_at": {"type": "date"}, "closed_by": {"type": "keyword"},
      "close_reason": {"type": "keyword"}, "close_notes": {"type": "text"},
      "verdicts": {"type": "object", "enabled": false}, "playbook": {"type": "object", "enabled": false}
    }}}'
  # static-findings: rezultatele analizei statice (mapping strict).
  ensure_index static-findings '{
    "settings": {"number_of_replicas": 0},
    "mappings": {"dynamic": "strict", "properties": {
      "@timestamp": {"type": "date"},
      "finding_id": {"type": "keyword"}, "host": {"type": "keyword"},
      "rule_id": {"type": "keyword"}, "path": {"type": "keyword"},
      "line": {"type": "integer"}, "snippet_hash": {"type": "keyword"},
      "severity_semgrep": {"type": "keyword"}, "status": {"type": "keyword"},
      "reason": {"type": "keyword"}, "escalate_human": {"type": "boolean"},
      "triage_failed": {"type": "boolean"}, "error": {"type": "text"},
      "prompt_version": {"type": "keyword"}, "prompt_hash": {"type": "keyword"},
      "model_tag": {"type": "keyword"},
      "triage": {"properties": {
        "finding_id": {"type": "keyword"}, "is_true_positive": {"type": "boolean"},
        "confidence": {"type": "integer"}, "description": {"type": "text"},
        "mitigation": {"type": "text"}, "reasoning": {"type": "text"},
        "detection_rule_draft": {"properties": {
          "type": {"type": "keyword"}, "name": {"type": "keyword"},
          "body": {"type": "text"}, "description": {"type": "text"},
          "false_positive_notes": {"type": "text"}}}}}}}}'
  # benign-ground-truth: adevarul generatorului de trafic benign (mapping strict), citit de fp_rate.
  ensure_index benign-ground-truth '{
    "settings": {"number_of_replicas": 0},
    "mappings": {"dynamic": "strict", "properties": {
      "@timestamp": {"type": "date"}, "run_id": {"type": "keyword"},
      "action_id": {"type": "keyword"}, "action": {"type": "keyword"},
      "target": {"type": "keyword"}, "expected_alert": {"type": "boolean"},
      "src_ip": {"type": "ip"}, "phase": {"type": "keyword"},
      "http_status": {"type": "integer"}, "duration_ms": {"type": "integer"},
      "error": {"type": "text"}, "source": {"type": "keyword"}}}}'
  # faza 29 (waf-generare): regulile WAF propuse de Tier 3 (un document per regula + contorul
  # id-urilor). Scrise doar de store/writer.py, conditionat (create / if_seq_no).
  ensure_index soc-waf-rules '{
    "settings": {"number_of_replicas": 0},
    "mappings": {"dynamic": false, "properties": {
      "kind": {"type": "keyword"}, "schema_version": {"type": "integer"},
      "proposal_id": {"type": "keyword"}, "rule_id": {"type": "integer"}, "last_id": {"type": "integer"},
      "target": {"type": "keyword"}, "template": {"type": "keyword"}, "state": {"type": "keyword"},
      "dedup_key": {"type": "keyword"}, "approved_by": {"type": "keyword"},
      "created_at": {"type": "date"}, "updated_at": {"type": "date"}, "expires_at": {"type": "date"},
      "approved_at": {"type": "date"}, "shadow_since": {"type": "date"}, "enforce_since": {"type": "date"},
      "benign_hits_shadow": {"type": "integer"}, "attack_hits_shadow": {"type": "integer"},
      "unknown_hits_shadow": {"type": "integer"}, "rule_sha256": {"type": "keyword"},
      "rule_text": {"type": "text", "index": false},
      "params": {"properties": {"src_ip": {"type": "keyword"}, "path": {"type": "keyword"},
        "arg": {"type": "keyword"}, "user_agent_token": {"type": "keyword"}, "limit_per_min": {"type": "integer"}}},
      "evidence": {"properties": {"verdict_ids": {"type": "keyword"}, "incident_ids": {"type": "keyword"},
        "attack_techniques": {"type": "keyword"}, "hits_observed": {"type": "integer"}}},
      "history": {"type": "object", "enabled": false}, "meta": {"type": "object", "enabled": false}
    }}}'

  say "admin 3/4. Campurile noi din indicii existenti (doar adaugare)"
  # verdicts-history: campul `cascade` (scris doar cu T1_CASCADE != off) si bucket_id. Trebuie puse
  # INAINTE ca orchestratorul sa porneasca pe codul nou (altfel le mapeaza dinamic, cu alt tip).
  ensure_fields verdicts-history '{"bucket_id": {"type": "keyword"},
    "cascade": {"properties": {"mode": {"type": "keyword"}, "pipeline": {"type": "keyword"},
      "dp_version": {"type": "integer"}, "bucket_id": {"type": "keyword"}, "step": {"type": "keyword"},
      "would_close": {"type": "boolean"}, "applied": {"type": "boolean"}, "control_sample": {"type": "boolean"},
      "reasons": {"type": "keyword"}, "applied_reasons": {"type": "boolean"}, "consensus": {"type": "keyword"},
      "pipeline_active": {"type": "boolean"}, "model_state": {"type": "keyword"},
      "model_hash": {"type": "keyword"}, "source": {"type": "keyword"}, "decision": {"type": "keyword"},
      "confidence": {"type": "integer"}, "outlier": {"type": "boolean"}, "error": {"type": "keyword"},
      "shadow_model_hash": {"type": "keyword"}, "shadow_would_close": {"type": "boolean"}}}}' \
    "verdicts-history: cascade.* si bucket_id mapate"
  # soc-metrics: ciclul orchestratorului si sonda LLM (pasul 7), contabilitatea intrarii (faza 26),
  # rezumatul cascadei si documentele buclei de invatare (faza 24).
  ensure_fields soc-metrics '{
    "cycle": {"type": "long"}, "cycle_id": {"type": "keyword"},
    "duration_s": {"type": "float"}, "interval_s": {"type": "long"},
    "queue_depth": {"type": "long"}, "alerts_fetched": {"type": "long"},
    "alerts_processed": {"type": "long"}, "closed_t1": {"type": "long"},
    "escalated_t2": {"type": "long"}, "escalated_human_only": {"type": "long"},
    "honeytoken_hits": {"type": "long"}, "model_timeouts": {"type": "long"},
    "model_errors": {"type": "long"}, "failures": {"type": "object"},
    "llm_calls": {"type": "long"}, "tokens": {"type": "long"}, "llm_ms": {"type": "long"},
    "backlog": {"type": "boolean"}, "sweep_ran": {"type": "boolean"}, "shadow": {"type": "boolean"},
    "model_tag": {"type": "keyword"}, "error": {"type": "text"},
    "latency_ms": {"type": "long"}, "gen_latency_ms": {"type": "long"},
    "gen_eval_count": {"type": "long"}, "ok": {"type": "boolean"},
    "models": {"type": "keyword"}, "consecutive_failures": {"type": "long"},
    "cascade": {"properties": {"mode": {"type": "keyword"}, "would_close": {"type": "long"},
      "closed": {"type": "long"}, "control": {"type": "long"}, "errors": {"type": "long"},
      "outliers": {"type": "long"}, "steps": {"type": "object", "dynamic": true},
      "attack": {"properties": {"precision": {"type": "float"}, "recall": {"type": "float"}, "f1": {"type": "float"}}},
      "benign": {"properties": {"precision": {"type": "float"}, "recall": {"type": "float"}, "f1": {"type": "float"}}}}},
    "pipeline_id": {"type": "keyword"}, "model_hash": {"type": "keyword"},
    "from_state": {"type": "keyword"}, "to_state": {"type": "keyword"}, "actor": {"type": "keyword"},
    "active_hash": {"type": "keyword"}, "shadow_hash": {"type": "keyword"}, "passed": {"type": "boolean"},
    "pipeline": {"type": "keyword"}, "flood_cases": {"type": "long"},
    "intake": {"properties": {
      "citite": {"type": "long"}, "consumate": {"type": "long"}, "amanate": {"type": "long"},
      "cazuri": {"type": "long"}, "grupate": {"type": "long"}, "in_potop": {"type": "long"},
      "incidente_potop": {"type": "long"}, "critice": {"type": "long"},
      "critice_notificate": {"type": "long"}, "respinse": {"type": "long"},
      "pagini": {"type": "long"}, "trunchiat": {"type": "boolean"}}}}' \
    "soc-metrics: campurile ciclului, sondei, intrarii si cascadei mapate"
  # faza 29 (autoinchidere): contoarele inchiderii automate din documentul type=cycle
  ensure_fields soc-metrics '{"autoclose": {"properties": {"mode": {"type": "keyword"},
      "eligible": {"type": "long"}, "would_close": {"type": "long"}, "closed": {"type": "long"},
      "alerts_closed": {"type": "long"}, "failed": {"type": "long"}, "audit_errors": {"type": "long"},
      "rollbacks": {"type": "long"}, "reopened_alerts": {"type": "long"},
      "refused": {"type": "object", "dynamic": true}}}}' \
    "soc-metrics: autoclose.* mapate"
  # faza 29 (llm-fiabil): disponibilitatea modelului local, rezerva, circuitul si coada de amanare
  # (type=cycle) si sonda rezervei (type=llm_probe). Inainte de pornirea codului nou (altfel dinamic).
  ensure_fields soc-metrics '{
    "llm_available": {"type": "boolean"}, "degraded": {"type": "keyword"},
    "llm_circuit": {"type": "object", "dynamic": true}, "llm_calls_by_endpoint": {"type": "object", "dynamic": true},
    "fallback_verdicts": {"type": "long"}, "deferred": {"type": "long"}, "deferred_new": {"type": "long"},
    "deferred_resumed": {"type": "long"}, "deferred_expired": {"type": "long"},
    "deferred_oldest_min": {"type": "float"}, "deferred_by_why": {"type": "object", "dynamic": true},
    "fallback_model": {"type": "keyword"}, "fallback_ok": {"type": "boolean"},
    "fallback_error": {"type": "keyword"}, "fallback_consecutive_failures": {"type": "long"}}' \
    "soc-metrics: campurile faza 29 (model local, rezerva, amanare) mapate"
  # faza 29 (llm-fiabil): ce model a dat verdictul si amanarea lui (verdicts-history).
  ensure_fields verdicts-history '{"models_used": {"type": "keyword"}, "llm_fallback": {"type": "boolean"},
    "deferred_why": {"type": "keyword"}, "deferred_s": {"type": "long"},
    "deferred_attempts": {"type": "long"}, "deferred_expired": {"type": "boolean"}}' \
    "verdicts-history: campurile faza 29 (model, amanare) mapate"

  say "admin 4/4. Cheile API (create doar daca lipsesc din soc.env; scoped, fara delete/manage)"
  ensure_key soc-learning-writer ES_LEARNING_WRITER_API_KEY '{"learn": {"indices": [
      {"names": ["soc-buckets"], "privileges": ["read", "create_doc", "index", "view_index_metadata"]},
      {"names": ["soc-learning-audit"], "privileges": ["create_doc", "read"]},
      {"names": ["verdicts-history", "soc-metrics"], "privileges": ["read"]}]}}'
  ensure_key soc-cases-writer ES_CASES_WRITER_API_KEY '{"w": {"indices": [{"names": ["soc-cases"],
      "privileges": ["create_doc", "index", "read", "view_index_metadata"]}]}}'
  ensure_key soc-static-writer ES_STATIC_WRITER_API_KEY '{"w": {"indices": [{"names": ["static-findings"],
      "privileges": ["create_doc", "index", "read", "view_index_metadata"]}]}}'
  ensure_key soc-fp-reader ES_FP_READER_API_KEY '{"r": {"indices": [
      {"names": [".alerts-security.alerts-*", "benign-ground-truth", "logs-soc.benign_actions-*"],
       "privileges": ["read", "view_index_metadata"]}]}}'
  # Pentru VM-ul benign-gen (doar create_doc); valoarea se muta de om in /etc/soc-benign/benign.env
  # cand gazda e refacuta.
  ensure_key soc-benign-writer ES_BENIGN_WRITER_API_KEY \
    '{"w": {"indices": [{"names": ["benign-ground-truth"], "privileges": ["create_doc"]}]}}'
  # faza 29 (waf-generare): Tier 3 (--waf) si label_ui (/waf). Scrie DOAR soc-waf-rules (conditionat)
  # si adauga in soc-audit / soc-metrics; citeste dovezile, loviturile si etichetele.
  ensure_key soc-waf-writer ES_WAF_WRITER_API_KEY '{"waf": {"indices": [
      {"names": ["soc-waf-rules"], "privileges": ["read", "create_doc", "index", "view_index_metadata"]},
      {"names": ["soc-audit", "soc-metrics"], "privileges": ["create_doc"]},
      {"names": ["verdicts-history", "soc-incidents", "soc-buckets", "benign-ground-truth",
                 ".alerts-security.alerts-*", "logs-apache.error-*"], "privileges": ["read"]}]}}'
  # Doar citirea starii clusterului si a snapshot-urilor (absence_check, readiness).
  ensure_key soc-monitor ES_MONITOR_API_KEY \
    '{"m": {"cluster": ["monitor", "monitor_snapshot", "read_slm"], "indices": []}}'
  admin_tags_key
  admin_reader_key
  # faza 29 (autoinchidere): cheia inchiderii automate a alertelor (optionala; nu e in REQUIRED_KEYS)
  admin_close_key
  # faza 29 (waf-livrare): livrarea WAF (ops/waf_push.py) citeste DOAR soc-waf-rules (fara scriere).
  ensure_key soc-waf-reader ES_WAF_READER_API_KEY '{"r": {"indices": [{"names": ["soc-waf-rules"],
      "privileges": ["read", "view_index_metadata"]}]}}'

  say "admin: verificarea cheilor (apeluri fara efect)"
  check_keys || die "o cheie nu are drepturile asteptate (vezi mai sus)"
  say "Gata pasul admin. Urmeaza: checkout (daca ~/lab e pe o versiune veche), config, systemd, verify."
}

# KIBANA_ALERT_TAGS_API_KEY: doar API-ul Kibana de etichete pe alerte (POST
# /api/detection_engine/signals/tags). Privilegiul de functie se ia din GET /api/features al
# versiunii instalate: cea mai noua versiune a functiei Security (siem, siemV2, ...) si, daca exista,
# cea mai noua functie separata pentru alerte (securitySolutionAlerts*). Kibana actualizeaza
# etichetele cu drepturile cheii, deci cheia are write pe indexul de alerte al spatiului default;
# codul SOC-ului o foloseste DOAR prin API-ul de etichete (ops/kibana_tags.py). Cheia se verifica
# printr-un apel real pe un id inexistent (0 alerte atinse) INAINTE de a fi scrisa in soc.env; daca
# e refuzata, se invalideaza.
admin_tags_key() {
  local priv kid enc code
  if has_env KIBANA_ALERT_TAGS_API_KEY; then note "KIBANA_ALERT_TAGS_API_KEY exista in soc.env, neatinsa"; return 0; fi
  adm GET "$KB/api/features"
  [ "$ADM_CODE" = 200 ] || die "GET /api/features: HTTP $ADM_CODE"
  priv=$(printf '%s' "$ADM_BODY" | "$PY" -c '
import json, re, sys
ids = [f.get("id", "") for f in json.load(sys.stdin)]
def latest(pat):
    m = [(int(r.group(1) or 1), i) for i in ids if (r := re.fullmatch(pat, i))]
    return max(m)[1] if m else None
out = [x for x in (latest(r"siem(?:V(\d+))?"), latest(r"securitySolutionAlerts(?:V(\d+))?")) if x]
print(json.dumps(["feature_" + i + ".all" for i in out]))')
  [ "$priv" != "[]" ] || die "nu gasesc functia Security Solution in /api/features"
  ok "privilegii Kibana alese: $priv"
  adm POST "$ES/_security/api_key" '{
    "name": "soc-alert-tags", "role_descriptors": {"tags": {
      "indices": [{"names": [".alerts-security.alerts-default", ".internal.alerts-security.alerts-default-*"],
                   "privileges": ["read", "write", "view_index_metadata", "maintenance"]}],
      "applications": [{"application": "kibana-.kibana", "privileges": '"$priv"',
                        "resources": ["space:default"]}]}}}'
  [ "$ADM_CODE" = 200 ] || die "cheia soc-alert-tags: HTTP $ADM_CODE"
  kid=$(printf '%s' "$ADM_BODY" | "$PY" -c 'import json,sys; print(json.load(sys.stdin)["id"])')
  enc=$(printf '%s' "$ADM_BODY" | "$PY" -c 'import json,sys; print(json.load(sys.stdin)["encoded"])')
  ADM_BODY=""
  # Proba: aceeasi cerere ca ops/kibana_tags.py, pe un id de alerta care nu exista.
  code=$(withkey "$enc" -o /dev/null -w '%{http_code}' -X POST "$KB/api/detection_engine/signals/tags" \
           -H 'kbn-xsrf: soc' -H 'Content-Type: application/json' -H 'elastic-api-version: 2023-10-31' \
           --data-binary '{"ids": ["soc-proba-inexistent"], "tags": {"tags_to_add": ["soc-decizie:pasul-4"], "tags_to_remove": []}}') \
    || code=000
  if [ "$code" != 200 ]; then
    adm DELETE "$ES/_security/api_key" "{\"ids\": [\"$kid\"]}" || true
    die "cheia de etichete Kibana refuzata la proba (HTTP $code; privilegii $priv); cheia a fost invalidata.
         Verifica id-ul functiei Security in Kibana (GET /api/features) si ruleaza din nou."
  fi
  printf '%s' "$enc" | set_env KIBANA_ALERT_TAGS_API_KEY
  enc=""
  ok "KIBANA_ALERT_TAGS_API_KEY adaugata (proba pe API-ul de etichete: 200)"
}

# faza 29 (autoinchidere). KIBANA_ALERT_CLOSE_API_KEY: DOAR schimbarea starii alertelor de securitate
# (POST /api/detection_engine/signals/status: closed / open) si eticheta soc-decizie:auto-closed /
# soc-decizie:redeschis (POST /api/detection_engine/signals/tags), folosita doar de
# ops/kibana_close.py. Setul de privilegii (documentatia Elastic Security 9.x, "Manage alerts"):
#   - cluster: niciunul;
#   - index: read, write, maintenance, view_index_metadata pe .alerts-security.alerts-default si
#     .internal.alerts-security.alerts-default-* (Kibana face update_by_query cu drepturile cheii);
#     NIMIC pe .lists-* / .items-* / alti indici (nu umbla la exceptii sau liste);
#   - Kibana, spatiul default: functia Alerts la "all" (securitySolutionAlerts*, din 9.4: "changing
#     alert status, setting tags"); fara ea (Kibana 9.0-9.3) cea mai noua functie Security (siem*)
#     la "all". NU se dau Rules / Exceptions (cheia nu poate crea sau schimba reguli).
# Id-ul exact al functiei se ia din GET /api/features. Cheia se verifica printr-o cerere reala de
# inchidere pe un id inexistent (0 alerte atinse) INAINTE de a fi scrisa in soc.env; refuzata ->
# invalidata. Creata doar daca lipseste; nu porneste nimic (AUTONOMY_AUTO_CLOSE ramane off).
admin_close_key() {
  local priv kid enc code
  if has_env KIBANA_ALERT_CLOSE_API_KEY; then note "KIBANA_ALERT_CLOSE_API_KEY exista in soc.env, neatinsa"; return 0; fi
  adm GET "$KB/api/features"
  [ "$ADM_CODE" = 200 ] || die "GET /api/features: HTTP $ADM_CODE"
  priv=$(printf '%s' "$ADM_BODY" | "$PY" -c '
import json, re, sys
ids = [f.get("id", "") for f in json.load(sys.stdin)]
def latest(pat):
    m = [(int(r.group(1) or 1), i) for i in ids if (r := re.fullmatch(pat, i))]
    return max(m)[1] if m else None
x = latest(r"securitySolutionAlerts(?:V(\d+))?") or latest(r"siem(?:V(\d+))?")
print(json.dumps(["feature_" + x + ".all"] if x else []))')
  [ "$priv" != "[]" ] || die "nu gasesc functia Alerts / Security Solution in /api/features"
  ok "privilegii Kibana alese pentru inchidere: $priv"
  adm POST "$ES/_security/api_key" '{
    "name": "soc-alert-close", "role_descriptors": {"close": {
      "indices": [{"names": [".alerts-security.alerts-default", ".internal.alerts-security.alerts-default-*"],
                   "privileges": ["read", "write", "view_index_metadata", "maintenance"]}],
      "applications": [{"application": "kibana-.kibana", "privileges": '"$priv"',
                        "resources": ["space:default"]}]}}}'
  [ "$ADM_CODE" = 200 ] || die "cheia soc-alert-close: HTTP $ADM_CODE"
  kid=$(printf '%s' "$ADM_BODY" | "$PY" -c 'import json,sys; print(json.load(sys.stdin)["id"])')
  enc=$(printf '%s' "$ADM_BODY" | "$PY" -c 'import json,sys; print(json.load(sys.stdin)["encoded"])')
  ADM_BODY=""
  # Proba: aceeasi forma ca ops/kibana_close.py (inchidere restransa la id-uri), pe un id inexistent.
  code=$(withkey "$enc" -o /dev/null -w '%{http_code}' -X POST "$KB/api/detection_engine/signals/status" \
           -H 'kbn-xsrf: soc' -H 'Content-Type: application/json' -H 'elastic-api-version: 2023-10-31' \
           --data-binary '{"status": "closed", "conflicts": "proceed", "reason": "automated_closure", "query": {"bool": {"filter": [{"ids": {"values": ["soc-proba-inexistent"]}}, {"term": {"kibana.alert.workflow_status": "open"}}]}}}') \
    || code=000
  if [ "$code" != 200 ]; then
    adm DELETE "$ES/_security/api_key" "{\"ids\": [\"$kid\"]}" || true
    die "cheia de inchidere Kibana refuzata la proba (HTTP $code; privilegii $priv); cheia a fost invalidata.
         HTTP 400 = Kibana nu accepta campul reason: pune KIBANA_ALERT_CLOSE_REASON= (gol) in soc.env si
         sterge \"reason\" din proba; 403 = privilegiile (GET /api/features). Apoi ruleaza din nou."
  fi
  printf '%s' "$enc" | set_env KIBANA_ALERT_CLOSE_API_KEY
  enc=""
  ok "KIBANA_ALERT_CLOSE_API_KEY adaugata (proba pe API-ul de stare: 200; AUTONOMY_AUTO_CLOSE ramane cum e)"
}

# Cheia de citire larga (ES_READER_API_KEY) primeste citire si pe indicii creati dupa ea
# (benign-ground-truth, soc-cases). Valoarea cheii NU se schimba (update pe id-ul cheii folosite
# efectiv, aflat prin _authenticate: pot exista mai multe chei active cu acelasi nume).
# Idempotent: daca indicii sunt deja in rol, nu se trimite nimic.
admin_reader_key() {
  local id body
  if ! has_env ES_READER_API_KEY; then
    note "ES_READER_API_KEY lipseste din soc.env: cheie de baza, o creeaza omul (README.md, Limitari)"
    return 0
  fi
  id=$(withkey "$(get_env ES_READER_API_KEY)" "$ES/_security/_authenticate" \
       | "$PY" -c 'import json,sys; print((json.load(sys.stdin).get("api_key") or {}).get("id",""))') || id=""
  [ -n "$id" ] || die "ES_READER_API_KEY din soc.env nu se autentifica"
  adm GET "$ES/_security/api_key?id=$id"
  [ "$ADM_CODE" = 200 ] || die "citirea cheii soc-reader: HTTP $ADM_CODE"
  body=$(printf '%s' "$ADM_BODY" | "$PY" -c '
import json, sys
k = json.load(sys.stdin)["api_keys"][0]
rd = k.get("role_descriptors") or {}
if not rd:
    sys.exit("cheia de citire nu are role_descriptors proprii; nu o modific")
r = rd[next(iter(rd))]
want = ("benign-ground-truth", "soc-cases")
have = {n for idx in r.get("indices", []) if "read" in idx.get("privileges", []) for n in idx.get("names", [])}
if all(n in have for n in want):
    print("")
    sys.exit(0)
for idx in r.get("indices", []):
    if "read" in idx.get("privileges", []) and "soc-metrics" in idx.get("names", []):
        idx["names"] += [n for n in want if n not in idx["names"]]
        break
else:
    r.setdefault("indices", []).append({"names": list(want), "privileges": ["read", "view_index_metadata"]})
print(json.dumps({"role_descriptors": rd}))') || die "rolul cheii de citire nu se poate extinde"
  ADM_BODY=""
  if [ -z "$body" ]; then
    note "cheia de citire vede deja benign-ground-truth si soc-cases"
  else
    adm_must PUT "$ES/_security/api_key/$id" "$body" "cheia de citire: + benign-ground-truth, soc-cases (doar citire)"
  fi
}

# Drepturile cheilor, cu apeluri fara efect (_has_privileges / _count nu scriu nimic). Intoarce 1
# daca ceva nu corespunde. Folosit de admin si de verify (fara contul elastic).
check_keys() {
  local bad=0 c hp idx
  if has_env ES_LEARNING_WRITER_API_KEY; then
    hp=$(withkey "$(get_env ES_LEARNING_WRITER_API_KEY)" -X POST "$ES/_security/user/_has_privileges" \
           -H 'Content-Type: application/json' --data-binary '{"index": [
             {"names": ["soc-buckets"], "privileges": ["read", "index"]},
             {"names": ["soc-learning-audit"], "privileges": ["create_doc"]},
             {"names": ["verdicts-history"], "privileges": ["read", "write", "delete"]},
             {"names": ["soc-buckets"], "privileges": ["delete", "delete_index"]}]}' 2>/dev/null) || hp=""
    if printf '%s' "$hp" | "$PY" -c '
import json, sys
try:
    d = json.load(sys.stdin)["index"]
except Exception:
    sys.exit("raspuns neasteptat la _has_privileges")
want = {("soc-buckets", "read"): True, ("soc-buckets", "index"): True,
        ("soc-learning-audit", "create_doc"): True, ("verdicts-history", "read"): True,
        ("verdicts-history", "write"): False, ("verdicts-history", "delete"): False,
        ("soc-buckets", "delete"): False, ("soc-buckets", "delete_index"): False}
bad = [f"{i}:{p}={d.get(i, {}).get(p)}" for (i, p), v in want.items() if d.get(i, {}).get(p) is not v]
sys.exit("alte drepturi decat cele asteptate: " + ", ".join(bad) if bad else 0)'; then
      ok "cheia de invatare: citire/scriere soc-buckets, adaugare soc-learning-audit, fara scriere/stergere in rest"
    else
      printf '   LIPSA  cheia de invatare (ES_LEARNING_WRITER_API_KEY) nu are drepturile asteptate\n'; bad=1
    fi
    for idx in soc-buckets soc-learning-audit; do
      c=$(kcode ES_LEARNING_WRITER_API_KEY "$ES/$idx/_count")
      if [ "$c" = 200 ]; then ok "$idx se citeste cu cheia de invatare"
      else printf '   LIPSA  %s nu se poate citi cu cheia de invatare (HTTP %s)\n' "$idx" "$c"; bad=1; fi
    done
  else
    printf '   LIPSA  ES_LEARNING_WRITER_API_KEY in soc.env (pasul admin)\n'; bad=1
  fi
  # Fiecare cheie de scriere ingusta: citeste indexul ei (200) si NU poate citi verdictele (403).
  local var own
  for var in ES_CASES_WRITER_API_KEY:soc-cases ES_STATIC_WRITER_API_KEY:static-findings; do
    own=${var#*:}; var=${var%%:*}
    has_env "$var" || { printf '   LIPSA  %s in soc.env (pasul admin)\n' "$var"; bad=1; continue; }
    c=$(kcode "$var" "$ES/$own/_count")
    [ "$c" = 200 ] || { printf '   LIPSA  %s: citire %s = HTTP %s (asteptat 200)\n' "$var" "$own" "$c"; bad=1; continue; }
    c=$(kcode "$var" "$ES/verdicts-history/_count")
    if [ "$c" = 403 ]; then ok "$var: doar $own (verdicts-history: 403)"
    else printf '   LIPSA  %s: citire verdicts-history = HTTP %s (asteptat 403)\n' "$var" "$c"; bad=1; fi
  done
  if has_env ES_MONITOR_API_KEY; then
    c=$(kcode ES_MONITOR_API_KEY "$ES/_cluster/health")
    if [ "$c" = 200 ] && [ "$(kcode ES_MONITOR_API_KEY "$ES/verdicts-history/_count")" = 403 ]; then
      ok "ES_MONITOR_API_KEY: doar starea clusterului"
    else
      printf '   LIPSA  ES_MONITOR_API_KEY: _cluster/health = HTTP %s (asteptat 200) sau citeste verdicte\n' "$c"; bad=1
    fi
  fi
  return "$bad"
}

# =================================================================================================
# admin-extra — igiena clusterului (OMUL, contul elastic). Totul idempotent.
# =================================================================================================
step_admin_extra() {
  need_lab
  say "admin-extra 1/4. Contul elastic"
  adm_login

  say "admin-extra 2/4. Replici 0 pe nodul unic (altfel clusterul ramane galben)"
  adm_must PUT "$ES/verdicts-history,soc-audit,soc-incidents,soc-traces,soc-state,soc-metrics,soc-hunts,asset-vulns,static-findings,benign-ground-truth,baseline-entity-parentchild,asset-inventory,soc-cases,soc-labels,soc-buckets,soc-learning-audit/_settings?ignore_unavailable=true" \
    '{"index": {"number_of_replicas": 0}}' "indicii memoriei SOC: replici 0"
  # Restul indicilor cu shard-uri nealocate (fluxurile Fleet, indicii Kibana), cate o cerere per
  # indice: lista intreaga intr-un URL depaseste limita liniei HTTP.
  adm GET "$ES/_cluster/health?level=indices&filter_path=indices.*.unassigned_shards"
  [ "$ADM_CODE" = 200 ] || die "_cluster/health: HTTP $ADM_CODE"
  local idx n_ok=0 n_err=0 tpl body
  while IFS= read -r idx; do
    [ -n "$idx" ] || continue
    adm PUT "$ES/$idx/_settings" '{"index": {"number_of_replicas": 0}}'
    if [ "$ADM_CODE" = 200 ]; then n_ok=$((n_ok + 1)); else n_err=$((n_err + 1)); note "esec la $idx (HTTP $ADM_CODE)"; fi
  done < <(printf '%s' "$ADM_BODY" | "$PY" -c '
import json, sys
d = json.load(sys.stdin).get("indices", {})
print("\n".join(n for n, v in d.items() if v.get("unassigned_shards")))')
  ok "indici nealocati trecuti pe replici 0: $n_ok (esecuri: $n_err)"
  # Indicii viitori ai fluxurilor Fleet (rollover): logs@custom / metrics@custom, setarile existente pastrate.
  for tpl in logs@custom metrics@custom; do
    adm GET "$ES/_component_template/$tpl"
    case "$ADM_CODE" in 200|404) ;; *) die "_component_template/$tpl: HTTP $ADM_CODE" ;; esac
    body=$(printf '%s' "$ADM_BODY" | "$PY" -c '
import json, sys
d = json.load(sys.stdin).get("component_templates") or []
c = d[0]["component_template"] if d else {}
t = c.setdefault("template", {})
t.setdefault("settings", {}).setdefault("index", {})["number_of_replicas"] = 0
c.setdefault("_meta", {})["replicas_by"] = "soc-install"
print(json.dumps(c))')
    adm_must PUT "$ES/_component_template/$tpl" "$body" "$tpl: number_of_replicas 0"
  done

  say "admin-extra 3/4. Retentia logurilor (ILM) si snapshot-ul zilnic al memoriei SOC"
  # soc-logs-30d: apache, suricata, syslog, logurile agentului; soc-logs-45d: endpoint, auditd, auth
  # (dovezile); soc-logs-180d: soc.sbom (istoria inventarului). Indicii memoriei SOC NU primesc
  # stergere: sunt mici si au snapshot zilnic.
  local pol days ds
  for pol in soc-logs-30d:30 soc-logs-45d:45 soc-logs-180d:180; do
    days=${pol#*:}; pol=${pol%%:*}
    adm_must PUT "$ES/_ilm/policy/$pol" "{\"policy\": {\"phases\": {
      \"hot\": {\"actions\": {\"rollover\": {\"max_age\": \"7d\", \"max_primary_shard_size\": \"20gb\"}}},
      \"delete\": {\"min_age\": \"${days}d\", \"actions\": {\"delete\": {}}}}}}" "politica ILM $pol"
  done
  ilm_apply() {  # flux, politica: sablonul <flux>@custom (calea suportata de Fleet) + indicii existenti
    local ds=$1 pol=$2 body
    adm GET "$ES/_component_template/$ds@custom"
    case "$ADM_CODE" in 200|404) ;; *) die "_component_template/$ds@custom: HTTP $ADM_CODE" ;; esac
    body=$(printf '%s' "$ADM_BODY" | POL="$pol" "$PY" -c '
import json, os, sys
d = json.load(sys.stdin).get("component_templates") or []
t = (d[0]["component_template"].get("template") if d else None) or {}
t.setdefault("settings", {}).setdefault("index", {}).setdefault("lifecycle", {})["name"] = os.environ["POL"]
print(json.dumps({"template": t, "_meta": {"managed_by": "soc-install"}}))')
    adm_must PUT "$ES/_component_template/$ds@custom" "$body" "$ds -> $pol"
    # Indicii existenti ai fluxului; un flux fara indici (gazda-tinta absenta) nu e eroare.
    adm PUT "$ES/$ds-*/_settings?allow_no_indices=true&ignore_unavailable=true" "{\"index\": {\"lifecycle\": {\"name\": \"$pol\"}}}"
    case "$ADM_CODE" in 200|404) ;; *) die "$ds-*/_settings: HTTP $ADM_CODE: ${ADM_BODY:0:300}" ;; esac
  }
  for ds in logs-apache.access logs-apache.error logs-suricata.eve logs-system.syslog \
            logs-elastic_agent logs-elastic_agent.auditbeat logs-elastic_agent.endpoint_security \
            logs-elastic_agent.filebeat logs-elastic_agent.fleet_server logs-elastic_agent.metricbeat; do
    ilm_apply "$ds" soc-logs-30d
  done
  for ds in logs-endpoint.events.process logs-endpoint.events.file logs-endpoint.events.network \
            logs-endpoint.alerts logs-auditd_manager.auditd logs-system.auth; do
    ilm_apply "$ds" soc-logs-45d
  done
  ilm_apply logs-soc.sbom soc-logs-180d
  # Depozitul de snapshot-uri: cere path.repo si volumul essnapshots din docker-compose.yml
  # (`docker compose up -d es01` recreeaza containerul daca lipsesc; ES indisponibil 1-2 minute).
  local repo=/usr/share/elasticsearch/snapshots
  adm PUT "$ES/_snapshot/soc_local" "{\"type\": \"fs\", \"settings\": {\"location\": \"$repo\", \"compress\": true}}"
  [ "$ADM_CODE" = 200 ] || die "depozitul soc_local: HTTP $ADM_CODE: ${ADM_BODY:0:300}
         (lipseste path.repo? vezi docker-compose.yml: docker compose up -d es01; docker exec -u 0 es01 chown 1000:0 $repo)"
  ok "depozitul de snapshot-uri soc_local"
  adm_must PUT "$ES/_slm/policy/soc-daily" '{
    "schedule": "0 0 2 * * ?", "name": "<soc-{now/d}>", "repository": "soc_local",
    "config": {"indices": ["verdicts-history", "soc-audit", "soc-incidents", "soc-traces",
                           "soc-metrics", "soc-state", "soc-cases", "soc-hunts", "soc-buckets",
                           "soc-learning-audit", "asset-vulns", "asset-inventory",
                           "static-findings", "benign-ground-truth", "baseline-entity-parentchild",
                           "baseline-rarity", "attack-emulation-ground-truth"],
               "ignore_unavailable": true, "include_global_state": false},
    "retention": {"expire_after": "30d", "min_count": 7, "max_count": 45}}' \
    "politica SLM soc-daily (02:00 UTC, 30 de zile)"

  say "admin-extra 4/4. Dashboard-urile Kibana (import cu overwrite)"
  local f out
  for f in soc-metrici soc-health soc-status; do
    out=$(curl -sS --max-time 120 -K <(printf 'header = "Authorization: Basic %s"\n' "$ADM_B64") \
            -X POST "$KB/api/saved_objects/_import?overwrite=true" -H 'kbn-xsrf: soc' \
            --form "file=@$ROOT/deploy/kibana/$f.ndjson") || die "importul $f.ndjson: conexiune esuata"
    printf '%s' "$out" | "$PY" -c '
import json, sys
d = json.load(sys.stdin)
sys.exit(0 if d.get("success") else "import esuat: " + json.dumps(d.get("errors", d))[:300])' \
      || die "importul $f.ndjson a esuat"
    ok "dashboard $f importat"
  done
  say "Gata pasul admin-extra."
}

# =================================================================================================
# snapshot-test — o rulare a politicii + restaurare de proba (OMUL, contul elastic)
# =================================================================================================
step_snapshot_test() {
  need_lab
  say "snapshot-test. Rulez soc-daily o data si restaurez verdicts-history intr-o copie temporara"
  adm_login
  local snap st="" orig rest
  adm POST "$ES/_slm/policy/soc-daily/_execute"
  [ "$ADM_CODE" = 200 ] || die "executia politicii soc-daily: HTTP $ADM_CODE (ruleaza intai admin-extra)"
  snap=$(printf '%s' "$ADM_BODY" | "$PY" -c 'import json,sys; print(json.load(sys.stdin)["snapshot_name"])')
  for _ in $(seq 1 60); do
    adm GET "$ES/_snapshot/soc_local/$snap"
    st=$(printf '%s' "$ADM_BODY" | "$PY" -c '
import json, sys
s = json.load(sys.stdin).get("snapshots")
print(s[0]["state"] if s else "PENDING")' 2>/dev/null || echo PENDING)
    [ "$st" != SUCCESS ] || break
    [ "$st" != FAILED ] || die "snapshot $snap FAILED"
    sleep 5
  done
  [ "$st" = SUCCESS ] || die "snapshot $snap neterminat in 5 minute (stare: $st)"
  ok "snapshot $snap: SUCCESS"
  # Copia de proba are nume propriu; se sterge DOAR ea (inainte, daca a ramas de la o rulare intrerupta, si la final).
  adm DELETE "$ES/restored-verdicts-history"
  # shellcheck disable=SC2016  # $1 e grupul din rename_pattern, pentru Elasticsearch
  adm POST "$ES/_snapshot/soc_local/$snap/_restore?wait_for_completion=true" '{
    "indices": "verdicts-history", "rename_pattern": "(.+)", "rename_replacement": "restored-$1",
    "include_global_state": false}'
  [ "$ADM_CODE" = 200 ] || die "restaurarea de proba: HTTP $ADM_CODE: ${ADM_BODY:0:300}"
  adm GET "$ES/verdicts-history/_count"
  orig=$(printf '%s' "$ADM_BODY" | "$PY" -c 'import json,sys; print(json.load(sys.stdin)["count"])')
  adm GET "$ES/restored-verdicts-history/_count"
  rest=$(printf '%s' "$ADM_BODY" | "$PY" -c 'import json,sys; print(json.load(sys.stdin)["count"])')
  adm DELETE "$ES/restored-verdicts-history"
  [ "$ADM_CODE" = 200 ] || die "copia restaurata nu s-a sters (HTTP $ADM_CODE): sterge manual restored-verdicts-history"
  [ "$rest" -gt 0 ] && [ "$rest" -le "$orig" ] || die "restaurat $rest documente, originalul are $orig"
  ok "verdicts-history: $orig acum, $rest in snapshot (asteptat: egal sau putin mai mic); copia stearsa"
}

# =================================================================================================
# checkout — aduce checkout-ul de productie pe commitul acestui worktree (fara sudo)
# =================================================================================================
step_checkout() {
  local target head_now ref_now dirty back stash="" bk moved=0 f s sfx
  local pending="$BKDIR/checkout-in-curs.txt" prev="" p_head p_ref p_target
  say "checkout. Tinta"
  [ "$ROOT" != "$LAB" ] || die "ruleaza pasul din ALT worktree decat productia: LAB=~/lab bash <worktree>/deploy/install.sh checkout"
  git -C "$LAB" rev-parse --git-dir >/dev/null 2>&1 || die "$LAB nu e un depozit git"
  [ -z "$(git -C "$ROOT" status --porcelain --untracked-files=no)" ] || die "worktree-ul sursa ($ROOT) are modificari necomise"
  target=$(git -C "$LAB" rev-parse --verify "${1:-$(git -C "$ROOT" rev-parse HEAD)}^{commit}") \
    || die "commitul tinta nu exista in $LAB (git -C $LAB fetch)"
  head_now=$(git -C "$LAB" rev-parse HEAD)
  ref_now=$(git -C "$LAB" symbolic-ref -q --short HEAD || echo "(detasat)")
  dirty=$(git -C "$LAB" status --porcelain --untracked-files=no)
  back="$ref_now"; [ "$back" != "(detasat)" ] || back="$head_now"
  # Faza 30: o rulare oprita la jumatate (dupa stash sau dupa checkout) lasa notat directorul ei de
  # copii; reluarea il refoloseste, deci starea de dinainte (ramura, commitul, stash-ul) nu se pierde.
  if [ -s "$pending" ]; then
    prev=$(head -1 "$pending")
    [ -f "$prev/HEAD.txt" ] || die "$pending arata spre '$prev', fara HEAD.txt: verifica de mana, apoi sterge $pending"
    p_head=$(sed -n 's/^head=//p' "$prev/HEAD.txt" | head -1)
    p_ref=$(sed -n 's/^ref=//p' "$prev/HEAD.txt" | head -1)
    p_target=$(sed -n 's/^target=//p' "$prev/HEAD.txt" | head -1)
    case "$head_now" in
      "$p_head"|"$p_target"|"$target") ;;
      *) die "reluare: $LAB e pe $head_now, nici starea de dinainte ($p_head), nici tinta; daca ai revenit de mana, sterge $pending" ;;
    esac
    back="$p_ref"; [ "$back" != "(detasat)" ] || back="$p_head"
    note "RELUARE a checkout-ului oprit la jumatate: copia $prev (dinainte: $p_head $p_ref)"
  fi
  ok "tinta: $target; acum: $head_now $ref_now"
  if [ "$head_now" = "$target" ] && [ -z "$dirty" ] && [ -z "$prev" ]; then
    ok "$LAB e deja pe commitul tinta, curat: nimic de facut"
    return 0
  fi
  need_lab

  say "checkout 0/5. Mapping-urile versiunii noi sunt puse? (pasul admin, INAINTE de codul nou)"
  has_env ES_READER_API_KEY || die "ES_READER_API_KEY lipsa in soc.env"
  check_mappings || die "mapping-urile lipsesc: ruleaza intai LAB=$LAB bash $ROOT/deploy/install.sh admin"
  ok "mapping-urile exista; orchestratorul ramane pornit pe codul vechi pana la pasul systemd"

  say "checkout 1/5. Copia de siguranta"
  if [ -n "$prev" ]; then
    # aceeasi copie: HEAD.txt, soc.env si unitatile raman cele de dinainte de prima rulare
    bk="$prev"; sfx="-reluare-$(date +%Y%m%d-%H%M%S)"
    echo "reluare=$(date +%F_%H%M%S) head_acum=$head_now tinta=$target" >> "$bk/HEAD.txt"
  else
    bk="$BKDIR/checkout-$(date +%Y%m%d-%H%M%S)"; sfx=""
    install -d -m 700 "$BKDIR" "$bk"
    { echo "head=$head_now"; echo "ref=$ref_now"; echo "target=$target"; } > "$bk/HEAD.txt"
    install -m 600 "$ENVF" "$bk/soc.env"
    install -d -m 700 "$bk/systemd"
    cp -a "$SYSTEMD_DIR"/soc-*.service "$SYSTEMD_DIR"/soc-*.timer "$bk/systemd/" 2>/dev/null || true
    printf '%s\n' "$bk" > "$pending"          # sters doar la capatul pasului (5/5 reusit)
  fi
  git -C "$LAB" diff --binary > "$bk/modificari-locale$sfx.patch"
  git -C "$LAB" status --porcelain > "$bk/status$sfx.txt"
  ok "copie: $bk (patch: $(wc -l < "$bk/modificari-locale$sfx.patch") linii)"

  say "checkout 2/5. Modificarile locale (git stash)"
  if [ -n "$dirty" ]; then
    git -C "$LAB" stash push -m "install-checkout $(date +%F_%H%M): modificari locale din productie (patch: $bk/modificari-locale$sfx.patch)"
    git -C "$LAB" rev-parse 'stash@{0}' >> "$bk/stash.txt"     # >>: o reluare nu pierde stash-ul primei rulari
    ok "stash: $(tail -1 "$bk/stash.txt")"
  else
    ok "fara modificari locale pe fisierele urmarite"
  fi
  if [ -s "$bk/stash.txt" ]; then
    while IFS= read -r s; do
      [ -z "$s" ] || stash="$stash && git -C $LAB stash apply $s"
    done < "$bk/stash.txt"
    note "stash-uri notate in $bk/stash.txt: $(tr '\n' ' ' < "$bk/stash.txt")"
  fi

  say "checkout 3/5. Fisierele neurmarite care ar bloca checkout-ul"
  # Neurmarite in productie care exista ca fisiere urmarite pe tinta: identice -> mutate in copie;
  # diferite -> oprire (decide omul).
  while IFS= read -r f; do
    [ -n "$f" ] || continue
    if [ "$(git -C "$LAB" hash-object -- "$LAB/$f")" = "$(git -C "$LAB" rev-parse "$target:$f")" ]; then
      install -d -m 700 "$bk/neurmarite/$(dirname "$f")"
      mv -- "$LAB/$f" "$bk/neurmarite/$f"
      moved=$((moved + 1))
    else
      die "$f e neurmarit in $LAB si DIFERIT de cel de pe tinta; decide omul (mutat/sters/comis)"
    fi
  done < <(LC_ALL=C comm -12 <(git -C "$LAB" ls-files --others | LC_ALL=C sort) \
                             <(git -C "$LAB" ls-tree -r --name-only "$target" | LC_ALL=C sort))
  ok "$moved fisiere identice cu cele de pe tinta mutate in $bk/neurmarite"

  say "checkout 4/5. Checkout (HEAD detasat: fixeaza exact commitul revizuit)"
  git -C "$LAB" checkout --detach "$target"
  [ "$(git -C "$LAB" rev-parse HEAD)" = "$target" ] || die "HEAD nu e pe $target"
  [ -z "$(git -C "$LAB" status --porcelain --untracked-files=no)" ] || die "arbore murdar dupa checkout"
  ok "$LAB pe $target"

  say "checkout 5/5. Verificari"
  ( cd "$LAB" && env -i PATH=/usr/bin:/bin HOME="$HOME" LANG=C.UTF-8 ES_API_KEY=x "$PY" -c '
import orchestrator, elasticlab.apps.orchestrator as m
assert orchestrator is m, "fisierul subtire nu da modulul din pachet"' ) || die "import orchestrator esuat pe codul nou"
  ok "import orchestrator -> elasticlab.apps.orchestrator"
  ( cd "$LAB" && "$PY" -m compileall -q elasticlab ./*.py >/dev/null ) && ok "bytecode precompilat"
  rm -f "$pending"
  cat <<EOT

Gata. Copia de siguranta: $bk
   Urmatorii pasi:  cd $LAB && bash deploy/install.sh config        (fara sudo)
                    cd $LAB && bash deploy/install.sh systemd       (OMUL, cu sudo)
   Procesul orchestratorului inca ruleaza codul vechi incarcat in memorie; reporneste-l curand.
   Inapoi la codul vechi:
       git -C $LAB checkout $back$stash
       sudo systemctl restart soc-orchestrator     # doar daca a apucat sa reporneasca pe codul nou
EOT
}

# Mapping-urile de care depinde codul nou, citite cu cheia de citire larga (GET _mapping cere
# view_index_metadata). Fara efecte. Intoarce != 0 daca lipsesc sau au alt tip.
check_mappings() {
  "$PY" - "$ES" "$ENVF" <<'PYEOF'
import json, sys, urllib.request
es, envf = sys.argv[1], sys.argv[2]
key = ""
for line in open(envf, encoding="utf-8"):
    if line.startswith("ES_READER_API_KEY="):
        key = line.split("=", 1)[1].strip().strip('"')
want = {"verdicts-history": {"cascade.pipeline": "keyword", "cascade.step": "keyword", "bucket_id": "keyword"},
        "soc-metrics": {"cascade.mode": "keyword", "pipeline": "keyword", "model_hash": "keyword"}}
bad = []
for idx, fields in want.items():
    req = urllib.request.Request(f"{es}/{idx}/_mapping/field/{','.join(fields)}",
                                 headers={"Authorization": f"ApiKey {key}"})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            got = {}
            for m in json.load(r).values():
                for f, v in m["mappings"].items():
                    got[f] = next(iter(v["mapping"].values())).get("type")
    except Exception as e:  # retea, 403, 404: verificarea nu s-a putut face = esec
        bad.append(f"{idx}: {type(e).__name__}")
        continue
    bad += [f"{idx}.{f}: {got.get(f)} (asteptat {t})" for f, t in fields.items() if got.get(f) != t]
if bad:
    sys.exit("   mapping-uri: " + "; ".join(bad))
PYEOF
}

# =================================================================================================
# (b) config — soc.env si directoarele de date (fara sudo, fara contul elastic)
# =================================================================================================
step_config() {
  need_lab
  say "config 1/3. soc.env (setarile lipsa; alegerile omului nu se rescriu)"
  [ "$(stat -c %a "$ENVF")" = 600 ] || { chmod 600 "$ENVF"; ok "soc.env trecut pe 600"; }
  ! grep -qE '^SHADOW_MODE=' "$ENVF" || note "SHADOW_MODE apare in soc.env: e ignorat (ExecStart il forteaza true); scoate linia"
  install -d -m 700 "$BKDIR"
  [ -f "$BKDIR/soc.env.pre-install" ] || install -m 600 "$ENVF" "$BKDIR/soc.env.pre-install"
  ok "copia soc.env dinaintea primei instalari: $BKDIR/soc.env.pre-install"
  # Cascada porneste in UMBRA (calculeaza si inregistreaza, nu inchide nimic). `on` il pune DOAR
  # omul, dupa conditiile din docs/pasi/pas-24.md; scriptul nu il pune si nu il scoate.
  set_default T1_CASCADE shadow
  case "$(get_env T1_CASCADE)" in
    off|shadow) ;;
    on) note "T1_CASCADE=on (pus de om): cascada inchide pe pipeline-urile active" ;;
    *) die "T1_CASCADE are o valoare necunoscuta in soc.env (permise: off, shadow, on)" ;;
  esac
  set_default SOC_BUS inprocess
  set_default CASCADE_KILL_FILE "$KILL_FILE"
  set_default SOC_MODELS_DIR "$LAB/data/models"
  # faza 29 (waf-livrare): livrarea regulilor WAF porneste OPRITA; shadow/on le pune omul.
  set_default WAF_PUSH off
  case "$(get_env WAF_PUSH)" in
    off|shadow|on) ;;
    *) die "WAF_PUSH are o valoare necunoscuta in soc.env (permise: off, shadow, on)" ;;
  esac
  # Cheia sesiunilor interfetei: fara ea, fiecare repornire a soc-label-ui delogheaza pe toata
  # lumea. Generata o singura data (lipsa sau CHANGE_ME), direct in soc.env, NEAFISATA.
  if has_env LABEL_UI_SECRET; then
    note "LABEL_UI_SECRET exista in soc.env, neatins"
  else
    "$PY" -c 'import secrets; print(secrets.token_urlsafe(48))' | set_env LABEL_UI_SECRET
    ok "LABEL_UI_SECRET generat (64 de caractere, neafisat); intra in vigoare la repornirea soc-label-ui"
  fi
  local k missing=()
  for k in "${REQUIRED_KEYS[@]}"; do has_env "$k" || missing+=("$k"); done
  if [ ${#missing[@]} -gt 0 ]; then
    note "lipsesc din soc.env (sau sunt CHANGE_ME): ${missing[*]}"
    note "  pasul admin le creeaza pe cele definite in depozit; cele de baza: README.md, Limitari"
  else
    ok "toate cheile cerute au valoare in soc.env (${#REQUIRED_KEYS[@]})"
  fi

  say "config 2/3. Directoarele de date (singurul loc in care scriu serviciile)"
  install -d -m 750 "$LAB/data" "$LAB/data/models" "$LAB/data/tier3"
  ok "data/, data/models, data/tier3 (750)"
  case "${TARGET_HOSTS:-}" in
    absent)  touch "$ABSENT_FILE"; ok "data/targets-absent pus: unitatile care cer web-prod se sar (backup, restore, static)" ;;
    present) rm -f "$ABSENT_FILE"; ok "data/targets-absent scos: unitatile care cer web-prod ruleaza" ;;
    "")      if [ -e "$ABSENT_FILE" ]; then note "data/targets-absent exista: backup-pull, restore-test si static se sar"
             else note "data/targets-absent nu exista: backup-pull, restore-test si static cer web-prod (TARGET_HOSTS=absent le sare)"; fi ;;
    *) die "TARGET_HOSTS trebuie sa fie absent sau present" ;;
  esac
  [ ! -e "$KILL_FILE" ] || note "data/cascade-off exista: cascada e OPRITA (rm $KILL_FILE o reporneste, de la ciclul urmator)"

  say "config 3/3. Bytecode precompilat (serviciile au sistemul de fisiere read-only in afara de data/)"
  ( cd "$LAB" && "$PY" -m compileall -q elasticlab ./*.py >/dev/null ) || die "compilarea a esuat"
  ok "elasticlab/ si fisierele subtiri compilate"
  say "Gata pasul config. Urmeaza, OMUL cu sudo: bash deploy/install.sh systemd"
}

# =================================================================================================
# (c) systemd — unitatile, timerele, repornirea (OMUL, cu sudo)
# =================================================================================================
# Unitatile din deploy/ care se instaleaza (toate soc-*.service / soc-*.timer, fara SKIP_UNITS).
unit_files() {
  local f s
  for f in "$ROOT"/deploy/soc-*.service "$ROOT"/deploy/soc-*.timer; do
    [ -f "$f" ] || continue
    for s in "${SKIP_UNITS[@]}"; do [ "$(basename "$f")" != "$s" ] || continue 2; done
    printf '%s\n' "$f"
  done
}
# ExecStart-ul orchestratorului din depozit forteaza shadow (principiul 4). Fara efecte.
want_execstart() {
  local want
  want=$(grep '^ExecStart=' "$ROOT/deploy/soc-orchestrator.service")
  printf '%s\n' "$want" | grep -q '^ExecStart=/usr/bin/env SHADOW_MODE=true ' \
    || die "deploy/soc-orchestrator.service: ExecStart fara SHADOW_MODE=true; nu instalez"
  printf '%s\n' "$want"
}
# Testele unitare si prompturile, cu mediu curat (nicio cheie/adresa reala). Fara efecte pe disc.
preflight_code() {
  local out
  out=$(cd "$ROOT" && env -i PATH=/usr/bin:/bin HOME="$HOME" LANG=C.UTF-8 ES_API_KEY=x \
          "$PY" -m pytest -q -p no:cacheprovider tests 2>&1) || { printf '%s\n' "$out" | tail -15; return 1; }
  ok "teste unitare: $(printf '%s\n' "$out" | tail -1)"
  out=$(cd "$ROOT" && env -i PATH=/usr/bin:/bin HOME="$HOME" LANG=C.UTF-8 ES_API_KEY=x \
          "$PY" prompts.py --check 2>&1) || { printf '%s\n' "$out" | tail -5; return 1; }
  ok "prompturi: $(printf '%s\n' "$out" | tail -1)"
}

step_systemd() {
  local restart=1 a want have f u bk timers=() services=() log t0 r0 cm
  for a in "$@"; do
    case "$a" in --fara-repornire) restart=0 ;; *) die "optiune necunoscuta pentru systemd: $a" ;; esac
  done
  need_lab
  say "systemd 1/5. Verificari (fara efecte)"
  [ "$ROOT" = "$LAB" ] || die "pasul systemd se ruleaza din checkout-ul de productie ($LAB), nu din alt worktree"
  [ -z "$(git status --porcelain --untracked-files=no)" ] || die "modificari locale necomise in $ROOT: nu stim ce cod ar rula"
  ok "cod: $(git rev-parse --short HEAD) ($(git symbolic-ref -q --short HEAD || echo 'HEAD detasat'))"
  [ -d "$LAB/data/models" ] && grep -qE '^T1_CASCADE=' "$ENVF" || die "soc.env/data nepregatite: ruleaza intai bash deploy/install.sh config"
  preflight_code || die "testele unitare sau prompturile pica; nu instalez nimic"
  want=$(want_execstart)
  have=$(grep '^ExecStart=' "$SYSTEMD_DIR/soc-orchestrator.service" 2>/dev/null || true)
  # O unitate deja instalata cu ALT ExecStart: cineva a schimbat-o de mana; decide omul.
  [ -z "$have" ] || [ "$have" = "$want" ] || die "ExecStart-ul instalat al soc-orchestrator difera de cel din depozit; nu continui"
  ok "ExecStart cu SHADOW_MODE=true fortat"
  has_env ES_LEARNING_WRITER_API_KEY && check_mappings || die "cheile/mapping-urile lipsesc: ruleaza intai pasul admin"
  ok "mapping-urile si cheia de invatare exista"

  say "systemd 2/5. Copia unitatilor instalate (cer sudo de aici)"
  sudo -v || die "sudo nu e disponibil: pasul systemd il ruleaza omul"
  bk="$BKDIR/systemd-$(date +%Y%m%d-%H%M%S)"
  install -d -m 700 "$BKDIR" "$bk"
  cp -a "$SYSTEMD_DIR"/soc-*.service "$SYSTEMD_DIR"/soc-*.timer "$bk/" 2>/dev/null || true
  ok "copie: $bk ($(find "$bk" -type f | wc -l) fisiere)"

  say "systemd 3/5. Scripturile ajutatoare si unitatile"
  for f in "${HELPER_SCRIPTS[@]}"; do
    sudo install -o root -g root -m 755 "$ROOT/deploy/$f" "$BIN_DIR/$f"
  done
  ok "scripturi in $BIN_DIR: ${HELPER_SCRIPTS[*]}"
  while IFS= read -r f; do
    u=$(basename "$f")
    # install e idempotent: acelasi continut -> acelasi fisier.
    sudo install -o root -g root -m 644 "$f" "$SYSTEMD_DIR/$u"
    case "$u" in
      *@.service) ;;                                   # sablon (OnFailure): nu se activeaza
      *.timer) timers+=("$u") ;;
      soc-orchestrator.service|soc-llm-tunnel.service|soc-label-ui.service) services+=("$u") ;;
    esac
  done < <(unit_files)
  sudo systemctl daemon-reload
  ok "unitati instalate: $(unit_files | wc -l) (${#timers[@]} timere, ${#services[@]} servicii permanente)"

  say "systemd 4/5. Activare"
  sudo systemctl enable --now soc-llm-tunnel.service
  sudo systemctl enable --now "${timers[@]}"
  sudo systemctl enable soc-orchestrator.service
  if [ -f "$SYSTEMD_DIR/soc-label-ui.service" ]; then
    # Interfata de etichetare: (re)pornita pe codul nou. Daca portul e tinut de un proces pornit de
    # mana (tmux), opreste-l intai; esecul se vede la `verify`.
    sudo systemctl enable soc-label-ui.service
    sudo systemctl restart soc-label-ui.service || note "soc-label-ui nu a pornit (journalctl -u soc-label-ui); un label_ui pornit de mana tine portul?"
  else
    note "deploy/soc-label-ui.service lipseste din depozit: interfata de etichetare ramane pornita de mana"
  fi
  for u in "${timers[@]}"; do
    systemctl is-enabled --quiet "$u" || die "timerul $u nu e activat"
  done
  ok "timere active: ${timers[*]}"

  say "systemd 5/5. Orchestratorul"
  if [ "$restart" = 0 ]; then
    note "--fara-repornire: orchestratorul ruleaza inca procesul vechi; sudo systemctl restart soc-orchestrator"
  else
    t0=$(date +%s)
    sudo systemctl restart soc-orchestrator
    r0=$(systemctl show -p NRestarts --value soc-orchestrator)
    # Primul ciclu in jurnal (citirea alertelor + scrierea metricilor), cel mult 4 minute.
    log=""
    for _ in $(seq 1 48); do
      sleep 5
      systemctl is-active --quiet soc-orchestrator || die "soc-orchestrator nu ruleaza dupa pornire (journalctl -u soc-orchestrator)"
      log=$(sudo journalctl -u soc-orchestrator --since "@$t0" --no-pager -o cat)
      if grep -qE 'ciclu 1:|EROARE in ciclul 1' <<<"$log"; then break; fi
    done
    grep -qE 'ciclu 1:' <<<"$log" || die "primul ciclu nu a aparut in jurnal in 4 minute"
    if grep -qE 'Traceback|EROARE in ciclul' <<<"$log"; then
      die "erori in jurnal dupa pornire (journalctl -u soc-orchestrator)"
    fi
    [ "$(systemctl show -p NRestarts --value soc-orchestrator)" = "$r0" ] || die "soc-orchestrator a repornit singur"
    grep -E '^\[(dedup|intrare)\]|ciclu 1:' <<<"$log" | sed 's/^/   | /' || true
    ok "soc-orchestrator activ, primul ciclu fara erori"
  fi
  have=$(systemctl cat soc-orchestrator | grep '^ExecStart=')
  [ "$have" = "$want" ] || die "ExecStart-ul instalat difera de cel din depozit (nu ar trebui)"
  ok "ExecStart instalat identic cu depozitul; SHADOW_MODE fortat"
  cm=$(cascade_mode)
  ok "cascada vazuta de cod: $cm"
  cat <<EOT

Gata pasul systemd. Copia unitatilor dinainte: $bk
   Verificare (doar citire):  bash deploy/install.sh verify
   Oprire imediata a cascadei: touch $KILL_FILE   (efect de la ciclul urmator, fara repornire)
   Modul on (inchideri reale pe pipeline-urile activate de controlor) il pune DOAR omul, dupa ce
   soc-metrics type=cascade_metrics arata "blockers": [] (docs/pasi/pas-24.md):
       T1_CASCADE=on in soc.env + sudo systemctl restart soc-orchestrator
EOT
}

# Modul cascadei vazut de cod cu exact soc.env-ul serviciului (si fisierul de oprire). Fara efecte.
cascade_mode() {
  ( cd "$ROOT" && "$PY" - "$ENVF" <<'PYEOF'
import sys
env = {}
for l in open(sys.argv[1], encoding="utf-8"):
    l = l.strip()
    if l and not l.startswith("#") and "=" in l:
        k, v = l.split("=", 1)
        env[k.strip()] = v.strip().strip('"')
from elasticlab.tier1.cascade import current_mode
print(current_mode(env).value)
PYEOF
  ) 2>/dev/null || echo "necunoscut"
}

# =================================================================================================
# (d) verify — doar citire
# =================================================================================================
step_verify() {
  local fail=0 warn=0 u f have want c k cm out
  bad()  { printf '   LIPSA  %s\n' "$*"; fail=$((fail + 1)); }
  warnf() { printf '   ATENTIE  %s\n' "$*"; warn=$((warn + 1)); }
  need_lab

  say "verify 1/7. Codul"
  ok "depozit: $ROOT @ $(git rev-parse --short HEAD 2>/dev/null || echo '?') ($(git symbolic-ref -q --short HEAD 2>/dev/null || echo 'HEAD detasat'))"
  [ -z "$(git status --porcelain --untracked-files=no 2>/dev/null)" ] || warnf "modificari locale necomise pe fisierele urmarite"
  if [ "${VERIFY_SKIP_TESTS:-0}" = 1 ]; then
    note "VERIFY_SKIP_TESTS=1: testele unitare si prompturile nu au fost rulate"
  else
    preflight_code || bad "testele unitare sau verificarea prompturilor pica"
  fi

  say "verify 2/7. soc.env si directoarele"
  [ "$(stat -c %a "$ENVF")" = 600 ] && ok "soc.env are drepturile 600" || bad "soc.env nu are drepturile 600"
  for k in "${REQUIRED_KEYS[@]}"; do has_env "$k" || bad "$k lipseste din soc.env (sau e CHANGE_ME)"; done
  ! grep -qE '^SHADOW_MODE=' "$ENVF" || warnf "SHADOW_MODE apare in soc.env (ignorat: ExecStart il forteaza)"
  # Fara webhook nicio pagina nu pleaca: OnFailure, absenta, cazurile neinregistrate raman doar in jurnal.
  { has_env SOC_DISCORD_WEBHOOK && get_env SOC_DISCORD_WEBHOOK | grep -qE '^https?://'; } \
    || warnf "SOC_DISCORD_WEBHOOK lipseste sau nu e o adresa http(s): omul NU e paginat de nimic (notify.py)"
  has_env LABEL_UI_SECRET || warnf "LABEL_UI_SECRET lipseste: sesiunile interfetei se pierd la fiecare repornire"
  has_env LABEL_UI_PASSWORD || has_env LABEL_UI_USERS || warnf "nici LABEL_UI_PASSWORD, nici LABEL_UI_USERS: nimeni nu se poate autentifica in interfata"
  for f in data data/models; do [ -d "$LAB/$f" ] && [ -w "$LAB/$f" ] || bad "$f lipseste sau nu se poate scrie (pasul config)"; done
  cm=$(cascade_mode)
  case "$cm" in
    shadow) ok "cascada: shadow (calculeaza si inregistreaza, nu inchide)" ;;
    off)    warnf "cascada: off$([ -e "$KILL_FILE" ] && echo ' (exista data/cascade-off)')" ;;
    on)     warnf "cascada: on (inchideri reale pe pipeline-urile active; pus de om)" ;;
    *)      bad "modul cascadei nu se poate citi din cod" ;;
  esac
  [ ! -e "$ABSENT_FILE" ] || note "data/targets-absent exista: backup-pull, restore-test si static se sar (gazdele-tinta lipsesc)"
  # faza 29 (waf-livrare): modul livrarii WAF si ce ii trebuie
  case "$(get_env WAF_PUSH 2>/dev/null || true)" in
    ""|off) ok "livrarea WAF: off" ;;
    shadow|on)
      warnf "livrarea WAF: $(get_env WAF_PUSH) (pus de om)"
      has_env ES_WAF_READER_API_KEY || bad "WAF_PUSH != off, dar ES_WAF_READER_API_KEY lipseste (pasul admin)"
      [ "$(get_env WAF_PUSH)" != on ] || [ -f "$HOME/.ssh/soc-waf-push" ] || bad "WAF_PUSH=on, dar cheia ~/.ssh/soc-waf-push lipseste" ;;
    *) bad "WAF_PUSH are o valoare necunoscuta" ;;
  esac
  [ ! -e "$LAB/data/autonomy-waf.disabled" ] || note "data/autonomy-waf.disabled exista: livrarea WAF trimite pachete GOALE"

  say "verify 3/7. Unitatile instalate = cele din depozit"
  want=$(grep '^ExecStart=' "$ROOT/deploy/soc-orchestrator.service")
  have=$(grep '^ExecStart=' "$SYSTEMD_DIR/soc-orchestrator.service" 2>/dev/null || true)
  if printf '%s\n' "$have" | grep -q '^ExecStart=/usr/bin/env SHADOW_MODE=true '; then
    ok "ExecStart-ul instalat al orchestratorului forteaza SHADOW_MODE=true"
  else
    bad "ExecStart-ul instalat al orchestratorului NU forteaza SHADOW_MODE=true (sau unitatea lipseste)"
  fi
  [ "$have" = "$want" ] || bad "ExecStart-ul instalat difera de cel din depozit"
  while IFS= read -r f; do
    u=$(basename "$f")
    if [ ! -f "$SYSTEMD_DIR/$u" ]; then bad "$u nu e instalat (pasul systemd)"
    elif ! cmp -s "$f" "$SYSTEMD_DIR/$u"; then bad "$u instalat difera de deploy/$u (pasul systemd)"; fi
  done < <(unit_files)
  for f in "${HELPER_SCRIPTS[@]}"; do
    cmp -s "$ROOT/deploy/$f" "$BIN_DIR/$f" || bad "$BIN_DIR/$f lipseste sau difera de deploy/$f (pasul systemd)"
  done
  [ "$fail" -gt 0 ] || ok "toate unitatile si scripturile instalate sunt identice cu depozitul"

  say "verify 4/7. Servicii si timere"
  if ! command -v systemctl >/dev/null 2>&1; then
    bad "systemctl lipseste: starea serviciilor nu se poate verifica"
  else
    for u in soc-orchestrator.service soc-llm-tunnel.service; do
      [ "$(systemctl is-active "$u" 2>/dev/null || true)" = active ] && ok "$u activ" || bad "$u nu e activ"
    done
    if [ -f "$ROOT/deploy/soc-label-ui.service" ]; then
      [ "$(systemctl is-active soc-label-ui.service 2>/dev/null || true)" = active ] && ok "soc-label-ui.service activ" || bad "soc-label-ui.service nu e activ"
    else
      warnf "deploy/soc-label-ui.service lipseste din depozit: interfata de etichetare nu e sub systemd"
    fi
    out=$(systemctl list-timers --all --no-pager 2>/dev/null || true)
    while IFS= read -r f; do
      u=$(basename "$f"); case "$u" in *.timer) ;; *) continue ;; esac
      grep -q -- "$u" <<<"$out" && [ "$(systemctl is-enabled "$u" 2>/dev/null || true)" = enabled ] \
        || bad "timerul $u nu e programat/activat"
    done < <(unit_files)
    ok "timere verificate: $(unit_files | grep -c '\.timer$')"
    out=$(systemctl list-units --state=failed --no-legend --plain 'soc-*' 2>/dev/null | awk '{print $1}' | tr '\n' ' ')
    [ -z "${out// /}" ] && ok "nicio unitate soc-* in starea failed" || bad "unitati soc-* esuate: $out(journalctl -u <unitate>)"
    c=$(systemctl show -p NRestarts --value soc-orchestrator 2>/dev/null || echo "?")
    [ "$c" = 0 ] || warnf "soc-orchestrator a fost repornit de systemd de $c ori de la pornire"
  fi

  say "verify 5/7. Indicii (citire cu ES_READER_API_KEY)"
  if has_env ES_READER_API_KEY; then
    for u in "${REQUIRED_INDICES[@]}"; do
      c=$(kcode ES_READER_API_KEY "$ES/$u/_count")
      case "$c" in
        200) ;;
        404) bad "indexul $u nu exista (pasul admin; cei de baza: README.md, Limitari)" ;;
        403) warnf "indexul $u: cheia de citire nu are drept (HTTP 403); existenta neverificata" ;;
        *)   bad "indexul $u: HTTP $c (Elasticsearch nu raspunde?)" ;;
      esac
    done
    ok "indici verificati: ${#REQUIRED_INDICES[@]}"
    if out=$(check_mappings 2>&1); then ok "mapping-urile cascadei si ale intrarii sunt la locul lor"; else bad "mapping-uri lipsa sau cu alt tip:$out"; fi
  else
    bad "ES_READER_API_KEY lipseste: indicii nu se pot verifica"
  fi

  say "verify 6/7. Cheile (apeluri fara efect)"
  check_keys || fail=$((fail + 1))

  say "verify 7/7. Modelul si interfata"
  # Aceeasi adresa ca in cod (core/llm.py): LLM_BASE_URL daca e pusa, altfel OLLAMA_URL, altfel implicita.
  out=$(get_env LLM_BASE_URL 2>/dev/null || true)
  [ -n "$out" ] || out=$(get_env OLLAMA_URL 2>/dev/null || true)
  [ -n "$out" ] || out=http://localhost:11434/v1
  c=$(curl -sS --max-time 10 -o /dev/null -w '%{http_code}' "$(printf '%s' "$out" | sed 's#/v1/*$##')/api/tags" 2>/dev/null) || c=000
  [ "$c" = 200 ] && ok "modelul raspunde prin tunel (GET /api/tags: 200)" || warnf "modelul nu raspunde prin tunel (HTTP $c): triajul escaladeaza la om pana revine"

  printf '\n== Rezultat: %s verificari picate, %s atentionari\n' "$fail" "$warn"
  [ "$fail" = 0 ]
}

# =================================================================================================
# rollback — oprirea cascadei invatate si, la cerere, a buclei de invatare / a cheilor
# =================================================================================================
step_rollback() {
  local do_systemd=0 do_keys=0 a name n u
  for a in "$@"; do
    case "$a" in --systemd) do_systemd=1 ;; --chei) do_keys=1 ;; *) die "optiune necunoscuta pentru rollback: $a" ;; esac
  done
  need_lab
  say "rollback 1. Oprirea cascadei (fara sudo; efect de la ciclul urmator, fara repornire)"
  install -d -m 750 "$LAB/data" && touch "$KILL_FILE" && ok "data/cascade-off pus"
  printf 'off' | set_env T1_CASCADE && ok "T1_CASCADE=off in soc.env (efect la urmatoarea repornire)"
  # faza 29 (autoinchidere): oprirea de urgenta a inchiderii automate (efect de la cazul urmator)
  touch "$LAB/data/autonomy-auto-close.disabled" && ok "data/autonomy-auto-close.disabled pus (inchiderea automata oprita)"
  # faza 29 (integrare): oprirea de urgenta WAF: soc-waf-push trimite pachet GOL pe tinte (scoate toate
  # regulile SOC, si cu WAF_PUSH=off, fara ES), iar promovarea automata in blocare se opreste.
  touch "$LAB/data/autonomy-waf.disabled" "$LAB/data/autonomy-waf-enforce.disabled" \
    && ok "data/autonomy-waf.disabled + autonomy-waf-enforce.disabled puse (regulile WAF SOC scoase la urmatoarea livrare)"

  say "rollback 2. Bucla de invatare (unitatile soc-learn*)"
  if [ "$do_systemd" = 1 ]; then
    sudo -v || die "sudo nu e disponibil"
    for u in soc-learn soc-learn-guard soc-learn-gold; do
      sudo systemctl disable --now "$u.timer" 2>/dev/null || true
    done
    ok "timerele soc-learn* oprite si dezactivate (fisierele raman; pasul systemd le reactiveaza)"
    sudo systemctl restart soc-orchestrator
    sleep 20
    systemctl is-active --quiet soc-orchestrator || die "soc-orchestrator nu ruleaza (journalctl -u soc-orchestrator)"
    systemctl cat soc-orchestrator | grep -q '^ExecStart=/usr/bin/env SHADOW_MODE=true ' || die "ExecStart fara SHADOW_MODE=true"
    ok "soc-orchestrator repornit; SHADOW_MODE fortat"
  else
    note "OMUL, cu sudo: bash deploy/install.sh rollback --systemd   (opreste soc-learn*, reporneste orchestratorul)"
  fi

  say "rollback 3. Cheile cascadei, inchiderii automate si WAF (soc-learning-writer, soc-alert-tags, soc-alert-close, soc-waf-writer, soc-waf-reader)"
  if [ "$do_keys" = 1 ]; then
    adm_login
    for name in soc-learning-writer soc-alert-tags soc-alert-close soc-waf-writer soc-waf-reader; do
      # Invalidarea dupa nume e idempotenta (a doua oara: 0 chei invalidate).
      adm DELETE "$ES/_security/api_key" "{\"name\": \"$name\"}"
      [ "$ADM_CODE" = 200 ] || die "invalidarea cheii $name: HTTP $ADM_CODE"
      n=$(printf '%s' "$ADM_BODY" | "$PY" -c 'import json,sys; print(len(json.load(sys.stdin).get("invalidated_api_keys", [])))')
      ok "cheia $name: $n invalidate"
    done
    del_env ES_LEARNING_WRITER_API_KEY; del_env KIBANA_ALERT_TAGS_API_KEY; del_env KIBANA_ALERT_CLOSE_API_KEY
    del_env ES_WAF_WRITER_API_KEY; del_env ES_WAF_READER_API_KEY
    ok "cheile scoase din soc.env (reporneste orchestratorul si label_ui)"
  else
    note "cheile raman valabile (cascada oprita nu le foloseste). Invalidare, OMUL cu contul elastic:"
    note "  bash deploy/install.sh rollback --chei"
  fi
  cat <<EOT

Ce NU face rollback-ul: nu sterge indicii soc-buckets / soc-learning-audit si nici data/models
(etichetele omului si istoricul modelelor raman). Cu T1_CASCADE=off verdictele sunt cele dinaintea
cascadei. Revenirea la un model anterior: python3 tier3.py --once --model-revenire PIPELINE HASH.

Codul vechi (pas manual al omului; ramura si stash-ul sunt notate de pasul checkout in
$BKDIR/checkout-<data>/HEAD.txt si stash.txt):
    sudo systemctl stop soc-orchestrator
    git -C $LAB checkout <ref din HEAD.txt>
    git -C $LAB stash apply <hash din stash.txt>        # modificarile locale de dinainte, daca au existat
    cp -an $BKDIR/checkout-<data>/neurmarite/. $LAB/    # fisierele neurmarite mutate, daca au existat
    sudo cp $BKDIR/systemd-<data>/soc-* $SYSTEMD_DIR/ && sudo systemctl daemon-reload   # unitatile de dinainte
    sudo systemctl start soc-orchestrator
Mapping-urile si indicii adaugati de pasul admin raman (codul vechi ii ignora).
EOT
}

case "$STEP" in
  admin)         step_admin ;;
  admin-extra)   step_admin_extra ;;
  snapshot-test) step_snapshot_test ;;
  checkout)      step_checkout "$@" ;;
  config)        step_config ;;
  systemd)       step_systemd "$@" ;;
  verify)        step_verify ;;
  rollback)      step_rollback "$@" ;;
esac

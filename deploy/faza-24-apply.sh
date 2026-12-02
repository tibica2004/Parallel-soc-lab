#!/usr/bin/env bash
# =================================================================================================
# Faza 24 (decizia invatata din etichete, in stil Arcanna) — SCRIPTUL DE APLICARE, pentru OM.
#
# Se ruleaza pe es-node-1 ca tiberiu (NU ca root; sudo il cere doar partea --systemd), DUPA
# revizuirea pull request-ului. Ordinea, pe parti (fiecare idempotenta, fiecare reface verificarile):
#
#   a) --admin    pasii 1-3: indici, mapping-uri, chei. Cere contul elastic (ELASTIC_PASSWORD din
#                 ~/lab/.env), fara sudo. Se ruleaza INAINTE de checkout, din worktree-ul fazei, pe
#                 soc.env-ul de productie (mapping-urile si cheile sunt doar adaugate; codul vechi le
#                 ignora), ca orice pornire a codului nou sa gaseasca mapping-urile la locul lor:
#                     LAB=~/lab bash ~/lab-faza24/deploy/faza-24-apply.sh --admin
#   b) checkout-ul ~/lab (fara sudo): bash ~/lab-faza24/deploy/faza-24-checkout.sh
#   c) --config   pasii 1, verificarea 2-3, 4-5: soc.env (T1_CASCADE=shadow, ...) si data/models.
#                 Fara sudo, fara contul elastic:   cd ~/lab && bash deploy/faza-24-apply.sh --config
#   d) --systemd  pasii 1, verificarea 2-5, 6-7: unitatile soc-learn* si repornirea orchestratorului.
#                 OMUL, cu parola de sudo:          cd ~/lab && bash deploy/faza-24-apply.sh --systemd
#
# Fara argument: toate partile (a, c, d), din ~/lab dupa checkout. Codul SOC-ului nu foloseste contul
# elastic (L7).
#
# Ce face (toti pasii sunt idempotenti: a doua rulare nu schimba nimic din ce exista deja; orice
# eroare opreste scriptul — set -euo pipefail, fiecare apel HTTP verificat):
#   1. verificari (fara efecte): depozitul fazei, arbore curat, teste unitare, prompturi, ExecStart
#      neschimbat fata de depozit si cu SHADOW_MODE=true;
#   2. indicii noi soc-buckets si soc-learning-audit + campuri noi in verdicts-history / soc-metrics
#      (si campurile fazei 26 din soc-metrics: `pipeline` se scrie la fiecare ciclu, si pe legacy);
#   3. cheile noi: ES_LEARNING_WRITER_API_KEY (grupuri) si KIBANA_ALERT_TAGS_API_KEY (etichete pe
#      alerte prin API-ul Kibana), verificate inainte de a fi scrise; valorile merg direct in soc.env,
#      NU se afiseaza si nu apar in linia de comanda a vreunui proces;
#   4. setarile noi in soc.env: T1_CASCADE=shadow (cascada porneste in UMBRA; scriptul NU pune
#      niciodata `on`), SOC_BUS=inprocess (soc.env se copiaza intai in ~/lab-backups/);
#   5. data/models (registrul modelelor);
#   6. unitatile systemd noi (soc-learn, soc-learn-guard, soc-learn-gold) — unitati NOI; nicio alta
#      unitate nu se activeaza (timerele care tinteau web-prod raman cum le-a lasat omul);
#   7. (re)pornirea soc-orchestrator (citeste soc.env; ExecStart neatins) si verificarea: ciclul
#      ruleaza, fara reporniri, cascada in umbra.
#
# Ce NU face: nu iese din shadow mode (SHADOW_MODE ramane fortat in ExecStart), nu modifica nicio
# linie ExecStart, nu activeaza niciun model (o face controlorul, din etichete umane, dupa conditiile
# din docs/pasi/pas-24.md), nu atinge web-prod, nu sterge nimic. Revenire: deploy/faza-24-rollback.sh.
# =================================================================================================
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT=$(pwd)
ES="${ES_URL_ADMIN:-http://localhost:9200}"
KB="${KIBANA_URL_ADMIN:-http://localhost:5601}"
# LAB = checkout-ul de productie (soc.env, .env, venv, data/); implicit acelasi cu depozitul
# scriptului. Din worktree (partea --admin): LAB=~/lab.
LAB=$(cd "${LAB:-$ROOT}" && pwd)
PY="$LAB/venv/bin/python"
ENVF="$LAB/soc.env"
BKDIR="$HOME/lab-backups"
SYSTEMD_DIR="${SYSTEMD_DIR:-/etc/systemd/system}"

DO_ADMIN=1 DO_CONFIG=1 DO_SYSTEMD=1
case "${1:-}" in
  "") ;;
  --admin) DO_CONFIG=0 DO_SYSTEMD=0 ;;
  --config) DO_ADMIN=0 DO_SYSTEMD=0 ;;
  --systemd) DO_ADMIN=0 DO_CONFIG=0 ;;
  --fara-admin) DO_ADMIN=0 ;;
  *) echo "folosire: $0 [--admin | --config | --systemd | --fara-admin]" >&2; exit 2 ;;
esac
[ "$(id -u)" != 0 ] || { echo "nu rula ca root: ruleaza ca tiberiu (sudo se cere doar unde trebuie)" >&2; exit 2; }

say() { printf '\n== %s\n' "$*"; }
ok()  { printf '   OK  %s\n' "$*"; }
die() { printf '   EROARE  %s\n' "$*" >&2; exit 1; }
# shellcheck disable=SC2154  # rc e atribuit in textul trap-ului
trap 'rc=$?; [ $rc -eq 0 ] || printf "\n   Aplicarea s-a oprit (cod %s). Pasii terminati raman (idempotenti): repara si ruleaza din nou, sau deploy/faza-24-rollback.sh. Daca orchestratorul e oprit: sudo systemctl start soc-orchestrator\n" "$rc" >&2' EXIT

# set_env CHEIE: adauga sau inlocuieste linia CHEIE=... in soc.env (600). Valoarea vine pe stdin
# (nu in argv, unde ar fi vizibila in `ps`) si nu se afiseaza. Idempotent: aceeasi valoare ->
# fisierul ramane identic.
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
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(new)
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)
' "$ENVF" "$1"
}
has_env() { grep -qE "^$1=." "$ENVF"; }
get_env() { grep -E "^$1=" "$ENVF" | tail -1 | cut -d= -f2- | sed -E 's/^"(.*)"$/\1/'; }

# Apelurile cu contul elastic: antetul de autentificare vine dintr-un fisier de configurare curl
# (process substitution), nu din argv. adm METODA CALE [CORP] -> corpul in $ADM_BODY, codul HTTP in
# $ADM_CODE (globale: adm se cheama direct, NU in $(...), altfel ele se pierd in subshell). Nu iese
# singur la un cod HTTP neasteptat: apelantul verifica $ADM_CODE.
ADM_B64="" ADM_BODY="" ADM_CODE=""
adm() {
  local method=$1 path=$2 data=${3:-} out
  local args=(-sS -o - -w '\n%{http_code}' -X "$method" -H 'Content-Type: application/json' -H 'kbn-xsrf: soc')
  [ -z "$data" ] || args+=(--data-binary "$data")
  out=$(curl "${args[@]}" -K <(printf 'header = "Authorization: Basic %s"\n' "$ADM_B64") "$path") \
    || die "$method $path: conexiune esuata"
  ADM_CODE=${out##*$'\n'}
  ADM_BODY=${out%$'\n'*}
}
# Cu o cheie API (aceeasi idee: cheia nu apare in argv).
withkey() {
  local key=$1; shift
  curl -sS -K <(printf 'header = "Authorization: ApiKey %s"\n' "$key") "$@"
}
# PUT de mapping / index: 200 sau oprire, cu motivul dat de Elasticsearch (fara secrete).
adm_put() {
  local path=$1 body=$2 what=$3
  adm PUT "$ES/$path" "$body"
  [ "$ADM_CODE" = 200 ] || die "$what: HTTP $ADM_CODE: ${ADM_BODY:0:400}"
  ok "$what"
}
# Indexul exista? (GET: 200 = exista, 404 = nu; alt cod = oprire.)
adm_exists() {
  adm GET "$ES/$1"
  case "$ADM_CODE" in 200) return 0 ;; 404) return 1 ;; *) die "GET $1: HTTP $ADM_CODE" ;; esac
}

# ---------------------------------------------------------------------------------------------
say "1. Verificari (fara efecte)"
[ -f "$ROOT/config/pipelines.yml" ] && [ -f "$ROOT/elasticlab/tier1/cascade.py" ] \
  || die "nu sunt pe ramura fazei 24 (lipsesc config/pipelines.yml / elasticlab/tier1/cascade.py)"
[ -f "$ENVF" ] || die "lipseste $ENVF"
[ -x "$PY" ] || die "lipseste venv-ul de productie ($PY)"
# Fara modificari locale necomise pe fisierele urmarite: altfel nu stim ce cod ruleaza.
[ -z "$(git status --porcelain --untracked-files=no)" ] \
  || die "modificari locale necomise in $ROOT (ruleaza intai deploy/faza-24-checkout.sh din worktree)"
ok "cod: $(git rev-parse --short HEAD) ($(git symbolic-ref -q --short HEAD || echo 'HEAD detasat'))"
# Testele unitare (fara ES si fara model), cu mediu curat: nicio cheie/adresa reala in teste.
env -i PATH=/usr/bin:/bin HOME="$HOME" LANG=C.UTF-8 ES_API_KEY=x \
  "$PY" -m pytest -q -p no:cacheprovider tests >/tmp/faza24-pytest.txt 2>&1 \
  || die "testele unitare pica (vezi /tmp/faza24-pytest.txt); nu aplic nimic"
ok "teste unitare: $(tail -1 /tmp/faza24-pytest.txt)"
# Hash-ul prompturilor trebuie sa fie cel din MANIFEST (L9).
env -i PATH=/usr/bin:/bin HOME="$HOME" LANG=C.UTF-8 ES_API_KEY=x "$PY" prompts.py --check >/dev/null \
  || die "prompturile nu corespund MANIFEST-ului (L9)"
ok "prompturi la zi"
# ExecStart-ul orchestratorului din depozit e acelasi cu cel instalat (L1: nu se modifica).
want=$(grep '^ExecStart=' deploy/soc-orchestrator.service)
have=$(grep '^ExecStart=' "$SYSTEMD_DIR/soc-orchestrator.service" 2>/dev/null || true)
[ "$want" = "$have" ] || die "ExecStart instalat difera de cel din depozit; nu continui"
printf '%s\n' "$want" | grep -q '^ExecStart=/usr/bin/env SHADOW_MODE=true ' || die "ExecStart fara SHADOW_MODE=true"
ok "ExecStart neschimbat, shadow fortat"

if [ "$DO_ADMIN" = 1 ]; then
  # Parola elastic, citita fara afisare (doar pentru pasii 2-3).
  PW=$(grep -E '^ELASTIC_PASSWORD=' "$LAB/.env" 2>/dev/null | head -1 | cut -d= -f2- | tr -d '"'"'"'' || true)
  [ -n "$PW" ] || die "ELASTIC_PASSWORD lipsa in $LAB/.env. Pasii 2-3 cer contul elastic: omul ruleaza
         'bash deploy/faza-24-apply.sh --admin', apoi partile --config si --systemd"
  ADM_B64=$(printf 'elastic:%s' "$PW" | base64 -w0); unset PW
  adm GET "$ES/_security/_authenticate"
  [ "$ADM_CODE" = 200 ] || die "contul elastic nu se autentifica (HTTP $ADM_CODE)"
  ok "contul elastic se autentifica"
fi

# ---------------------------------------------------------------------------------------------
if [ "$DO_ADMIN" = 1 ]; then
say "2. Indicii si campurile noi"
# soc-buckets: un document per grup (_id = bucket_id). Mapping explicit: identificatorii si valorile
# punctelor de decizie sunt keyword (interogari term), voturile si exemplele nu se indexeaza.
if adm_exists soc-buckets; then
  ok "soc-buckets exista, neatins"
else
  adm_put soc-buckets '{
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
    }}}' "soc-buckets creat"
fi
# Valorile punctelor de decizie: keyword dinamic (sunt categorii scurte, din multimi inchise).
adm_put soc-buckets/_mapping '{
  "dynamic_templates": [{"dp_values": {"path_match": "values.*", "mapping": {"type": "keyword"}}}]}' \
  "soc-buckets: values.* keyword"
# soc-learning-audit: auditul buclei de invatare (tranzitiile modelelor), doar adaugare.
if adm_exists soc-learning-audit; then
  ok "soc-learning-audit exista, neatins"
else
  adm_put soc-learning-audit '{
    "settings": {"number_of_replicas": 0},
    "mappings": {"properties": {"@timestamp": {"type": "date"}, "type": {"type": "keyword"},
      "pipeline": {"type": "keyword"}, "model_hash": {"type": "keyword"}, "from_state": {"type": "keyword"},
      "to_state": {"type": "keyword"}, "actor": {"type": "keyword"}, "reason": {"type": "text"}}}}' \
    "soc-learning-audit creat"
fi
# verdicts-history: campul `cascade` (doar cu T1_CASCADE != off) si bucket_id, ca keyword/boolean.
# PUT _mapping doar ADAUGA campuri; daca exista deja cu acelasi tip, e fara efect; cu alt tip
# (mapat dinamic de codul nou pornit inainte de acest pas) Elasticsearch refuza si scriptul se opreste.
adm_put verdicts-history/_mapping '{
  "properties": {"bucket_id": {"type": "keyword"},
    "cascade": {"properties": {"mode": {"type": "keyword"}, "pipeline": {"type": "keyword"},
      "dp_version": {"type": "integer"}, "bucket_id": {"type": "keyword"}, "step": {"type": "keyword"},
      "would_close": {"type": "boolean"}, "applied": {"type": "boolean"}, "control_sample": {"type": "boolean"},
      "reasons": {"type": "keyword"}, "applied_reasons": {"type": "boolean"}, "consensus": {"type": "keyword"},
      "pipeline_active": {"type": "boolean"}, "model_state": {"type": "keyword"},
      "model_hash": {"type": "keyword"}, "source": {"type": "keyword"}, "decision": {"type": "keyword"},
      "confidence": {"type": "integer"}, "outlier": {"type": "boolean"}, "error": {"type": "keyword"},
      "shadow_model_hash": {"type": "keyword"}, "shadow_would_close": {"type": "boolean"}}}}}' \
  "verdicts-history: cascade.* mapat"
# soc-metrics: rezumatul cascadei pe ciclu si documentele buclei de invatare (type=cascade_*);
# plus campurile fazei 26 (deploy/es-node-1/faza26-setup.sh): `pipeline` apare in fiecare
# document type=cycle al codului nou, deci trebuie mapat INAINTE de primul ciclu.
adm_put soc-metrics/_mapping '{
  "properties": {"cascade": {"properties": {"mode": {"type": "keyword"}, "would_close": {"type": "long"},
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
      "pagini": {"type": "long"}, "trunchiat": {"type": "boolean"}}}}}' \
  "soc-metrics: campurile fazelor 24 si 26 mapate"

# ---------------------------------------------------------------------------------------------
say "3. Cheile noi (valorile merg direct in soc.env, nu se afiseaza)"
# ES_LEARNING_WRITER_API_KEY: grupurile (citire + scriere, fara delete), auditul invatarii (doar
# adaugare) si citirea verdictelor / metricilor de care are nevoie controlorul.
if has_env ES_LEARNING_WRITER_API_KEY; then
  ok "ES_LEARNING_WRITER_API_KEY exista in soc.env, neatinsa"
else
  adm POST "$ES/_security/api_key" '{
    "name": "soc-learning-writer", "role_descriptors": {"learn": {"indices": [
      {"names": ["soc-buckets"], "privileges": ["read", "create_doc", "index", "view_index_metadata"]},
      {"names": ["soc-learning-audit"], "privileges": ["create_doc", "read"]},
      {"names": ["verdicts-history", "soc-metrics"], "privileges": ["read"]}]}}}'
  [ "$ADM_CODE" = 200 ] || die "cheia soc-learning-writer: HTTP $ADM_CODE"
  printf '%s' "$ADM_BODY" | "$PY" -c 'import json,sys; print(json.load(sys.stdin)["encoded"])' \
    | set_env ES_LEARNING_WRITER_API_KEY
  ADM_BODY=""
  ok "ES_LEARNING_WRITER_API_KEY adaugata"
fi

# KIBANA_ALERT_TAGS_API_KEY: doar API-ul Kibana de etichete pe alerte (POST
# /api/detection_engine/signals/tags). Privilegiul de functie se ia din GET /api/features al
# versiunii instalate: cea mai noua versiune a functiei Security (siem, siemV2, ...) si, daca
# exista in versiunea instalata, cea mai noua functie separata pentru alerte
# (securitySolutionAlerts*). Kibana actualizeaza etichetele cu drepturile cheii, deci cheia are
# write pe indexul de alerte al spatiului default; codul SOC-ului o foloseste DOAR prin API-ul de
# etichete (ops/kibana_tags.py). Cheia se verifica printr-un apel real pe un id inexistent (0
# alerte atinse) INAINTE de a fi scrisa in soc.env; daca e refuzata, se invalideaza.
if has_env KIBANA_ALERT_TAGS_API_KEY; then
  ok "KIBANA_ALERT_TAGS_API_KEY exista in soc.env, neatinsa"
else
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
           --data-binary '{"ids": ["soc-faza24-proba-inexistent"], "tags": {"tags_to_add": ["soc-decizie:pasul-4"], "tags_to_remove": []}}' \
         || echo 000)
  if [ "$code" != 200 ]; then
    adm DELETE "$ES/_security/api_key" "{\"ids\": [\"$kid\"]}" || true
    die "cheia de etichete Kibana refuzata la proba (HTTP $code; privilegii $priv); cheia a fost invalidata.
         Verifica id-ul functiei Security in Kibana 9.5 (GET /api/features) si ruleaza din nou."
  fi
  printf '%s' "$enc" | set_env KIBANA_ALERT_TAGS_API_KEY
  unset enc
  ok "KIBANA_ALERT_TAGS_API_KEY adaugata (proba pe API-ul de etichete: 200)"
fi
fi   # DO_ADMIN

# ---------------------------------------------------------------------------------------------
say "2-3. Verificarea indicilor, mapping-urilor si cheilor (fara contul elastic)"
if ! { has_env ES_LEARNING_WRITER_API_KEY && has_env KIBANA_ALERT_TAGS_API_KEY; }; then
  die "cheile fazei lipsesc din soc.env: omul ruleaza intai 'bash deploy/faza-24-apply.sh --admin'"
fi
# Dreptul minim al cheii de invatare, fara efecte (_has_privileges nu scrie nimic).
hp=$(withkey "$(get_env ES_LEARNING_WRITER_API_KEY)" -X POST "$ES/_security/user/_has_privileges" \
       -H 'Content-Type: application/json' --data-binary '{"index": [
         {"names": ["soc-buckets"], "privileges": ["read", "index"]},
         {"names": ["soc-learning-audit"], "privileges": ["create_doc"]},
         {"names": ["verdicts-history"], "privileges": ["read", "write", "delete"]},
         {"names": ["soc-buckets"], "privileges": ["delete", "delete_index"]}]}') \
  || die "cheia de invatare: _has_privileges esuat"
printf '%s' "$hp" | "$PY" -c '
import json, sys
d = json.load(sys.stdin)["index"]
want = {("soc-buckets", "read"): True, ("soc-buckets", "index"): True,
        ("soc-learning-audit", "create_doc"): True, ("verdicts-history", "read"): True,
        ("verdicts-history", "write"): False, ("verdicts-history", "delete"): False,
        ("soc-buckets", "delete"): False, ("soc-buckets", "delete_index"): False}
bad = [f"{i}:{p}={d[i][p]}" for (i, p), v in want.items() if d[i][p] is not v]
sys.exit("cheia de invatare are alte drepturi decat cele asteptate: " + ", ".join(bad) if bad else 0)' \
  || die "drepturile cheii de invatare"
ok "cheia de invatare: citire/scriere soc-buckets, adaugare soc-learning-audit, fara scriere/stergere in rest"
# Indicii exista si campurile cheie sunt mapate (citire cu cheia de invatare).
for idx in soc-buckets soc-learning-audit; do
  c=$(withkey "$(get_env ES_LEARNING_WRITER_API_KEY)" -o /dev/null -w '%{http_code}' "$ES/$idx/_count") || c=000
  [ "$c" = 200 ] || die "$idx nu se poate citi cu cheia de invatare (HTTP $c); ruleaza --admin"
done
ok "soc-buckets si soc-learning-audit exista"
has_env ES_READER_API_KEY || die "ES_READER_API_KEY lipsa in soc.env (verificarea mapping-urilor)"
"$PY" - "$ES" "$ENVF" <<'PYEOF' || die "mapping-urile fazei lipsesc sau au alt tip; ruleaza --admin"
import json, os, sys, urllib.request
es = sys.argv[1]
# GET _mapping cere view_index_metadata: cheia de citire larga (ES_READER_API_KEY) il are.
key = next(l.split("=", 1)[1].strip().strip('"') for l in open(sys.argv[2], encoding="utf-8")
           if l.startswith("ES_READER_API_KEY="))
want = {"verdicts-history": {"cascade.pipeline": "keyword", "cascade.step": "keyword", "bucket_id": "keyword"},
        "soc-metrics": {"cascade.mode": "keyword", "pipeline": "keyword", "model_hash": "keyword"}}
bad = []
for idx, fields in want.items():
    req = urllib.request.Request(f"{es}/{idx}/_mapping/field/{','.join(fields)}",
                                 headers={"Authorization": f"ApiKey {key}"})
    with urllib.request.urlopen(req, timeout=10) as r:
        got = {}
        for m in json.load(r).values():
            for f, v in m["mappings"].items():
                got[f] = next(iter(v["mapping"].values())).get("type")
    bad += [f"{idx}.{f}: {got.get(f)} (asteptat {t})" for f, t in fields.items() if got.get(f) != t]
if bad:
    sys.exit("; ".join(bad))
PYEOF
ok "mapping-urile fazelor 24/26 sunt la locul lor"

if [ "$DO_CONFIG" = 0 ] && [ "$DO_SYSTEMD" = 0 ]; then
  trap - EXIT
  say "Gata pasii 1-3 (contul elastic). Urmeaza: deploy/faza-24-checkout.sh, apoi --config si --systemd"
  exit 0
fi

if [ "$DO_CONFIG" = 1 ]; then
# ---------------------------------------------------------------------------------------------
say "4. Setarile noi in soc.env (L1: in soc.env, nu in ExecStart)"
install -d -m 700 "$BKDIR"
[ -f "$BKDIR/soc.env.pre-faza24" ] || install -m 600 "$ENVF" "$BKDIR/soc.env.pre-faza24"
ok "copia soc.env dinainte: $BKDIR/soc.env.pre-faza24"
# Cascada porneste in UMBRA: calculeaza si inregistreaza, nu inchide nimic. T1_CASCADE=off = oprire.
# Scriptul nu pune niciodata `on` (doar omul, dupa conditiile din docs/pasi/pas-24.md).
printf 'shadow' | set_env T1_CASCADE
[ "$(get_env T1_CASCADE)" = shadow ] || die "T1_CASCADE nu e shadow in soc.env"
ok "T1_CASCADE=shadow"
# Magistrala in proces (implicita); RabbitMQ ramane dezactivat.
printf 'inprocess' | set_env SOC_BUS;                     ok "SOC_BUS=inprocess"
# Oprirea de urgenta fara repornire: `touch data/cascade-off` -> off de la urmatorul ciclu.
printf '%s' "$LAB/data/cascade-off" | set_env CASCADE_KILL_FILE; ok "CASCADE_KILL_FILE=data/cascade-off"
printf '%s' "$LAB/data/models" | set_env SOC_MODELS_DIR;         ok "SOC_MODELS_DIR=data/models"

# ---------------------------------------------------------------------------------------------
say "5. Registrul modelelor"
install -d -m 750 "$LAB/data/models" && ok "data/models (750)"
fi   # DO_CONFIG

if [ "$DO_SYSTEMD" = 0 ]; then
  trap - EXIT
  say "Gata pasii 4-5 (soc.env, data/models). Urmeaza, OMUL cu sudo: bash deploy/faza-24-apply.sh --systemd"
  exit 0
fi
[ "$(get_env T1_CASCADE)" = shadow ] && [ -d "$LAB/data/models" ] \
  || die "soc.env/data nu sunt pregatite (T1_CASCADE trebuie sa fie shadow): ruleaza intai --config"
[ "$ROOT" = "$LAB" ] || die "partea --systemd se ruleaza din checkout-ul de productie ($LAB), nu din worktree"

# ---------------------------------------------------------------------------------------------
say "6. Unitatile systemd noi (cer sudo); DOAR soc-learn*, nicio alta unitate"
sudo -v || die "sudo nu e disponibil: partea --systemd o ruleaza omul"
for u in soc-learn soc-learn-guard soc-learn-gold; do
  for ext in service timer; do
    # install e idempotent: acelasi continut -> acelasi fisier.
    sudo install -m 644 "deploy/$u.$ext" "$SYSTEMD_DIR/$u.$ext"
  done
done
sudo systemctl daemon-reload
sudo systemctl enable --now soc-learn.timer soc-learn-guard.timer soc-learn-gold.timer
n=$(systemctl list-timers --all --no-pager 'soc-learn*' | grep -c 'soc-learn' || true)
[ "$n" -ge 3 ] || die "timerele soc-learn* nu sunt programate ($n din 3)"
ok "timere soc-learn*: $n programate"

# ---------------------------------------------------------------------------------------------
say "7. (Re)pornirea orchestratorului (citeste soc.env; ExecStart neatins)"
T0=$(date +%s)
sudo systemctl restart soc-orchestrator
r0=$(systemctl show -p NRestarts --value soc-orchestrator)
# Asteptam primul ciclu in jurnal (citirea alertelor + scrierea metricilor), cel mult 4 minute.
for _ in $(seq 1 48); do
  sleep 5
  systemctl is-active --quiet soc-orchestrator || die "soc-orchestrator nu ruleaza dupa pornire (journalctl -u soc-orchestrator)"
  log=$(sudo journalctl -u soc-orchestrator --since "@$T0" --no-pager -o cat)
  if grep -qE 'ciclu 1:|EROARE in ciclul 1' <<<"$log"; then break; fi
done
log=$(sudo journalctl -u soc-orchestrator --since "@$T0" --no-pager -o cat)
grep -qE 'ciclu 1:' <<<"$log" || die "primul ciclu nu a aparut in jurnal in 4 minute"
if grep -qE 'Traceback|EROARE in ciclul' <<<"$log"; then
  die "erori in jurnal dupa pornire (journalctl -u soc-orchestrator)"
fi
[ "$(systemctl show -p NRestarts --value soc-orchestrator)" = "$r0" ] || die "soc-orchestrator a repornit singur"
have2=$(systemctl cat soc-orchestrator | grep '^ExecStart=')
[ "$have2" = "$want" ] || die "ExecStart s-a schimbat (nu ar trebui)"
grep -E '^\[(dedup|intrare)\]|ciclu 1:' <<<"$log" | sed 's/^/   | /' || true
ok "soc-orchestrator activ, primul ciclu fara erori; ExecStart identic; SHADOW_MODE fortat"
# Modul cascadei vazut de cod cu exact soc.env-ul serviciului (si fisierul de oprire).
cm=$("$PY" - "$ENVF" <<'PYEOF'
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
)
if [ "$cm" != shadow ]; then
  [ ! -e "$LAB/data/cascade-off" ] || die "cascada: off, pentru ca exista data/cascade-off (oprirea de urgenta,
         pusa de om sau de faza-24-rollback.sh). Daca vrei umbra: rm $LAB/data/cascade-off (efect la ciclul urmator)"
  die "cascada vazuta de cod: '$cm' (asteptat shadow)"
fi
ok "cascada: shadow"
# O rulare uscata a buclei de invatare (fara --scrie): arata etichetele si conditiile de activare.
# shellcheck disable=SC1090
( set -a; . "$ENVF"; set +a; SHADOW_MODE=true "$PY" tier3.py --once --invatare --iesire data/tier3 ) 2>&1 \
  | tail -3 || true

trap - EXIT
say "Gata. Cascada ruleaza in UMBRA. Urmatorii pasi ai omului:"
cat <<'EOT'
   - (optional) mai multi oameni in interfata: `python3 label_ui.py --hash-parola NUME`, apoi
     LABEL_UI_USERS="nume:sare:hash,..." in soc.env si repornirea label_ui;
   - eticheteaza grupuri: http://LABEL_UI_HOST:8088/buckets (repornit label_ui pe ramura fazei);
   - oprire imediata: `touch ~/lab/data/cascade-off` (sau T1_CASCADE=off + restart);
   - revenire la un model anterior: `python3 tier3.py --once --model-revenire PIPELINE HASH`;
   - modul `on` (inchideri reale pe pipeline-urile pe care controlorul le activeaza) se pune DOAR de
     om, dupa ce soc-metrics type=cascade_metrics arata "blockers": [] pentru un pipeline:
     T1_CASCADE=on in soc.env + `sudo systemctl restart soc-orchestrator`.
EOT

#!/usr/bin/env bash
# =================================================================================================
# Faza 24 — REVENIREA, pentru OM, pe es-node-1, din ~/lab. Idempotenta (a doua rulare nu mai
# schimba nimic). Inversul lui deploy/faza-24-apply.sh, fara stergeri ireversibile:
#
#   1. oprirea imediata a cascadei: data/cascade-off + T1_CASCADE=off in soc.env;
#   2. oprirea si scoaterea unitatilor soc-learn* (unitatile existente nu se ating);
#   3. invalidarea celor doua chei create de faza (soc-learning-writer, soc-alert-tags; cere contul
#      elastic din ~/lab/.env) si scoaterea lor din soc.env (valorile nu se afiseaza). Cu
#      `--fara-admin` cheile doar se scot din soc.env; invalidarea o face omul (comanda e afisata);
#   4. repornirea orchestratorului (ExecStart neatins) si verificarea ca ruleaza.
#
#     bash deploy/faza-24-rollback.sh [--fara-admin] [--fara-sudo]
#
# --fara-sudo (agentii nu au sudo): doar pasii 1 si 3 (soc.env, chei); pasii 2 si 4 se afiseaza ca
# si comenzi pentru om. Pasul 1 are efect si fara repornire (data/cascade-off, de la ciclul urmator).
#
# Ce NU face: nu sterge indicii soc-buckets / soc-learning-audit si nici data/models (etichetele
# omului si istoricul modelelor raman; stergerea, daca se vrea, e o comanda separata, manuala:
#   curl -u elastic -X DELETE localhost:9200/soc-buckets   # IREVERSIBIL — doar daca esti sigur).
# Dupa revenire, codul de pe ramura cu T1_CASCADE=off produce verdictele de dinainte (L5).
#
# Codul vechi (pas manual, DUPA acest script; nu se face din script, pentru ca checkout-ul ar
# inlocui fisierul care ruleaza). Ramura si stash-ul sunt notate de deploy/faza-24-checkout.sh in
# ~/lab-backups/faza24-<data>/HEAD.txt si stash.txt:
#     sudo systemctl stop soc-orchestrator
#     git -C ~/lab checkout <ref din HEAD.txt>          # ex. faza-22-igiena-si-corectii
#     git -C ~/lab stash apply <hash din stash.txt>     # modificarile locale de dinainte
#     # (sau: git -C ~/lab apply ~/lab-backups/faza24-<data>/modificari-locale.patch)
#     cp -an ~/lab-backups/faza24-<data>/neurmarite/. ~/lab/   # fisierele neurmarite mutate (daca exista)
#     sudo systemctl start soc-orchestrator
# =================================================================================================
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT=$(pwd)
ES="${ES_URL_ADMIN:-http://localhost:9200}"
ENVF="$ROOT/soc.env"
PY="$ROOT/venv/bin/python"
ADMIN=1 SUDO=1
for a in "$@"; do
  case "$a" in
    --fara-admin) ADMIN=0 ;;
    --fara-sudo) SUDO=0 ;;
    *) echo "folosire: $0 [--fara-admin] [--fara-sudo]" >&2; exit 2 ;;
  esac
done
say() { printf '\n== %s\n' "$*"; }
ok()  { printf '   OK  %s\n' "$*"; }

# del_env CHEIE: scoate linia CHEIE=... din soc.env (fara afisare). Idempotent.
del_env() {
  "$PY" - "$ENVF" "$1" <<'PYEOF'
import os, sys
path, key = sys.argv[1], sys.argv[2]
if not os.path.exists(path):
    sys.exit(0)
lines = open(path, encoding="utf-8").read().splitlines()
keep = [l for l in lines if l.split("=", 1)[0].strip() != key]
if keep != lines:
    tmp = path + ".tmp"
    open(tmp, "w", encoding="utf-8").write("\n".join(keep) + "\n")
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)
PYEOF
}

say "1. Oprirea cascadei"
# Fisierul de oprire are efect de la urmatorul ciclu, chiar fara repornire.
install -d -m 750 "$ROOT/data" && touch "$ROOT/data/cascade-off" && ok "data/cascade-off"
del_env T1_CASCADE && printf 'T1_CASCADE=off\n' >> "$ENVF" && chmod 600 "$ENVF" && ok "T1_CASCADE=off"
del_env SOC_BUS && ok "SOC_BUS scos (implicit: in proces)"

say "2. Unitatile soc-learn*"
if [ "$SUDO" = 0 ]; then
  echo "   (fara sudo) OMUL ruleaza:"
  echo "     for u in soc-learn soc-learn-guard soc-learn-gold; do sudo systemctl disable --now \$u.timer; sudo rm -f /etc/systemd/system/\$u.timer /etc/systemd/system/\$u.service; done; sudo systemctl daemon-reload"
else
for u in soc-learn soc-learn-guard soc-learn-gold; do
  # disable --now pe o unitate inexistenta nu e eroare de oprire (|| true).
  sudo systemctl disable --now "$u.timer" 2>/dev/null || true
  sudo rm -f "/etc/systemd/system/$u.timer" "/etc/systemd/system/$u.service"
done
sudo systemctl daemon-reload
ok "soc-learn* oprite si scoase"
fi

say "3. Cheile fazei"
PW=""
if [ "$ADMIN" = 1 ]; then
  PW=$(grep -E '^ELASTIC_PASSWORD=' "$ROOT/.env" 2>/dev/null | head -1 | cut -d= -f2- | tr -d '"'"'"'' || true)
fi
if [ -n "$PW" ]; then
  B64=$(printf 'elastic:%s' "$PW" | base64 -w0); unset PW
  for name in soc-learning-writer soc-alert-tags; do
    # Invalidarea dupa nume e idempotenta (a doua oara: 0 chei invalidate). Antetul de autentificare
    # vine dintr-un fisier de configurare curl, nu din argv.
    n=$(curl -sf -K <(printf 'header = "Authorization: Basic %s"\n' "$B64") -X DELETE "$ES/_security/api_key" \
          -H 'Content-Type: application/json' -d "{\"name\": \"$name\"}" \
        | "$PY" -c 'import json,sys; print(len(json.load(sys.stdin).get("invalidated_api_keys", [])))' || echo "?")
    ok "cheia $name: $n invalidate"
  done
  unset B64
else
  echo "   ATENTIE: cheile NU au fost invalidate (fara contul elastic). Omul ruleaza, pentru fiecare nume"
  echo "   (soc-learning-writer, soc-alert-tags):"
  echo "     curl -u elastic -X DELETE localhost:9200/_security/api_key -H 'Content-Type: application/json' -d '{\"name\": \"NUME\"}'"
fi
del_env ES_LEARNING_WRITER_API_KEY && del_env KIBANA_ALERT_TAGS_API_KEY && ok "cheile scoase din soc.env"

say "4. Repornirea orchestratorului"
if [ "$SUDO" = 0 ]; then
  echo "   (fara sudo) OMUL ruleaza: sudo systemctl restart soc-orchestrator   (cheile scoase din soc.env)"
  exit 0
fi
sudo systemctl restart soc-orchestrator
sleep 20
if systemctl is-active --quiet soc-orchestrator; then
  ok "soc-orchestrator activ"
else
  echo "   EROARE: soc-orchestrator nu ruleaza (journalctl -u soc-orchestrator)" >&2
  exit 1
fi
systemctl cat soc-orchestrator | grep -q '^ExecStart=/usr/bin/env SHADOW_MODE=true ' && ok "SHADOW_MODE fortat in ExecStart"
say "Gata: cascada oprita, bucla de invatare oprita, etichetele si modelele pastrate."
echo "   Codul vechi (optional): vezi antetul acestui script (checkout + stash apply din ~/lab-backups)."

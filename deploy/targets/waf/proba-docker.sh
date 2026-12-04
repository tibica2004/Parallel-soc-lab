#!/usr/bin/env bash
# Faza 30 (waf-retele): proba REALA a regulilor WAF pe versiunile tintei, intr-un container de unica
# folosinta: Ubuntu 24.04 (Apache 2.4.58, ModSecurity 2.9.7, OWASP CRS 3.3.5, din apt). Nu se
# conecteaza la nicio gazda; nu are nevoie de Elasticsearch. Ruleaza OMUL (sau CI), din radacina
# depozitului, pe o masina cu docker:
#
#   bash deploy/targets/waf/proba-docker.sh
#   PY=venv/bin/python PASTREAZA_IMAGINEA=1 bash deploy/targets/waf/proba-docker.sh
#
# Variabile: PY (Python-ul cu dependintele depozitului; implicit venv/bin/python, apoi python3),
# IMAGINE (implicit soc-waf-proba:noble), PASTREAZA_IMAGINEA=1 (nu sterge imaginea la final; altfel
# se sterg imaginea construita si ubuntu:24.04, daca n-a existat inainte). Cache-ul de constructie
# (BuildKit, ~330 MB) ramane; `docker builder prune` il sterge.
#
# Ce face:
#   1. construieste imaginea (apache2 + libapache2-mod-security2 + modsecurity-crs + python3 + sudo)
#      si porneste containerul (fara retea spre exterior folosita; depozitul montat doar pentru citire);
#   2. pe gazda, codul depozitului randeaza TOATE cele 8 sabloane (tier3/waf_render) si construieste
#      pachetele (ops/waf_push.build_bundle): enforce, shadow, SHADOW_MODE (retrogradat), blocarea pe
#      IP (IP-ul containerului, prin WAF_BLOCKABLE_NETS = reteaua lui) si doua pachete stricate;
#   3. in container, ca pe o tinta: modsecurity.conf-recommended (DetectionOnly) + senzorul
#      deploy/web-prod/modsecurity/soc-crs-tuning.conf, apoi deploy/targets/waf/install.sh (contul
#      soc-waf, sudoers, preambulul never_block 9299999, includerea) si soc-waf-apply prin
#      `su soc-waf -c 'sudo -n soc-waf-apply'` (ca prin comanda fortata, fara SSH);
#   4. verifica: configtest, DetectionOnly nu blocheaza, soc-crs-enforce.conf (motorul On, CRS
#      neblocant, SecRuleUpdateActionById 200002/200003/200004, senzorul 9299998), 403 in enforce si
#      200 + linie in error.log in shadow pentru fiecare sablon, cererile benigne trec, never_block
#      (ctl:ruleRemoveById=9290000-9299989 din preambul) scoate regulile SOC doar pentru sursele lui,
#      revenirea soc-waf-apply la un pachet care pica configtest, serial vechi, kill switch-ul local,
#      CRS_SCANNER_TOKENS (tier3/waf.py) fata de scanners-user-agents.data al CRS-ului instalat.
#
# Iesire: 0 = toate verificarile au trecut; 1 = cel putin una a picat (lista PICA la final);
# 2 = mediul (docker, Python, depozit) nu permite proba.
#
# `systemctl` nu exista in container: un inlocuitor (/usr/bin/systemctl) traduce `reload apache2` in
# `apachectl -k graceful`. Nota: soc-crs-enforce.conf opreste jurnalul de audit (SecAuditEngine Off),
# deci "linia de jurnal" a regulilor SOC e cea din error.log-ul Apache (aceeasi pe care o citeste SOC-ul).
set -euo pipefail

# ------------------------------------------------------------------ partea din container

in_container() {
    set +e +o pipefail          # o verificare picata se numara, nu opreste proba
    local fails=0 cip=$1
    local a="http://$cip" l="http://127.0.0.1" elog=/var/log/apache2/error.log
    ok() { echo "OK   $*"; }
    ko() { echo "PICA $*"; fails=$((fails + 1)); }
    eq() { if [ "$3" = "$2" ]; then ok "$1: $3"; else ko "$1: asteptat '$2', primit '$3'"; fi; }
    c() { curl -s -o /dev/null -w '%{http_code}' "$@"; }
    seq_codes() { local n=$1 r=""; shift; for _ in $(seq 1 "$n"); do r="$r$(c "$@") "; done; echo "${r% }"; }
    hits() { grep -c "\[id \"$1\"\]" "$elog" || true; }
    seen() { if [ "$(hits "$2")" -ge 1 ]; then ok "$1: $(hits "$2")"; else ko "$1: nicio linie [id \"$2\"]"; fi; }
    mp() { c -H 'Content-Type: multipart/form-data; boundary=xx' --data-binary "$1" "$a/other.php"; }
    apply() {   # pachetul pe stdin al lui soc-waf-apply, ca prin comanda fortata (sudo fara argumente)
        local out rc=0
        out=$(su -s /bin/sh soc-waf -c 'sudo -n /usr/local/sbin/soc-waf-apply' < "$1" 2>/dev/null) || rc=$?
        sleep 1
        printf '%s rc=%s' "$(printf '%s' "$out" | tail -1 | python3 -c 'import json,sys; print(json.load(sys.stdin)["outcome"])' 2>/dev/null || echo necitibil)" "$rc"
    }
    clear_log() { : > "$elog"; }

    echo "== versiuni"
    dpkg-query -W apache2 libapache2-mod-security2 modsecurity-crs
    echo "== tinta: DetectionOnly + senzorul (pasii 5.3), apoi install.sh (5.5)"
    cp /etc/modsecurity/modsecurity.conf-recommended /etc/modsecurity/modsecurity.conf
    install -m 644 /senzor/soc-crs-tuning.conf /etc/modsecurity/soc-crs-tuning.conf
    cat > /usr/bin/systemctl <<'SHIM'
#!/bin/sh
[ "$1 $2" = "reload apache2" ] || exit 1
apachectl -k graceful && sleep 1
SHIM
    chmod 755 /usr/bin/systemctl
    for f in index.php other.php wp-login.php xmlrpc.php my-account/login wp-content/uploads/ok.txt \
             wp-content/plugins/bun/a.js wp-content/uploads/s.php wp-content/plugins/vulnerabil/x.php; do
        mkdir -p "/var/www/html/$(dirname "$f")"
        echo ok > "/var/www/html/$f"
    done
    echo "ServerName localhost" > /etc/apache2/conf-enabled/zz-proba.conf
    apachectl configtest 2>&1 | tail -1
    apachectl start
    sleep 1
    printf 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIProbaProbaProbaProbaProbaProbaProbaProba00 proba\n' > /tmp/k.pub
    if sh /soc-waf/install.sh srv-web1 /tmp/k.pub 192.168.10.121 "192.168.10.121,127.0.0.1,::1" > /tmp/install.log 2>&1; then
        ok "install.sh (configtest + reload)"
    else
        ko "install.sh"; tail -5 /tmp/install.log
    fi
    grep -h '^SecRule' /etc/modsecurity/soc/soc-waf-allowlist.conf
    grep -n 'IncludeOptional' /etc/apache2/mods-enabled/security2.conf
    grep -h '^SecDataDir' /etc/modsecurity/modsecurity.conf /etc/apache2/mods-enabled/security2.conf || true

    echo "== pachetul enforce cu motorul DetectionOnly (nu blocheaza, doar jurnalizeaza)"
    eq "apply enforce (DetectionOnly)" "applied rc=0" "$(apply /w/enforce.json)"
    clear_log
    eq "sqli DetectionOnly" 200 "$(c "$a/index.php?id=1%27%20OR%20%271%27%3D%271")"
    eq "linie 9290004 in DetectionOnly" 1 "$(hits 9290004)"

    echo "== soc-crs-enforce.conf (5.9): motorul On, CRS neblocant"
    install -m 644 /soc-waf/soc-crs-enforce.conf /etc/modsecurity/soc-crs-tuning.conf
    if apachectl configtest > /tmp/ct.log 2>&1; then ok "configtest cu soc-crs-enforce.conf"; else ko "configtest: $(tail -2 /tmp/ct.log)"; fi
    systemctl reload apache2
    eq "ultima directiva SecRuleEngine" "SecRuleEngine On" "$(grep -h '^SecRuleEngine' /etc/modsecurity/*.conf | tail -1)"
    eq "acelasi pachet, acelasi serial" "unchanged rc=0" "$(apply /w/enforce.json)"

    echo "== enforce: atacurile -> 403, benignul -> 200"
    clear_log
    eq "benign index" 200 "$(c "$a/index.php?id=5&s=salut")"
    eq "benign GET wp-login" 200 "$(c "$a/wp-login.php")"
    eq "benign fisier sub uploads" 200 "$(c "$a/wp-content/uploads/ok.txt")"
    eq "benign alt plugin" 200 "$(c "$a/wp-content/plugins/bun/a.js")"
    eq "benign User-Agent" 200 "$(c -A 'Mozilla/5.0 (X11; Linux x86_64)' "$a/index.php")"
    eq "benign SQL pe alt argument" 200 "$(c "$a/index.php?q=1%27%20OR%20%271%27%3D%271")"
    eq "block_path" 403 "$(c "$a/wp-content/uploads/s.php")"
    eq "block_path %2e" 403 "$(c "$a/wp-content/uploads/s%2ephp")"
    eq "block_path //" 403 "$(c "$a//wp-content/uploads/s.php")"
    eq "block_path_prefix" 403 "$(c "$a/wp-content/plugins/vulnerabil/x.php")"
    eq "block_arg_sqli GET" 403 "$(c "$a/index.php?id=1%27%20OR%20%271%27%3D%271")"
    eq "block_arg_sqli POST" 403 "$(c --data "id=1' OR '1'='1" "$a/index.php")"
    eq "block_arg_xss" 403 "$(c "$a/index.php?s=%3Cscript%3Ealert(1)%3C/script%3E")"
    eq "block_user_agent" 403 "$(c -A 'gobuster/3.6' "$a/index.php")"
    eq "block_user_agent majuscule" 403 "$(c -A 'GoBuster' "$a/index.php")"
    eq "rate_limit_path (5/min)" "200 200 200 200 200 403 403" "$(seq_codes 7 "$a/my-account/login")"
    eq "protect_wp_login POST (3/min)" "200 200 200 403 403" "$(seq_codes 5 --data 'log=a&pwd=b' "$a/wp-login.php")"
    eq "xmlrpc pe acelasi contor" 403 "$(c --data '<x/>' "$a/xmlrpc.php")"
    eq "GET wp-login nenumarat" 200 "$(c "$a/wp-login.php")"
    for id in 9290002 9290003 9290004 9290005 9290006 9290007 9290008; do
        seen "jurnal enforce id $id" "$id"
    done

    echo "== never_block (preambul 9299999, ctl:ruleRemoveById=9290000-9299989): sursa 127.0.0.1"
    clear_log
    eq "never_block sqli" 200 "$(c "$l/index.php?id=1%27%20OR%20%271%27%3D%271")"
    eq "never_block cale" 200 "$(c "$l/wp-content/uploads/s.php")"
    eq "never_block UA" 200 "$(c -A gobuster "$l/index.php")"
    eq "never_block wp-login x5" "200 200 200 200 200" "$(seq_codes 5 --data 'log=a' "$l/wp-login.php")"
    eq "never_block: nicio linie SOC" 0 "$(grep -c '\[id "929000[0-9]"\]' "$elog" || true)"

    echo "== CRS neblocant + senzorul 9299998 + SecRuleUpdateActionById"
    clear_log
    eq "atac multiplu pe o cale fara reguli SOC (CRS prag 10000)" 200 \
        "$(c "$a/other.php?q=1%27%20UNION%20SELECT%20password%20FROM%20users--&r=%3Cscript%3Ealert(1)%3C/script%3E&f=../../../../etc/passwd")"
    sleep 1
    if grep -q 'id "9299998"' "$elog" && grep -q 'Inbound Anomaly Score Exceeded (Total Score: ' "$elog"; then
        ok "senzorul 9299998: $(grep -o 'Inbound Anomaly Score Exceeded (Total Score: [0-9]*)' "$elog" | head -1)"
    else
        ko "senzorul 9299998 nu a scris linia"; grep -o '\[id "9[0-9]*"\]' "$elog" | sort | uniq -c | head
    fi
    eq "nicio blocare 949110" 0 "$(hits 949110)"
    clear_log
    eq "UA de scanner pe o cale fara reguli SOC (913100 doar aduna scorul)" 200 \
        "$(c -A 'Mozilla/5.00 (Nikto/2.5.0)' "$a/other.php")"
    seen "913100 in jurnal" 913100
    local t data=/usr/share/modsecurity-crs/rules/scanners-user-agents.data
    while read -r t; do
        if grep -qi -- "$t" "$data"; then ok "CRS_SCANNER_TOKENS: $t in $data"; else ko "CRS_SCANNER_TOKENS: $t lipseste din CRS"; fi
    done < /w/crs_tokens.txt
    clear_log
    eq "JSON invalid (200002 trecut pe pass)" 200 "$(c -H 'Content-Type: application/json' --data '{rau' "$a/other.php")"
    seen "200002 in jurnal (pass)" 200002
    eq "multipart cu LF (200003 trecut pe pass)" 200 "$(mp $'--xx\nContent-Disposition: form-data; name="a"\n\nb\n--xx--\n')"
    seen "200003 in jurnal (pass)" 200003
    eq "multipart cu granita nepotrivita (pass)" 200 "$(mp $'--xx\r\nContent-Disposition: form-data; name="a"\r\n\r\nb\r\n--xxZ\r\nc\r\n--xx--\r\n')"
    # Informativ: corpul multipart trunchiat (fara granita finala) e respins de MOTORUL ModSecurity
    # (500, inainte de reguli), nu de 200002-200004; SecRuleUpdateActionById nu il atinge.
    echo "INFO multipart fara granita finala: $(mp $'--xx\r\nContent-Disposition: form-data; name="a"\r\n\r\nb\r\n--yy--\r\n') (motorul ModSecurity, nu regulile)"

    echo "== shadow: toate cele 8 sabloane -> 200 + linie in error.log"
    eq "apply shadow" "applied rc=0" "$(apply /w/shadow.json)"
    clear_log
    eq "shadow block_src_ip (orice cerere)" 200 "$(c "$a/index.php")"
    eq "shadow block_path" 200 "$(c "$a/wp-content/uploads/s.php")"
    eq "shadow block_path_prefix" 200 "$(c "$a/wp-content/plugins/vulnerabil/x.php")"
    eq "shadow block_arg_sqli" 200 "$(c "$a/index.php?id=1%27%20OR%20%271%27%3D%271")"
    eq "shadow block_arg_xss" 200 "$(c "$a/index.php?s=%3Cscript%3Ealert(1)%3C/script%3E")"
    eq "shadow block_user_agent" 200 "$(c -A gobuster "$a/index.php")"
    eq "shadow rate_limit_path" "200 200 200 200 200 200 200" "$(seq_codes 7 "$a/my-account/login")"
    eq "shadow protect_wp_login" "200 200 200 200 200" "$(seq_codes 5 --data 'log=a' "$a/wp-login.php")"
    for id in 9290001 9290002 9290003 9290004 9290005 9290006 9290007 9290008; do
        seen "jurnal shadow id $id" "$id"
    done
    grep -m1 '\[id "9290004"\]' "$elog" | grep -o '\[msg "[^"]*"\].*\[tag "soc-waf/[a-z_]*"\]' | cut -c1-200 || true

    echo "== SHADOW_MODE (enforce retrogradat de waf_conf.downgrade): nimic nu blocheaza"
    eq "apply shadow_mode" "applied rc=0" "$(apply /w/shadowmode.json)"
    clear_log
    eq "shadow_mode sqli" 200 "$(c "$a/index.php?id=1%27%20OR%20%271%27%3D%271")"
    eq "shadow_mode cale" 200 "$(c "$a/wp-content/uploads/s.php")"
    seen "shadow_mode jurnal" 9290004

    echo "== block_src_ip enforce (IP-ul containerului, retea declarata blocabila)"
    eq "apply ip" "applied rc=0" "$(apply /w/ip.json)"
    eq "ip blocat" 403 "$(c "$a/index.php")"
    eq "ip: never_block 127.0.0.1 trece" 200 "$(c "$l/index.php")"

    echo "== soc-waf-apply: revenirea, serialul, kill switch-ul local"
    local before
    before=$(sha256sum /etc/modsecurity/soc/soc-waf.conf | cut -d' ' -f1)
    eq "pachet care pica configtest" "configtest_failed rc=3" "$(apply /w/configtest_rau.json)"
    eq "fisierul SOC revenit la cel anterior" "$before" "$(sha256sum /etc/modsecurity/soc/soc-waf.conf | cut -d' ' -f1)"
    eq "Apache inca pe pachetul anterior" 403 "$(c "$a/index.php")"
    eq "ctl in pachet" "rejected_invalid rc=2" "$(apply /w/ctl.json)"
    eq "serial vechi, alt continut" "rejected_serial rc=2" "$(apply /w/shadow.json)"
    touch /etc/soc/waf-disabled
    eq "kill switch local" "kill_switch rc=0" "$(apply /w/ip.json)"
    eq "fisierul SOC gol" 0 "$(wc -c < /etc/modsecurity/soc/soc-waf.conf)"
    eq "dupa kill switch nu mai blocheaza" 200 "$(c "$a/index.php")"
    rm -f /etc/soc/waf-disabled
    tail -3 /var/log/soc/waf-apply.ndjson | cut -c1-160
    if apachectl configtest > /tmp/ct.log 2>&1; then ok "configtest final"; else ko "configtest final"; fi

    echo "== control: fara SecRuleUpdateActionById, 200002/200003 blocheaza (400)"
    sed -i '/^SecRuleUpdateActionById/d' /etc/modsecurity/soc-crs-tuning.conf
    systemctl reload apache2
    eq "control JSON invalid" 400 "$(c -H 'Content-Type: application/json' --data '{rau' "$a/other.php")"
    eq "control multipart cu LF" 400 "$(mp $'--xx\nContent-Disposition: form-data; name="a"\n\nb\n--xx--\n')"
    install -m 644 /soc-waf/soc-crs-enforce.conf /etc/modsecurity/soc-crs-tuning.conf
    systemctl reload apache2
    echo
    if [ "$fails" -eq 0 ]; then echo "PROBA: toate verificarile au trecut"; else echo "PROBA: $fails verificari au picat"; fi
    return $(( fails > 0 ))
}

if [ "${1:-}" = "--in-container" ]; then
    in_container "$2"
    exit $?
fi

# ------------------------------------------------------------------ partea de pe gazda

REPO=$(cd "$(dirname "$0")/../../.." && pwd)
IMAGINE=${IMAGINE:-soc-waf-proba:noble}
PY=${PY:-}
if [ -z "$PY" ]; then
    if [ -x "$REPO/venv/bin/python" ]; then PY=$REPO/venv/bin/python; else PY=python3; fi
fi
command -v docker >/dev/null || { echo "docker lipseste" >&2; exit 2; }
"$PY" -c 'import pydantic, yaml' 2>/dev/null || { echo "PY=$PY nu are dependintele depozitului" >&2; exit 2; }

WORK=$(mktemp -d)
NUME=soc-waf-proba-$$
HAD_UBUNTU=$(docker image inspect ubuntu:24.04 >/dev/null 2>&1 && echo 1 || echo 0)
# shellcheck disable=SC2329  # apelata de trap
cleanup() {
    docker rm -f "$NUME" >/dev/null 2>&1 || true
    rm -rf "$WORK"
    if [ "${PASTREAZA_IMAGINEA:-0}" != 1 ]; then
        docker rmi "$IMAGINE" >/dev/null 2>&1 || true
        [ "$HAD_UBUNTU" = 1 ] || docker rmi ubuntu:24.04 >/dev/null 2>&1 || true
    fi
}
trap cleanup EXIT

echo "== imaginea $IMAGINE (ubuntu:24.04 + pachetele din apt)"
printf '%s\n' 'FROM ubuntu:24.04' \
    'RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends apache2 libapache2-mod-security2 modsecurity-crs curl python3 sudo && rm -rf /var/lib/apt/lists/*' \
    | docker build -q -t "$IMAGINE" - >/dev/null

docker run -d --rm --name "$NUME" \
    -v "$REPO/deploy/targets/waf:/soc-waf:ro" -v "$REPO/deploy/web-prod/modsecurity:/senzor:ro" -v "$WORK:/w:ro" \
    "$IMAGINE" sleep infinity >/dev/null
CIP=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$NUME")
[ -n "$CIP" ] || { echo "containerul nu are IP" >&2; exit 2; }
echo "== containerul $NUME, IP $CIP; pachetele randate de cod in $WORK"

cd "$REPO"
PYTHONPATH=$REPO "$PY" - "$WORK" "$CIP" <<'PYEOF'
"""Randeaza cele 8 sabloane cu codul depozitului si scrie pachetele (WafBundle JSON)."""
import ipaddress
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from elasticlab.contracts.waf import WafParams, WafRule, WafState, WafTemplate as T, waf_context
from elasticlab.ops import waf_conf as C
from elasticlab.ops import waf_push as P
from elasticlab.tier3 import waf as WAF

out, cip = Path(sys.argv[1]), sys.argv[2]
now = datetime.now(timezone.utc)
net = str(ipaddress.ip_network(f"{cip}/24", strict=False))
ctx = waf_context([net])                     # ca WAF_BLOCKABLE_NETS=<reteaua containerului>
specs = [
    (T.BLOCK_SRC_IP, {"src_ip": cip}),
    (T.BLOCK_PATH, {"path": "/wp-content/uploads/s.php"}),
    (T.BLOCK_PATH_PREFIX, {"path": "/wp-content/plugins/vulnerabil/"}),
    (T.BLOCK_ARG_SQLI, {"path": "/index.php", "arg": "id"}),
    (T.BLOCK_ARG_XSS, {"path": "/index.php", "arg": "s"}),
    (T.BLOCK_USER_AGENT, {"user_agent_token": "gobuster"}),
    (T.RATE_LIMIT_PATH, {"path": "/my-account/login", "limit_per_min": 5}),
    (T.PROTECT_WP_LOGIN, {"limit_per_min": 3}),
]


def rule(i, t, params, state):
    r = WafRule.model_validate({
        "proposal_id": f"w{i:024x}", "rule_id": 9290001 + i, "target": "srv-web1", "template": t.value,
        "params": params, "state": state.value, "created_at": now.isoformat(),
        "approved_by": "proba" if state is WafState.ENFORCE else None,
        "expires_at": (now + timedelta(hours=24)).isoformat() if t is T.BLOCK_SRC_IP else None}, context=ctx)
    return WAF.render_rule(r)


def bundle(name, rules, serial, shadow):
    b = P.build_bundle("srv-web1", rules, serial=serial, now=now, shadow=shadow)
    (out / f"{name}.json").write_text(b.model_dump_json() + "\n")
    print(f"--- {name}.json: serial {serial}, {len(rules)} reguli, blocante {C.blocking_ids(b.conf_text)}")
    return b


enf = [rule(i, t, p, WafState.ENFORCE) for i, (t, p) in enumerate(specs)]
sh = [rule(i, t, p, WafState.SHADOW) for i, (t, p) in enumerate(specs)]
b = bundle("enforce", enf[1:], 1, False)          # fara block_src_ip (ar bloca toate cererile probei)
print(b.conf_text)
bundle("shadow", sh, 2, False)
bundle("shadowmode", enf[1:], 3, True)
bundle("ip", enf[:1], 4, False)
(out / "crs_tokens.txt").write_text("\n".join(sorted(WAF.CRS_SCANNER_TOKENS)) + "\n")
# Pachete stricate, cu hash-uri corecte: unul trece lista alba dar pica configtest, unul are ctl.
for name, text, serial in (("configtest_rau", 'SecRule REMOTE_ADDR "@ipMatch 300.1.1.1" '
                            '"id:9290100,phase:1,deny,status:403,log"\n', 5),
                           ("ctl", 'SecRule ARGS "@contains x" "id:9290101,phase:1,pass,ctl:ruleEngine=Off"\n', 6)):
    d = json.loads(b.model_dump_json())
    r0 = dict(d["rules"][0], rule_id=9290100, rule_text=text, rule_sha256=C.sha256_text(text))
    d.update(serial=serial, rules=[r0], conf_text=text, bundle_sha256=C.sha256_text(text))
    (out / f"{name}.json").write_text(json.dumps(d) + "\n")
PYEOF
chmod -R a+rX "$WORK"

rc=0
docker exec "$NUME" bash /soc-waf/proba-docker.sh --in-container "$CIP" || rc=$?
exit "$rc"

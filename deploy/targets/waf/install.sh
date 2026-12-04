#!/bin/sh
# Faza 29 (waf-livrare): instaleaza pe o TINTA (ex. Srv-Web1) primirea pachetelor WAF de la SOC.
# Ruleaza OMUL, ca root, o data (idempotent; o a doua rulare rescrie aceleasi fisiere):
#
#   scp -r deploy/targets/waf <admin>@<tinta>:/tmp/soc-waf          (+ cheia publica soc-waf-push.pub)
#   ssh -t <admin>@<tinta> 'sudo sh /tmp/soc-waf/install.sh srv-web1 /tmp/soc-waf/soc-waf-push.pub \
#        192.168.10.121 "192.168.10.121,127.0.0.1,::1"'
#
# Argumente: <nume-tinta> <cheie-publica.pub> <ip-es-node-1> <never_block separate prin virgula>
#   (lista never_block o da, pe es-node-1: python -m elasticlab.ops.targets never-block srv-web1)
#
# Ce face (nimic altceva):
#   0. COPIE de siguranta a /etc/apache2 si /etc/modsecurity in /root/soc-pre-waf-<data> (inainte de orice);
#   1. contul de sistem soc-waf (parola blocata, shell /bin/sh: sshd ruleaza comanda fortata prin el);
#   2. /usr/local/sbin/soc-waf-apply (root, 755) si /etc/soc/waf-target (numele tintei);
#   3. /etc/sudoers.d/soc-waf: soc-waf poate rula ca root EXACT /usr/local/sbin/soc-waf-apply, FARA
#      argumente (""), nimic altceva; verificat cu visudo -c inainte de a fi pus in loc;
#   4. authorized_keys (al lui root, needitabil de soc-waf): cheia SOC-ului doar din IP-ul es-node-1,
#      comanda fortata, fara pty/forwarding (restrict);
#   5. /etc/modsecurity/soc/: soc-waf.conf (gol la prima instalare), preambulul never_block
#      soc-waf-allowlist.conf (id 9299999) si includerea lor din /etc/modsecurity/soc-waf-include.conf;
#   6. /var/lib/soc-waf (starea: ultimul serial), /var/log/soc/waf-apply.ndjson (Fleet);
#   7. apachectl configtest, apoi systemctl reload apache2 (reload, nu restart). La configtest esuat:
#      scoate includerea si se opreste (Apache ramane pe configuratia veche).
#
# NU schimba SecRuleEngine (ramane cum e: DetectionOnly = regulile SOC doar jurnalizeaza). Trecerea pe
# On e un pas separat al omului (soc-crs-enforce.conf, docs/pasi/pas-29-waf-livrare.md).
# NU modifica sshd_config. Daca sshd are AllowUsers/AllowGroups, adauga soc-waf de mana.
# Revenire: docs/pasi/pas-29-waf-livrare.md, "Revenire" (rm include + reload; userdel; rm sudoers).
set -eu
umask 022

NAME=${1:?folosire: install.sh <nume-tinta> <cheie.pub> <ip-es-node-1> <never_block,...>}
PUB=${2:?lipseste cheia publica}
SOC_IP=${3:?lipseste IP-ul es-node-1}
NEVER=${4:?lipseste lista never_block (cel putin IP-ul es-node-1)}
D=$(cd "$(dirname "$0")" && pwd)
H=/var/lib/soc-waf
APPLY=/usr/local/sbin/soc-waf-apply
SOCDIR=/etc/modsecurity/soc
INC=/etc/modsecurity/soc-waf-include.conf
SUDOERS=/etc/sudoers.d/soc-waf

die() { echo "EROARE: $*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "ruleaza ca root"
printf '%s\n' "$NAME" | grep -Eq '^[a-z][a-z0-9-]{0,39}$' && [ "$NAME" != all ] || die "nume de tinta invalid: $NAME"
grep -Eq '^ssh-ed25519 [A-Za-z0-9+/=]+( |$)' "$PUB" || die "cheie publica ed25519 invalida: $PUB"
[ "$(grep -c . "$PUB")" -eq 1 ] || die "fisierul cheii trebuie sa aiba exact o linie"
command -v python3 >/dev/null || die "python3 lipseste"
command -v apachectl >/dev/null || die "apachectl lipseste (Apache nu e instalat?)"
[ -d /etc/modsecurity ] || die "/etc/modsecurity lipseste: instaleaza intai ModSecurity (pas-29, senzorul)"
[ -f /etc/apache2/mods-enabled/security2.load ] || die "modulul security2 nu e activ (a2enmod security2)"
grep -Eq '^[[:space:]]*IncludeOptional[[:space:]]+/etc/modsecurity/\*\.conf' /etc/apache2/mods-enabled/security2.conf \
    || die "security2.conf nu include /etc/modsecurity/*.conf: includerea SOC n-ar fi incarcata"

# Validarea IP-urilor (stdlib): SOC_IP = IP simplu; NEVER = IP-uri sau CIDR-uri, separate prin virgula.
LIST=$(python3 -I - "$SOC_IP" "$NEVER" <<'PYEOF'
import ipaddress, sys
ipaddress.ip_address(sys.argv[1])
out = []
for x in sys.argv[2].split(","):
    x = x.strip()
    if not x:
        continue
    n = ipaddress.ip_network(x, strict=True)
    s = str(n.network_address) if n.prefixlen == n.max_prefixlen else str(n)
    if s not in out:
        out.append(s)
if sys.argv[1] not in out:
    out.insert(0, sys.argv[1])
if not out or len(out) > 100:
    sys.exit("lista never_block goala sau prea lunga")
print(",".join(out))
PYEOF
) || die "IP-ul es-node-1 sau lista never_block sunt invalide"
python3 -I -c 'import ast, sys; ast.parse(open(sys.argv[1]).read())' "$D/soc-waf-apply" || die "soc-waf-apply nu se parseaza"

TS=$(date -u +%Y%m%dT%H%M%SZ)
PRE=/root/soc-pre-waf-$TS
echo "0. Copie de siguranta: $PRE"
install -d -m 700 "$PRE"
cp -a /etc/apache2 "$PRE/"
cp -a /etc/modsecurity "$PRE/"
[ ! -e "$SUDOERS" ] || cp -a "$SUDOERS" "$PRE/"

echo "1. Contul soc-waf"
id soc-waf >/dev/null 2>&1 || useradd --system --shell /bin/sh --home-dir "$H" --no-create-home soc-waf
passwd -l soc-waf >/dev/null

echo "2. Scriptul de aplicare si numele tintei"
install -o root -g root -m 755 "$D/soc-waf-apply" "$APPLY"
install -d -o root -g root -m 755 /etc/soc
printf '%s\n' "$NAME" > /etc/soc/waf-target.tmp
chmod 644 /etc/soc/waf-target.tmp
mv /etc/soc/waf-target.tmp /etc/soc/waf-target

echo "3. sudoers: doar $APPLY, fara argumente"
printf '# faza 29 (waf-livrare): SOC-ul (cheia soc-waf-push) aplica pachete WAF; nimic altceva.\nsoc-waf ALL=(root) NOPASSWD: %s ""\n' "$APPLY" > "$SUDOERS.tmp"
chmod 440 "$SUDOERS.tmp"
visudo -cf "$SUDOERS.tmp" >/dev/null || { rm -f "$SUDOERS.tmp"; die "visudo a respins intrarea sudoers"; }
mv "$SUDOERS.tmp" "$SUDOERS"

echo "4. authorized_keys (comanda fortata, doar din $SOC_IP)"
install -d -o root -g root -m 755 "$H" "$H/.ssh"
printf 'command="/usr/bin/sudo -n %s",from="%s",no-pty,no-port-forwarding,no-agent-forwarding,no-X11-forwarding,restrict %s soc-waf-push@es-node-1\n' \
    "$APPLY" "$SOC_IP" "$(cut -d' ' -f1,2 "$PUB")" > "$H/.ssh/authorized_keys"
chmod 644 "$H/.ssh/authorized_keys"

echo "5. Fisierele ModSecurity ale SOC-ului"
install -d -o root -g root -m 755 "$SOCDIR"
[ -f "$SOCDIR/soc-waf.conf" ] || install -o root -g root -m 644 /dev/null "$SOCDIR/soc-waf.conf"
cat > "$SOCDIR/soc-waf-allowlist.conf.tmp" <<EOF
# Generat de deploy/targets/waf/install.sh la $TS (sursa: config/targets.yml, never_block, pe es-node-1).
# Preambulul never_block: pentru aceste surse, regulile SOC (id 9290000-9299989) nu se aplica.
# Se incarca INAINTE de soc-waf.conf; o lista noua = reinstalarea scriptului (nu vine prin pachete).
SecRule REMOTE_ADDR "@ipMatch $LIST" "id:9299999,phase:1,pass,nolog,t:none,ctl:ruleRemoveById=9290000-9299989"
EOF
chmod 644 "$SOCDIR/soc-waf-allowlist.conf.tmp"
mv "$SOCDIR/soc-waf-allowlist.conf.tmp" "$SOCDIR/soc-waf-allowlist.conf"
cat > "$INC.tmp" <<EOF
# faza 29 (waf-livrare): regulile livrate de SOC. Ordinea conteaza: preambulul never_block intai.
IncludeOptional $SOCDIR/soc-waf-allowlist.conf
IncludeOptional $SOCDIR/soc-waf.conf
EOF
chmod 644 "$INC.tmp"
mv "$INC.tmp" "$INC"

echo "6. Starea si jurnalul"
# Starea (state.json: ultimul serial aplicat) si blocarea stau in $H, al lui root (755); fisierele le
# creeaza soc-waf-apply (600), deci contul soc-waf nu le poate schimba.
install -d -o root -g root -m 755 /var/log/soc
[ -f /var/log/soc/waf-apply.ndjson ] || install -o root -g adm -m 640 /dev/null /var/log/soc/waf-apply.ndjson

echo "7. configtest + reload"
if ! apachectl configtest; then
    rm -f "$INC"
    die "configtest esuat; includerea SOC a fost scoasa (Apache ramane pe configuratia veche). Copie: $PRE"
fi
systemctl reload apache2

echo
echo "Gata. Tinta: $NAME   never_block: $LIST"
echo "cont: $(id soc-waf)"
ls -l "$APPLY" "$SUDOERS" "$H/.ssh/authorized_keys" "$SOCDIR" "$INC"
grep -h '^SecRuleEngine' /etc/modsecurity/*.conf || true
echo "Test de pe es-node-1 (pachet gol, serial 1; vezi pas-29-waf-livrare.md, 'Test capat la capat')."

#!/usr/bin/env bash
# =================================================================================================
# Faza 24 — PREGATIREA checkout-ului de productie (~/lab) pentru deploy/faza-24-apply.sh, pe es-node-1.
#
# Se ruleaza ca tiberiu, FARA sudo, DIN WORKTREE-UL fazei (in ~/lab inca e codul vechi, fara acest
# fisier), DUPA partea --admin a scriptului de aplicare (mapping-urile trebuie sa existe inainte ca
# orchestratorul sa porneasca pe codul nou):
#
#     LAB=~/lab bash ~/lab-faza24/deploy/faza-24-apply.sh --admin
#     bash ~/lab-faza24/deploy/faza-24-checkout.sh            # tinta implicita: ~/lab
#     cd ~/lab && bash deploy/faza-24-apply.sh --config && bash deploy/faza-24-apply.sh --systemd
#
# Ce face (idempotent: daca ~/lab e deja curat pe commitul fazei, nu schimba nimic):
#   0. verifica INAINTE de orice (fara efecte) ca mapping-urile fazei sunt deja puse (partea --admin).
#      Orchestratorul NU se opreste (agentii nu au sudo): procesul vechi ruleaza mai departe pana la
#      repornirea din partea --systemd; o repornire neplanificata intre timp porneste codul nou cu
#      T1_CASCADE lipsa (= off) sau shadow, pe mapping-uri deja puse;
#   1. copie de siguranta in ~/lab-backups/faza24-<data>/ (700): HEAD-ul si ramura de dinainte,
#      modificarile locale necomise ca PATCH (git diff), starea git, soc.env (600) si unitatile
#      systemd soc-* instalate;
#   2. `git stash push -m ...` pentru modificarile locale (fisierele urmarite); referinta stash-ului
#      se noteaza in copie. Nimic nu se pierde: patch-ul + stash-ul;
#   3. fisierele NEURMARITE care ar bloca checkout-ul (exista si pe ramura): daca sunt identice cu cele
#      de pe ramura, se muta in copie; daca difera, scriptul se opreste (decide omul);
#   4. `git checkout --detach <commit>`: ramura e deja checkout in worktree-ul ~/lab-faza24 (git nu
#      permite aceeasi ramura in doua worktree-uri), iar HEAD detasat fixeaza exact commitul revizuit;
#   5. verificari: arborele curat, `import orchestrator` = modulul din pachet (fisierul subtire),
#      bytecode precompilat (serviciul are sistemul de fisiere read-only in afara de data/).
#
# Ce NU face: nu atinge soc.env, ExecStart, Elasticsearch sau alte servicii. Revenire la codul
# vechi: vezi deploy/faza-24-rollback.sh (sectiunea "codul vechi").
# =================================================================================================
set -euo pipefail
SRC=$(cd "$(dirname "$0")/.." && pwd)
LAB=$(cd "${1:-$HOME/lab}" && pwd)
BRANCH=faza-24-decizie-invatata

say() { printf '\n== %s\n' "$*"; }
ok()  { printf '   OK  %s\n' "$*"; }
die() { printf '   EROARE  %s\n' "$*" >&2; exit 1; }

say "Tinta"
git -C "$LAB" rev-parse --git-dir >/dev/null 2>&1 || die "$LAB nu e un depozit git"
[ "$SRC" != "$LAB" ] || die "ruleaza scriptul din worktree-ul fazei (~/lab-faza24), nu din $LAB"
TARGET=$(git -C "$LAB" rev-parse --verify "${FAZA24_COMMIT:-$BRANCH}^{commit}") \
  || die "nu gasesc commitul $BRANCH in $LAB"
HEAD_NOW=$(git -C "$LAB" rev-parse HEAD)
REF_NOW=$(git -C "$LAB" symbolic-ref -q --short HEAD || echo "(detasat)")
DIRTY=$(git -C "$LAB" status --porcelain --untracked-files=no)
BACK="$REF_NOW"; [ "$BACK" != "(detasat)" ] || BACK="$HEAD_NOW"
STASH=""
ok "tinta: $TARGET ($BRANCH); acum: $HEAD_NOW $REF_NOW"
if [ "$HEAD_NOW" = "$TARGET" ] && [ -z "$DIRTY" ]; then
  ok "$LAB e deja pe commitul fazei, curat: nimic de facut"
  echo "   Urmatorii pasi: cd $LAB && bash deploy/faza-24-apply.sh --config, apoi --systemd (omul, sudo)"
  exit 0
fi
[ -x "$LAB/venv/bin/python" ] || die "lipseste venv-ul de productie ($LAB/venv/bin/python)"

say "0. Mapping-urile fazei (partea --admin a scriptului de aplicare) sunt puse?"
[ -f "$LAB/soc.env" ] || die "lipseste $LAB/soc.env"
grep -qE '^ES_READER_API_KEY=.' "$LAB/soc.env" || die "ES_READER_API_KEY lipsa in soc.env"
grep -qE '^ES_LEARNING_WRITER_API_KEY=.' "$LAB/soc.env" \
  || die "ES_LEARNING_WRITER_API_KEY lipsa: ruleaza intai LAB=$LAB bash $SRC/deploy/faza-24-apply.sh --admin"
"$LAB/venv/bin/python" - "${ES_URL_ADMIN:-http://localhost:9200}" "$LAB/soc.env" <<'PYEOF' \
  || die "mapping-urile fazei lipsesc: ruleaza intai LAB=$LAB bash $SRC/deploy/faza-24-apply.sh --admin"
import json, sys, urllib.request
es, envf = sys.argv[1], sys.argv[2]
key = next(l.split("=", 1)[1].strip().strip('"') for l in open(envf, encoding="utf-8")
           if l.startswith("ES_READER_API_KEY="))
for idx, f in (("verdicts-history", "cascade.step"), ("soc-metrics", "pipeline")):
    req = urllib.request.Request(f"{es}/{idx}/_mapping/field/{f}", headers={"Authorization": f"ApiKey {key}"})
    with urllib.request.urlopen(req, timeout=10) as r:
        if not any(m["mappings"].get(f) for m in json.load(r).values()):
            sys.exit(f"{idx}.{f} nemapat")
PYEOF
ok "mapping-urile fazelor 24/26 exista; orchestratorul ramane pornit (repornirea: --systemd)"

say "1. Copia de siguranta"
BK="$HOME/lab-backups/faza24-$(date +%Y%m%d-%H%M%S)"
install -d -m 700 "$BK"
{ echo "head=$HEAD_NOW"; echo "ref=$REF_NOW"; echo "target=$TARGET"; } > "$BK/HEAD.txt"
git -C "$LAB" diff --binary > "$BK/modificari-locale.patch"
git -C "$LAB" diff --stat > "$BK/modificari-locale.stat"
git -C "$LAB" status --porcelain > "$BK/status.txt"
[ -f "$LAB/soc.env" ] && install -m 600 "$LAB/soc.env" "$BK/soc.env"
install -d -m 700 "$BK/systemd"
cp -a /etc/systemd/system/soc-*.service /etc/systemd/system/soc-*.timer "$BK/systemd/" 2>/dev/null || true
ok "copie: $BK (patch: $(wc -l < "$BK/modificari-locale.patch") linii)"

say "2. Modificarile locale (git stash)"
if [ -n "$DIRTY" ]; then
  git -C "$LAB" stash push -m "faza24-deploy $(date +%F_%H%M): modificari locale din productie (patch: $BK/modificari-locale.patch)"
  git -C "$LAB" rev-parse 'stash@{0}' > "$BK/stash.txt"
  STASH=$(cat "$BK/stash.txt")
  ok "stash: $(cat "$BK/stash.txt") (git -C $LAB stash list)"
else
  ok "fara modificari locale pe fisierele urmarite"
fi

say "3. Fisierele neurmarite care ar bloca checkout-ul"
moved=0
# Neurmarite (inclusiv cele ignorate) in ~/lab care exista ca fisiere urmarite pe ramura.
while IFS= read -r f; do
  [ -n "$f" ] || continue
  if [ "$(git -C "$LAB" hash-object -- "$LAB/$f")" = "$(git -C "$LAB" rev-parse "$TARGET:$f")" ]; then
    install -d -m 700 "$BK/neurmarite/$(dirname "$f")"
    mv -- "$LAB/$f" "$BK/neurmarite/$f"
    moved=$((moved + 1))
  else
    die "$f e neurmarit in $LAB si DIFERIT de cel de pe ramura; decide omul (mutat/sters/comis)"
  fi
done < <(LC_ALL=C comm -12 <(git -C "$LAB" ls-files --others | LC_ALL=C sort) \
                           <(git -C "$LAB" ls-tree -r --name-only "$TARGET" | LC_ALL=C sort))
ok "$moved fisiere identice cu cele de pe ramura mutate in $BK/neurmarite"

say "4. Checkout"
git -C "$LAB" checkout --detach "$TARGET"
[ "$(git -C "$LAB" rev-parse HEAD)" = "$TARGET" ] || die "HEAD nu e pe $TARGET"
[ -z "$(git -C "$LAB" status --porcelain --untracked-files=no)" ] || die "arbore murdar dupa checkout"
ok "$LAB pe $TARGET (HEAD detasat; ramura $BRANCH ramane in worktree-ul ~/lab-faza24)"

say "5. Verificari"
( cd "$LAB" && env -i PATH=/usr/bin:/bin HOME="$HOME" LANG=C.UTF-8 ES_API_KEY=x venv/bin/python -c '
import orchestrator, elasticlab.apps.orchestrator as m
assert orchestrator is m, "fisierul subtire nu da modulul din pachet"
print("   OK  import orchestrator -> elasticlab.apps.orchestrator")' )
( cd "$LAB" && venv/bin/python -m compileall -q elasticlab ./*.py >/dev/null ) && ok "bytecode precompilat"
cat <<EOT

Gata. Copia de siguranta: $BK
   Urmatorii pasi:  cd $LAB && bash deploy/faza-24-apply.sh --config      (fara sudo)
                    cd $LAB && bash deploy/faza-24-apply.sh --systemd     (OMUL, cu sudo)
   Procesul orchestratorului inca ruleaza codul vechi incarcat in memorie; reporneste-l curand.
   Inapoi la codul vechi (fara aplicare):
       git -C $LAB checkout $BACK${STASH:+ && git -C $LAB stash apply $STASH}
       sudo systemctl restart soc-orchestrator     # doar daca a apucat sa reporneasca pe codul nou
EOT

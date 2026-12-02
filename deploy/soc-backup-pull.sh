#!/bin/bash
# Copia offsite a backup-ului web-prod, TRASA pe es-node-1 (pasul 0). web-prod nu are
# nicio cheie spre SOC (R16); cheia soc-backup de aici are pe web-prod doar
# `rrsync -ro /var/backups/soc`. Fara --delete: aici se pastreaza 30 de zile, acolo 14.
# Copia de azi se verifica cu sha256; orice esec -> exit != 0 (vizibil in journal).
set -euo pipefail
umask 077

SRC=${SOC_BACKUP_SRC:-soc-backup@192.168.10.138}
KEY=${SOC_BACKUP_KEY:-$HOME/.ssh/soc-backup_ed25519}
DEST=${SOC_BACKUP_DEST:-/var/backups/web-prod}
KEEP_DAYS=30
DAY=$(date +%F)

# Gazda sursa declarata absenta de om (`touch ~/lab/data/targets-absent`; web-prod a fost sters pe
# 2026-11-26): iesire 0 cu mesaj clar, nu un esec in fiecare noapte. Unitatea systemd are aceeasi
# conditie (ConditionPathExists); verificarea de aici acopera rularea de mana. O gazda care doar nu
# raspunde RAMANE esec (exit != 0): un backup lipsa nu se ascunde.
ABSENT=${SOC_TARGETS_ABSENT_FILE:-$HOME/lab/data/targets-absent}

log() { logger -t soc-backup-pull "$*"; echo "$*" >&2; }
trap 'log "EROARE la linia $LINENO"' ERR

if [ -e "$ABSENT" ]; then
    log "SARIT: gazda sursa e declarata absenta ($ABSENT exista); sterge fisierul cand web-prod e refacut"
    exit 0
fi

# ConnectTimeout: o gazda disparuta da esec in 15 s, nu dupa timeout-ul TCP implicit (minute).
SSH="ssh -i $KEY -o BatchMode=yes -o IdentitiesOnly=yes -o ConnectTimeout=15"
if ! rsync -a --no-owner --no-group --chmod=D700,F600 --timeout=300 -e "$SSH" "$SRC:" "$DEST/"; then
    log "EROARE rsync de la $SRC a esuat (gazda oprita/stearsa? daca nu mai exista: touch $ABSENT)"
    exit 1
fi

sums="SHA256SUMS-$DAY"
if [ ! -f "$DEST/$sums" ]; then
    log "EROARE lipseste $sums (backup-ul de azi n-a rulat pe web-prod?)"
    exit 1
fi
(cd "$DEST" && sha256sum --quiet -c "$sums")

find "$DEST" -maxdepth 1 -type f -name '*-20*' -mtime +"$KEEP_DAYS" -delete
log "OK $DAY"

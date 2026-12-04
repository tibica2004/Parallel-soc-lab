#!/usr/bin/env python3
"""
ALERTE DE ABSENTA SI INTEGRITATE (0.4 + 3.D) — ce NU se mai intampla.

Ruleaza pe es-node-1 dintr-un timer (soc-absence.timer, la 1 minut) si pagineaza
omul pe Discord cand un semn de viata dispare. Verificari independente (esecul
uneia nu le opreste pe celelalte):

  1. BACKUP vechi: ultimul `soc-backup OK` (logs-system.syslog-*, de pe web-prod)
     mai vechi de 26 h -> copia de siguranta nu mai ruleaza.
  2. ORCHESTRATOR / TUNEL cazut: `systemctl is-active` local != active.
  3. CANAR lipsa: ultimul eveniment soc-canary (logs-endpoint.events.process-*) mai
     vechi de 12 min -> telemetria de proces de pe web-prod s-a oprit.
  4. TACERE PE FLUX (3.D): fiecare flux de telemetrie al web-prod (Defend proces/
     fisier/retea, auditd, syslog, auth, Suricata) are un prag propriu, ales din
     pauzele reale masurate pe 3 zile (max 4-6 min). Prinde o integrare care moare
     singura cat agentul ramane "Healthy". Apache NU e aici: poate tacea ore legitim.
  5. FLEET-SERVER (3.D): /api/status != HEALTHY -> agentii nu mai primesc politici.

Fiecare problema: pointer pe Discord (notify.py, dedup per tip) + document
`integrity_alert` in soc-incidents (inregistrarea durabila, dedup separat, ca un
Discord cazut sa nu piarda alerta). La fiecare rulare: un puls `integrity_check` in
soc-metrics; orchestratorul pagineaza daca pulsul lipseste (cine pazeste paznicul).

  6. HASH-URI PE WEB-PROD (1b.2), la fiecare HASH_EVERY_MIN minute, prin gate-ul read-only
     soc-reader (reader.py): canarul (binar + cron) comparat cu o referinta SCRISA DE OM
     (CANARY_REF; nu se actualizeaza singura) si fisierele cron (/etc/crontab, /etc/cron.d/*)
     comparate cu ultima stare vazuta (CRON_STATE; prima rulare o invata, apoi fiecare
     schimbare se raporteaza o data, ca la AIDE).

  7. ORCHESTRATOR (pasul 7): ultimul document soc-metrics type=cycle mai vechi de
     CYCLE_MAX_AGE_MIN -> bucla e blocata chiar daca serviciul e "active"; >= SLOW_COUNT
     cicluri cu duration_s > SLOW_CYCLE_S in ultimele 10 min -> lent.
  8. SONDA LLM (pasul 7): ultimul type=llm_probe mai vechi de PROBE_MAX_AGE_MIN -> sonda e
     moarta (tunelul cazut il raporteaza sonda insasi, llm_probe.py).
     Citire cu ES_READER_API_KEY: ES_API_KEY nu are drept pe soc-metrics (403, masurat).

  9. GAZDELE-TINTA ABSENTE (faza 28): cat exista data/targets-absent (pus de
     `TARGET_HOSTS=absent bash deploy/install.sh config` dupa stergerea web-prod), verificarile
     care privesc web-prod (backup, canar, fluxuri, reguli Suricata, agent Fleet, hash-uri,
     testul de restore) NU ruleaza si NU pagineaza: o singura linie informativa in jurnal si
     `targets_absent: true` in puls.
 10. UNITATILE PROGRAMATE (faza 28): Tier 3 si bucla de invatare (soc-tier3, soc-learn,
     soc-learn-guard, soc-learn-gold). Din `systemctl show` (fara sudo): ultima rulare REUSITA
     (tinuta minte in data/absence-units.json) mai veche decat pragul unitatii -> alerta.
     Interfata de etichetare (soc-label-ui) e in lista serviciilor de la punctul 2.
 11. CICLURI ESUATE (faza 28): ultimul type=cycle are consecutive_failures >= prag, sau mai
     multe cicluri recente au `error` -> orchestratorul ruleaza dar nu judeca alertele.
 12. GAZDELE DIN CONFIG (faza 30): cu sectiunea `monitored:` din config/targets.yml, verificarile
     pe gazda (canar, fluxuri, agent, backup, reguli Suricata, hash-uri, restore) ruleaza pentru
     FIECARE gazda neabsenta (`absent: true` o sare), doar pentru senzorii ei; cu mai multe gazde
     subiectele devin `subiect@gazda`. Fara sectiune: exact verificarile web-prod de dinainte.
     data/targets-absent ramane comutatorul global. Un targets.yml invalid se pagineaza.

Inca NU: starea agentului din Fleet API (cere o cheie Kibana cu fleet:read, creata de om).

Iesire: 0 daca verificarile au rulat (chiar daca s-au gasit probleme), 1 daca o
verificare sau o scriere a esuat (ca journalul sa arate rosu).
"""

from __future__ import annotations

import json
import logging
import os
import subprocess
import sys
from datetime import datetime, timezone
from enum import Enum
from typing import Literal

import requests
from elasticsearch import Elasticsearch
from pydantic import BaseModel, ConfigDict, Field

from elasticlab.core import monitored
from elasticlab.ops import notify
from elasticlab.ops import reader
from elasticlab.paths import REPO_ROOT

logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s",
                    stream=sys.stderr)
log = logging.getLogger("soc.absence")

BACKUP_MAX_AGE_H = float(os.environ.get("ABSENCE_BACKUP_MAX_AGE_H", "26"))
CANARY_MAX_AGE_MIN = float(os.environ.get("ABSENCE_CANARY_MAX_AGE_MIN", "12"))
# Faza 30: din mediu daca e pusa, altfel prima gazda cu senzorul canary din config/targets.yml
# (`monitored:`; implicit web-prod). Cu sectiunea `monitored:` main() verifica fiecare gazda.
CANARY_HOST = monitored.env_or("CANARY_HOST", lambda: monitored.primary_host(sensor="canary"))
SERVICES = os.environ.get("ABSENCE_SERVICES", "soc-orchestrator,soc-llm-tunnel,soc-label-ui").split(",")
FLEET_STATUS_URL = os.environ.get("FLEET_STATUS_URL", "http://localhost:8220/api/status")
INCIDENTS_IDX = "soc-incidents"
METRICS_IDX = "soc-metrics"
INCIDENT_DEDUP_MIN = 10
CYCLE_MAX_AGE_MIN = float(os.environ.get("ABSENCE_CYCLE_MAX_AGE_MIN", "15"))
SLOW_CYCLE_S = float(os.environ.get("ABSENCE_SLOW_CYCLE_S", "110"))
SLOW_COUNT = int(os.environ.get("ABSENCE_SLOW_COUNT", "3"))
SURICATA_RULES_MAX_AGE_H = float(os.environ.get("ABSENCE_SURICATA_RULES_MAX_AGE_H", "26"))
# Activ doar dupa instalarea soc-suricata-update.timer pe web-prod (altfel ar pagina "niciun log").
SURICATA_RULES_CHECK = os.environ.get("ABSENCE_SURICATA_RULES", "0") == "1"
ES_DISK_MAX_PCT = float(os.environ.get("ABSENCE_ES_DISK_MAX_PCT", "80"))
ES_HEAP_MAX_PCT = float(os.environ.get("ABSENCE_ES_HEAP_MAX_PCT", "90"))
PROBE_MAX_AGE_MIN = float(os.environ.get("ABSENCE_PROBE_MAX_AGE_MIN", "5"))
HASH_EVERY_MIN = int(os.environ.get("INTEGRITY_HASH_EVERY_MIN", "10"))
# G8: data ultimei rotatii a cheilor (API ES + SSH soc-reader/soc-backup), scrisa de om in
# soc.env (ISO, ex. 2026-10-29) la fiecare rotatie; prag 90 de zile + 5 toleranta.
KEYS_ROTATED_ON = os.environ.get("SOC_KEYS_ROTATED_ON", "")
KEY_ROTATION_MAX_DAYS = float(os.environ.get("ABSENCE_KEY_ROTATION_MAX_DAYS", "95"))
# B1: testul lunar de restore lasa un stamp (soc-backup-restore-test.sh); mai vechi de 35 z = restant.
RESTORE_STAMP = os.environ.get("SOC_RESTORE_STAMP", "/var/backups/web-prod/.restore-test-ok")
RESTORE_MAX_DAYS = float(os.environ.get("ABSENCE_RESTORE_MAX_DAYS", "35"))
# 3.4 check_agent: starea agentului web-prod din Fleet (cheie Kibana DOAR cu fleet:read, optionala:
# lipsa -> verificarea e sarita, nu esec, ca sa nu pagineze pana o creeaza omul).
KIBANA_URL = os.environ.get("KIBANA_URL", "http://localhost:5601")
KIBANA_FLEET_API_KEY = os.environ.get("KIBANA_FLEET_API_KEY", "")
AGENT_CHECKIN_MAX_MIN = float(os.environ.get("ABSENCE_AGENT_CHECKIN_MAX_MIN", "5"))
_DATA = os.path.join(str(REPO_ROOT), "data")
# Faza 28. Marcajul "gazdele-tinta lipsesc" (acelasi fisier care sare soc-backup-pull/-restore-test/-static).
TARGETS_ABSENT_FILE = os.environ.get("SOC_TARGETS_ABSENT_FILE", os.path.join(_DATA, "targets-absent"))
# Unitatile programate urmarite: "unitate:minute" = varsta maxima a ultimei rulari REUSITE.
# Praguri: de ~3 ori perioada (soc-tier3 si soc-learn orar, garda la 5 min), 26 h pentru cea zilnica.
# Gol = verificarea e oprita.
# Faza 29: si soc-exposure (la 15 min; inainte `ExecStart=-`, esecul ei nu se vedea): prag 60 min.
TIMER_UNITS_DEFAULT = "soc-tier3:180,soc-learn:180,soc-learn-guard:20,soc-learn-gold:1560,soc-exposure:60"
TIMER_UNITS = os.environ.get("ABSENCE_TIMER_UNITS", TIMER_UNITS_DEFAULT)
UNITS_STATE = os.environ.get("ABSENCE_UNITS_STATE", os.path.join(_DATA, "absence-units.json"))
CYCLE_FAIL_STREAK = int(os.environ.get("ABSENCE_CYCLE_FAIL_STREAK", "3"))
CYCLE_ERROR_COUNT = int(os.environ.get("ABSENCE_CYCLE_ERROR_COUNT", "3"))
CYCLE_ERROR_WINDOW = 10      # cate cicluri recente (din ultimele 30 de minute) se privesc
# Faza 29: atatea cicluri la rand cu modelul local indisponibil (llm_available=false) -> pagina
# "degradat" (nu "esuat": ciclurile se termina, cazurile se amana si escaladeaza la termen).
from elasticlab.core import envcfg as _envcfg  # noqa: E402
DEGRADED_STREAK = _envcfg.env_int("ABSENCE_DEGRADED_STREAK", 2, 1, 1000)
CANARY_REF = os.environ.get("INTEGRITY_CANARY_REF", os.path.join(_DATA, "canary.sha256"))
CRON_STATE = os.environ.get("INTEGRITY_CRON_STATE", os.path.join(_DATA, "cron.sha256"))

# (nume, data stream, campul cu numele hostului, prag in minute). Pragurile: ~2x pauza
# maxima reala pe 3 zile (2026-10-30: 4 min peste tot, 6 min la fisiere, 0 la Suricata).
# Suricata nu are host.name in evenimente, doar agent.name.
STREAMS: tuple[tuple[str, str, str, float], ...] = (
    ("defend_process", "logs-endpoint.events.process-*", "host.name", 10),
    ("defend_network", "logs-endpoint.events.network-*", "host.name", 10),
    ("defend_file", "logs-endpoint.events.file-*", "host.name", 15),
    ("auditd", "logs-auditd_manager.auditd-*", "host.name", 10),
    ("syslog", "logs-system.syslog-*", "host.name", 10),
    ("auth", "logs-system.auth-*", "host.name", 10),
    ("suricata", "logs-suricata.eve-*", "agent.name", 10),
)
# Faza 30: senzorul (core/monitored.Sensor) care produce fiecare flux; o gazda din config e
# verificata doar pe fluxurile senzorilor ei.
STREAM_SENSOR = {"defend_process": "defend", "defend_network": "defend", "defend_file": "defend",
                 "auditd": "auditd", "syslog": "syslog", "auth": "syslog", "suricata": "suricata"}


class IntegrityKind(str, Enum):
    """Ce s-a stricat. Enumerare inchisa (R6): textul liber sta doar in detail."""
    TELEMETRY_SILENCE = "telemetry_silence"
    CANARY_MISSING = "canary_missing"
    FLEET_DOWN = "fleet_down"
    SERVICE_DOWN = "service_down"
    BACKUP_STALE = "backup_stale"
    CHECK_FAILED = "check_failed"
    CANARY_TAMPERED = "canary_tampered"
    CRON_CHANGED = "cron_changed"
    ORCHESTRATOR_STALLED = "orchestrator_stalled"   # 7.5: procesul traieste, bucla nu
    ORCHESTRATOR_SLOW = "orchestrator_slow"
    LLM_TUNNEL_DOWN = "llm_tunnel_down"             # scris de llm_probe.py
    PROBE_MISSING = "probe_missing"                 # llm_probe nu mai raporteaza
    ES_RED = "es_red"                               # pasul 11: cluster rosu
    ES_DISK = "es_disk"                             # disc peste prag
    ES_HEAP = "es_heap"                             # heap JVM peste prag
    SURICATA_RULES_STALE = "suricata_rules_stale"   # pasul 12: reguli IDS neactualizate
    KEY_ROTATION_OVERDUE = "key_rotation_overdue"   # G8: chei nerotite la 90 de zile
    RESTORE_TEST_STALE = "restore_test_stale"       # B1: testul lunar de restore lipseste
    AGENT_UNHEALTHY = "agent_unhealthy"             # 3.4: agentul web-prod nu e online in Fleet
    UNIT_STALE = "unit_stale"                       # faza 28: o unitate programata nu a mai reusit de mult
    ORCHESTRATOR_FAILING = "orchestrator_failing"   # faza 28: ciclurile se termina cu eroare
    ORCHESTRATOR_DEGRADED = "orchestrator_degraded" # faza 29: ciclurile merg, modelul local nu (amanare)


class IntegrityAlert(BaseModel):
    """Documentul din soc-incidents. extra=forbid: nimic in afara schemei."""
    model_config = ConfigDict(extra="forbid", populate_by_name=True)
    timestamp: datetime = Field(alias="@timestamp")
    type: Literal["integrity_alert"] = "integrity_alert"
    kind: IntegrityKind
    severity: Literal["critical", "high"]
    host: str = Field(max_length=64)
    subject: str = Field(max_length=64)          # fluxul / serviciul / verificarea
    detail: str = Field(max_length=500)          # audit, text liber
    age_min: float | None = None
    threshold_min: float | None = None
    status: Literal["open"] = "open"
    source: Literal["absence_check"] = "absence_check"


class Run:
    """Ce a gasit o rulare: problemele (pentru puls) si erorile (pentru codul de iesire)."""

    def __init__(self, now: datetime, incidents: Elasticsearch | None):
        self.now = now
        self.incidents = incidents
        self.kinds: list[str] = []
        self.ages: dict[str, float | None] = {}
        self.failed = False
        self.targets_absent = False      # faza 28: verificarile web-prod sarite (data/targets-absent)
        self.absent_hosts: list[str] = []  # faza 30: gazdele din config cu `absent: true`
        self.tag = ""                    # faza 30: gazda curenta, cand se verifica mai multe (subiect@gazda)

    def problem(self, kind: IntegrityKind, title: str, detail: str, *, severity: str,
                host: str, subject: str, dedup_minutes: float,
                age_min: float | None = None, threshold_min: float | None = None) -> None:
        """Discord (dedup in notify.py) + soc-incidents (dedup propriu, mai scurt)."""
        if self.tag:
            subject = f"{subject}@{self.tag}"[:64]
        self.kinds.append(f"{kind.value}:{subject}")
        key = f"absence:{kind.value}:{subject}"
        notify.notify_human(title, detail, severity=severity, dedup_key=key,
                            dedup_minutes=dedup_minutes, host=host)
        ikey = f"incident:{key}"
        if notify.recent(ikey, INCIDENT_DEDUP_MIN):
            return
        if self.incidents is None:
            log.error("ES_INCIDENTS_WRITER_API_KEY lipsa: integrity_alert %s nescris", key)
            self.failed = True
            return
        doc = IntegrityAlert(timestamp=self.now, kind=kind, severity=severity, host=host,
                             subject=subject, detail=detail[:500], age_min=age_min,
                             threshold_min=threshold_min)
        try:
            self.incidents.index(index=INCIDENTS_IDX,
                                 document=doc.model_dump(mode="json", by_alias=True))
            notify.mark(ikey)
        except Exception as e:
            log.error("scriere integrity_alert %s esuata: %s", key, e)
            self.failed = True


def _client(var: str, required: bool) -> Elasticsearch | None:
    key = os.environ.get(var)
    if not key:
        if required:
            raise KeyError(var)
        return None
    return Elasticsearch(os.environ.get("ES_URL", "http://localhost:9200"), api_key=key,
                         request_timeout=20)


def _es() -> Elasticsearch:
    if os.environ.get("ES_READONLY_API_KEY"):
        return _client("ES_READONLY_API_KEY", True)
    return _client("ES_API_KEY", True)


def _parse(ts: str) -> datetime:
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


def check_backup(es: Elasticsearch, run: Run, host: str = "web-prod") -> None:
    r = es.esql.query(query="""
        FROM logs-system.syslog-*
        | WHERE process.name == "soc-backup" AND STARTS_WITH(message, "OK")
        | SORT @timestamp DESC
        | KEEP @timestamp
        | LIMIT 1
    """, format="json")
    if not r["values"]:
        run.problem(IntegrityKind.BACKUP_STALE, "Backup: niciun `soc-backup OK` gasit",
                    "Nu exista niciun log de backup reusit in logs-system.syslog-*. "
                    f"Verifica soc-backup.timer pe {host} si maparea campului (tag=soc-backup).",
                    severity="high", host=host, subject="backup_none", dedup_minutes=720)
        log.warning("backup: niciun log soc-backup OK")
        return
    age_h = (run.now - _parse(r["values"][0][0])).total_seconds() / 3600
    run.ages["backup_h"] = round(age_h, 2)
    if age_h > BACKUP_MAX_AGE_H:
        run.problem(IntegrityKind.BACKUP_STALE, "Backup vechi: nu mai ruleaza",
                    f"Ultimul `soc-backup OK` acum {age_h:.1f} h (prag {BACKUP_MAX_AGE_H:.0f} h). "
                    f"Verifica soc-backup.timer pe {host} si soc-backup-pull.timer pe es-node-1.",
                    severity="high", host=host, subject="backup", dedup_minutes=360,
                    age_min=round(age_h * 60, 1), threshold_min=BACKUP_MAX_AGE_H * 60)
        log.warning("backup vechi: %.1f h", age_h)
    else:
        log.info("backup OK: acum %.1f h", age_h)


def check_suricata_rules(es: Elasticsearch, run: Run, host: str = "web-prod") -> None:
    """Pasul 12: ultima actualizare reusita a regulilor Suricata (soc-suricata-update OK)."""
    if not SURICATA_RULES_CHECK:
        return
    r = es.esql.query(query="""
        FROM logs-system.syslog-*
        | WHERE process.name == "soc-suricata-update" AND STARTS_WITH(message, "OK")
        | SORT @timestamp DESC
        | KEEP @timestamp
        | LIMIT 1
    """, format="json")
    age_h = None if not r["values"] else (run.now - _parse(r["values"][0][0])).total_seconds() / 3600
    run.ages["suricata_rules_h"] = None if age_h is None else round(age_h, 2)
    if age_h is None or age_h > SURICATA_RULES_MAX_AGE_H:
        shown = "nicio actualizare reusita" if age_h is None else f"ultima reusita acum {age_h:.1f} h"
        run.problem(IntegrityKind.SURICATA_RULES_STALE, "Regulile Suricata nu se mai actualizeaza",
                    f"{shown} (prag {SURICATA_RULES_MAX_AGE_H:.0f} h). Verifica soc-suricata-update.timer "
                    f"pe {host} (iesire spre rules.emergingthreats.net?).", severity="high",
                    host=host, subject="suricata_rules", dedup_minutes=720,
                    age_min=None if age_h is None else round(age_h * 60, 1),
                    threshold_min=SURICATA_RULES_MAX_AGE_H * 60)


def check_canary(es: Elasticsearch, run: Run, host: str | None = None) -> None:
    # Hostul intra ca parametru, nu in textul interogarii (coerent cu restul: principiul 3).
    host = host or CANARY_HOST
    r = es.esql.query(query="""
        FROM logs-endpoint.events.process-*
        | WHERE host.name == ? AND process.name == "soc-canary"
        | SORT event.ingested DESC
        | KEEP event.ingested
        | LIMIT 1
    """, params=[host], format="json")
    if not r["values"]:
        run.problem(IntegrityKind.CANARY_MISSING, "Canar lipsa: telemetrie oprita?",
                    f"Niciun eveniment soc-canary pentru {host}. Cron-ul ruleaza? Agentul trimite?",
                    severity="critical", host=host, subject="canary_none", dedup_minutes=30)
        log.warning("canar: niciun eveniment")
        return
    age_min = (run.now - _parse(r["values"][0][0])).total_seconds() / 60
    run.ages["canary"] = round(age_min, 1)
    if age_min > CANARY_MAX_AGE_MIN:
        run.problem(IntegrityKind.CANARY_MISSING, "Telemetrie oprita (canar vechi)",
                    f"Ultimul soc-canary acum {age_min:.0f} min (prag {CANARY_MAX_AGE_MIN:.0f} min). "
                    f"Elastic Agent de pe {host} raporteaza HEALTHY dar nu trimite evenimente?",
                    severity="critical", host=host, subject="canary", dedup_minutes=30,
                    age_min=round(age_min, 1), threshold_min=CANARY_MAX_AGE_MIN)
        log.warning("canar vechi: %.0f min", age_min)
    else:
        log.info("canar OK: acum %.1f min", age_min)


def stream_age_min(es: Elasticsearch, index: str, field: str, host: str,
                   now: datetime) -> float | None:
    """Varsta ultimului eveniment al hostului pe flux, in minute; None = nimic in 24 h.
    Hostul intra ca valoare intr-un term (R7), nu concatenat intr-o interogare."""
    r = es.search(index=index, size=0, query={"bool": {"filter": [
        {"term": {field: host}},
        # lte now+5m: un eveniment cu ceasul stricat in viitor nu ascunde tacerea
        {"range": {"@timestamp": {"gte": "now-24h", "lte": "now+5m"}}}]}},
        aggs={"last": {"max": {"field": "@timestamp"}}})
    last = (r.get("aggregations") or {}).get("last", {}).get("value_as_string")
    if not last:
        return None
    return max(0.0, (now - _parse(last)).total_seconds() / 60)


def check_streams(es: Elasticsearch, run: Run, host: str = CANARY_HOST,
                  streams: tuple[tuple[str, str, str, float], ...] = STREAMS) -> None:
    silent: list[str] = []
    for name, index, field, limit in streams:
        try:
            age = stream_age_min(es, index, field, host, run.now)
        except Exception as e:
            run.problem(IntegrityKind.CHECK_FAILED, f"Absence-check: fluxul `{name}` nu poate fi citit",
                        f"Interogare ES esuata: {type(e).__name__}", severity="high",
                        host="es-node-1", subject=f"stream_{name}", dedup_minutes=30)
            run.failed = True
            continue
        run.ages[name] = None if age is None else round(age, 1)
        if age is None or age > limit:
            silent.append(name)
            shown = "nimic in 24 h" if age is None else f"ultimul eveniment acum {age:.0f} min"
            run.problem(IntegrityKind.TELEMETRY_SILENCE, f"Telemetrie tacuta: {name} ({host})",
                        f"Fluxul {index} pentru {host}: {shown} (prag {limit:.0f} min). "
                        "Integrarea poate fi cazuta desi agentul apare Healthy in Fleet.",
                        severity="high", host=host, subject=name, dedup_minutes=30,
                        age_min=None if age is None else round(age, 1), threshold_min=limit)
            log.warning("flux %s tacut: %s", name, shown)
        else:
            log.info("flux %s OK: acum %.1f min", name, age)
    if silent and len(silent) == len(streams):
        run.problem(IntegrityKind.TELEMETRY_SILENCE, f"{host} tace complet",
                    f"Niciun flux de telemetrie nu mai vine de la {host}: agent oprit, host cazut "
                    "sau retea taiata spre Fleet.", severity="critical", host=host,
                    subject="all_streams", dedup_minutes=30)


def check_fleet_server(run: Run) -> None:
    try:
        r = requests.get(FLEET_STATUS_URL, timeout=5)
        status = r.json().get("status") if r.ok else f"HTTP {r.status_code}"
    except Exception as e:
        status = f"de neatins ({type(e).__name__})"
    if status != "HEALTHY":
        run.problem(IntegrityKind.FLEET_DOWN, "Fleet Server nu e HEALTHY",
                    f"{FLEET_STATUS_URL} -> {str(status)[:80]}. Agentii nu mai primesc politici "
                    "si nu mai raporteaza starea.", severity="critical", host="es-node-1",
                    subject="fleet_server", dedup_minutes=30)
        log.warning("fleet-server: %s", status)
    else:
        log.info("fleet-server: HEALTHY")


SERVICE_MEANING = {
    "soc-orchestrator": "Creierul SOC nu mai ruleaza: alertele nu sunt judecate.",
    "soc-llm-tunnel": "Tunelul spre modelul de limbaj e cazut: verdictele escaladeaza fara model.",
    "soc-label-ui": "Interfata de etichetare e oprita: omul nu poate inchide cazuri si nu poate vota grupuri.",
}


def targets_absent() -> bool:
    """Omul a declarat gazdele-tinta absente (data/targets-absent)."""
    return os.path.exists(TARGETS_ABSENT_FILE)


def parse_timer_units(raw: str) -> list[tuple[str, float]]:
    """"unitate:minute,..." -> [(unitate, minute)]. Intrarile gresite sunt sarite cu un rand in
    jurnal (o greseala in soc.env nu opreste celelalte verificari). Numele: doar soc-<litere/cifre/->."""
    out: list[tuple[str, float]] = []
    for part in (raw or "").split(","):
        part = part.strip()
        if not part:
            continue
        name, _, mins = part.partition(":")
        ok = name.startswith("soc-") and name.replace("-", "").isalnum() and len(name) <= 64
        try:
            limit = float(mins)
        except ValueError:
            ok = False
        if not ok or not 0 < limit <= 60 * 24 * 60:
            log.error("ABSENCE_TIMER_UNITS: intrarea %r e invalida, sarita", part[:80])
            continue
        out.append((name, limit))
    return out


def unit_show(unit: str) -> dict[str, str]:
    """Proprietatile unitatii din `systemctl show` (fara sudo), cu momentele ca secunde Unix."""
    out = subprocess.run(
        ["systemctl", "show", f"{unit}.service", "--timestamp=unix", "-p", "LoadState", "-p", "ActiveState",
         "-p", "Result", "-p", "ExecMainStatus", "-p", "ExecMainExitTimestamp"],
        capture_output=True, text=True, timeout=10).stdout
    return dict(line.split("=", 1) for line in out.splitlines() if "=" in line)


def last_success_ts(props: dict[str, str]) -> float | None:
    """Momentul (Unix) la care unitatea oneshot s-a terminat ULTIMA data cu succes, daca starea ei
    de acum spune asta: inactiva, Result=success, cod 0, cu moment de iesire. Altfel None (ruleaza
    chiar acum, a esuat, nu a rulat de la pornirea masinii). Pur."""
    if props.get("ActiveState") != "inactive" or props.get("Result") != "success":
        return None
    if props.get("ExecMainStatus", "0") not in ("0", ""):
        return None
    raw = (props.get("ExecMainExitTimestamp") or "").strip().lstrip("@")
    try:
        ts = float(raw)
    except ValueError:
        return None
    return ts if ts > 0 else None


def _load_units_state() -> dict:
    try:
        with open(UNITS_STATE, encoding="utf-8") as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def _save_units_state(state: dict) -> None:
    tmp = UNITS_STATE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(state, f, sort_keys=True)
    os.replace(tmp, UNITS_STATE)


def boot_ts(now_ts: float) -> float | None:
    """Momentul (Unix) al pornirii masinii, din /proc/uptime; None daca nu se poate citi."""
    try:
        with open("/proc/uptime", encoding="ascii") as f:
            return now_ts - float(f.read().split()[0])
    except (OSError, ValueError, IndexError):
        return None


def check_timer_units(run: Run, show=unit_show, boot=boot_ts) -> None:
    """Faza 28: Tier 3 si bucla de invatare. Un timer oprit, o unitate care esueaza la fiecare
    rulare sau una neinstalata erau invizibile (OnFailure anunta un esec, nu o absenta).

    systemd tine doar starea ULTIMEI rulari, asa ca ultima reusita se tine minte in UNITS_STATE:
    `ok` = momentul ultimei reusite vazute, `seen` = de cand urmarim unitatea. Varsta se masoara de
    la `ok`, iar pana la prima reusita vazuta de la `seen` (dupa instalare sau dupa stergerea
    fisierului de stare nu se pagineaza pe loc, ci abia dupa un prag intreg fara nicio reusita).
    Timpul cat masina a fost oprita nu se numara: varsta porneste cel mai devreme de la pornire."""
    units = parse_timer_units(TIMER_UNITS)
    if not units:
        return
    state, now_ts, changed = _load_units_state(), run.now.timestamp(), False
    booted = boot(now_ts)
    for unit, limit in units:
        try:
            props = show(unit)
        except Exception as e:
            run.problem(IntegrityKind.CHECK_FAILED, f"Absence-check: starea unitatii `{unit}` nu poate fi citita",
                        f"systemctl show: {type(e).__name__}", severity="high", host="es-node-1",
                        subject=f"unit_{unit}", dedup_minutes=60)
            run.failed = True
            continue
        if props.get("LoadState") == "not-found":
            run.problem(IntegrityKind.UNIT_STALE, f"Unitate neinstalata: {unit}",
                        f"`systemctl show {unit}.service` = not-found. Instaleaz-o cu "
                        "`bash deploy/install.sh systemd` sau scoate-o din ABSENCE_TIMER_UNITS.",
                        severity="high", host="es-node-1", subject=unit, dedup_minutes=360)
            continue
        entry = state.get(unit) if isinstance(state.get(unit), dict) else {}
        seen = entry.get("seen") if isinstance(entry.get("seen"), (int, float)) else None
        ok = entry.get("ok") if isinstance(entry.get("ok"), (int, float)) else None
        if seen is None or seen > now_ts:
            seen = now_ts
        got = last_success_ts(props)
        if got is not None and got <= now_ts + 300 and (ok is None or got > ok):
            ok = got
        new = {"seen": seen} | ({"ok": ok} if ok is not None else {})
        if new != entry:
            state[unit], changed = new, True
        ref = ok if ok is not None else seen
        if booted is not None and ref < booted <= now_ts:
            ref = booted
        age = (now_ts - ref) / 60
        run.ages[f"unit_{unit}"] = round(age, 1)
        if age > limit:
            shown = (f"ultima rulare reusita acum {age:.0f} min" if ok is not None
                     else f"nicio rulare reusita in {age:.0f} min de urmarire")
            run.problem(IntegrityKind.UNIT_STALE, f"Unitate programata fara rulare reusita: {unit}",
                        f"{shown} (prag {limit:.0f} min). Stare acum: ActiveState="
                        f"{props.get('ActiveState', '?')[:20]}, Result={props.get('Result', '?')[:20]}. "
                        f"Verifica `systemctl status {unit}.timer {unit}.service`.",
                        severity="high", host="es-node-1", subject=unit, dedup_minutes=360,
                        age_min=round(age, 1), threshold_min=limit)
            log.warning("unitatea %s: %s", unit, shown)
        else:
            log.info("unitatea %s: reusita acum %.0f min", unit, age)
    if changed:
        try:
            _save_units_state(state)
        except OSError as e:
            log.error("starea unitatilor nu a putut fi scrisa (%s): %s", UNITS_STATE, e)
            run.failed = True


def check_services(run: Run) -> None:
    for svc in (s.strip() for s in SERVICES if s.strip()):
        try:
            out = subprocess.run(["systemctl", "is-active", svc],
                                 capture_output=True, text=True, timeout=10).stdout.strip()
        except Exception as e:
            out = f"eroare: {e}"
        if out != "active":
            run.problem(IntegrityKind.SERVICE_DOWN, f"Serviciu cazut: {svc}",
                        f"`systemctl is-active {svc}` = {out[:80]}. "
                        + SERVICE_MEANING.get(svc, "Un serviciu al SOC-ului nu mai ruleaza."),
                        severity="critical", host="es-node-1", subject=svc, dedup_minutes=30)
            log.warning("serviciu %s: %s", svc, out)
        else:
            log.info("serviciu %s: active", svc)


def _read_ref(path: str) -> dict[str, str]:
    try:
        with open(path, encoding="utf-8") as f:
            return reader.parse_sha256sum(f.read())
    except OSError:
        return {}


def hash_diff(ref: dict[str, str], now: dict[str, str]) -> dict[str, list[str]]:
    """{added, removed, changed}: caile care difera intre doua stari {cale: sha256}. Pur."""
    return {"added": sorted(set(now) - set(ref)), "removed": sorted(set(ref) - set(now)),
            "changed": sorted(k for k in set(ref) & set(now) if ref[k] != now[k])}


def check_canary_hash(run: Run, host: str | None = None) -> None:
    """Canarul (binar + cron) == referinta scrisa de om. Un canar modificat poate raporta
    „viu” in timp ce atacatorul il controleaza: critic. Referinta lipsa = nu pot verifica (R9)."""
    ref = _read_ref(CANARY_REF)
    if not ref:
        run.problem(IntegrityKind.CHECK_FAILED, "Canar: referinta de hash lipsa",
                    f"{CANARY_REF} lipseste sau e gol: hash-ul canarului nu poate fi verificat.",
                    severity="high", host="es-node-1", subject="canary_ref", dedup_minutes=360)
        run.failed = True
        return
    now = reader.parse_sha256sum(reader.run(reader.ReaderCommand.CANARY_HASH))
    d = hash_diff(ref, now)
    bad = d["changed"] + d["removed"] + d["added"]
    run.ages["canary_hash_ok"] = 0.0 if bad else 1.0
    if bad:
        host = host or CANARY_HOST
        run.problem(IntegrityKind.CANARY_TAMPERED, f"Canar modificat pe {host}",
                    f"Hash diferit de referinta pentru: {', '.join(bad)[:300]}. Canarul poate fi "
                    "controlat de altcineva; telemetria lui nu mai dovedeste nimic.",
                    severity="critical", host=host, subject="canary_hash", dedup_minutes=30)
        log.warning("canar modificat: %s", d)
    else:
        log.info("canar hash OK")


def check_cron_hash(run: Run, host: str | None = None) -> None:
    """Fisierele cron vs ultima stare vazuta. Prima rulare invata starea; apoi orice fisier
    nou/sters/modificat se raporteaza O DATA si devine noua stare (persistenta, T1053.003)."""
    now = reader.parse_sha256sum(reader.run(reader.ReaderCommand.CRON_HASH))
    if not now:
        raise reader.ReaderError("raspuns sha256sum gol sau neparsabil")
    ref = _read_ref(CRON_STATE)
    if ref:
        d = hash_diff(ref, now)
        bad = d["added"] + d["removed"] + d["changed"]
        if bad:
            host = host or CANARY_HOST
            run.problem(IntegrityKind.CRON_CHANGED, f"Cron schimbat pe {host}",
                        f"adaugate: {d['added']} sterse: {d['removed']} modificate: {d['changed']}"[:480],
                        severity="high", host=host, subject="cron", dedup_minutes=30)
            log.warning("cron schimbat: %s", d)
        else:
            log.info("cron hash OK (%d fisiere)", len(now))
    else:
        log.info("cron: stare initiala invatata (%d fisiere)", len(now))
    tmp = CRON_STATE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write("".join(f"{h}  {p}\n" for p, h in sorted(now.items())))
    os.replace(tmp, CRON_STATE)


def _last_age_min(es: Elasticsearch, type_: str, now: datetime) -> float | None:
    r = es.search(index=METRICS_IDX, size=0, query={"term": {"type.keyword": type_}},
                  aggs={"last": {"max": {"field": "@timestamp"}}})
    last = r["aggregations"]["last"].get("value_as_string")
    return None if not last else (now - _parse(last)).total_seconds() / 60


def check_orchestrator_cycles(es: Elasticsearch, run: Run) -> None:
    age = _last_age_min(es, "cycle", run.now)
    run.ages["orchestrator_cycle"] = None if age is None else round(age, 1)
    if age is None or age > CYCLE_MAX_AGE_MIN:
        shown = "niciun ciclu inregistrat" if age is None else f"ultimul ciclu acum {age:.0f} min"
        run.problem(IntegrityKind.ORCHESTRATOR_STALLED, "Orchestratorul nu mai termina cicluri",
                    f"{shown} (prag {CYCLE_MAX_AGE_MIN:.0f} min; ciclurile lungi masurate: pana la "
                    f"~12 min sub harness). Serviciul poate fi 'active' cu bucla blocata.",
                    severity="critical", host="es-node-1", subject="soc-orchestrator",
                    dedup_minutes=30, age_min=age, threshold_min=CYCLE_MAX_AGE_MIN)
        return
    r = es.search(index=METRICS_IDX, size=0, query={"bool": {"filter": [
        {"term": {"type.keyword": "cycle"}},
        {"range": {"@timestamp": {"gte": "now-10m"}}},
        {"range": {"duration_s": {"gt": SLOW_CYCLE_S}}}]}}, track_total_hits=True)
    slow = r["hits"]["total"]["value"]
    if slow >= SLOW_COUNT:
        run.problem(IntegrityKind.ORCHESTRATOR_SLOW, "Orchestratorul e lent",
                    f"{slow} cicluri peste {SLOW_CYCLE_S:.0f} s in 10 min (intervalul e 120 s): "
                    "restanta creste. Model lent? Prea multe investigatii Tier 2?",
                    severity="high", host="es-node-1", subject="soc-orchestrator", dedup_minutes=60)
    log.info("orchestrator: ultimul ciclu acum %.1f min, %d lente in 10 min", age, slow)


def cycle_failures(docs: list[dict]) -> tuple[int, int, str]:
    """(sirul de esecuri al celui mai recent ciclu, cate din ciclurile date au `error`, clasa
    ultimei erori) din documentele type=cycle, cele mai noi primele. Documentele scrise de un
    orchestrator mai vechi nu au campurile: se citesc ca "fara eroare". Pur."""
    def streak_of(d: dict) -> int:
        v = d.get("consecutive_failures")
        return v if isinstance(v, int) and not isinstance(v, bool) and v > 0 else 0
    docs = [d for d in docs if isinstance(d, dict)]
    errs = [str(d["error"]) for d in docs if d.get("error")]
    # doar clasa erorii ("TimeoutError: ..." -> "TimeoutError"): mesajul poate purta date
    last = errs[0].split(":", 1)[0].strip()[:60] if errs else ""
    return (streak_of(docs[0]) if docs else 0), len(errs), last


def cycle_degraded(docs: list[dict]) -> tuple[int, int | None, float | None]:
    """Faza 29: (cicluri la rand, de la cel mai nou, cu modelul local indisponibil; cazuri in coada
    de amanare; varsta celui mai vechi, minute) din documentele type=cycle, cele mai noi primele.
    Documentele fara `llm_available` (orchestrator vechi) nu se numara. Un ciclu cu eroare NU e
    degradat (e esuat: check_cycle_failures). Pur."""
    docs = [d for d in docs if isinstance(d, dict)]
    streak = 0
    for d in docs:
        if d.get("llm_available") is False and not d.get("error"):
            streak += 1
        else:
            break
    last = docs[0] if docs else {}
    q = last.get("deferred")
    age = last.get("deferred_oldest_min")
    return (streak, q if isinstance(q, int) and not isinstance(q, bool) else None,
            float(age) if isinstance(age, (int, float)) and not isinstance(age, bool) else None)


def check_cycle_failures(es: Elasticsearch, run: Run) -> None:
    """Faza 28: orchestratorul scrie in fiecare type=cycle `error` si `consecutive_failures`.
    Un serviciu "active" care scrie cicluri la timp dar esuate trecea de verificarea 7."""
    r = es.search(index=METRICS_IDX, size=CYCLE_ERROR_WINDOW, sort=[{"@timestamp": "desc"}],
                  source=["@timestamp", "error", "consecutive_failures", "llm_available", "deferred",
                          "deferred_oldest_min"],
                  query={"bool": {"filter": [{"term": {"type.keyword": "cycle"}},
                                             {"range": {"@timestamp": {"gte": "now-30m"}}}]}})
    docs = [h.get("_source") or {} for h in r["hits"]["hits"]]
    streak, errors, last = cycle_failures(docs)
    run.ages["cycle_fail_streak"] = float(streak)
    if streak >= CYCLE_FAIL_STREAK:
        run.problem(IntegrityKind.ORCHESTRATOR_FAILING, "Orchestratorul: cicluri esuate la rand",
                    f"{streak} cicluri consecutive s-au terminat cu eroare (ultima: {last or '?'}); "
                    "alertele NU sunt judecate. Vezi `journalctl -u soc-orchestrator` "
                    "(randurile `EROARE in ciclul`).", severity="critical", host="es-node-1",
                    subject="cycle_streak", dedup_minutes=60)
    elif errors >= CYCLE_ERROR_COUNT:
        run.problem(IntegrityKind.ORCHESTRATOR_FAILING, "Orchestratorul: cicluri esuate intermitent",
                    f"{errors} din ultimele {len(docs)} cicluri (30 min) au eroare (ultima: {last or '?'}). "
                    "Vezi `journalctl -u soc-orchestrator`.", severity="high", host="es-node-1",
                    subject="cycle_errors", dedup_minutes=120)
    log.info("orchestrator: sir de esecuri %d, %d cicluri cu eroare din %d", streak, errors, len(docs))
    # Faza 29: modelul local cazut nu mai face ciclurile sa esueze (cazurile se amana): e DEGRADAT,
    # nu esuat, dar omul afla (ridicat; sonda pagineaza separat, critic, tunelul cazut).
    dstreak, queued, oldest = cycle_degraded(docs)
    run.ages["cycle_degraded_streak"] = float(dstreak)
    if dstreak >= max(1, DEGRADED_STREAK):
        run.problem(IntegrityKind.ORCHESTRATOR_DEGRADED, "Orchestratorul: modelul local indisponibil (degradat)",
                    f"{dstreak} cicluri la rand fara model local; cazuri amanate: "
                    f"{queued if queued is not None else '?'}"
                    + (f", cel mai vechi de {oldest:.0f} min" if oldest is not None else "")
                    + ". Cazurile obisnuite asteapta modelul si escaladeaza la om la termenul severitatii; "
                    "clasele critice escaladeaza imediat. Verifica soc-llm-tunnel, GPU-ul si "
                    "`journalctl -u soc-orchestrator` (randurile `AMANAT`).",
                    severity="high", host="es-node-1", subject="llm_degraded", dedup_minutes=60)


def check_llm_probe(es: Elasticsearch, run: Run) -> None:
    age = _last_age_min(es, "llm_probe", run.now)
    run.ages["llm_probe"] = None if age is None else round(age, 1)
    if age is None or age > PROBE_MAX_AGE_MIN:
        shown = "nicio sonda" if age is None else f"ultima sonda acum {age:.0f} min"
        run.problem(IntegrityKind.PROBE_MISSING, "Sonda LLM nu mai raporteaza",
                    f"{shown} (prag {PROBE_MAX_AGE_MIN:.0f} min). Verifica soc-llm-probe.timer.",
                    severity="high", host="es-node-1", subject="soc-llm-probe", dedup_minutes=60,
                    age_min=age, threshold_min=PROBE_MAX_AGE_MIN)


def es_health_problems(health: dict, nodes: dict) -> list[tuple[str, str, float | None]]:
    """(tip, detaliu, valoare) din _cluster/health si _nodes/stats/fs,jvm. Galben e normal pe un
    singur nod (replici nealocate). Pur."""
    out = []
    if health.get("status") == "red":
        out.append(("es_red", f"cluster rosu: {health.get('unassigned_shards')} shard-uri nealocate", None))
    for n in (nodes.get("nodes") or {}).values():
        tot = ((n.get("fs") or {}).get("total") or {})
        if tot.get("total_in_bytes"):
            pct = 100 * (1 - tot.get("available_in_bytes", 0) / tot["total_in_bytes"])
            if pct > ES_DISK_MAX_PCT:
                out.append(("es_disk", f"disc {pct:.0f}% ocupat pe {n.get('name')}", round(pct, 1)))
        heap = ((n.get("jvm") or {}).get("mem") or {}).get("heap_used_percent")
        if heap is not None and heap > ES_HEAP_MAX_PCT:
            out.append(("es_heap", f"heap JVM {heap}% pe {n.get('name')}", float(heap)))
    return out


def check_es_health(es: Elasticsearch, run: Run) -> None:
    health = es.cluster.health()
    nodes = es.nodes.stats(metric="fs,jvm")
    kinds = {"es_red": (IntegrityKind.ES_RED, "critical"), "es_disk": (IntegrityKind.ES_DISK, "critical"),
             "es_heap": (IntegrityKind.ES_HEAP, "high")}
    for kind, detail, _v in es_health_problems(dict(health), dict(nodes)):
        k, sev = kinds[kind]
        run.problem(k, f"Elasticsearch: {kind}", detail, severity=sev, host="es-node-1",
                    subject="es01", dedup_minutes=60)
    log.info("es: status=%s", health.get("status"))


def days_since(iso_date: str, now: datetime) -> float | None:
    """Zile de la o data ISO (YYYY-MM-DD sau cu ora); None daca nu se poate parsa. Pur."""
    s = (iso_date or "").strip()
    if not s:
        return None
    try:
        d = datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        return None
    if d.tzinfo is None:
        d = d.replace(tzinfo=timezone.utc)
    return (now - d).total_seconds() / 86400


def check_key_rotation(run: Run) -> None:
    """G8: cheile API ES si cheile SSH se rotesc la 90 de zile. Data vine din soc.env
    (SOC_KEYS_ROTATED_ON); lipsa = nu pot verifica, deci raportez (R9), nu tac."""
    age = days_since(KEYS_ROTATED_ON, run.now)
    run.ages["key_rotation_days"] = None if age is None else round(age, 1)
    if age is None:
        run.problem(IntegrityKind.KEY_ROTATION_OVERDUE, "Rotatia cheilor: data necunoscuta",
                    "SOC_KEYS_ROTATED_ON lipseste sau nu e o data ISO in soc.env: nu pot verifica "
                    "rotatia la 90 de zile (G8). Scrie data ultimei rotatii.",
                    severity="high", host="es-node-1", subject="keys", dedup_minutes=1440)
        return
    if age > KEY_ROTATION_MAX_DAYS:
        run.problem(IntegrityKind.KEY_ROTATION_OVERDUE, "Rotatia cheilor e restanta",
                    f"Ultima rotatie acum {age:.0f} zile (prag {KEY_ROTATION_MAX_DAYS:.0f}). Roteste "
                    "cheile API ES si cheile SSH soc-reader/soc-backup, apoi actualizeaza "
                    "SOC_KEYS_ROTATED_ON.", severity="high", host="es-node-1", subject="keys",
                    dedup_minutes=1440, age_min=age * 1440, threshold_min=KEY_ROTATION_MAX_DAYS * 1440)
    else:
        log.info("chei: rotite acum %.0f zile", age)


def check_restore_test(run: Run) -> None:
    """B1: testul lunar de restore (soc-backup-restore-test.timer) scrie un stamp la succes.
    Un backup netestat nu e un backup."""
    try:
        with open(RESTORE_STAMP, encoding="utf-8") as f:
            stamp = f.read()
    except OSError:
        stamp = ""
    age = days_since(stamp, run.now)
    run.ages["restore_test_days"] = None if age is None else round(age, 1)
    if age is None or age > RESTORE_MAX_DAYS:
        shown = "niciun test de restore inregistrat" if age is None else f"ultimul test acum {age:.0f} zile"
        run.problem(IntegrityKind.RESTORE_TEST_STALE, "Testul de restore al backup-ului lipseste",
                    f"{shown} (prag {RESTORE_MAX_DAYS:.0f} zile; stamp {RESTORE_STAMP}). Verifica "
                    "soc-backup-restore-test.timer pe es-node-1.", severity="high", host="es-node-1",
                    subject="restore_test", dedup_minutes=1440)
    else:
        log.info("restore test: acum %.0f zile", age)


def agent_problems(items: list[dict], now: datetime, max_min: float = AGENT_CHECKIN_MAX_MIN) -> list[str]:
    """Ce e in neregula cu agentii din raspunsul Fleet (/api/fleet/agents). Pur."""
    if not items:
        return ["niciun agent inrolat cu acest nume"]
    out = []
    for a in items:
        st = a.get("status")
        if st != "online":
            out.append(f"status={st}")
        age = None
        last = a.get("last_checkin")
        if isinstance(last, str):
            try:
                age = (now - _parse(last)).total_seconds() / 60
            except ValueError:
                age = None
        if age is None or age > max_min:
            out.append("fara check-in" if age is None else f"ultimul check-in acum {age:.0f} min")
    return out


def check_agent(run: Run, host: str = CANARY_HOST) -> None:
    """3.4: agentul de pe web-prod e online in Fleet si a raportat recent. Fara cheie ->
    sarit (omul o creeaza cu fleet:read, nimic altceva)."""
    if not KIBANA_FLEET_API_KEY:
        log.info("fleet agent: KIBANA_FLEET_API_KEY lipsa, verificare sarita")
        return
    r = requests.get(f"{KIBANA_URL}/api/fleet/agents",
                     params={"kuery": f"local_metadata.host.name:{host}", "perPage": 5},
                     headers={"Authorization": f"ApiKey {KIBANA_FLEET_API_KEY}", "kbn-xsrf": "soc"},
                     timeout=10)
    if not r.ok:
        raise RuntimeError(f"Fleet API HTTP {r.status_code}")
    bad = agent_problems(list(r.json().get("items") or []), run.now)
    run.ages["agent_ok"] = 0.0 if bad else 1.0
    if bad:
        run.problem(IntegrityKind.AGENT_UNHEALTHY, f"Agentul Elastic de pe {host} nu e sanatos",
                    f"Fleet: {'; '.join(bad)[:300]}. Telemetria poate lipsi sau fi incompleta.",
                    severity="critical", host=host, subject="elastic-agent", dedup_minutes=30)
        log.warning("fleet agent %s: %s", host, bad)
    else:
        log.info("fleet agent %s: online", host)


def write_heartbeat(metrics: Elasticsearch | None, run: Run) -> None:
    """Pulsul din soc-metrics: orchestratorul pagineaza daca lipseste (paznicul paznicului)."""
    if metrics is None:
        log.error("ES_METRICS_WRITER_API_KEY lipsa: puls integrity_check nescris")
        run.failed = True
        return
    try:
        metrics.index(index=METRICS_IDX, document={
            "@timestamp": run.now.isoformat(), "type": "integrity_check",
            "result": "alert" if run.kinds else "ok", "kinds": run.kinds,
            "ages_min": run.ages} | ({"targets_absent": True} if run.targets_absent else {})
            | ({"targets_absent_hosts": run.absent_hosts} if run.absent_hosts else {}))
    except Exception as e:
        log.error("puls integrity_check nescris: %s", e)
        run.failed = True


def _guard(run: Run, name: str, fn, *args, what: str = "Interogare ES esuata", **kw) -> None:
    """O verificare pe gazda; esecul ei e o problema check_failed (cu subiect@gazda), nu opreste restul."""
    try:
        fn(*args, **kw)
    except Exception as e:
        run.problem(IntegrityKind.CHECK_FAILED, f"Absence-check: verificarea `{name}` a esuat",
                    f"{what}: {type(e).__name__}: {str(e)[:200]}", severity="high", host="es-node-1",
                    subject=f"check_{name}", dedup_minutes=30)
        log.error("verificarea %s a esuat: %s", name, e)
        run.failed = True


def _per_host(run: Run, hosts: list, body) -> None:
    """Ruleaza body(h) pentru fiecare gazda. Cu mai multe gazde, subiectele problemelor si cheile
    din ages_min primesc sufixul @gazda (dedup separat per gazda); cu una singura, ca inainte."""
    for h in hosts:
        tag = h.host_name.replace(".", "_") if len(hosts) > 1 else ""
        before = set(run.ages)
        run.tag = tag
        try:
            body(h)
        finally:
            run.tag = ""
        if tag:
            for k in [k for k in run.ages if k not in before]:
                run.ages[f"{k}@{tag}"] = run.ages.pop(k)


def check_monitored_pre(run: Run, hosts: list, slow: bool) -> None:
    """Faza 30, gazdele din config/targets.yml (`monitored:`), partea fara ES: agentul Fleet
    (senzorul fleet_agent) si, la verificarile lente, testul de restore (senzorul backup)."""
    _per_host(run, [h for h in hosts if h.has("fleet_agent")],
              lambda h: _guard(run, "agent", check_agent, run, host=h.host_name, what="Fleet API"))
    if slow and any(h.has("backup") for h in hosts):
        check_restore_test(run)


def check_monitored_es(es: Elasticsearch, run: Run, hosts: list, slow: bool) -> None:
    """Faza 30, partea din ES / soc-reader, dupa senzorii fiecarei gazde: canar, fluxuri (doar ale
    senzorilor ei), backup si reguli Suricata (prima gazda cu senzorul), hash-uri prin soc-reader."""
    def one(h) -> None:
        if h.has("canary"):
            _guard(run, "canar", check_canary, es, run, host=h.host_name)
        streams = tuple(s for s in STREAMS if h.has(STREAM_SENSOR[s[0]]))
        if streams:
            _guard(run, "fluxuri", check_streams, es, run, host=h.host_name, streams=streams)
    _per_host(run, hosts, one)
    for sensor, name, fn in (("backup", "backup", check_backup),
                             ("suricata", "reguli_suricata", check_suricata_rules)):
        h = next((h for h in hosts if h.has(sensor)), None)
        if h is not None:
            _guard(run, name, fn, es, run, host=h.host_name)
    h = next((h for h in hosts if h.has("soc_reader")), None)
    if slow and h is not None:
        for name, fn in (("canar_hash", check_canary_hash), ("cron_hash", check_cron_hash)):
            if name == "canar_hash" and not h.has("canary"):
                continue
            _guard(run, name, fn, run, host=h.host_name, what="soc-reader")


def main() -> int:
    run = Run(datetime.now(timezone.utc), _client("ES_INCIDENTS_WRITER_API_KEY", False))
    # Verificarile locale ruleaza mereu, chiar daca ES e cazut.
    run.targets_absent = absent = targets_absent()
    if absent:
        # O singura linie pe rulare, fara nicio pagina: omul a declarat gazdele sterse.
        log.info("gazdele-tinta sunt declarate absente (%s): verificarile web-prod (backup, canar, "
                 "fluxuri, reguli Suricata, agent Fleet, hash-uri, test de restore) sunt sarite",
                 TARGETS_ABSENT_FILE)
    # Faza 30: fara sectiunea `monitored:` (legacy) verificarile pe gazda raman exact cele de
    # dinainte (web-prod / CANARY_HOST); cu ea, fiecare gazda neabsenta dupa senzorii ei.
    legacy = monitored.is_legacy()
    hosts: list = []
    if not absent and not legacy:
        hosts = [h for h in monitored.hosts() if not h.absent]
        run.absent_hosts = [h.host_name for h in monitored.hosts() if h.absent]
        if run.absent_hosts:
            log.info("gazde declarate absente in config/targets.yml: %s (verificarile lor sunt sarite)",
                     ", ".join(run.absent_hosts))
    for msg in monitored.problems():
        run.problem(IntegrityKind.CHECK_FAILED, "Absence-check: config/targets.yml invalid",
                    f"{msg}. Se foloseste implicitul web-prod.", severity="high", host="es-node-1",
                    subject="targets_config", dedup_minutes=360)
        run.failed = True
    slow = HASH_EVERY_MIN > 0 and run.now.minute % HASH_EVERY_MIN == 0
    check_services(run)
    try:
        check_timer_units(run)
    except Exception as e:
        run.problem(IntegrityKind.CHECK_FAILED, "Absence-check: verificarea `unitati` a esuat",
                    f"{type(e).__name__}: {str(e)[:200]}", severity="high", host="es-node-1",
                    subject="check_unitati", dedup_minutes=30)
        log.error("verificarea unitatilor a esuat: %s", e)
        run.failed = True
    check_fleet_server(run)
    check_monitored_pre(run, hosts, slow)
    try:
        if not absent and legacy:
            check_agent(run)
    except Exception as e:
        run.problem(IntegrityKind.CHECK_FAILED, "Absence-check: verificarea `agent` a esuat",
                    f"Fleet API: {type(e).__name__}: {str(e)[:200]}", severity="high",
                    host="es-node-1", subject="check_agent", dedup_minutes=30)
        log.error("verificarea agent a esuat: %s", e)
        run.failed = True
    # Verificarile lente (zile): o data la HASH_EVERY_MIN minute, ca hash-urile.
    if HASH_EVERY_MIN > 0 and run.now.minute % HASH_EVERY_MIN == 0:
        check_key_rotation(run)
        if not absent and legacy:
            check_restore_test(run)
    try:
        es = _es()
    except Exception as e:
        notify.notify_human("Absence-check: Elasticsearch de neatins",
                            f"Nu pot initializa clientul ES: {e}",
                            severity="high", dedup_key="absence:es_init", dedup_minutes=30,
                            host="es-node-1")
        log.error("ES init esuat: %s", e)
        return 1
    web_prod = (("backup", check_backup), ("canar", check_canary), ("fluxuri", check_streams),
                ("reguli_suricata", check_suricata_rules))
    for name, fn in (() if absent or not legacy else web_prod):
        try:
            fn(es, run)
        except Exception as e:
            run.problem(IntegrityKind.CHECK_FAILED, f"Absence-check: verificarea `{name}` a esuat",
                        f"Interogare ES esuata: {e}", severity="high", host="es-node-1",
                        subject=f"check_{name}", dedup_minutes=30)
            log.error("verificarea %s a esuat: %s", name, e)
            run.failed = True
    # Hash-urile de pe web-prod (prin soc-reader) doar la fiecare HASH_EVERY_MIN minute.
    if not absent and legacy and HASH_EVERY_MIN > 0 and run.now.minute % HASH_EVERY_MIN == 0:
        for name, fn in (("canar_hash", check_canary_hash), ("cron_hash", check_cron_hash)):
            try:
                fn(run)
            except Exception as e:
                run.problem(IntegrityKind.CHECK_FAILED, f"Absence-check: verificarea `{name}` a esuat",
                            f"soc-reader: {type(e).__name__}: {str(e)[:200]}", severity="high",
                            host="es-node-1", subject=f"check_{name}", dedup_minutes=30)
                log.error("verificarea %s a esuat: %s", name, e)
                run.failed = True
    check_monitored_es(es, run, hosts, slow)
    # Pasul 7: orchestratorul si sonda LLM, citite din soc-metrics (doar ES_READER are drept).
    reader_es = _client("ES_READER_API_KEY", False)
    if reader_es is None:
        log.error("ES_READER_API_KEY lipsa: verificarile orchestrator/sonda sarite")
        run.failed = True
    else:
        for name, fn in (("orchestrator", check_orchestrator_cycles), ("cicluri_esuate", check_cycle_failures),
                         ("sonda_llm", check_llm_probe)):
            try:
                fn(reader_es, run)
            except Exception as e:
                run.problem(IntegrityKind.CHECK_FAILED, f"Absence-check: verificarea `{name}` a esuat",
                            f"Interogare ES esuata: {e}", severity="high", host="es-node-1",
                            subject=f"check_{name}", dedup_minutes=30)
                log.error("verificarea %s a esuat: %s", name, e)
                run.failed = True
    # Pasul 11: sanatatea clusterului, cu cheia soc-monitor (cluster:monitor si nimic altceva).
    mon = _client("ES_MONITOR_API_KEY", False)
    if mon is not None:
        try:
            check_es_health(mon, run)
        except Exception as e:
            run.problem(IntegrityKind.CHECK_FAILED, "Absence-check: verificarea `es_health` a esuat",
                        f"{type(e).__name__}: {str(e)[:200]}", severity="high", host="es-node-1",
                        subject="check_es_health", dedup_minutes=30)
            run.failed = True
    write_heartbeat(_client("ES_METRICS_WRITER_API_KEY", False), run)
    return 1 if run.failed else 0


if __name__ == "__main__":
    sys.exit(main())

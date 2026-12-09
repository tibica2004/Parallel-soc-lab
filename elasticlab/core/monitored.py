"""Faza 30 (tinte): GAZDELE MONITORIZATE — un singur loc de adevar pentru "ce masini pazeste SOC-ul".

Sursa: sectiunea `monitored:` din config/targets.yml (calea: WAF_TARGETS_CONFIG, numele vechi din
faza 29, sau config/targets.yml). Fiecare intrare spune numele de gazda din telemetrie
(host.name), rolul (web / db / ca), IP-urile proprii (intern + flotant) si senzorii pe care ii are.
Din ea codul ia: hostul cazurilor pe user/IP (store/cases.py), filtrele pe host.name ale sweep-urilor
(tier2/risk.py, sweep_sbom_drift), regula EQL comportamentala de iesire (tier1/behavioral_rules.py),
IP-urile proprii (WP_SELF_IPS: core/honeytokens.py, tier3/tier3.py), verificarile de absenta pe
gazda (ops/absence_check.py), gazda uneltelor (N-day, inventarul WP, listele albe, analiza statica,
acoperirea) si tinta soc-reader.

IMPLICIT (sectiunea lipseste sau e goala): o singura gazda, LEGACY = vechiul `web-prod`
(192.168.10.138 + flotantul 172.30.6.249, toti senzorii). Asa productia de azi (date istorice cu
host.name=web-prod, data/targets-absent pus) se comporta EXACT ca inainte. Variabilele de mediu vechi
(MONITORED_HOST, WP_SELF_IPS, CANARY_HOST, WP_HOST, NDAY_HOST, BWL_HOST, STATIC_HOST, COVERAGE_HOST,
SOC_READER_TARGET), cand sunt puse, au in continuare prioritate (env_or).

Fisier invalid (forma, nume, IP): NU e ignorat in tacere. Se intoarce LEGACY (ca un timer sa nu cada la
import), problema se tine minte (problems()); orchestratorul refuza pornirea cu codul 2 (startup_problems),
absence_check o pagineaza. `python -m elasticlab.ops.targets` valideaza tot fisierul.

Valorile din fisier sunt configurare revizuita in git, nu telemetrie; numele de gazda au o forma stricta
(HOST_NAME_RE: fara ghilimele, spatii sau backslash). In interogari ele intra tot ca termeni / parametri
(host_filter), nu concatenate in text; singura exceptie e corpul regulii EQL din Kibana (fara parametri
in API), construit ca listele albe existente.
"""
from __future__ import annotations

import ipaddress
import logging
import os
from pathlib import Path
from typing import Callable, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, TypeAdapter, field_validator

from elasticlab.paths import REPO_ROOT

log = logging.getLogger("soc.monitored")

CONFIG_PATH = REPO_ROOT / "config" / "targets.yml"
HOST_NAME_RE = r"^[A-Za-z0-9][A-Za-z0-9._\-]{0,62}$"
MAX_HOSTS = 50
MAX_IPS = 16
LOOPBACK = ("127.0.0.1", "::1")

Role = Literal["web", "db", "ca"]
# Senzorii (multime inchisa): ce verificari / sweep-uri au sens pe gazda.
Sensor = Literal[
    "defend",        # Elastic Defend: logs-endpoint.events.{process,file,network}-*
    "auditd",        # logs-auditd_manager.auditd-*
    "syslog",        # logs-system.{syslog,auth}-*
    "suricata",      # logs-suricata.eve-* (agent.name) + soc-suricata-update
    "apache",        # logs-apache.access-*
    "modsecurity",   # ModSecurity (DetectionOnly / WAF)
    "canary",        # soc-canary (cron) -> telemetrie de proces
    "sbom",          # logs-soc.sbom-* (soc-sbom, zilnic)
    "backup",        # soc-backup pe gazda + soc-backup-pull pe es-node-1
    "soc_reader",    # gate-ul read-only soc-reader (hash-uri canar/cron, analiza statica)
    "fleet_agent",   # starea agentului in Fleet (KIBANA_FLEET_API_KEY)
    "honeytokens",   # momelile (core/honeytokens.py)
]
SENSORS: tuple[str, ...] = Sensor.__args__  # type: ignore[attr-defined]


def _ip(v) -> str:
    return str(ipaddress.ip_address(str(v).strip()))


class MonitoredHost(BaseModel):
    """O gazda monitorizata. extra=forbid: o cheie necunoscuta e o eroare, nu se ignora."""
    model_config = ConfigDict(extra="forbid", frozen=True)

    host_name: str = Field(pattern=HOST_NAME_RE)           # host.name din telemetrie (ECS)
    role: Role = "web"
    ips: tuple[str, ...] = Field(default=(), max_length=MAX_IPS)   # IP-urile proprii (intern, flotant)
    sensors: tuple[Sensor, ...] = ()
    # Numele tintei in configul WAF Manager-ului ([[targets]] name), daca masina are WAF. Doar
    # informativ din faza 33 (tintele WAF nu mai sunt in acest fisier); pastrat ca fisierele care il
    # au sa ramana valide.
    waf_target: str | None = None
    absent: bool = False               # gazda declarata absenta: verificarile ei de absenta se sar

    _ipv = field_validator("ips", mode="before")(lambda v: tuple(_ip(x) for x in (v or ())))

    def has(self, sensor: str) -> bool:
        return sensor in self.sensors


# Vechiul web-prod (sters 2026-11-26): implicitul care pastreaza comportamentul de dinainte.
LEGACY = MonitoredHost(host_name="web-prod", role="web", ips=("192.168.10.138", "172.30.6.249"),
                       sensors=SENSORS)

_ADAPTER = TypeAdapter(tuple[MonitoredHost, ...])


def validate_hosts(raw) -> tuple[MonitoredHost, ...]:
    """Validarea sectiunii `monitored:` (folosita si de ops/targets.py). ValueError la orice abatere."""
    hosts = _ADAPTER.validate_python(tuple(raw or ()))
    if len(hosts) > MAX_HOSTS:
        raise ValueError(f"prea multe gazde monitorizate (> {MAX_HOSTS})")
    names = [h.host_name for h in hosts]
    if len(set(names)) != len(names):
        raise ValueError("host_name duplicat in sectiunea monitored")
    return hosts


def config_path() -> Path:
    return Path(os.environ.get("WAF_TARGETS_CONFIG") or CONFIG_PATH)


_CACHE: dict[tuple[str, int], tuple[MonitoredHost, ...]] = {}
_PROBLEM: dict[str, str] = {}


def configured(path: Path | None = None) -> tuple[MonitoredHost, ...]:
    """Gazdele din fisier, exact (poate fi gol). Fisier lipsa -> (). Invalid -> ValueError."""
    p = Path(path) if path is not None else config_path()
    try:
        key = (str(p), p.stat().st_mtime_ns)
    except FileNotFoundError:
        return ()
    if key not in _CACHE:
        with open(p, encoding="utf-8") as f:
            data = yaml.safe_load(f) or {}
        if not isinstance(data, dict):
            raise ValueError("targets.yml: radacina nu e un dictionar")
        _CACHE.clear()
        _CACHE[key] = validate_hosts(data.get("monitored"))
    return _CACHE[key]


def hosts(path: Path | None = None) -> tuple[MonitoredHost, ...]:
    """Gazdele monitorizate; niciodata gol. Sectiune lipsa/goala -> (LEGACY,). Fisier invalid ->
    (LEGACY,) + problema tinuta minte (problems())."""
    try:
        got = configured(path)
    except Exception as e:  # noqa: BLE001 - configurare invalida: implicit + problema vizibila
        msg = f"config/targets.yml (monitored) invalid: {type(e).__name__}: {str(e)[:200]}"
        if _PROBLEM.get("monitored") != msg:
            log.warning("%s; se foloseste implicitul web-prod", msg)
        _PROBLEM["monitored"] = msg
        return (LEGACY,)
    _PROBLEM.pop("monitored", None)
    return got or (LEGACY,)


def problems() -> list[str]:
    """Problemele de configurare vazute (pentru refuzul de pornire al orchestratorului)."""
    return list(_PROBLEM.values())


def is_legacy(path: Path | None = None) -> bool:
    """Adevarat cand nu exista o sectiune `monitored:` valida (comportamentul de dinainte)."""
    return hosts(path) == (LEGACY,)


def host_names(*, role: str | None = None, sensor: str | None = None,
               path: Path | None = None) -> list[str]:
    """host.name-urile gazdelor (in ordinea din fisier), filtrate optional pe rol / senzor."""
    return [h.host_name for h in hosts(path)
            if (role is None or h.role == role) and (sensor is None or h.has(sensor))]


def primary_host(*, role: str = "web", sensor: str | None = None, path: Path | None = None) -> str:
    """Gazda unica pentru uneltele care privesc o singura masina: prima cu rolul (si senzorul)
    cerut; altfel prima cu rolul; altfel prima din lista. Implicit: web-prod."""
    hs = hosts(path)
    for pick in ([h for h in hs if h.role == role and (sensor is None or h.has(sensor))],
                 [h for h in hs if h.role == role], list(hs)):
        if pick:
            return pick[0].host_name
    return LEGACY.host_name


def own_ips(path: Path | None = None) -> tuple[str, ...]:
    """IP-urile proprii ale tuturor gazdelor monitorizate + loopback, fara dubluri, in ordine.
    Implicit: 192.168.10.138, 172.30.6.249, 127.0.0.1, ::1 (vechiul implicit WP_SELF_IPS)."""
    out: list[str] = []
    for ip in (*(ip for h in hosts(path) for ip in h.ips), *LOOPBACK):
        if ip not in out:
            out.append(ip)
    return tuple(out)


def reader_target(path: Path | None = None) -> str:
    """Tinta ssh a gate-ului soc-reader: soc-reader@<primul IP al primei gazde cu senzorul soc_reader>.
    Implicit: soc-reader@192.168.10.138."""
    for h in hosts(path):
        if h.has("soc_reader") and h.ips:
            return f"soc-reader@{h.ips[0]}"
    return f"soc-reader@{LEGACY.ips[0]}"


def env_or(var: str, default: Callable[[], str]) -> str:
    """Valoarea din mediu daca variabila e PUSA (chiar goala, ca os.environ.get(var, implicit)),
    altfel implicitul din config. Compatibilitate: soc.env-urile existente raman valabile."""
    v = os.environ.get(var)
    return v if v is not None else default()


def host_filter(names, field: str = "host.name") -> dict:
    """Filtrul Query DSL pe gazde: `term` pentru una (exact interogarea de dinainte), `terms`
    pentru mai multe. Valorile sunt termeni, niciodata text de interogare."""
    names = list(names)
    if len(names) == 1:
        return {"term": {field: names[0]}}
    return {"terms": {field: names}}

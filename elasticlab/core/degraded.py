"""
MOD DEGRADAT — ce face sistemul cand modelul nu poate judeca.

Regula: esecul escaladeaza, nu inchide. Model cazut, tunel cazut, timeout,
exceptie in graf -> verdict `undetermined` + `escalate_human`, scris de COD,
cu motivul intr-o enumerare inchisa. Niciodata un benign implicit.

Plus doua plase:
  - restanta: peste BACKLOG_THRESHOLD alerte intr-un ciclu, coada se ordoneaza
    dupa severitate si criticitatea activului, iar alertele grave (critical)
    escaladeaza direct, fara model — nu asteapta in spatele celor minore
  - plafon de timp per caz: un model blocat nu tine ciclul pe loc

Fara Elasticsearch. Singurul acces la retea e verificarea de sanatate a
modelului, cu functia de citire injectabila (testabil fara retea).
"""

from __future__ import annotations

import contextvars
import json
import os
import threading
import time
import urllib.request
import uuid
from typing import Any, Callable

from elasticlab.core import envcfg, honeytokens, sdnotify
from elasticlab.core import llm as _llm
from elasticlab.core.escalation import EscalationDecision
from elasticlab.core.llm import base_url, model_name
from elasticlab.contracts.schemas import (ActionType, Classification, EntityType, EscalationReason,
                     FailureKind, HOST_RE, Verdict)

# Faza 29: citite prin core/envcfg (o valoare invalida nu mai opreste importul; orchestratorul
# refuza pornirea cu mesaj clar, codul 2).
BACKLOG_THRESHOLD = envcfg.env_int("BACKLOG_THRESHOLD", 20, 0, 100_000)
CASE_TIMEOUT_FAST_S = envcfg.env_float("CASE_TIMEOUT_FAST_S", 90.0, 1, 3600)
CASE_TIMEOUT_HUNT_S = envcfg.env_float("CASE_TIMEOUT_HUNT_S", 600.0, 1, 7200)
HEALTH_TIMEOUT_S = 5

# Grava = escaladeaza direct sub restanta. Decis cu Tiberiu: doar critical.
SEVERE_LEVELS = {"critical"}
_SEVERITY_RANK = {"critical": 3, "high": 2, "medium": 1, "low": 0}
_CRITICALITY_RANK = {"critical": 3, "high": 2, "medium": 1, "low": 0}

NARRATIVE = {
    FailureKind.MODEL_UNAVAILABLE: "Model indisponibil (verificarea de sanatate a esuat). "
                                   "Caz escaladat fara verdict de model.",
    FailureKind.CASE_TIMEOUT: "Plafonul de timp per caz a fost depasit. Caz escaladat fara verdict de model.",
    FailureKind.PROCESSING_ERROR: "Eroare la procesare. Caz escaladat fara verdict de model.",
    FailureKind.DEFER_EXPIRED: "Amanat (bugetul de timp al ciclului) peste termenul permis de "
                               "severitate. Caz escaladat fara verdict de model.",
    None: "Alerta grava in restanta: escaladata direct, fara model, ca sa nu astepte in coada.",
}


class CaseTimeout(Exception):
    pass


class Shutdown(BaseException):
    """Oprire ceruta (SIGTERM). BaseException, nu Exception: garzile `except Exception` din jurul
    unui caz NU au voie sa o transforme intr-un verdict "eroare de procesare"; urca pana in bucla
    orchestratorului, care salveaza starea si iese. Cazul in lucru ramane nemarcat (se reia)."""


# Setat de handler-ul de semnal al orchestratorului; nimeni altcineva nu il seteaza.
STOP = threading.Event()
_STOP_POLL_S = 0.25
WATCHDOG_PING_S = 60.0           # faza 29: semnal de viata in timpul unui caz lung (marginit)


def check_stop() -> None:
    if STOP.is_set():
        raise Shutdown()


def _g(d: dict, path: str):
    if path in d:
        return d[path]
    cur = d
    for p in path.split("."):
        if not isinstance(cur, dict) or p not in cur:
            return None
        cur = cur[p]
    return cur


# --------------------------------------------------------------------------
# Restanta
# --------------------------------------------------------------------------


def is_backlog(n_alerts: int, threshold: int | None = None) -> bool:
    return n_alerts > (BACKLOG_THRESHOLD if threshold is None else threshold)


def is_severe(alert: dict) -> bool:
    # Honeytoken: grav dupa rule_id, chiar daca cineva i-a schimbat severitatea in Kibana.
    return ((_g(alert, "kibana.alert.severity") or "").lower() in SEVERE_LEVELS
            or honeytokens.is_honeytoken(alert))


def order_backlog(alerts: list[dict], criticality_of: Callable[[str], str | None]) -> list[dict]:
    """Cele grave primele, apoi dupa criticitatea activului, apoi cele mai vechi.
    Sortare stabila: la egalitate ramane ordinea cronologica."""
    def key(a: dict):
        sev = _SEVERITY_RANK.get((_g(a, "kibana.alert.severity") or "").lower(), -1)
        crit = _CRITICALITY_RANK.get((criticality_of(_g(a, "host.name") or "") or "").lower(), -1)
        return (-sev, -crit)
    return sorted(alerts, key=key)


def severity_rank(alert: dict) -> int:
    return _SEVERITY_RANK.get((_g(alert, "kibana.alert.severity") or "").lower(), -1)


def order_priority(alerts: list[dict]) -> list[dict]:
    """Faza 29: ordinea din fiecare ciclu = severitatea (critic intai), apoi varsta (cea mai veche
    intai, dupa @timestamp). Sortare stabila: la egalitate ramane ordinea data. Pur."""
    def key(a: dict):
        ts = _g(a, "@timestamp")
        return (-severity_rank(a), str(ts) if isinstance(ts, str) else "~")
    return sorted(alerts, key=key)


# --------------------------------------------------------------------------
# Verdicte fara model
# --------------------------------------------------------------------------


def no_model_verdict(entity_id: str | None, source_path: str) -> Verdict:
    """Verdictul scris de cod cand modelul n-a judecat. Mereu undetermined +
    escalate_human; entitatea trece prin aceeasi validare ca orice verdict."""
    ent = entity_id if entity_id and HOST_RE.match(entity_id) else "unknown"
    return Verdict(
        investigation_id=str(uuid.uuid4()), source_path=source_path,
        entity_type=EntityType.HOST, entity_id=ent,
        classification=Classification.UNDETERMINED, confidence=0, rarity_score=1.0,
        proposed_action=ActionType.ESCALATE_HUMAN, model_id="none",
    )


def failure_escalation() -> EscalationDecision:
    return EscalationDecision(escalate=True,
                              reasons=[EscalationReason.UNDETERMINED, EscalationReason.TIER1_FAILURE])


def backlog_escalation() -> EscalationDecision:
    return EscalationDecision(escalate=True, reasons=[EscalationReason.BACKLOG_SEVERE])


# --------------------------------------------------------------------------
# Plafon de timp si sanatatea modelului
# --------------------------------------------------------------------------


def run_with_timeout(fn: Callable[[], Any], timeout_s: float) -> Any:
    """Ruleaza fn intr-un fir separat; dupa timeout_s ridica CaseTimeout.
    Firul blocat nu poate fi oprit din Python — il lasam sa se termine singur
    (e daemon, iar clientul LLM are oricum timeout propriu), rezultatul se ignora.
    Daca intre timp s-a cerut oprirea (STOP), asteptarea se abandoneaza cu Shutdown: un SIGTERM
    nu asteapta pana la 600 s dupa un model (systemd ar trimite SIGKILL dupa 90 s).

    Faza 29 (llm-fiabil): plafonul numara timpul de LUCRU al modelului, nu asteptarea la poarta
    de concurenta spre GPU (core/llm.CaseClock): un caz care a stat la coada in spatele unei cereri
    ramase de la cazul anterior nu mai pierde din plafonul lui. Asteptarea scutita e marginita la
    inca un plafon (cel mult 2 x timeout_s in total). La depasire cazul e marcat abandonat: firul
    ramas nu mai trimite cereri spre model (nici reincercari)."""
    box: dict = {}
    ctx = contextvars.copy_context()   # urma cazului (tracing) trebuie sa ajunga si in fir
    clock = _llm.CaseClock()
    ctx.run(_llm.CASE_CLOCK.set, clock)

    def target():
        try:
            box["result"] = ctx.run(fn)
        except BaseException as e:   # transmis apelantului
            box["error"] = e

    t = threading.Thread(target=target, daemon=True)
    t.start()
    start = time.monotonic()
    pinged = start
    while True:
        deadline = start + timeout_s + min(clock.waited_s, timeout_s)
        left = deadline - time.monotonic()
        if left <= 0:
            break
        t.join(min(left, _STOP_POLL_S))      # join iese imediat cand firul s-a terminat
        if not t.is_alive():
            break
        # faza 29: cu asteptarea la poarta scutita, un caz Tier 2 poate tine pana la 2 x 600 s, peste
        # WatchdogSec=900. Asteptarea e marginita (deadline), deci procesul e viu: semnalul se da aici.
        if time.monotonic() - pinged >= WATCHDOG_PING_S:
            sdnotify.watchdog()
            pinged = time.monotonic()
        if STOP.is_set():
            clock.abandoned = True
            raise Shutdown()
    if t.is_alive():
        clock.abandoned = True
        raise CaseTimeout(f"depasit {timeout_s:.0f}s")
    if "error" in box:
        raise box["error"]
    return box.get("result")


def _fetch_json(url: str, timeout: float) -> dict:
    with urllib.request.urlopen(url, timeout=timeout) as r:   # adresa vine din mediu, nu din telemetrie
        return json.loads(r.read().decode("utf-8"))


def llm_healthy(role: str, fetch: Callable[[str, float], dict] = _fetch_json) -> bool:
    """Endpoint-ul rolului raspunde SI are modelul configurat incarcat.
    Prinde si tunelul cazut, si modelul lipsa de pe server.

    Faza 29: se incearca lantul rolului (principalul, apoi rezerva locala daca e configurata);
    un endpoint cu circuitul deschis sau vazut cazut de sonda se sare fara cerere. Principalul
    care pica verificarea numara un esec in circuitul lui."""
    for ep in _llm.chain(role):
        if _llm.probe_down(ep) or _llm.breaker(ep).state == _llm.CircuitBreaker.OPEN:
            continue
        try:
            data = fetch(ep.base.rstrip("/") + "/models", HEALTH_TIMEOUT_S)
            ids = {m.get("id") for m in data.get("data", []) if isinstance(m, dict)}
            if ep.model in ids:
                return True
        except Exception:
            pass
        _llm.breaker(ep).failure()
    return False

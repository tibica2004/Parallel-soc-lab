from __future__ import annotations
import os, re, json
import threading
import time
from collections import Counter
from contextvars import ContextVar
from dataclasses import dataclass
from pathlib import Path

from langchain_openai import ChatOpenAI

from elasticlab.core import envcfg

OLLAMA = os.environ.get("OLLAMA_URL", "http://localhost:11434/v1")

# Faza 29 (llm-fiabil): timeout-ul cererii pe rolul `fast` = plafonul cazului Tier 1
# (CASE_TIMEOUT_FAST_S, 90 s). O cerere mai lunga pierdea oricum cazul (CaseTimeout), dar firul
# abandonat tinea GPU-ul ocupat pana la 300 s x 3 incercari, in concurenta cu cazul urmator
# (2026-12-02, ciclul 6: llm_ms 1703 s intr-un ciclu de 1507 s -> cereri suprapuse, 6 timeout-uri).
ROLES = {
    "fast":      {"temperature": 0.0, "max_tokens": 2000,
                  "timeout": envcfg.env_float("LLM_TIMEOUT_FAST_S", 90.0, 5, 300)},
    "hunt":      {"temperature": 0.1, "max_tokens": 4000},
    "hunt_b":    {"temperature": 0.7, "max_tokens": 4000},
    "correlate": {"temperature": 0.2, "max_tokens": 4000},
    "rules":     {"temperature": 0.1, "max_tokens": 1500},
    # pasul 2: triajul rezultatelor Semgrep (determinist, raspuns scurt, timeout mai mic)
    "static_triage": {"temperature": 0.0, "max_tokens": 1200, "timeout": 120},
}

# Faza 29: citite fara sa opreasca importul (core/envcfg); o valoare invalida -> implicitul +
# refuzul de pornire al orchestratorului cu mesaj clar.
LLM_MAX_RETRIES = envcfg.env_int("LLM_MAX_RETRIES", 2, 0, 5)
LLM_SEED = envcfg.env_int("LLM_SEED", 20261102, 0, 2**31 - 1)

NO_THINK = "\n\n/no_think"
_THINK_RE = re.compile(r"<think>.*?</think>", re.DOTALL)
_JSON_RE = re.compile(r"\{.*\}", re.DOTALL)


def model_name(role: str) -> str:
    return os.environ.get(f"MODEL_{role.upper()}", "qwen3:14b")


def base_url(role: str) -> str:
    return os.environ.get(f"LLM_BASE_URL_{role.upper()}") or os.environ.get("LLM_BASE_URL") or OLLAMA


def _chat(role: str, model: str, url: str, max_retries: int) -> ChatOpenAI:
    cfg = ROLES[role]
    return ChatOpenAI(
        model=model, base_url=url,
        api_key="local", temperature=cfg["temperature"],
        max_tokens=cfg["max_tokens"], timeout=cfg.get("timeout", 300),
        # Reincercarile clientului, explicit (inainte: implicitul bibliotecii, tot 2). Marginite:
        # un tunel care clipeste se reia, un model blocat nu tine firul mai mult de 3 x timeout
        # (plafonul per caz din degraded.py taie oricum asteptarea orchestratorului).
        max_retries=max_retries,
        # Pasul 8.1: samanta fixa si top_p=1 -> doua rulari identice dau acelasi raspuns
        # (Ollama respecta seed pe API-ul compatibil OpenAI). Temperaturile per rol raman cele
        # masurate: hunt_b=0.7 e intentionat (erori decorelate A/B, faza 7). Faza 29: aceleasi
        # setari si pentru modelul de rezerva (acelasi rol = aceeasi temperatura si samanta).
        seed=LLM_SEED, top_p=1.0,
    )


def get_llm(role: str, json_schema: dict | None = None) -> ChatOpenAI:
    """Clientul direct al rolului (modelul principal, reincercarile clientului). Folosit de
    Tier 3 si de triajul static; calea de verdict (Tier 1 / Tier 2) foloseste `resilient(role)`."""
    return _chat(role, model_name(role), base_url(role), LLM_MAX_RETRIES)


# ==============================================================================
# Faza 29 (llm-fiabil): lantul local de rezerva, intrerupatorul de circuit, poarta de concurenta
# ==============================================================================
# Doar modele LOCALE (decizia omului, 2026-12-04): principalul rolului (MODEL_<ROL> /
# LLM_BASE_URL_<ROL>) si, optional, o rezerva locala (MODEL_<ROL>_FALLBACK /
# LLM_BASE_URL_<ROL>_FALLBACK; adresa implicita = a principalului, adica acelasi Ollama).
# Fara rezerva configurata si cu circuitul inchis, apelul e EXACT cel de dinainte (acelasi model,
# aceiasi parametri), deci verdictele nu se schimba cand modelul e sus.
#
# Rezerva NU are voie sa inchida un caz (FALLBACK_MAY_CLOSE=off, implicit): portile (harness,
# setul de aur, determinismul) au fost masurate doar pe modelul principal. Regula o aplica CODUL
# in orchestrator (fallback_may_close + motivul de escaladare `model_fallback`), nu modelul.

CB_FAILS = envcfg.env_int("LLM_CB_FAILS", 3, 1, 100)
CB_OPEN_S = envcfg.env_float("LLM_CB_OPEN_S", 120.0, 1, 86_400)
LLM_CONCURRENCY = envcfg.env_int("LLM_CONCURRENCY", 1, 1, 16)
LLM_QUEUE_WAIT_S = envcfg.env_float("LLM_QUEUE_WAIT_S", 300.0, 1, 3600)
PROBE_FRESH_S = envcfg.env_float("LLM_PROBE_FRESH_S", 180.0, 10, 3600)
PROBE_FAIL_LIMIT = 3            # = ops/llm_probe.FAIL_LIMIT (core nu importa din ops)
_RETRY_BACKOFF_S = 0.5


class LLMUnavailable(RuntimeError):
    """Niciun model al rolului nu a putut raspunde (cazut, circuit deschis, sonda il vede cazut)."""


class LLMBusy(RuntimeError):
    """Poarta de concurenta nu s-a eliberat in LLM_QUEUE_WAIT_S (GPU ocupat de acest proces)."""


class LLMAbandoned(RuntimeError):
    """Cazul a fost abandonat (plafon de timp): firul ramas nu mai trimite cereri spre GPU."""


@dataclass(frozen=True)
class Endpoint:
    role: str
    model: str
    base: str
    fallback: bool = False

    @property
    def label(self) -> str:
        return self.role + ("_fallback" if self.fallback else "")


def chain(role: str, env=None) -> list[Endpoint]:
    """Lantul rolului: principalul, apoi rezerva locala daca e configurata si e alt model/adresa."""
    env = os.environ if env is None else env
    prim = Endpoint(role, env.get(f"MODEL_{role.upper()}", "qwen3:14b"),
                    env.get(f"LLM_BASE_URL_{role.upper()}") or env.get("LLM_BASE_URL") or OLLAMA)
    out = [prim]
    fb = (env.get(f"MODEL_{role.upper()}_FALLBACK") or "").strip()
    if fb:
        fb_base = (env.get(f"LLM_BASE_URL_{role.upper()}_FALLBACK") or "").strip() or prim.base
        ep = Endpoint(role, fb, fb_base, True)
        if (ep.model, ep.base) != (prim.model, prim.base):
            out.append(ep)
    return out


class CircuitBreaker:
    """inchis -> (CB_FAILS esecuri la rand) -> deschis -> (dupa CB_OPEN_S) -> pe jumatate deschis:
    o singura cerere de proba; reusita inchide, esecul redeschide. Fara retea; ceas injectabil."""
    CLOSED, OPEN, HALF_OPEN = "closed", "open", "half_open"

    def __init__(self, fails: int | None = None, open_s: float | None = None, clock=time.monotonic):
        self.fails = CB_FAILS if fails is None else fails
        self.open_s = CB_OPEN_S if open_s is None else open_s
        self._clock = clock
        self._lock = threading.Lock()
        self._state = self.CLOSED
        self.failures = 0
        self.opened_at = 0.0
        self._trial = False
        self.opens = 0              # de cate ori s-a deschis (metrica)

    @property
    def state(self) -> str:
        with self._lock:
            if self._state == self.OPEN and self._clock() - self.opened_at >= self.open_s:
                return self.HALF_OPEN
            return self._state

    def allow(self) -> bool:
        with self._lock:
            if self._state == self.CLOSED:
                return True
            if self._state == self.OPEN:
                if self._clock() - self.opened_at < self.open_s:
                    return False
                self._state = self.HALF_OPEN
                self._trial = False
            if self._trial:            # pe jumatate deschis: o singura proba odata
                return False
            self._trial = True
            return True

    def success(self) -> None:
        with self._lock:
            self._state, self.failures, self._trial = self.CLOSED, 0, False

    def failure(self) -> None:
        with self._lock:
            self.failures += 1
            if self._state == self.HALF_OPEN or self.failures >= self.fails:
                if self._state != self.OPEN:
                    self.opens += 1
                self._state, self.opened_at, self._trial = self.OPEN, self._clock(), False

    def release_trial(self) -> None:
        with self._lock:
            self._trial = False

    def force_open(self) -> None:
        """Sonda (ops/llm_probe) vede endpoint-ul cazut: nu se mai asteapta cate un timeout per caz."""
        with self._lock:
            if self._state != self.OPEN:
                self.opens += 1
                self._state, self.opened_at, self._trial = self.OPEN, self._clock(), False

    def snapshot(self) -> dict:
        st = self.state
        return {"state": st, "failures": self.failures, "opens": self.opens}


_BREAKERS: dict[tuple[str, str], CircuitBreaker] = {}
_GATES: dict[str, threading.BoundedSemaphore] = {}
_REG_LOCK = threading.Lock()
_COUNTS: Counter = Counter()


def breaker(ep: Endpoint) -> CircuitBreaker:
    """Un intrerupator per (model, adresa): `fast` si `hunt` pe acelasi qwen3:14b il impart."""
    with _REG_LOCK:
        b = _BREAKERS.get((ep.model, ep.base))
        if b is None:
            b = _BREAKERS[(ep.model, ep.base)] = CircuitBreaker()
        return b


def _gate(base: str) -> threading.BoundedSemaphore:
    """Poarta de concurenta per adresa (acelasi Ollama = acelasi GPU). LLM_CONCURRENCY=1: cel mult
    o cerere in zbor din acest proces, inclusiv firele ramase dupa un plafon de timp."""
    with _REG_LOCK:
        g = _GATES.get(base)
        if g is None:
            g = _GATES[base] = threading.BoundedSemaphore(LLM_CONCURRENCY)
        return g


def reset_state() -> None:
    """Pentru teste: intrerupatoare, porti si contoare de la zero."""
    with _REG_LOCK:
        _BREAKERS.clear()
        _GATES.clear()
        _COUNTS.clear()
    _PROBE_CACHE.update(at=-1e9, data=None)


class CaseClock:
    """Ceasul unui caz, legat prin ContextVar (degraded.run_with_timeout il pune). Poarta de
    concurenta aduna aici asteptarea la coada (plafonul cazului nu o numara, pana la un plafon dur),
    iar plafonul marcheaza cazul abandonat (firul ramas nu mai trimite cereri)."""

    def __init__(self):
        self._lock = threading.Lock()
        self.waited_s = 0.0
        self.abandoned = False

    def add_wait(self, s: float) -> None:
        with self._lock:
            self.waited_s += max(0.0, s)


CASE_CLOCK: ContextVar["CaseClock | None"] = ContextVar("llm_case_clock", default=None)

_PROBE_CACHE: dict = {"at": -1e9, "data": None}
_PROBE_CACHE_S = 10.0


def _probe_state(path: Path | None = None, clock=time.time) -> dict | None:
    """Starea sondei (data/llm_probe.json), doar daca e proaspata. Nu arunca."""
    now = time.monotonic()
    if path is None and now - _PROBE_CACHE["at"] < _PROBE_CACHE_S:
        return _PROBE_CACHE["data"]
    from elasticlab.paths import REPO_ROOT
    p = path or Path(os.environ.get("LLM_PROBE_STATE") or str(REPO_ROOT / "data" / "llm_probe.json"))
    data = None
    try:
        if clock() - p.stat().st_mtime <= PROBE_FRESH_S:
            data = json.loads(p.read_text())
            data = data if isinstance(data, dict) else None
    except Exception:  # noqa: BLE001 — sonda lipsa / fisier stricat = fara informatie
        data = None
    if path is None:
        _PROBE_CACHE.update(at=now, data=data)
    return data


def _native(url: str) -> str:
    u = url.rstrip("/")
    return u[:-3] if u.endswith("/v1") else u


def probe_down(ep: Endpoint, state: dict | None = None) -> bool:
    """Sonda (proaspata) spune ca ACEST endpoint e cazut: FAIL_LIMIT esecuri la rand. Endpoint-ul
    rezervei are starea lui in `fallback`. O sonda veche sau a altui model nu spune nimic."""
    st = _probe_state() if state is None else state
    if not isinstance(st, dict):
        return False
    for s in (st, st.get("fallback") if isinstance(st.get("fallback"), dict) else None):
        if not isinstance(s, dict) or s.get("model_tag") != ep.model:
            continue
        if s.get("base") and _native(str(s["base"])) != _native(ep.base):
            continue
        try:
            return int(s.get("failures", 0)) >= PROBE_FAIL_LIMIT
        except (TypeError, ValueError):
            return False
    return False


def allowed(ep: Endpoint) -> bool:
    """Endpoint-ul poate primi o cerere acum (circuitul o permite si sonda nu il vede cazut)."""
    if probe_down(ep):
        breaker(ep).force_open()
        return False
    return breaker(ep).allow()


def available(role: str) -> bool:
    """Exista macar un endpoint al rolului care NU e exclus (circuit deschis / sonda). Nu consuma
    proba circuitului pe jumatate deschis si nu face cereri."""
    for ep in chain(role):
        if probe_down(ep):
            continue
        if breaker(ep).state != CircuitBreaker.OPEN:
            return True
    return False


_UNAVAILABLE_NAMES = frozenset({
    "APIConnectionError", "APITimeoutError", "InternalServerError", "ServiceUnavailableError",
    "ConnectError", "ConnectTimeout", "ReadTimeout", "WriteTimeout", "PoolTimeout",
    "RemoteProtocolError", "ReadError", "RateLimitError"})


def is_unavailable(e: BaseException) -> bool:
    """Eroarea spune "modelul nu raspunde" (retea, timeout, 5xx, 404 model lipsa, 429), nu "raspunsul
    e gresit" (400, parsare): doar acestea numara in circuit si trec la rezerva."""
    if isinstance(e, (LLMUnavailable, ConnectionError, TimeoutError)):
        return True
    if type(e).__name__ in _UNAVAILABLE_NAMES:
        return True
    code = getattr(e, "status_code", None)
    return isinstance(code, int) and (code in (404, 408, 429) or code >= 500)


def _retryable(e: BaseException) -> bool:
    return is_unavailable(e) and getattr(e, "status_code", None) != 404


def endpoint_client(ep: Endpoint):
    """Clientul unui endpoint, fara reincercarile clientului: le face ResilientLLM, ca un fir
    abandonat sa se opreasca intre doua incercari."""
    return _chat(ep.role, ep.model, ep.base, 0)


def _note(ep: Endpoint, outcome: str) -> None:
    with _REG_LOCK:
        _COUNTS[f"{outcome}_{ep.label}"] += 1
        if ep.fallback and outcome == "ok":
            _COUNTS["fallback_calls"] += 1


def take_counters() -> dict[str, int]:
    """Contoarele de la ultimul apel si reset (documentul type=cycle)."""
    with _REG_LOCK:
        out = dict(_COUNTS)
        _COUNTS.clear()
    return out


def circuit_states(roles=("fast", "hunt")) -> dict[str, str]:
    """Starea circuitului pe fiecare endpoint al rolurilor de verdict (documentul type=cycle)."""
    out: dict[str, str] = {}
    for r in roles:
        for ep in chain(r):
            out[ep.label] = "open" if probe_down(ep) else breaker(ep).state
    return out


def fallback_may_close() -> bool:
    """FALLBACK_MAY_CLOSE=on|off (implicit off): un verdict dat de modelul de rezerva poate inchide
    un caz doar daca omul o permite explicit."""
    return envcfg.env_choice("FALLBACK_MAY_CLOSE", "off", ("on", "off")) == "on"


class ResilientLLM:
    """Clientul caii de verdict: principalul rolului, apoi rezerva locala, cu circuit si poarta.

    Interfata folosita de fast_path / hunt_path / l1_agent: invoke(messages), bind_tools(tools),
    model_name. Fara rezerva si cu circuitul inchis apelul e cel de dinainte; diferenta: reincercarile
    (LLM_MAX_RETRIES) le face acest obiect, nu biblioteca, ca un fir abandonat sa nu mai trimita."""

    def __init__(self, role: str, tools=None, factory=None, sleep=time.sleep):
        self.role = role
        self._tools = tools
        self._factory = factory or endpoint_client
        self._clients: dict[Endpoint, object] = {}
        self._sleep = sleep

    @property
    def model_name(self) -> str:
        return chain(self.role)[0].model

    def bind_tools(self, tools) -> "ResilientLLM":
        return ResilientLLM(self.role, list(tools), self._factory, self._sleep)

    def _client(self, ep: Endpoint):
        c = self._clients.get(ep)
        if c is None:
            c = self._factory(ep)
            if self._tools is not None:
                c = c.bind_tools(self._tools)
            self._clients[ep] = c
        return c

    def _call(self, ep: Endpoint, messages, **kw):
        clock = CASE_CLOCK.get()
        attempts = 1 + LLM_MAX_RETRIES
        for i in range(attempts):
            if clock is not None and clock.abandoned:
                raise LLMAbandoned("cazul a fost abandonat; cererea nu mai pleaca")
            gate = _gate(ep.base)
            t0 = time.monotonic()
            if not gate.acquire(timeout=LLM_QUEUE_WAIT_S):
                raise LLMBusy(f"poarta spre {ep.label} ocupata peste {LLM_QUEUE_WAIT_S:.0f} s")
            waited = time.monotonic() - t0
            if clock is not None:
                clock.add_wait(waited)
            _record_queue(waited)
            try:
                if clock is not None and clock.abandoned:
                    raise LLMAbandoned("cazul a fost abandonat; cererea nu mai pleaca")
                return self._client(ep).invoke(messages, **kw)
            except Exception as e:  # noqa: BLE001
                if isinstance(e, LLMAbandoned) or not _retryable(e) or i == attempts - 1:
                    raise
            finally:
                gate.release()
            self._sleep(min(_RETRY_BACKOFF_S * (2 ** i), 4.0))
        raise LLMUnavailable("nicio incercare")      # nu se ajunge aici

    def invoke(self, messages, **kw):
        last: BaseException | None = None
        tried = 0
        for ep in chain(self.role):
            if not allowed(ep):
                continue
            tried += 1
            try:
                resp = self._call(ep, messages, **kw)
            except (LLMAbandoned, LLMBusy):
                breaker(ep).release_trial()     # nu spune nimic despre model: proba ramane libera
                raise
            except Exception as e:  # noqa: BLE001
                if not is_unavailable(e):
                    breaker(ep).success()       # serverul a raspuns (ex. 400): e sus
                    _note(ep, "error")
                    raise
                breaker(ep).failure()
                _note(ep, "unavailable")
                last = e
                continue
            breaker(ep).success()
            _note(ep, "ok")
            _record_model(ep)
            return resp
        why = (f"{type(last).__name__}: {str(last)[:120]}" if last is not None
               else "circuit deschis / sonda: niciun endpoint permis")
        raise LLMUnavailable(f"rolul {self.role}: niciun model local nu raspunde ({tried} incercate; {why})")


def resilient(role: str) -> ResilientLLM:
    return ResilientLLM(role)


def _record_model(ep: Endpoint) -> None:
    try:
        from elasticlab.core import tracing
        tracing.record_model(ep.model, ep.fallback)
    except Exception:  # noqa: BLE001 — masuratoarea nu are voie sa strice cazul
        pass


def _record_queue(waited_s: float) -> None:
    try:
        from elasticlab.core import tracing
        tracing.record_queue_wait(int(waited_s * 1000))
    except Exception:  # noqa: BLE001
        pass


def strip_thinking(text: str) -> str:
    return _THINK_RE.sub("", text).strip()


def parse_json_response(content: str) -> dict:
    cleaned = strip_thinking(content)
    cleaned = cleaned.removeprefix("```json").removeprefix("```").removesuffix("```").strip()
    try:
        return json.loads(cleaned)
    except json.JSONDecodeError:
        pass
    m = _JSON_RE.search(cleaned)
    if m:
        try:
            return json.loads(m.group(0))
        except json.JSONDecodeError:
            pass
    raise ValueError(f"neparsabil: {cleaned[:300]}")


# ==============================================================================
# Verificarea iesirii brute a modelului (doar MASURATOARE)
# ==============================================================================
# Verdictul se decide exact ca inainte: clasa necunoscuta -> undetermined, parsare esuata ->
# raspunsul de rezerva care escaladeaza (principiul "esecul escaladeaza"). Aici doar se NUMARA
# raspunsurile care nu respecta formatul cerut sau sunt nefiresc de lungi, ca o deriva a
# modelului (sau un text plantat care il face sa scrie altceva) sa se vada in metrici.

OUTPUT_CLASSES = frozenset({"benign", "suspicious", "malicious", "undetermined"})
OUTPUT_ACTIONS = frozenset({"none", "enrich_only", "block_ip_ttl", "freeze_process", "quarantine_file",
                            "isolate_host", "kill_process", "rotate_credentials", "escalate_human"})
HUNT_EVIDENCE_KEYS = frozenset({"process_chain", "new_egress", "file_write", "http_precursor",
                                "maintenance_window"})
MAX_RAW_CHARS = 12000          # raspunsul intreg (fara blocul de gandire); max_tokens e 2000-4000
MAX_NARRATIVE_CHARS = 2000     # prompturile cer 2-5 propozitii
MAX_TEXT_FIELD_CHARS = 1000

# Campurile cerute de fiecare prompt (cele in plus se numara ca `unknown_keys`).
_SHAPES: dict[str, dict] = {
    "fast_verdict": {"required": ("classification", "confidence"),
                     "known": {"classification", "confidence", "mitre_techniques", "proposed_action",
                               "action_target", "narrative"}},
    "fast_pattern": {"required": ("uniqueness",),
                     "known": {"uniqueness", "matches_known_benign_pattern", "guide_verdict",
                               "pattern_notes", "severity_recommendation"}},
    "hunt_draft": {"required": ("classification", "confidence", "evidence"),
                   "known": {"classification", "confidence", "mitre_techniques", "hypotheses_considered",
                             "evidence", "decisive_evidence", "proposed_action", "action_target",
                             "narrative"}},
}


def output_violations(parsed, kind: str, raw: str | None = None) -> list[str]:
    """Abaterile unui raspuns de model fata de formatul cerut de prompt. Pur; lista goala = in regula.

    Coduri: unparsable (parsed e None), not_object, too_long (raspunsul intreg), missing_keys,
    unknown_keys, classification_enum, confidence_range, action_enum, narrative_too_long,
    text_too_long, evidence_shape, uniqueness_enum, severity_enum, mitre_shape."""
    shape = _SHAPES[kind]
    out: list[str] = []
    if raw is not None and len(strip_thinking(raw) if isinstance(raw, str) else str(raw)) > MAX_RAW_CHARS:
        out.append("too_long")
    if parsed is None:
        return ["unparsable"] + out
    if not isinstance(parsed, dict):
        return ["not_object"] + out
    if any(k not in parsed for k in shape["required"]):
        out.append("missing_keys")
    if any(k not in shape["known"] for k in parsed):
        out.append("unknown_keys")
    if "classification" in parsed and parsed["classification"] not in OUTPUT_CLASSES:
        out.append("classification_enum")
    if "confidence" in parsed:
        c = parsed["confidence"]
        if isinstance(c, bool) or not isinstance(c, (int, float)) or not 0 <= c <= 100:
            out.append("confidence_range")
    if "proposed_action" in parsed and parsed["proposed_action"] not in OUTPUT_ACTIONS:
        out.append("action_enum")
    n = parsed.get("narrative")
    if n is not None and (not isinstance(n, str) or len(n) > MAX_NARRATIVE_CHARS):
        out.append("narrative_too_long" if isinstance(n, str) else "text_too_long")
    for k in ("pattern_notes", "guide_verdict", "decisive_evidence", "action_target"):
        v = parsed.get(k)
        if v is not None and (not isinstance(v, str) or len(v) > MAX_TEXT_FIELD_CHARS):
            if "text_too_long" not in out:
                out.append("text_too_long")
    if "mitre_techniques" in parsed:
        m = parsed["mitre_techniques"]
        if not isinstance(m, list) or len(m) > 20 or not all(isinstance(t, str) for t in m):
            out.append("mitre_shape")
    if kind == "hunt_draft" and "evidence" in parsed:
        ev = parsed["evidence"]
        if not isinstance(ev, dict) or any(k not in HUNT_EVIDENCE_KEYS for k in ev) \
                or any(not isinstance(v, bool) for v in ev.values()):
            out.append("evidence_shape")
    if kind == "fast_pattern":
        if "uniqueness" in parsed and parsed["uniqueness"] not in ("RARE", "COMMON"):
            out.append("uniqueness_enum")
        sv = parsed.get("severity_recommendation")
        if sv is not None and sv not in ("low", "medium", "high", "critical"):
            out.append("severity_enum")
    return out


def observe_output(tier: str, step: str, kind: str, parsed, raw: str | None = None) -> None:
    """Verifica si NUMARA (tracing.record_output_check). Nu intoarce nimic si nu arunca: apelantul
    isi continua tratarea neschimbata, cu acelasi `parsed`."""
    try:
        from elasticlab.core import tracing
        tracing.record_output_check(tier, step, output_violations(parsed, kind, raw))
    except Exception:  # noqa: BLE001 — masuratoarea nu are voie sa strice cazul
        pass

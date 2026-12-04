"""
TRASARE per caz — ce a facut agentul, pas cu pas, ca sa se poata raspunde la
"de ce a gresit la cazul X".

Per apel de unealta: numele, argumentele (trunchiate), durata, cate randuri a
intors si ID-urile documentelor (index + _id). NICIODATA continutul documentelor:
ala se recupereaza din Elasticsearch dupa ID, daca e nevoie.
Per apel de model: rolul, tokenii, durata, ce unelte a cerut.

Colectorul e legat de caz printr-un ContextVar: orchestratorul deschide un caz,
uneltele si nodurile de model scriu in el. Fara caz deschis (ex. in harness),
inregistrarea nu face nimic.

Urma e artefact de audit: poate contine text liber (argumentele alese de model),
dar nu alimenteaza niciodata o actiune. Din ea, codul extrage doar EvidenceRef-uri.

MASURATORI (doar inregistrare; nimic de aici nu schimba ce primeste modelul sau verdictul):
  - `outcome` per apel de unealta: success (a adus randuri) / empty (a rulat, nimic gasit) /
    failed (exceptie sau unealta a refuzat apelul) / unknown (rezultat fara numaratoare);
  - `result_chars`: marimea rezultatului asa cum il vede modelul (JSON), per apel;
  - `out_of_case`: argumentele care numesc un host / IP din afara cazului (doar cand cazul si-a
    declarat perimetrul cu set_case_scope; Tier 2 o face). Mod OBSERVARE: apelul ruleaza oricum;
  - verificarile iesirii brute a modelului (record_output_check), per nivel.
Totalurile ajung in `totals` (soc-traces) si, per ciclu, in take_observations() (soc-metrics).
"""

from __future__ import annotations

import contextvars
import functools
import ipaddress
import json
import re
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, Callable

from elasticlab.contracts.schemas import EvidenceRef

MAX_EVENTS = 200
MAX_REFS_PER_CALL = 50
MAX_ARGS_CHARS = 500
MAX_OUTPUT_CHECKS = 20          # verificari de iesire pastrate per caz (restul doar se numara)
MAX_SCOPE_IPS = 2000            # IP-uri retinute din rezultatele uneltelor, per caz
MAX_SCAN_CHARS = 200_000        # cat din rezultat se cauta dupa IP-uri (restul nu se retine)

# Argumentele care NUMESC o tinta. Hostul cazului e fix (dat de cod in samanta); un IP poate veni
# si dintr-un rezultat anterior al aceleiasi investigatii (pivot legitim: cererea web -> IP sursa).
HOST_ARGS = ("host_name", "host")
IP_ARGS = ("source_ip", "destination_ip", "ip")
OUTCOMES = ("success", "empty", "failed", "unknown")
# Uneltele care nu intorc randuri, ci o numaratoare: > 0 = a gasit ceva.
_COUNT_KEYS = ("occurrences_90d", "count")
_IP_CANDIDATE = re.compile(r"[0-9A-Fa-f:.]{3,45}")

_current: contextvars.ContextVar["CaseTrace | None"] = contextvars.ContextVar("case_trace", default=None)

# Totaluri per ciclu (pasul 7): apeluri de model, tokeni, durata, adunate din TOATE apelurile
# (si din cele fara caz deschis). Orchestratorul le ia si le reseteaza la sfarsitul ciclului.
# Lacat: run_with_timeout ruleaza cazul pe alt fir.
import threading as _threading
_totals_lock = _threading.Lock()
_totals = {"llm_calls": 0, "tokens": 0, "llm_ms": 0}


def take_llm_totals() -> dict[str, int]:
    """Totalurile de la ultimul apel si reset (pentru documentul type=cycle)."""
    with _totals_lock:
        out = dict(_totals)
        for k in _totals:
            _totals[k] = 0
    return out


# Observatii per ciclu (uneltele si iesirea modelului), adunate din TOATE cazurile, ca totalurile
# LLM. Cheile de baza exista mereu (0 = masurat, nimic gasit); cele per nivel apar cand au valori.
_OBS_BASE = ("tools_success", "tools_empty", "tools_failed", "tools_unknown",
             "tool_result_chars", "tool_result_chars_max", "tool_args_out_of_case",
             "output_checked", "output_invalid")
_obs: dict[str, int] = {k: 0 for k in _OBS_BASE}


def _observe(key: str, n: int = 1, *, peak: bool = False) -> None:
    with _totals_lock:
        _obs[key] = max(_obs.get(key, 0), n) if peak else _obs.get(key, 0) + n


def take_observations() -> dict[str, int]:
    """Observatiile de la ultimul apel si reset (documentul type=cycle, campul `llm_observe`)."""
    with _totals_lock:
        out = dict(_obs)
        _obs.clear()
        _obs.update({k: 0 for k in _OBS_BASE})
    return out


class CaseTrace:
    def __init__(self):
        self.events: list[dict] = []
        self.started = time.monotonic()
        # Perimetrul cazului (set_case_scope). None = nedeclarat: argumentele nu se judeca.
        self.scope_hosts: set[str] | None = None
        self.scope_ips: set[str] = set()
        self.output_checks: list[dict] = []
        self.output_checked = 0
        self.output_invalid = 0
        # Faza 29 (llm-fiabil): ce model a raspuns efectiv (principal / rezerva locala) si cat s-a
        # asteptat la poarta de concurenta. Le scrie core/llm.ResilientLLM.
        self.models: list[str] = []
        self.fallback_models: list[str] = []
        self.fallback = False
        self.queue_ms = 0

    def _add(self, ev: dict) -> None:
        if len(self.events) < MAX_EVENTS:
            self.events.append(ev)

    def refs(self) -> list[EvidenceRef]:
        """EvidenceRef-uri unice, in ordinea in care au aparut, cel mult 50
        (limita din Verdict)."""
        seen, out = set(), []
        for ev in self.events:
            for r in ev.get("doc_refs") or []:
                key = (r["index"], r["id"])
                if key in seen or not r.get("timestamp"):
                    continue
                seen.add(key)
                try:
                    out.append(EvidenceRef(index=r["index"], doc_id=r["id"],
                                           timestamp=datetime.fromisoformat(r["timestamp"].replace("Z", "+00:00")),
                                           field_path=r.get("field")))
                except (ValueError, TypeError):
                    continue
                if len(out) >= 50:
                    return out
        return out

    def totals(self) -> dict:
        events = list(self.events)
        tools = [e for e in events if e["type"] == "tool"]
        llms = [e for e in events if e["type"] == "llm"]
        sizes = [e.get("result_chars") or 0 for e in tools]
        out = {"tool_calls": len(tools), "tool_errors": sum(1 for e in tools if e.get("error")),
               "llm_calls": len(llms), "tokens": sum(e.get("tokens") or 0 for e in llms),
               "doc_refs": sum(len(e.get("doc_refs") or []) for e in tools),
               "duration_ms": int((time.monotonic() - self.started) * 1000)}
        # Masuratori (aditive): rezultatul tipizat al apelurilor, marimea rezultatelor,
        # argumentele din afara cazului, iesirile de model care nu respecta formatul.
        for o in OUTCOMES:
            out[f"tools_{o}"] = sum(1 for e in tools if e.get("outcome") == o)
        out["tool_result_chars"] = sum(sizes)
        out["tool_result_chars_max"] = max(sizes, default=0)
        out["tool_args_out_of_case"] = sum(1 for e in tools if e.get("out_of_case"))
        out["output_checked"] = self.output_checked
        out["output_invalid"] = self.output_invalid
        return out

    def document(self, **meta) -> dict:
        """Documentul pentru soc-traces. Lista de evenimente e o COPIE: un fir abandonat dupa
        timeout mai poate adauga in urma cat timp documentul se serializeaza."""
        doc = {**meta, "@timestamp": datetime.now(timezone.utc).isoformat(),
               "events": list(self.events), "totals": self.totals()}
        if self.output_checks:
            doc["output_checks"] = list(self.output_checks)
        if self.models:                      # faza 29: aditiv, doar cand a raspuns un model
            doc["models_used"] = sorted(set(self.models))[:5]
            doc["llm_fallback"] = self.fallback
        if self.queue_ms:
            doc["llm_queue_ms"] = self.queue_ms
        return doc


@contextmanager
def case():
    """Deschide un caz: tot ce se inregistreaza pana la iesire ajunge in el."""
    tr = CaseTrace()
    token = _current.set(tr)
    try:
        yield tr
    finally:
        _current.reset(token)


def current() -> CaseTrace | None:
    return _current.get()


def _args_text(args: dict) -> str:
    try:
        s = json.dumps(args, ensure_ascii=False, default=str)
    except (TypeError, ValueError):
        s = repr(args)
    return s[:MAX_ARGS_CHARS]


def extract_refs(result: Any) -> tuple[Any, list[dict], int | None]:
    """
    Scoate _id/_index din randurile intoarse de o unealta.
    Intoarce (rezultatul curatat pentru model, referintele, numarul de randuri).
    Modelul primeste exact ce primea inainte de trasare; ID-urile raman in urma.
    """
    if not isinstance(result, dict):
        return result, [], None
    refs: list[dict] = []
    out = dict(result)
    if isinstance(out.get("rows"), list):
        clean = []
        for row in out["rows"]:
            if isinstance(row, dict) and "_id" in row:
                row = dict(row)
                _id, _idx = row.pop("_id"), row.pop("_index", None)
                if _id and _idx and len(refs) < MAX_REFS_PER_CALL:
                    refs.append({"index": _idx, "id": _id, "timestamp": row.get("@timestamp")})
            clean.append(row)
        out["rows"] = clean
        return out, refs, len(clean)
    if isinstance(out.get("events"), list):   # EQL: hits cu _id/_index/_source
        for h in out["events"][:MAX_REFS_PER_CALL]:
            if isinstance(h, dict) and h.get("_id") and h.get("_index"):
                refs.append({"index": h["_index"], "id": h["_id"],
                             "timestamp": (h.get("_source") or {}).get("@timestamp")})
        return out, refs, len(out["events"])
    return out, refs, None


def tool_outcome(result: Any, rows: int | None) -> str:
    """Rezultatul TIPIZAT al unui apel reusit (fara exceptie). Pur.

      failed   unealta a refuzat apelul (dict cu `error`: tipar necunoscut, identificator invalid)
      success  a adus ceva: randuri, secvente EQL, o numaratoare > 0, un indicator listat
      empty    a rulat si nu a gasit nimic
      unknown  rezultat fara nimic de numarat
    "Gol" NU e dovada de benign: e o intrebare ramasa fara raspuns (de aici metrica
    "benign inchis fara nicio regasire reusita")."""
    d = result if isinstance(result, dict) else {}
    if d.get("error"):
        return "failed"
    if rows:
        return "success"
    if isinstance(d.get("sequences"), list) and d["sequences"]:
        return "success"            # EQL de secventa: `events` e gol, potrivirile sunt in `sequences`
    for k in _COUNT_KEYS:
        v = d.get(k)
        if isinstance(v, (int, float)) and not isinstance(v, bool):
            return "success" if v > 0 else "empty"
    if isinstance(d.get("listed"), bool):
        return "success" if d["listed"] else "empty"
    return "empty" if rows == 0 else "unknown"


def _norm_ip(v: Any) -> str | None:
    try:
        return str(ipaddress.ip_address(str(v).strip()))
    except ValueError:
        return None


def ips_in_text(text: str, limit: int = MAX_SCOPE_IPS) -> set[str]:
    """Adresele IP (v4/v6) dintr-un text, normalizate. Pur. Orele ("10:00:00") nu sunt adrese."""
    out: set[str] = set()
    for m in _IP_CANDIDATE.finditer(text[:MAX_SCAN_CHARS]):
        tok = m.group(0).strip(".")
        if "." not in tok and tok.count(":") < 2:
            continue
        ip = _norm_ip(tok)
        if ip is not None:
            out.add(ip)
            if len(out) >= limit:
                break
    return out


def set_case_scope(hosts: Any, text: str = "") -> None:
    """Declara perimetrul cazului deschis: hosturile lui (din samanta data de COD) si textul din
    care se scot IP-urile cunoscute de la inceput. De aici, fiecare apel de unealta isi noteaza
    argumentele care numesc alt host / alt IP (`out_of_case`). Doar observare: nimic nu e blocat.
    Fara caz deschis nu face nimic; nu arunca niciodata (masuratoarea nu are voie sa strice cazul)."""
    tr = _current.get()
    if tr is None:
        return
    try:
        hs = {str(h).strip().lower() for h in (hosts or []) if h}
        tr.scope_hosts = (tr.scope_hosts or set()) | hs
        tr.scope_ips |= ips_in_text(text or "")
    except Exception:  # noqa: BLE001
        pass


def out_of_case_args(kwargs: dict, hosts: set[str] | None, ips: set[str]) -> list[str]:
    """Numele argumentelor care tintesc in afara cazului. Pur. Fara perimetru declarat: []."""
    if hosts is None:
        return []
    out = []
    for k in HOST_ARGS:
        v = kwargs.get(k)
        if v is not None and str(v).strip().lower() not in hosts:
            out.append(k)
    for k in IP_ARGS:
        v = kwargs.get(k)
        if v is not None and _norm_ip(v) not in ips:      # si un "IP" care nu e adresa
            out.append(k)
    return out


def _measure(tr: "CaseTrace", clean: Any) -> int | None:
    """Marimea rezultatului (caractere JSON, cum il primeste modelul). Cand cazul are perimetru,
    IP-urile din rezultat devin cunoscute pentru apelurile urmatoare."""
    try:
        text = clean if isinstance(clean, str) else json.dumps(clean, ensure_ascii=False, default=str)
    except Exception:  # noqa: BLE001
        return None
    if tr.scope_hosts is not None and len(tr.scope_ips) < MAX_SCOPE_IPS:
        tr.scope_ips |= ips_in_text(text, MAX_SCOPE_IPS - len(tr.scope_ips))
    return len(text)


def traced_tool(name: str, fn: Callable[..., Any]) -> Callable[..., Any]:
    """Infasoara corpul unei unelte. Exceptiile trec mai departe (ToolNode le
    transforma in mesaj pentru model), dar raman in urma."""
    @functools.wraps(fn)
    def wrapper(*args, **kwargs):
        tr = _current.get()
        t0 = time.monotonic()
        ev = {"type": "tool", "name": name, "args": _args_text(kwargs or {"_pos": list(args)})}
        if tr is not None and tr.scope_hosts is not None:
            try:
                ev["out_of_case"] = out_of_case_args(kwargs, tr.scope_hosts, tr.scope_ips)
            except Exception:  # noqa: BLE001 — masuratoarea nu opreste unealta
                ev["out_of_case"] = []
        try:
            result = fn(*args, **kwargs)
        except Exception as e:
            _observe("tools_failed")
            if ev.get("out_of_case"):
                _observe("tool_args_out_of_case")
            if tr is not None:
                tr._add({**ev, "duration_ms": int((time.monotonic() - t0) * 1000),
                         "error": type(e).__name__, "doc_refs": [], "rows": None,
                         "outcome": "failed", "result_chars": 0})
            raise
        clean, refs, n = extract_refs(result)
        try:
            outcome = tool_outcome(clean, n)
        except Exception:  # noqa: BLE001
            outcome = "unknown"
        _observe(f"tools_{outcome}")
        if tr is not None:
            size = _measure(tr, clean)
            _observe("tool_result_chars", size or 0)
            _observe("tool_result_chars_max", size or 0, peak=True)
            if ev.get("out_of_case"):
                _observe("tool_args_out_of_case")
            tr._add({**ev, "duration_ms": int((time.monotonic() - t0) * 1000),
                     "error": None, "doc_refs": refs, "rows": n,
                     "outcome": outcome, "result_chars": size})
        return clean
    return wrapper


def record_output_check(tier: str, step: str, violations: list[str]) -> None:
    """O iesire bruta a modelului a fost verificata (core/llm.output_violations). Numara per
    nivel (`fast`, `hunt`) si per fel de abatere; in urma cazului raman doar cele cu abateri.
    Nu schimba nimic din tratarea existenta (parsare esuata -> undetermined + escaladare)."""
    try:
        bad = [str(v)[:40] for v in (violations or [])][:10]
        _observe("output_checked")
        _observe(f"output_checked_{tier}")
        if bad:
            _observe("output_invalid")
            _observe(f"output_invalid_{tier}")
            for v in bad:
                _observe(f"output_{v}_{tier}")
        tr = _current.get()
        if tr is not None:
            tr.output_checked += 1
            if bad:
                tr.output_invalid += 1
                if len(tr.output_checks) < MAX_OUTPUT_CHECKS:
                    tr.output_checks.append({"tier": tier, "step": step, "violations": bad})
    except Exception:  # noqa: BLE001 — masuratoarea nu are voie sa strice cazul
        pass


def record_llm(role: str, tokens: int | None, duration_ms: int, tool_calls: list[str] | None = None) -> None:
    with _totals_lock:
        _totals["llm_calls"] += 1
        _totals["tokens"] += int(tokens or 0)
        _totals["llm_ms"] += int(duration_ms or 0)
    tr = _current.get()
    if tr is not None:
        tr._add({"type": "llm", "role": role, "tokens": tokens or 0,
                 "duration_ms": duration_ms, "tool_calls": tool_calls or []})


def record_model(model: str, fallback: bool) -> None:
    """Faza 29: modelul care a raspuns unui apel (principalul rolului sau rezerva locala)."""
    tr = _current.get()
    if tr is not None:
        if len(tr.models) < 50:
            tr.models.append(str(model)[:128])
        if fallback and str(model)[:128] not in tr.fallback_models:
            tr.fallback_models.append(str(model)[:128])
        tr.fallback = tr.fallback or bool(fallback)


def record_queue_wait(ms: int) -> None:
    """Faza 29: asteptarea la poarta de concurenta spre GPU (nu e timp de model)."""
    if ms:
        _observe("llm_queue_ms", int(ms))       # ajunge in type=cycle.llm_observe
    tr = _current.get()
    if tr is not None:
        tr.queue_ms += int(ms or 0)


def record_gpu_lock(ms: int, outcome: str) -> None:
    """Faza 30: lacatul GPU intre procese (core/llm.acquire_gpu_slot). outcome: ok | busy | error.
    In type=cycle.llm_observe: llm_gpu_lock_ms (suma), llm_gpu_lock_ms_max, llm_gpu_lock_busy,
    llm_gpu_lock_error. Partea de asteptare intra si in llm_queue_ms (asteptarea totala)."""
    if outcome in ("busy", "error"):
        _observe(f"llm_gpu_lock_{outcome}")
    if ms:
        _observe("llm_gpu_lock_ms", int(ms))
        _observe("llm_gpu_lock_ms_max", int(ms), peak=True)

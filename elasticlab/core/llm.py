from __future__ import annotations
import os, re, json
from langchain_openai import ChatOpenAI

OLLAMA = os.environ.get("OLLAMA_URL", "http://localhost:11434/v1")

ROLES = {
    "fast":      {"temperature": 0.0, "max_tokens": 2000},
    "hunt":      {"temperature": 0.1, "max_tokens": 4000},
    "hunt_b":    {"temperature": 0.7, "max_tokens": 4000},
    "correlate": {"temperature": 0.2, "max_tokens": 4000},
    "rules":     {"temperature": 0.1, "max_tokens": 1500},
    # pasul 2: triajul rezultatelor Semgrep (determinist, raspuns scurt, timeout mai mic)
    "static_triage": {"temperature": 0.0, "max_tokens": 1200, "timeout": 120},
}

LLM_MAX_RETRIES = max(0, min(5, int(os.environ.get("LLM_MAX_RETRIES", "2"))))

NO_THINK = "\n\n/no_think"
_THINK_RE = re.compile(r"<think>.*?</think>", re.DOTALL)
_JSON_RE = re.compile(r"\{.*\}", re.DOTALL)


def model_name(role: str) -> str:
    return os.environ.get(f"MODEL_{role.upper()}", "qwen3:14b")


def base_url(role: str) -> str:
    return os.environ.get(f"LLM_BASE_URL_{role.upper()}") or os.environ.get("LLM_BASE_URL") or OLLAMA


def get_llm(role: str, json_schema: dict | None = None) -> ChatOpenAI:
    cfg = ROLES[role]
    return ChatOpenAI(
        model=model_name(role),
        base_url=base_url(role),
        api_key="local", temperature=cfg["temperature"],
        max_tokens=cfg["max_tokens"], timeout=cfg.get("timeout", 300),
        # Reincercarile clientului, explicit (inainte: implicitul bibliotecii, tot 2). Marginite:
        # un tunel care clipeste se reia, un model blocat nu tine firul mai mult de 3 x timeout
        # (plafonul per caz din degraded.py taie oricum asteptarea orchestratorului).
        max_retries=LLM_MAX_RETRIES,
        # Pasul 8.1: samanta fixa si top_p=1 -> doua rulari identice dau acelasi raspuns
        # (Ollama respecta seed pe API-ul compatibil OpenAI). Temperaturile per rol raman cele
        # masurate: hunt_b=0.7 e intentionat (erori decorelate A/B, faza 7).
        seed=int(os.environ.get("LLM_SEED", "20261102")), top_p=1.0,
    )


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

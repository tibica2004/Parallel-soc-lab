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
    return os.environ.get(f"LLM_BASE_URL_{role.upper()}") or os.environ.get("LLM_BASE_URL", OLLAMA)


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

#!/usr/bin/env python3
"""
SONDA LLM (pasul 7.4) — tunelul spre GPU si modelul, masurate din exterior.

La fiecare minut (soc-llm-probe.timer): GET /api/tags pe Ollama (prin tunel, timeout 5 s) ->
ok, latenta, modelele; modelul configurat trebuie sa fie printre ele. La fiecare
GEN_EVERY_MIN minute, si o generare minima (5 tokeni) -> latenta reala a modelului.
Scrie soc-metrics type=llm_probe la fiecare rulare.

FAIL_LIMIT esecuri consecutive -> integrity_alert kind=llm_tunnel_down in soc-incidents +
Discord (prin absence_check.Run, aceleasi garantii si dedup). Starea (esecuri consecutive)
sta local in data/llm_probe.json. Tacerea sondei insesi o prinde absence_check (probe_missing).

Generarea foloseste acelasi GPU ca orchestratorul si harness-ul: 5 tokeni la 5 minute,
neglijabil. Nimic nu se executa pe hosturi.
"""
from __future__ import annotations

import json
import logging
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import requests
from elasticlab.paths import REPO_ROOT

logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s",
                    stream=sys.stderr)
log = logging.getLogger("soc.llm_probe")

ROOT = REPO_ROOT
STATE = Path(os.environ.get("LLM_PROBE_STATE", str(ROOT / "data" / "llm_probe.json")))
TAGS_TIMEOUT_S = 5
GEN_TIMEOUT_S = 60
GPU_WAIT_S = 10.0          # faza 30: asteptarea maxima la lacatul GPU inainte de generare
from elasticlab.core import envcfg  # noqa: E402
GEN_EVERY_MIN = envcfg.env_int("LLM_PROBE_GEN_EVERY_MIN", 5, 0, 60)     # faza 29: fara exceptie la import
FAIL_LIMIT = 3


def fallback_endpoint():
    """Faza 29: rezerva locala a rolului `fast` (MODEL_FAST_FALLBACK), daca e configurata."""
    from elasticlab.core.llm import chain
    eps = chain("fast")
    return eps[1] if len(eps) > 1 else None


def probe_fallback(prev: dict | None, get=None) -> tuple[dict | None, dict]:
    """Faza 29: /api/tags pe rezerva (fara generare: GPU-ul e partajat). Intoarce (starea de tinut
    in data/llm_probe.json sub `fallback`, campurile pentru documentul sondei). Fara rezerva: (None, {}).
    Starea (esecuri la rand) o citeste core/llm.probe_down -> circuitul rezervei."""
    ep = fallback_endpoint()
    if ep is None:
        return None, {}
    get = get or requests.get
    base = native_base(ep.base)
    tags = None
    try:
        r = get(f"{base}/api/tags", timeout=TAGS_TIMEOUT_S)
        r.raise_for_status()
        tags = r.json()
    except Exception:  # noqa: BLE001
        tags = None
    ok, _, why = evaluate(tags, ep.model)
    p = prev if isinstance(prev, dict) and prev.get("model_tag") == ep.model else {}
    st = {"model_tag": ep.model, "base": base, "failures": next_failures(int(p.get("failures", 0) or 0), ok)}
    return st, {"fallback_model": ep.model, "fallback_ok": ok, "fallback_error": why,
                "fallback_consecutive_failures": st["failures"]}


def native_base(openai_url: str) -> str:
    """http://localhost:11434/v1 -> http://localhost:11434 (API-ul nativ Ollama)."""
    u = openai_url.rstrip("/")
    return u[:-3] if u.endswith("/v1") else u


def model_and_base() -> tuple[str, str]:
    from elasticlab.core.llm import base_url, model_name
    return model_name("fast"), native_base(base_url("fast"))


def evaluate(tags: dict | None, model: str) -> tuple[bool, list[str], str | None]:
    """(ok, modele, motiv). ok doar daca raspunsul e valid SI modelul e incarcabil. Pur."""
    if tags is None:
        return False, [], "fara raspuns"
    names = sorted(m.get("name", "") for m in tags.get("models", []) if isinstance(m, dict))
    if model not in names:
        return False, names, f"modelul {model} lipseste"
    return True, names, None


def model_digest(tags: dict | None, model: str) -> str | None:
    """Digestul modelului configurat, din raspunsul /api/tags. Pur.

    API-ul nativ Ollama listeaza fiecare model cu `name`, `model`, `modified_at`, `size`, `digest`
    (sha256 al manifestului) si `details`. Numele campului NU a putut fi confirmat pe serverul
    real din mediul de lucru (fara acces la GPU): daca lipseste sau are alta forma, intoarce None
    si sonda merge mai departe exact ca inainte."""
    if not isinstance(tags, dict):
        return None
    for m in tags.get("models") or []:
        if isinstance(m, dict) and model in (m.get("name"), m.get("model")):
            dg = m.get("digest")
            if isinstance(dg, str) and 8 <= len(dg.strip()) <= 128:
                return dg.strip().lower()
            return None
    return None


def digest_change(prev: str | None, cur: str | None) -> bool:
    """Schimbare REALA de model: ambele digesturi cunoscute si diferite. Prima citire sau o citire
    lipsa nu e schimbare. Pur."""
    return bool(prev) and bool(cur) and prev != cur


def next_failures(prev: int, ok: bool) -> int:
    return 0 if ok else prev + 1


def load_state() -> dict:
    try:
        return json.loads(STATE.read_text())
    except Exception:  # noqa: BLE001
        return {"failures": 0}


def save_state(st: dict) -> None:
    STATE.parent.mkdir(parents=True, exist_ok=True)
    tmp = STATE.with_suffix(".tmp")
    tmp.write_text(json.dumps(st))
    tmp.replace(STATE)


def main() -> int:
    now = datetime.now(timezone.utc)
    model, base = model_and_base()
    doc = {"@timestamp": now.isoformat(), "type": "llm_probe", "model_tag": model}
    t0 = time.monotonic()
    tags, err = None, None
    try:
        r = requests.get(f"{base}/api/tags", timeout=TAGS_TIMEOUT_S)
        r.raise_for_status()
        tags = r.json()
    except Exception as e:  # noqa: BLE001
        err = f"{type(e).__name__}: {str(e)[:150]}"
    doc["latency_ms"] = int((time.monotonic() - t0) * 1000)
    ok, names, why = evaluate(tags, model)
    doc.update({"ok": ok, "models": names, "error": err or why})

    if ok and GEN_EVERY_MIN > 0 and now.minute % GEN_EVERY_MIN == 0:
        # Faza 30: generarea ia si ea un loc pe lacatul GPU intre procese (core/llm), asteptand cel
        # mult GPU_WAIT_S. GPU ocupat de alt proces = generarea se sare (gen_skipped=gpu_busy), NU e
        # un esec: altfel o cerere lunga a Tier 3 / harness-ului ar numara spre FAIL_LIMIT si ar
        # deschide circuitul orchestratorului pe un model care merge.
        from elasticlab.core import llm as _llm
        t_wait = time.monotonic()
        slot, busy = None, False
        try:
            slot = _llm.acquire_gpu_slot(GPU_WAIT_S, label="sonda")
        except _llm.LLMBusy:
            busy = True
        if _llm.LLM_GPU_SLOTS > 0:
            doc["gpu_wait_ms"] = int((time.monotonic() - t_wait) * 1000)
        if busy:
            doc["gen_skipped"] = "gpu_busy"
        else:
            t1 = time.monotonic()
            try:
                g = requests.post(f"{base}/api/generate", timeout=GEN_TIMEOUT_S, json={
                    "model": model, "prompt": "ping", "stream": False, "think": False,
                    "options": {"num_predict": 5, "temperature": 0}})
                g.raise_for_status()
                doc["gen_latency_ms"] = int((time.monotonic() - t1) * 1000)
                doc["gen_eval_count"] = g.json().get("eval_count")
            except Exception as e:  # noqa: BLE001
                doc.update({"ok": False, "error": f"generare: {type(e).__name__}: {str(e)[:150]}"})
                ok = False
            finally:
                if slot is not None:
                    slot.release()

    st = load_state()
    # Identitatea modelului servit (doar INREGISTRARE, nu blocheaza nimic): digestul ajunge in
    # documentul sondei si, prin fisierul de stare, in documentele type=cycle ale orchestratorului.
    # Ultimul digest cunoscut se pastreaza cand o citire lipseste (tunel cazut).
    dg = model_digest(tags, model)
    if dg:
        doc["model_digest"] = dg
        if st.get("model_digest_tag") in (None, model) and digest_change(st.get("model_digest"), dg):
            doc["model_digest_changed"] = True
            doc["model_digest_prev"] = str(st.get("model_digest"))[:128]
            log.warning("modelul servit s-a SCHIMBAT sub aceeasi eticheta %s: %s -> %s (portile "
                        "inregistrate au fost masurate pe modelul vechi)", model,
                        doc["model_digest_prev"][:12], dg[:12])
        st.update(model_digest=dg, model_digest_at=now.isoformat(), model_digest_tag=model)
    st["failures"] = next_failures(int(st.get("failures", 0)), ok)
    doc["consecutive_failures"] = st["failures"]
    # faza 29: modelul si adresa sondate (core/llm.probe_down potriveste starea pe endpoint), plus
    # rezerva locala, daca exista (doar /api/tags).
    st.update(model_tag=model, base=base)
    fb_state, fb_doc = probe_fallback(st.get("fallback"))
    if fb_state is not None:
        st["fallback"] = fb_state
        doc.update(fb_doc)
    else:
        st.pop("fallback", None)
    save_state(st)

    from elasticlab.ops import absence_check as A
    run = A.Run(now, A._client("ES_INCIDENTS_WRITER_API_KEY", False))
    if st["failures"] >= FAIL_LIMIT:
        run.problem(A.IntegrityKind.LLM_TUNNEL_DOWN, "Tunelul LLM / modelul nu raspunde",
                    f"{st['failures']} sonde consecutive esuate ({doc['error']}). Orchestratorul "
                    "trece pe modul degradat (escaladeaza fara model). Verifica soc-llm-tunnel si GPU-ul.",
                    severity="critical", host="es-node-1", subject="soc-llm-tunnel",
                    dedup_minutes=30)
    met = A._client("ES_METRICS_WRITER_API_KEY", False)
    if met is None:
        log.error("ES_METRICS_WRITER_API_KEY lipsa: sonda nescrisa")
        return 1
    try:
        met.index(index=A.METRICS_IDX, document=doc)
    except Exception as e:  # noqa: BLE001
        log.error("scriere sonda esuata: %s", e)
        return 1
    log.info("ok=%s latenta=%s ms gen=%s ms esecuri=%d %s", doc["ok"], doc["latency_ms"],
             doc.get("gen_latency_ms"), st["failures"], doc["error"] or "")
    return 1 if run.failed else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:  # noqa: BLE001
        log.exception("llm_probe a esuat: %s", e)
        sys.exit(1)

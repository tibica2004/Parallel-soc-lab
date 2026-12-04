"""Faza 30 (operare): lacatul GPU intre procese (core/llm.acquire_gpu_slot / gpu_slot).

Procese reale (multiprocessing, fork) pe fisiere din tmp_path: excluderea, numarul de locuri,
timeout-ul (LLMBusy, fara blocare la infinit), eliberarea garantata (exceptie, SIGKILL), echitatea
fata de un proces care cere la rand, cazul abandonat, metricile, clientul direct (get_llm), calea
de verdict (ResilientLLM) si sonda. Fara model, fara Elasticsearch."""
import multiprocessing as mp
import os
import signal
import threading
import time
import types

import pytest

from elasticlab.core import llm, tracing

# forkserver, nu fork: procesul pytest are fire (serverele HTTP ale altor teste); un fork dintr-un
# proces cu fire poate ingheta copilul (Python 3.12+ avertizeaza). Serverul porneste o data, cu
# modulul deja importat.
CTX = mp.get_context("forkserver")
CTX.set_forkserver_preload(["elasticlab.core.llm"])


def _hold(path, slots, hold_s, started, log_q, name):
    """Copil: ia un loc, noteaza intrarea / iesirea, il tine hold_s."""
    s = llm.acquire_gpu_slot(10, slots=slots, path=path)
    t_in = time.monotonic()
    started.set()
    time.sleep(hold_s)
    t_out = time.monotonic()
    s.release()
    log_q.put((name, t_in, t_out))


def _hold_forever(path, started):
    llm.acquire_gpu_slot(10, slots=1, path=path)
    started.set()
    time.sleep(60)


def _overlaps(rows):
    rows = sorted(rows, key=lambda r: r[1])
    return [(a[0], b[0]) for a, b in zip(rows, rows[1:]) if b[1] < a[2]]


def _run(path, slots, n, hold_s=0.25):
    q = CTX.Queue()
    ps, evs = [], []
    for i in range(n):
        evs.append(CTX.Event())            # tinut in viata pana pornesc copiii (semaforul cu nume)
        p = CTX.Process(target=_hold, args=(path, slots, hold_s, evs[-1], q, f"p{i}"))
        p.start()
        ps.append(p)
    rows = [q.get(timeout=20) for _ in ps]
    for p in ps:
        p.join(10)
        assert p.exitcode == 0
    return rows


def test_un_loc_exclude_procesele_intre_ele(tmp_path):
    rows = _run(tmp_path / "gpu.lock", 1, 3)
    assert len(rows) == 3 and _overlaps(rows) == []


def test_doua_locuri_permit_doua_cereri_simultane(tmp_path):
    rows = _run(tmp_path / "gpu.lock", 2, 2, hold_s=0.5)
    assert len(_overlaps(rows)) == 1
    assert sorted(p.name for p in tmp_path.iterdir()) == ["gpu.lock.0", "gpu.lock.1", "gpu.lock.wait"]


def test_timeout_ridica_llmbusy_marginit_si_numara_in_metrici(tmp_path):
    path = tmp_path / "gpu.lock"
    ev = CTX.Event()
    p = CTX.Process(target=_hold_forever, args=(path, ev))
    p.start()
    try:
        assert ev.wait(10)
        tracing.take_observations()
        t0 = time.monotonic()
        with pytest.raises(llm.LLMBusy, match="ocupat"):
            llm.acquire_gpu_slot(0.3, slots=1, path=path)
        assert 0.25 <= time.monotonic() - t0 < 3
        obs = tracing.take_observations()
        assert obs["llm_gpu_lock_busy"] == 1 and obs["llm_gpu_lock_ms"] >= 250
    finally:
        p.kill()
        p.join(10)


def test_sigkill_elibereaza_locul(tmp_path):
    path = tmp_path / "gpu.lock"
    ev = CTX.Event()
    p = CTX.Process(target=_hold_forever, args=(path, ev))
    p.start()
    assert ev.wait(10)
    with pytest.raises(llm.LLMBusy):
        llm.acquire_gpu_slot(0.1, slots=1, path=path)
    os.kill(p.pid, signal.SIGKILL)
    p.join(10)
    s = llm.acquire_gpu_slot(2, slots=1, path=path)      # nucleul a eliberat flock-ul
    assert s is not None and s.index == 0
    s.release()
    s.release()                                          # idempotent


def test_exceptia_in_corp_elibereaza_si_poarta_si_lacatul(tmp_path, monkeypatch):
    monkeypatch.setenv("LLM_GPU_LOCK", str(tmp_path / "gpu.lock"))
    with pytest.raises(ZeroDivisionError):
        with llm.gpu_slot("http://gpu"):
            1 / 0
    s = llm.acquire_gpu_slot(0.2, slots=1)
    assert s is not None
    s.release()
    g = llm._gate("http://gpu")
    assert g.acquire(timeout=0.1)
    g.release()


def _again(path, got_q, release_ev):
    """Copil: tine locul pana la semnal, il elibereaza si il cere IMEDIAT inapoi."""
    s = llm.acquire_gpu_slot(10, slots=1, path=path)
    got_q.put(("a1", time.monotonic()))
    release_ev.wait(10)
    s.release()
    s2 = llm.acquire_gpu_slot(10, slots=1, path=path)
    got_q.put(("a2", time.monotonic()))
    s2.release()


def test_cine_elibereaza_si_cere_iar_nu_trece_inaintea_celui_care_asteapta(tmp_path):
    path = tmp_path / "gpu.lock"
    q, rel = CTX.Queue(), CTX.Event()
    p = CTX.Process(target=_again, args=(path, q, rel))
    p.start()
    try:
        assert q.get(timeout=10)[0] == "a1"
        res = {}

        def wait():
            s = llm.acquire_gpu_slot(10, slots=1, path=path)
            res["t"] = time.monotonic()
            time.sleep(0.3)
            s.release()

        th = threading.Thread(target=wait)
        th.start()
        time.sleep(0.2)                     # firul sta la coada (LOCK_SH pe .wait)
        rel.set()
        th.join(10)
        name, t_a2 = q.get(timeout=10)
        assert name == "a2" and res["t"] < t_a2
    finally:
        p.join(10)


def test_cazul_abandonat_iese_din_asteptare_si_asteptarea_intra_in_ceasul_cazului(tmp_path):
    path = tmp_path / "gpu.lock"
    held = llm.acquire_gpu_slot(1, slots=1, path=path)
    clock = llm.CaseClock()
    try:
        with pytest.raises(llm.LLMBusy):
            llm.acquire_gpu_slot(0.2, clock, slots=1, path=path)
        assert clock.waited_s >= 0.15
        threading.Timer(0.1, lambda: setattr(clock, "abandoned", True)).start()
        t0 = time.monotonic()
        with pytest.raises(llm.LLMAbandoned):
            llm.acquire_gpu_slot(5, clock, slots=1, path=path)
        assert time.monotonic() - t0 < 2
    finally:
        held.release()


def test_zero_locuri_inseamna_fara_lacat_si_get_llm_neschimbat(tmp_path, monkeypatch):
    assert llm.acquire_gpu_slot(1, slots=0, path=tmp_path / "x") is None
    assert list(tmp_path.iterdir()) == []
    built = []
    monkeypatch.setattr(llm, "ChatOpenAI", lambda **k: built.append(k) or types.SimpleNamespace(tag="raw"))
    monkeypatch.setattr(llm, "LLM_GPU_SLOTS", 0)
    assert llm.get_llm("rules").tag == "raw" and not isinstance(llm.get_llm("rules"), llm.GpuLockedChat)
    monkeypatch.setattr(llm, "LLM_GPU_SLOTS", 1)
    c = llm.get_llm("rules")
    assert isinstance(c, llm.GpuLockedChat) and c.tag == "raw"        # atributele trec mai departe


def test_fisier_inaccesibil_continua_fara_lacat_cu_avertisment(tmp_path):
    blocat = tmp_path / "fisier"
    blocat.write_text("")
    tracing.take_observations()
    assert llm.acquire_gpu_slot(1, slots=1, path=blocat / "sub" / "gpu.lock") is None
    assert tracing.take_observations()["llm_gpu_lock_error"] == 1


def test_get_llm_tine_locul_pe_durata_cererii(tmp_path, monkeypatch):
    monkeypatch.setenv("LLM_GPU_LOCK", str(tmp_path / "gpu.lock"))
    seen = []

    class Inner:
        def invoke(self, messages, **kw):
            with pytest.raises(llm.LLMBusy):     # alt proces / fir nu poate lua locul acum
                llm.acquire_gpu_slot(0.05, slots=1)
            seen.append(messages)
            return "ok"

        def bind_tools(self, tools, **kw):
            return self

    monkeypatch.setattr(llm, "_chat", lambda *a, **k: Inner())
    c = llm.get_llm("correlate").bind_tools([])
    assert isinstance(c, llm.GpuLockedChat) and c.invoke("x") == "ok" and seen == ["x"]
    s = llm.acquire_gpu_slot(0.2, slots=1)            # eliberat dupa cerere
    assert s is not None
    s.release()


def test_calea_de_verdict_gpu_ocupat_de_alt_proces_llmbusy_fara_circuit(tmp_path, monkeypatch):
    path = tmp_path / "gpu.lock"
    monkeypatch.setenv("LLM_GPU_LOCK", str(path))
    monkeypatch.setattr(llm, "LLM_QUEUE_WAIT_S", 0.2)
    calls = []

    class Fake:
        def invoke(self, m, **kw):
            calls.append(m)
            return "ok"

    r = llm.ResilientLLM("fast", factory=lambda ep: Fake(), sleep=lambda s: None)
    ev = CTX.Event()
    p = CTX.Process(target=_hold_forever, args=(path, ev))
    p.start()
    try:
        assert ev.wait(10)
        with pytest.raises(llm.LLMBusy):
            r.invoke("x")
        assert calls == [] and llm.breaker(llm.chain("fast")[0]).state == "closed"
    finally:
        p.kill()
        p.join(10)
    tracing.take_observations()
    assert r.invoke("y") == "ok" and calls == ["y"]
    obs = tracing.take_observations()
    assert "llm_gpu_lock_busy" not in obs and "llm_gpu_lock_error" not in obs


def test_sonda_sare_generarea_cand_gpu_e_ocupat_fara_esec(tmp_path, monkeypatch):
    from elasticlab.ops import absence_check as A
    from elasticlab.ops import llm_probe
    path = tmp_path / "gpu.lock"
    monkeypatch.setenv("LLM_GPU_LOCK", str(path))
    docs, posts = [], []
    tags = {"models": [{"name": "qwen3:14b"}]}
    monkeypatch.setattr(llm_probe, "STATE", tmp_path / "llm_probe.json")
    monkeypatch.setattr(llm_probe, "GEN_EVERY_MIN", 1)
    monkeypatch.setattr(llm_probe, "GPU_WAIT_S", 0.1)
    monkeypatch.setattr(llm_probe, "model_and_base", lambda: ("qwen3:14b", "http://x"))
    monkeypatch.setattr(llm_probe.requests, "get", lambda url, timeout: types.SimpleNamespace(
        raise_for_status=lambda: None, json=lambda: tags))
    monkeypatch.setattr(llm_probe.requests, "post", lambda url, timeout, json: posts.append(url) or
                        types.SimpleNamespace(raise_for_status=lambda: None, json=lambda: {"eval_count": 5}))
    monkeypatch.setattr(A, "_client", lambda key, required=False: types.SimpleNamespace(
        index=lambda index, document: docs.append(document)))
    held = llm.acquire_gpu_slot(1, slots=1, path=path)
    try:
        assert llm_probe.main() == 0
    finally:
        held.release()
    d = docs[-1]
    assert d["ok"] is True and d["gen_skipped"] == "gpu_busy" and d["consecutive_failures"] == 0
    assert posts == [] and d["gpu_wait_ms"] >= 50
    assert llm_probe.main() == 0                      # GPU liber: generarea ruleaza, locul se elibereaza
    assert len(posts) == 1 and "gen_skipped" not in docs[-1] and docs[-1]["gen_eval_count"] == 5
    s = llm.acquire_gpu_slot(0.2, slots=1, path=path)
    assert s is not None
    s.release()

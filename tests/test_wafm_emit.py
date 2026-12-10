"""Faza 33: rularea emitatorului (ops/wafm_emit.py) pe un Elasticsearch FALS si un Manager simulat
(functia de trimitere): comutatoarele, umbra, coada, cursorul, refuzurile, auditul si codurile de iesire."""
from __future__ import annotations

import json
from datetime import timedelta

import pytest

from elasticlab.ops import wafm_client as C
from elasticlab.ops import wafm_emit as E
from wafm_fakes import NOW, FakeES, human_label, iso, make_pki, process_alert, sqli_alert, verdict, write_secret


class Mgr:
    """Manager-ul simulat: raspunde din `script` (un Outcome per cerere), apoi 201."""

    def __init__(self, *script: C.Result):
        self.script = list(script)
        self.bodies: list[dict] = []

    def __call__(self, body: dict) -> C.Result:
        self.bodies.append(body)
        if self.script:
            return self.script.pop(0)
        return C.Result(C.Outcome.SENT, 201, f"m-{len(self.bodies)}", "HTTP 201")


class World:
    def __init__(self, tmp_path, *, mode="on", verdicts=None, alerts=None, mgr=None, **env):
        self.es = FakeES(verdicts if verdicts is not None else {"vid-1": verdict()},
                         alerts if alerts is not None else {"a-sqli-1": sqli_alert()})
        self.mgr = mgr or Mgr()
        self.audits: list[tuple[dict, str]] = []
        self.metrics: list[dict] = []
        self.outbox = tmp_path / "outbox"
        self.kill = tmp_path / "wafm-emit.disabled"
        self.env = {"WAFM_EMIT": mode, "WAFM_OUTBOX": str(self.outbox), "WAFM_KILL_FILE": str(self.kill), **env}
        self.deps = E.Deps(reader=self.es, post=self.mgr, audit=lambda d, i: self.audits.append((d, i)),
                           metric=self.metrics.append)

    def run(self, now=NOW, **kw) -> int:
        return E.run(env=self.env, now=now, deps=self.deps, **kw)

    @property
    def last(self) -> dict:
        return self.metrics[-1]["wafm"]

    def outcomes(self) -> list[str]:
        return [d["wafm"]["outcome"] for d, _ in self.audits]


# ------------------------------------------------------------------ comutatoarele

def test_off_implicit_nu_citeste_nimic(tmp_path):
    w = World(tmp_path, mode="off")
    del w.env["WAFM_EMIT"]
    assert w.run() == 0
    assert w.es.calls == [] and w.mgr.bodies == [] and w.metrics == [] and not w.outbox.exists()


def test_fisierul_de_oprire(tmp_path):
    w = World(tmp_path)
    w.kill.touch()
    assert w.run() == 0 and w.es.calls == [] and w.mgr.bodies == []


@pytest.mark.parametrize("env", [{"WAFM_EMIT": "enforce"}, {"WAFM_LOOKBACK_H": "200"},
                                 {"WAFM_HOSTS": "srv_web1"}, {"WAFM_MAX_SEND_PER_RUN": "x"}])
def test_configurare_invalida_iese_cu_2(tmp_path, env):
    w = World(tmp_path, **env)
    w.env.update(env)
    assert w.run() == 2 and w.es.calls == []


def test_on_fara_transport_configurat_iese_cu_2(tmp_path, monkeypatch):
    for v in C.ENV_VARS:
        monkeypatch.delenv(v, raising=False)
    assert E.run(env={"WAFM_EMIT": "on", "WAFM_OUTBOX": str(tmp_path / "o"),
                      "WAFM_KILL_FILE": str(tmp_path / "k")}, now=NOW) == 2


def test_on_cu_fisiere_tls_lipsa_iese_cu_2_fara_sa_citeasca(tmp_path, monkeypatch):
    # WAFM_EMIT=on, cheia API buna, dar certificatul de client / CA-ul lipsesc: configurare invalida
    # (2) inainte de Elasticsearch si de coada, nu exceptie in mijlocul golirii.
    kf = write_secret(tmp_path / "soc.key", "k" * 40 + "\n")
    env = {"WAFM_EMIT": "on", "WAFM_OUTBOX": str(tmp_path / "o"), "WAFM_KILL_FILE": str(tmp_path / "k"),
           "WAFM_URL": "https://wafm.example.test:8443", "WAFM_KEY_FILE": str(kf),
           "WAFM_CA_FILE": str(tmp_path / "ca.crt"), "WAFM_CLIENT_CERT": str(tmp_path / "client.crt"),
           "WAFM_CLIENT_KEY": str(tmp_path / "client.key")}
    called = []
    monkeypatch.setattr(E, "_es", lambda var: called.append(var))
    assert E.run(env=env, now=NOW) == 2
    assert called == [] and not (tmp_path / "o").exists()


def test_on_cu_pki_valid_construieste_transportul(tmp_path, monkeypatch):
    pki = make_pki(tmp_path / "pki")
    kf = write_secret(tmp_path / "soc.key", "k" * 40 + "\n")
    env = {"WAFM_EMIT": "on", "WAFM_URL": "https://wafm.example.test:8443", "WAFM_KEY_FILE": str(kf),
           "WAFM_CA_FILE": str(pki["ca.crt"]), "WAFM_CLIENT_CERT": str(pki["client.crt"]),
           "WAFM_CLIENT_KEY": str(pki["client.key"])}
    monkeypatch.setattr(E, "_es", lambda var: None)
    deps = E.default_deps(E.EmitConfig.from_env(env), env)
    assert deps.post is not None and deps.reader is None


# ------------------------------------------------------------------ umbra

def test_shadow_doar_audit_o_singura_data(tmp_path):
    w = World(tmp_path, mode="shadow")
    assert w.run() == 0
    assert w.mgr.bodies == [] and w.outcomes() == ["would_emit"]
    doc, doc_id = w.audits[0]
    assert doc["record_type"] == "wafm" and doc_id.startswith("wafm-would_emit-")
    assert doc["wafm"]["result_label"] == "Escalate" and doc["wafm"]["host"] == "srv-web1"
    assert w.last["would_emit"] == 1 and w.last["queue"]["pending"] == 0
    assert w.run(now=NOW + timedelta(minutes=1)) == 0          # suprapunerea recitește: nimic nou
    assert w.outcomes() == ["would_emit"] and w.last["already_known"] == 1


# ------------------------------------------------------------------ on: coada si trimiterea

def test_on_trimite_si_audit(tmp_path):
    w = World(tmp_path)
    assert w.run() == 0
    assert len(w.mgr.bodies) == 1 and w.mgr.bodies[0]["decision"]["event_id"] == "vid-1:a-sqli-1"
    assert w.outcomes() == ["sent"] and w.audits[0][0]["wafm"]["manager_id"] == "m-1"
    assert w.last["queued"] == 1 and w.last["sent"] == 1
    assert w.metrics[-1]["type"] == "wafm_emit" and w.metrics[-1]["ok"] is True
    assert w.run(now=NOW + timedelta(minutes=1)) == 0 and len(w.mgr.bodies) == 1   # nu retrimite


def test_duplicatul_e_succes(tmp_path):
    w = World(tmp_path, mgr=Mgr(C.Result(C.Outcome.DUPLICATE, 200, "m-0", "HTTP 200")))
    assert w.run() == 0 and w.outcomes() == ["duplicate"] and w.last["queue"]["sent"] == 1


def test_manager_cazut_coada_ramane_si_reincearca_dupa_asteptare(tmp_path):
    down = [C.Result(C.Outcome.RETRY, 503, None, "HTTP 503 store_unavailable")] * C.IN_RUN_ATTEMPTS
    w = World(tmp_path, mgr=Mgr(*down))
    assert w.run() == 1                                          # vizibil (OnFailure)
    assert len(w.mgr.bodies) == C.IN_RUN_ATTEMPTS and w.last["retry"] == 1
    item = json.loads(next((w.outbox / "pending").glob("*.json")).read_text())
    assert item["attempts"] == 1 and item["last_error"].startswith("HTTP 503")
    assert w.run(now=NOW + timedelta(seconds=59)) == 0 and w.last["waiting"] == 1
    assert len(w.mgr.bodies) == C.IN_RUN_ATTEMPTS
    assert w.run(now=NOW + timedelta(seconds=61)) == 0 and w.last["sent"] == 1
    assert w.last["queue"]["pending"] == 0


def test_eroarea_trecatoare_opreste_golirea_restul_asteapta(tmp_path):
    vs = {f"vid-{i}": verdict(alerts=(f"a{i}",), at=NOW - timedelta(minutes=10 - i)) for i in range(3)}
    al = {f"a{i}": sqli_alert(at=NOW - timedelta(minutes=20)) for i in range(3)}
    down = [C.Result(C.Outcome.RETRY, None, None, "retea: ConnectionError")] * C.IN_RUN_ATTEMPTS
    w = World(tmp_path, verdicts=vs, alerts=al, mgr=Mgr(*down))
    assert w.run() == 1
    assert len(w.mgr.bodies) == C.IN_RUN_ATTEMPTS and w.last["queue"]["pending"] == 3


def test_refuzul_definitiv_nu_se_reincearca(tmp_path):
    w = World(tmp_path, mgr=Mgr(C.Result(C.Outcome.DEAD, 422, None, "HTTP 422 invalid_decision: x")))
    assert w.run() == 1 and len(w.mgr.bodies) == 1
    assert w.outcomes() == ["dead"] and w.audits[0][0]["wafm"]["http_status"] == 422
    assert w.last["queue"]["dead"] == 1
    assert w.run(now=NOW + timedelta(hours=2)) == 0 and len(w.mgr.bodies) == 1


def test_autentificarea_respinsa_opreste_tot_fara_a_pierde(tmp_path):
    vs = {"vid-1": verdict(alerts=("a1",)), "vid-2": verdict(alerts=("a2",), at=NOW - timedelta(minutes=1))}
    al = {"a1": sqli_alert(), "a2": sqli_alert()}
    w = World(tmp_path, verdicts=vs, alerts=al,
              mgr=Mgr(C.Result(C.Outcome.AUTH, 403, None, "HTTP 403 client_cert_mismatch")))
    assert w.run() == 1 and len(w.mgr.bodies) == 1 and w.last["auth"] == 1
    assert w.last["queue"]["pending"] == 2
    assert w.run(now=NOW + timedelta(minutes=1)) == 0 and len(w.mgr.bodies) == 3


def test_decizia_expirata_in_coada_nu_mai_pleaca(tmp_path):
    down = [C.Result(C.Outcome.RETRY, 503)] * C.IN_RUN_ATTEMPTS
    w = World(tmp_path, mgr=Mgr(*down))
    w.run()
    later = NOW + timedelta(days=7)                              # Manager-ul cazut o saptamana
    assert w.run(now=later) == 1 and w.last["expired"] == 1
    assert "expired" in w.outcomes() and len(w.mgr.bodies) == C.IN_RUN_ATTEMPTS


def test_plafonul_de_trimiteri_pe_rulare(tmp_path):
    vs = {f"vid-{i}": verdict(alerts=(f"a{i}",)) for i in range(5)}
    al = {f"a{i}": sqli_alert() for i in range(5)}
    w = World(tmp_path, verdicts=vs, alerts=al, WAFM_MAX_SEND_PER_RUN="2")
    assert w.run() == 0 and len(w.mgr.bodies) == 2 and w.last["deferred_cap"] == 3
    w.run(now=NOW + timedelta(minutes=1))
    w.run(now=NOW + timedelta(minutes=2))
    assert len(w.mgr.bodies) == 5


# ------------------------------------------------------------------ citirea din ES si cursorul

def test_es_cazut_coada_se_goleste_totusi(tmp_path):
    w = World(tmp_path)
    w.run()                                                      # una trimisa
    w2 = World(tmp_path, mgr=Mgr(*[C.Result(C.Outcome.RETRY, 503)] * C.IN_RUN_ATTEMPTS))
    w2.es.verdicts["vid-9"] = verdict(alerts=("a9",))
    w2.es.alerts["a9"] = sqli_alert()
    w2.run(now=NOW + timedelta(minutes=1))                       # pusa in coada, Manager cazut
    w3 = World(tmp_path)
    w3.es.fail = ConnectionError("es cazut")
    assert w3.run(now=NOW + timedelta(minutes=5)) == 1           # ES cazut = esec vizibil ...
    assert len(w3.mgr.bodies) == 1                               # ... dar coada s-a golit
    assert "Elasticsearch" in w3.metrics[-1]["error"]


def test_cititorul_lipsa_e_esec_dar_goleste_coada(tmp_path):
    w = World(tmp_path)
    w.deps.reader = None
    assert w.run() == 1 and "ES_READER_API_KEY" in w.metrics[-1]["error"]


def test_interogarile_sunt_parametrizate_si_au_fereastra(tmp_path):
    w = World(tmp_path)
    w.run()
    vq = [c for c in w.es.calls if c["index"] == "verdicts-history"]
    assert len(vq) == 2                                          # verdictele + etichetele umane
    rng = vq[0]["query"]["bool"]["filter"][-1]["range"]["@timestamp"]
    assert rng["gte"] == iso(NOW - timedelta(hours=24)) and rng["lte"] == iso(NOW)
    assert {"term": {"label_source.keyword": "human"}} in vq[1]["query"]["bool"]["filter"]
    aq = [c for c in w.es.calls if c["index"] == ".alerts-security.alerts-*"]
    assert aq[0]["query"] == {"ids": {"values": ["a-sqli-1"]}}


def test_cursorul_avanseaza_cu_suprapunere(tmp_path):
    w = World(tmp_path)
    w.run()
    cur = json.loads((w.outbox / "cursor.json").read_text())
    assert cur["system"].startswith("2026-12-09T11:58:00")
    w.run(now=NOW + timedelta(hours=1))
    rng = [c for c in w.es.calls if c["index"] == "verdicts-history"][-2]["query"]["bool"]["filter"][-1]["range"]
    assert rng["@timestamp"]["gte"] == iso(NOW - timedelta(minutes=2) - timedelta(minutes=10))


def test_verdictul_intarziat_in_fereastra_de_suprapunere_nu_se_pierde(tmp_path):
    w = World(tmp_path)
    w.run()
    # verdict scris mai tarziu, cu @timestamp putin inaintea cursorului (indexare intarziata)
    w.es.verdicts["vid-late"] = verdict(alerts=("a-late",), at=NOW - timedelta(minutes=4))
    w.es.alerts["a-late"] = sqli_alert(at=NOW - timedelta(minutes=30))
    w.run(now=NOW + timedelta(minutes=1))
    assert [b["decision"]["event_id"] for b in w.mgr.bodies] == ["vid-1:a-sqli-1", "vid-late:a-late"]


def test_paginarea_verdictelor(tmp_path, monkeypatch):
    monkeypatch.setattr(E, "PAGE", 3)
    vs = {f"vid-{i:02d}": verdict(alerts=(f"a{i}",), at=NOW - timedelta(minutes=50 - i)) for i in range(8)}
    al = {f"a{i}": sqli_alert(at=NOW - timedelta(minutes=55)) for i in range(8)}
    w = World(tmp_path, verdicts=vs, alerts=al)
    assert w.run() == 0 and len(w.mgr.bodies) == 8


def test_eticheta_umana_pleaca_separat(tmp_path):
    v = human_label(verdict(classification="benign", action="close"), "attack", NOW - timedelta(minutes=1))
    w = World(tmp_path, verdicts={"vid-1": v})
    assert w.run() == 0
    jobs = sorted((b["decision"]["job_id"], b["decision"]["result_label"]) for b in w.mgr.bodies)
    assert jobs == [("soc-human", "Escalate"), ("soc-tier1", "Drop")]


def test_refuzurile_se_numara_fara_valori(tmp_path):
    vs = {"vid-1": verdict(alerts=("a1", "a2")), "vid-2": verdict(alerts=("p1",))}
    al = {"a1": sqli_alert(host="srv_web1"), "a2": sqli_alert(), "p1": process_alert()}
    w = World(tmp_path, verdicts=vs, alerts=al)
    assert w.run() == 0 and len(w.mgr.bodies) == 1
    assert w.last["refused"] == {"host.name lipsa sau invalid": 1}


# ------------------------------------------------------------------ esecurile auxiliare

def test_auditul_sau_metricile_cazute_sunt_esec_dar_starea_ramane(tmp_path):
    w = World(tmp_path)

    def bad_audit(d, i):
        raise ConnectionError("soc-audit cazut")
    w.deps.audit = bad_audit
    assert w.run() == 1 and w.last["queue"]["sent"] == 1 and w.last["audit_errors"] == 1
    w2 = World(tmp_path)

    def bad_metric(d):
        raise ConnectionError("soc-metrics cazut")
    w2.deps.metric = bad_metric
    assert w2.run(now=NOW + timedelta(minutes=1)) == 1


def test_lacat_ocupat(tmp_path):
    from elasticlab.ops.wafm_outbox import Outbox
    w = World(tmp_path)
    with Outbox(w.outbox).locked():
        assert w.run() == 1
    assert w.mgr.bodies == []


# ------------------------------------------------------------------ comenzile

def test_plan_fara_efecte(tmp_path, capsys):
    w = World(tmp_path, mode="off")
    assert w.run(plan=True) == 0
    lines = [json.loads(x) for x in capsys.readouterr().out.splitlines()]
    assert len(lines) == 1 and lines[0]["decision"]["decision"]["result_label"] == "Escalate"
    assert w.mgr.bodies == [] and w.audits == [] and w.metrics == [] and not (w.outbox / "cursor.json").exists()


def test_goleste_nu_citeste_din_es(tmp_path):
    w = World(tmp_path)
    assert w.run(flush_only=True) == 0 and w.es.calls == []


def test_verifica(tmp_path, capsys):
    pki = make_pki(tmp_path / "pki")
    env = {"WAFM_EMIT": "on", "WAFM_URL": "https://wafm.example.test:8443",
           "WAFM_KEY_FILE": str(write_secret(tmp_path / "k", "Q" * 48)), "WAFM_CA_FILE": str(pki["ca.crt"]),
           "WAFM_CLIENT_CERT": str(pki["client.crt"]), "WAFM_CLIENT_KEY": str(pki["client.key"]),
           "WAFM_OUTBOX": str(tmp_path / "o"), "WAFM_KILL_FILE": str(tmp_path / "off")}
    assert E.verify(env) == 0
    out = capsys.readouterr()
    assert "WAFM_EMIT=on" in out.out and "Q" * 48 not in out.out + out.err
    (tmp_path / "k").chmod(0o644)
    assert E.verify(env) == 2
    assert E.verify({"WAFM_EMIT": "on"}) == 2

"""Faza 30 (metrici): timpul pana la prima privire a omului pe CAZ, pe severitate (p50/p95, termene
depasite), cu termenele cozii /cases (store/cases.sla_minutes) — aceeasi sursa de adevar."""
from datetime import datetime, timedelta, timezone

from elasticlab.ops import metrics as M
from elasticlab.store import cases as C

NOW = datetime(2026, 12, 4, 12, 0, tzinfo=timezone.utc)
START, END = NOW - timedelta(days=1), NOW
SLA = dict(C.SLA_DEFAULT_MIN)          # critical 30, high 120, medium 480, low 1440


def iso(t):
    return t.isoformat()


def case(cid, sev, opened_min_ago, state="escalated", closed_min_ago=None, **kw):
    d = {"case_id": cid, "severity": sev, "state": state, "opened_at": iso(NOW - timedelta(minutes=opened_min_ago))}
    if closed_min_ago is not None:
        d.update(closed_by="human", closed_at=iso(NOW - timedelta(minutes=closed_min_ago)))
    d.update(kw)
    return d


def label(cid, min_ago, history=()):
    return {"chain_id": cid, "label_source": "human", "labeled_at": iso(NOW - timedelta(minutes=min_ago)),
            "@timestamp": iso(NOW - timedelta(hours=5)),
            "label_history": [{"label_source": "human", "labeled_at": iso(NOW - timedelta(minutes=m))}
                              for m in history]}


def test_pe_severitate_cu_p50_p95_si_termene_depasite():
    cs = [case("c1", "critical", 100, closed_min_ago=90),          # privit dupa 10 min: in termen
          case("c2", "critical", 100, closed_min_ago=40),          # 60 min > 30: depasit
          case("c3", "critical", 20),                              # neprivit, 20 < 30: in asteptare
          case("c4", "critical", 45),                              # neprivit, 45 >= 30: depasit
          case("h1", "high", 300),                                 # eticheta pe verdict dupa 60 min
          case("l1", "low", 60)]
    vs = [label("h1", 240), {"chain_id": "h1", "label_source": "model", "labeled_at": iso(NOW - timedelta(minutes=299))}]
    out = M.case_first_look(cs, vs, NOW, START, END, SLA)
    assert out["case_first_look_available"] is True
    assert out["case_first_look_critical_n"] == 4 and out["case_first_look_critical_looked"] == 2
    assert out["case_first_look_critical_pending"] == 2 and out["case_first_look_critical_breached"] == 2
    assert out["case_first_look_critical_s_p50"] == 2100.0          # (600 + 3600) / 2
    assert out["case_first_look_critical_s_p95"] == 3450.0          # 600 + 0.95 * 3000
    assert out["case_first_look_critical_sla_min"] == 30
    assert out["case_first_look_high_looked"] == 1 and out["case_first_look_high_s_p50"] == 3600.0
    assert out["case_first_look_high_breached"] == 0
    assert out["case_first_look_low_pending"] == 1 and out["case_first_look_low_breached"] == 0
    assert out["case_first_look_medium_n"] == 0 and out["case_first_look_medium_s_p50"] is None
    assert out["case_first_look_n"] == 6 and out["case_first_look_breached"] == 2


def test_prima_privire_e_cea_mai_veche_dintre_eticheta_si_inchidere():
    cs = [case("c1", "high", 200, state="closed", closed_min_ago=10)]
    vs = [label("c1", 50, history=[150]), label("c1", 120)]       # cea mai veche: 150 min in urma
    out = M.case_first_look(cs, vs, NOW, START, END, SLA)
    assert out["case_first_look_high_s_p50"] == 3000.0              # 200 - 150 = 50 min
    # o eticheta dinaintea deschiderii cazului nu e prima privire pe acest caz
    out = M.case_first_look([case("c2", "high", 30)], [label("c2", 60)], NOW, START, END, SLA)
    assert out["case_first_look_high_pending"] == 1


def test_doar_cazurile_ajunse_la_om_si_din_fereastra():
    cs = [case("o1", "critical", 100, state="open"), case("i1", "critical", 100, state="investigating"),
          case("old", "critical", 60 * 30),                         # deschis inainte de fereastra
          case("bad", "critical", 10, opened_at="nu-e-data"), "nu-e-dict",
          case("x", "necunoscuta", 600)]                            # severitate necunoscuta -> medium
    out = M.case_first_look(cs, [], NOW, START, END, SLA)
    assert out["case_first_look_n"] == 1 and out["case_first_look_medium_n"] == 1
    assert out["case_first_look_medium_breached"] == 1              # 600 >= 480


def test_termenele_vin_din_aceeasi_sursa_ca_coada(monkeypatch):
    monkeypatch.setenv("SOC_SLA_CRITICAL_MIN", "60")
    out = M.case_first_look([case("c4", "critical", 45)], [], NOW, START, END)
    assert out["case_first_look_critical_sla_min"] == 60 and out["case_first_look_critical_breached"] == 0
    q = C.queue_priority(case("c4", "critical", 45), NOW, C.sla_minutes())
    assert q["sla_state"] != "breached"                             # aceeasi decizie ca pagina /cases


def test_soc_cases_indisponibil_nu_devine_zero():
    assert M.case_first_look(None, [], NOW, START, END, SLA) == {"case_first_look_available": False}
    docs = M.compute([], [], [], NOW, 1, cases_docs=None)
    tot = next(d for d in docs if d["tier"] == "all")
    assert tot["case_first_look_available"] is False and "case_first_look_n" not in tot
    assert all("case_first_look_available" not in d for d in docs if d["tier"] != "all")
    tot = next(d for d in M.compute([], [], [], NOW, 1, cases_docs=[]) if d["tier"] == "all")
    assert tot["case_first_look_available"] is True and tot["case_first_look_n"] == 0


class FakeES:
    def __init__(self, cases=None, fail=False):
        self.cases, self.fail, self.indexed, self.queries = cases or [], fail, [], []

    def search(self, index, **kw):
        self.queries.append((index, kw))
        if index == C.INDEX:
            if self.fail:
                raise RuntimeError("403")
            return {"hits": {"hits": [{"_source": c} for c in self.cases]}}
        return {"hits": {"hits": []}}

    def index(self, index, document):
        self.indexed.append((index, document))


def test_scris_in_soc_metrics_prin_calea_existenta():
    w, r = FakeES(), FakeES(cases=[case("c4", "critical", 45)])
    docs = M.compute_and_write(w, NOW, 1, cases_es=r)
    assert [i for i, _ in w.indexed] == [M.METRICS_IDX] * 3
    tot = next(d for _, d in w.indexed if d["tier"] == "all")
    assert tot["case_first_look_critical_breached"] == 1 and docs[-1] is tot
    (idx, kw), = r.queries
    assert idx == "soc-cases" and kw["query"] == {"range": {"opened_at": {"gte": iso(NOW - timedelta(days=1))}}}
    # verdictele aduc si chain_id (legatura cu cazul)
    v = next(kw for i, kw in w.queries if i == M.VERDICTS_IDX)
    assert "chain_id" in v["source"]
    # citirea cazurilor esuata: instantaneul se scrie oricum, fara metrica
    w2 = FakeES()
    M.compute_and_write(w2, NOW, 1, cases_es=FakeES(fail=True))
    tot = next(d for _, d in w2.indexed if d["tier"] == "all")
    assert tot["case_first_look_available"] is False


def test_fara_cheie_de_citire_metrica_lipseste(monkeypatch):
    monkeypatch.delenv("ES_READER_API_KEY", raising=False)
    assert M._cases_client() is None and M.fetch_cases(None, NOW) is None


def test_prima_privire_pe_verdict_neschimbata():
    vs = [label("c1", 60, history=[120])]
    assert M.time_to_first_look_s(vs) == [(5 * 60 - 120) * 60.0]
    assert M.time_to_first_look_s([{"label_source": "model", "labeled_at": iso(NOW), "@timestamp": iso(NOW)}]) == []

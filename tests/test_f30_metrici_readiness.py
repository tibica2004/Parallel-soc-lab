"""Faza 30 (metrici): readiness c5 numara si alertele `unit_stale`, alaturi de orchestrator_stalled /
orchestrator_failing / orchestrator_degraded / llm_tunnel_down."""
from datetime import datetime, timezone

from elasticlab.ops import absence_check as A
from elasticlab.ops import readiness as R

NOW = datetime(2026, 12, 4, 6, 15, tzinfo=timezone.utc)


def test_tipurile_numarate_sunt_cele_emise_de_absence_check():
    emitted = {k.value for k in A.IntegrityKind}
    assert set(R.C5_KINDS) <= emitted and set(R.C5_STALE_KINDS) <= emitted
    assert {"orchestrator_failing", "orchestrator_degraded", "orchestrator_stalled"} <= set(R.C5_KINDS)
    assert R.C5_STALE_KINDS == ("unit_stale",)
    assert not set(R.C5_KINDS) & set(R.C5_STALE_KINDS)


def test_unit_stale_pica_criteriul_si_apare_in_motiv():
    c = R.c5(0, 1000, 0, n_stale=2)
    assert c.passed is False and c.value == 2.0 and "2 alerte unit_stale" in c.reason
    c = R.c5(1, 1000, 0, n_stale=2)
    assert c.passed is False and c.value == 3.0
    assert R.c5(0, 1000, 0, n_stale=0).passed is True
    assert "unit_stale" not in R.c5(0, n_stale=0).reason


def test_necalculabil_nu_e_trecut():
    c = R.c5(0, 1000, 0, n_stale=None)
    assert c.passed is False and c.value is None and "necalculabil" in c.reason
    assert R.c5(None, n_stale=0).passed is False


def test_apelurile_vechi_raman_valabile():
    # semnatura de dinainte (fara n_stale): ca in faza 29
    assert R.c5(0, 1000, 5).passed is True
    assert R.c5(2, 1000, 0).passed is False


def test_interogarea_unit_stale_parametrizata_si_in_fereastra():
    q = R.c5_stale_query(NOW)["bool"]["filter"]
    assert {"term": {"type.keyword": "integrity_alert"}} in q
    assert {"terms": {"kind.keyword": ["unit_stale"]}} in q
    assert q[1] == {"range": {"@timestamp": {"gte": (NOW - R.WINDOW).isoformat()}}}


class FakeES:
    """Doar ce atinge c5: count pe soc-incidents (doua interogari) si search pe soc-metrics."""
    def __init__(self, n_inc=0, n_stale=0, stale_error=False):
        self.n_inc, self.n_stale, self.stale_error = n_inc, n_stale, stale_error

    def count(self, index, query):
        flt = str(query)
        if "unit_stale" in flt:
            if self.stale_error:
                raise RuntimeError("403")
            return {"count": self.n_stale}
        if "orchestrator_failing" in flt:
            return {"count": self.n_inc}
        return {"count": 0}

    def search(self, **kw):
        raise RuntimeError("nu e testat aici")


def _c5(es, monkeypatch):
    monkeypatch.setattr(R, "_es", lambda var: es)
    return next(c for c in R.evaluate(NOW).criteria if c.id == "c5")


def test_evaluate_numara_unit_stale(monkeypatch):
    assert _c5(FakeES(0, 0), monkeypatch).passed is True
    c = _c5(FakeES(0, 3), monkeypatch)
    assert c.passed is False and c.value == 3.0
    c = _c5(FakeES(0, 0, stale_error=True), monkeypatch)
    assert c.passed is False and "necalculabil" in c.reason

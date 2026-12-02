"""Valul 2 (operare): soc-cases cu control de concurenta optimist — inchiderea omului nu se pierde
sub un verdict al orchestratorului, un caz inchis nu e redeschis de o scriere veche, nicio scriere
oarba; prioritatea cozii omului (functie pura); scrierile omului cu refresh=wait_for; citirea
grupurilor pentru cifre fara documente intregi."""
from datetime import datetime, timedelta, timezone

import pytest
from elasticsearch import ConflictError, NotFoundError

from elasticlab.contracts.schemas import ActionType, EntityType, EscalationReason, Verdict
from elasticlab.eval.labeling import build_bucket_override, build_bucket_vote
from elasticlab.store import buckets as BK
from elasticlab.store import cases as C
from elasticlab.store import writer as W

T0 = datetime(2026, 12, 2, 12, 0, tzinfo=timezone.utc)
CID = "11111111-1111-4111-8111-111111111111"
BID = "b" + "1" * 24


def _meta(status):
    return type("M", (), {"status": status})()


class ES:
    """Un index cu semantica reala a scrierii conditionate: create esueaza daca exista, if_seq_no
    esueaza daca documentul s-a schimbat. `before_write` ruleaza inaintea fiecarei scrieri (acolo
    testele strecoara scrierea concurenta)."""

    def __init__(self):
        self.docs, self.seq, self.calls, self.before_write = {}, {}, [], None

    def get(self, index, id):
        if id not in self.docs:
            raise NotFoundError("nf", meta=_meta(404), body={})
        return {"_source": dict(self.docs[id]), "_seq_no": self.seq[id], "_primary_term": 1}

    def put(self, id, doc):                 # scrierea "celuilalt" (fara control: e deja castigatoare)
        self.docs[id] = doc
        self.seq[id] = self.seq.get(id, 0) + 1

    def index(self, index, id, document, if_seq_no=None, if_primary_term=None, op_type=None, refresh=None):
        hook, self.before_write = self.before_write, None
        if hook:
            hook()
        self.calls.append({"index": index, "op_type": op_type, "if_seq_no": if_seq_no, "refresh": refresh})
        assert op_type == "create" or if_seq_no is not None, "scriere oarba"
        if (op_type == "create" and id in self.docs) or (if_seq_no is not None and self.seq.get(id) != if_seq_no):
            raise ConflictError("conflict", meta=_meta(409), body={})
        self.put(id, document)

    def search(self, **k):
        self.calls.append(k)
        rows = list(self.docs.values())[:k["size"]]
        return {"hits": {"total": {"value": len(self.docs)}, "hits": [{"_source": d} for d in rows]}}


def _v(cls="suspicious", conf=70, inv="inv-1"):
    return Verdict(investigation_id=inv, source_path="fast", chain_id=CID, entity_type=EntityType.HOST,
                   entity_id="web-prod", classification=cls, confidence=conf, rarity_score=1.0,
                   mitre_techniques=[], proposed_action=ActionType("escalate_human"), model_id="m")


def _upsert(es, v=None, at=T0):
    return C.upsert_from_verdict(es, v or _v(), 1, at, host="web-prod", origin="tier1_alert", rule_name="R",
                                 alert_ids=["a1"], reasons=[EscalationReason.SUSPICIOUS], escalate=True, plan=None)


@pytest.fixture(autouse=True)
def _fara_pauze(monkeypatch):
    monkeypatch.setattr(C, "RMW_BACKOFF_S", 0)
    monkeypatch.setattr(W, "RMW_BACKOFF_S", 0)


# ---------------- scriere pierduta ----------------

def test_inchiderea_omului_intre_citirea_si_scrierea_orchestratorului_nu_se_pierde():
    es = ES()
    _upsert(es)
    human = C.close_by_human(C.load(es, CID), C.CloseReason.false_positive, "admin cunoscut", T0)
    es.before_write = lambda: es.put(CID, human.model_dump(mode="json"))     # omul inchide in fereastra
    r = _upsert(es, _v("malicious", 95, "inv-2"), T0 + timedelta(minutes=1))
    d = es.docs[CID]
    assert d["state"] == "closed" and d["closed_by"] == "human" and d["close_reason"] == "false_positive"
    assert d["close_notes"] == "admin cunoscut" and [x["investigation_id"] for x in d["verdicts"]] == ["inv-1", "inv-2"]
    assert r.state is C.CaseState.closed                 # verdictul s-a adaugat, cazul NU s-a redeschis


def test_verdictul_orchestratorului_intre_citirea_si_scrierea_omului_nu_se_pierde():
    es = ES()
    _upsert(es)

    def orchestrator():
        _upsert(es, _v("malicious", 95, "inv-2"), T0 + timedelta(minutes=1))
    es.before_write = orchestrator
    rec, closed_now = C.close(es, CID, C.CloseReason.true_positive, "confirmat", T0 + timedelta(minutes=2))
    d = es.docs[CID]
    assert closed_now and rec.state is C.CaseState.closed and d["state"] == "closed"
    assert [x["investigation_id"] for x in d["verdicts"]] == ["inv-1", "inv-2"]
    assert es.calls[-1]["refresh"] == "wait_for"         # inchiderea se vede la urmatoarea lista
    # a doua inchidere: prima ramane, nimic scris
    n = len(es.calls)
    rec2, again = C.close(es, CID, C.CloseReason.duplicate, "", T0 + timedelta(hours=1))
    assert not again and rec2.close_reason is C.CloseReason.true_positive and len(es.calls) == n
    assert C.close(es, "22222222-2222-4222-8222-222222222222", C.CloseReason.duplicate, "", T0) == (None, False)


def test_doua_deschideri_simultane_nu_se_calca():
    es = ES()
    other = C.record_verdict(C.open_case(CID, "web-prod", "tier1_alert", T0, "R0", ["a0"]), _v(inv="inv-0"), 1, T0)
    es.before_write = lambda: es.put(CID, other.model_dump(mode="json"))
    r = _upsert(es)
    assert es.calls[0]["op_type"] == "create" and es.calls[1]["if_seq_no"] == 1
    assert [x.investigation_id for x in r.verdicts] == ["inv-0", "inv-1"] and r.alert_ids == ["a0", "a1"]
    assert all(c["refresh"] is None for c in es.calls)   # calea orchestratorului nu asteapta refresh


def test_conflict_la_fiecare_incercare_ridica_si_nu_scrie_orb():
    es = ES()
    _upsert(es)
    before = dict(es.docs[CID])

    class Mereu(ES):
        def index(self, **k):
            self.calls.append(k)
            raise ConflictError("conflict", meta=_meta(409), body={})
    bad = Mereu()
    bad.docs, bad.seq = es.docs, es.seq
    with pytest.raises(RuntimeError):
        _upsert(bad, _v(inv="inv-9"))
    assert len(bad.calls) == C.RMW_RETRIES and es.docs[CID] == before
    with pytest.raises(RuntimeError):
        C.close(bad, CID, C.CloseReason.duplicate, "", T0)


def test_documentul_stricat_isi_pastreaza_inchiderea_omului():
    es = ES()
    es.put(CID, {"case_id": CID, "camp_vechi": 1, "state": "closed", "closed_by": "human",
                 "closed_at": "2026-12-01T10:00:00Z", "close_reason": "benign_confirmed", "close_notes": "ok"})
    r = _upsert(es)
    assert r.state is C.CaseState.closed and r.closed_by == "human" and r.close_reason is C.CloseReason.benign_confirmed
    assert es.docs[CID]["close_notes"] == "ok" and "camp_vechi" not in es.docs[CID]
    # inchis de om, dar inchiderea nu se poate citi: nu se suprascrie nimic
    es2 = ES()
    es2.put(CID, {"case_id": CID, "camp_vechi": 1, "state": "closed", "closed_by": "human"})
    with pytest.raises(ValueError):
        _upsert(es2)
    assert es2.calls == [] and es2.docs[CID]["camp_vechi"] == 1
    # stricat si neinchis: se deschide unul nou peste el (ca inainte), conditionat
    es3 = ES()
    es3.put(CID, {"case_id": "x", "camp_necunoscut": 1})
    assert _upsert(es3).state is C.CaseState.escalated and es3.calls[0]["if_seq_no"] == 1


def test_scriitorul_de_cazuri_nu_are_cale_oarba():
    es = ES()
    W.write_case(es, CID, {"case_id": CID})
    assert es.calls[0]["op_type"] == "create"
    with pytest.raises(ConflictError):
        W.write_case(es, CID, {"case_id": CID})           # exista deja: fara seq_no nu se suprascrie
    W.write_case(es, CID, {"case_id": CID, "x": 1}, seq_no=1, primary_term=1, refresh="wait_for")
    assert es.calls[-1] == {"index": "soc-cases", "op_type": None, "if_seq_no": 1, "refresh": "wait_for"}
    assert not hasattr(C, "save")                        # vechea scriere oarba nu mai exista


# ---------------- scrierile omului: vizibile imediat ----------------

def _bucket(es):
    es.put(BID, {"bucket_id": BID, "pipeline": "executie_web", "dp_version": 1, "values": {}, "count": 1,
                 "votes": [], "consensus": "none"})


def test_votul_si_decizia_asteptata_asteapta_refresh_iar_observarea_nu():
    from elasticlab.contracts.learning import BucketKey, CascadeDecision
    es = ES()
    _bucket(es)
    W.add_bucket_vote(es, BID, build_bucket_vote("ana", "benign", "", T0))
    W.set_bucket_override(es, BID, build_bucket_override("sef", "attack", "", T0), at=T0)
    W.add_bucket_vote(es, BID, build_bucket_vote("dan", "benign", "", T0), refresh=None)
    W.set_bucket_tier2(es, BID, summary="x", chain_id=None, at=T0)
    assert [c["refresh"] for c in es.calls] == ["wait_for", "wait_for", None, None]
    import inspect
    assert "refresh" not in inspect.signature(W.observe_bucket).parameters   # calea de volum: fara
    assert BucketKey and CascadeDecision


# ---------------- citirea pentru cifre ----------------

def test_listing_info_filtru_de_campuri_si_plafon_explicit():
    es = ES()
    for i in range(5):
        es.put(f"b{i:024d}", {"bucket_id": f"b{i:024d}"})
    rows, info = BK.listing_info(es, "executie_web", "all", size=3, aggregate=True)
    q = es.calls[-1]
    assert q["source"] == BK.AGGREGATE_SOURCE and q["track_total_hits"] is True
    assert not {"examples", "tier2_summary", "values", "override_history"} & set(q["source"]["includes"])
    assert len(rows) == 3 and info == {"total": 5, "fetched": 3, "limit": 3, "truncated": True}
    rows, info = BK.listing_info(es, None, "decided", size=10)
    assert "source" not in es.calls[-1] and info["truncated"] is False and len(rows) == 5
    assert BK.listing(es, None, "all", size=2) == rows[:2]


# ---------------- prioritatea cozii omului ----------------

def _case(cid_n, sev="medium", opened=T0, **k):
    return {"case_id": f"{cid_n:08x}-0000-4000-8000-000000000000", "severity": sev, "state": "escalated",
            "opened_at": opened.isoformat(), "updated_at": opened.isoformat(), "current_tier": 1,
            "escalation_reasons": []} | k


def test_prioritatea_severitate_motive_critice_nivel_varsta():
    now = T0 + timedelta(hours=10)
    docs = [
        _case(1, "low", T0 - timedelta(days=30)),                         # vechi dar mic: ultimul
        _case(2, "high", T0),
        _case(3, "critical", T0 + timedelta(hours=9)),                     # critic nou
        _case(4, "critical", T0),                                          # critic vechi
        _case(5, "critical", T0 + timedelta(hours=9), escalation_reasons=["honeytoken", "low_confidence"]),
        _case(6, "high", T0, current_tier=2),
        _case(7, "high", T0 - timedelta(hours=1)),
    ]
    got = [int(d["case_id"][:8], 16) for d in C.sort_queue(docs, now)]
    assert got == [5, 4, 3, 6, 7, 2, 1]
    assert got == [int(d["case_id"][:8], 16) for d in C.sort_queue(list(reversed(docs)), now)]   # determinist
    assert all("_prio" not in d for d in docs)                           # intrarea nu e modificata


def test_starea_termenului_si_documentele_stricate():
    sla = {"critical": 30, "high": 120, "medium": 480, "low": 1440}
    p = lambda d, mins: C.queue_priority(d, T0 + timedelta(minutes=mins), sla)   # noqa: E731
    assert p(_case(1, "critical"), 10)["sla_state"] == "ok"
    assert p(_case(1, "critical"), 23)["sla_state"] == "warning"          # 75% din 30
    assert p(_case(1, "critical"), 30)["sla_state"] == "breached"
    assert p(_case(1, "high"), 30) | {"sort_key": 0} == {"severity": "high", "critical": 0, "age_min": 30,
                                                          "sla_min": 120, "sla_state": "ok", "sort_key": 0}
    assert p(_case(1, "critical", state="closed"), 999)["sla_state"] == "closed"
    # documente vechi / stricate: nu ridica, severitate necunoscuta = medium, varsta necunoscuta in fata
    for bad in ({}, None, {"severity": "urgent", "opened_at": "ieri", "escalation_reasons": "x", "current_tier": "2"},
                {"opened_at": None, "updated_at": 5}):
        r = C.queue_priority(bad, T0)
        assert r["severity"] == "medium" and r["age_min"] is None and r["sla_state"] == "unknown"
    naive = _case(1, "low", opened=datetime(2026, 12, 2, 11, 0))            # fara fus = UTC
    assert C.queue_priority(naive, T0)["age_min"] == 60
    assert C.queue_priority(_case(1, opened=T0 + timedelta(hours=1)), T0)["age_min"] == 0   # ceas in urma
    # fara opened_at: varsta de la updated_at
    d = _case(1); d.pop("opened_at")
    assert C.queue_priority(d, T0 + timedelta(minutes=5))["age_min"] == 5
    unknown_first = C.sort_queue([_case(1, "high"), {"case_id": "z", "severity": "high"}], T0)
    assert unknown_first[0]["case_id"] == "z"


def test_termenele_din_mediu_cu_implicite_la_valori_gresite():
    assert C.sla_minutes({}) == {"critical": 30, "high": 120, "medium": 480, "low": 1440}
    env = {"SOC_SLA_CRITICAL_MIN": "15", "SOC_SLA_HIGH_MIN": "abc", "SOC_SLA_MEDIUM_MIN": "0",
           "SOC_SLA_LOW_MIN": "99999999999"}
    assert C.sla_minutes(env) == {"critical": 15, "high": 120, "medium": 480, "low": 1440}
    assert C.sla_minutes({"SOC_SLA_LOW_MIN": " 60 "})["low"] == 60 and C.sla_minutes({"SOC_SLA_LOW_MIN": "-5"})["low"] == 1440

"""Faza 30 (metrici): _id determinist si pentru verdictele LENT (findings de sweep, calea lenta).
O reluare dupa un audit cazut inlocuieste verdictul orfan (acelasi _id), nu il dubleaza; o reaparitie
dupa expirarea cheii "vazute" e document nou; verdictul modelului nu inlocuieste escaladarea scrisa
de cod cand modelul era cazut. Tier 2 (TIER2) ramane cu _id aleator, ca inainte."""
import hashlib
import types
from datetime import datetime, timedelta, timezone

import pytest
from elasticsearch import ConflictError

from elasticlab.apps import orchestrator as O
from elasticlab.contracts.schemas import EntityType, RarityFinding, Verdict
from elasticlab.store import writer
from modswap import swap_module

T0 = datetime(2026, 12, 4, 10, 0, tzinfo=timezone.utc)


def _meta(status):
    return type("M", (), {"status": status})()


def finding(at=T0, child="id"):
    return RarityFinding(kind="new_parent_child", entity_type=EntityType.HOST, entity_id="web-prod",
                         detail={"parent": "dash", "child": child}, rarity_score=1.0, observed_at=at)


# ---------------- cheia, pura ----------------

def test_cheia_e_determinista_in_fereastra_si_noua_dupa_expirare():
    k = O.dedup_key_finding(finding())
    a = O.finding_doc_key(k, T0, "ok", ttl_hours=24)
    assert a == O.finding_doc_key(k, T0 + timedelta(minutes=10), "ok", ttl_hours=24)    # reluarea
    assert a.startswith("lent|finding|web-prod|dash|id|")
    # o reaparitie dupa expirarea din `seen` (>= ttl) cade intotdeauna in alta fereastra
    for dt in (timedelta(hours=24), timedelta(hours=30), timedelta(days=8)):
        assert O.finding_doc_key(k, T0 + dt, "ok", ttl_hours=24) != a
    assert O.finding_doc_key(k, T0, "model_unavailable", ttl_hours=24) != a              # alt rezultat
    assert O.finding_doc_key(O.dedup_key_finding(finding(child="sh")), T0, "ok", ttl_hours=24) != a
    # ora fara fus = UTC; ttl invalid -> o zi
    assert O.finding_doc_key(k, T0.replace(tzinfo=None), "ok", 24) == a
    assert O.finding_doc_key(k, T0, "ok", ttl_hours=0) == O.finding_doc_key(k, T0, "ok", ttl_hours=24)


def test_fara_observed_at_foloseste_acum():
    k = "finding|x"
    now = datetime.now(timezone.utc)
    assert O.finding_doc_key(k, None, "ok", 24) == O.finding_doc_key(k, now, "ok", 24)


# ---------------- capat la capat pe un Elasticsearch fals ----------------

class OnceES:
    """create / inlocuire conditionata ca writer._put_once; auditul poate cadea la cerere."""
    def __init__(self, fail_audits=0):
        self.docs, self.fail_audits, self.n = {}, fail_audits, 0

    def index(self, index, document, id=None, op_type=None, if_seq_no=None, if_primary_term=None):
        if index == writer.AUDIT_IDX and self.fail_audits:
            self.fail_audits -= 1
            raise ConnectionError("soc-audit cazut")
        if id is None:
            self.n += 1
            id = f"auto-{self.n}"
        cur = self.docs.get((index, id))
        if op_type == "create" and cur is not None:
            raise ConflictError("exista", _meta(409), {})
        if if_seq_no is not None and cur[0] != if_seq_no:
            raise ConflictError("versiune", _meta(409), {})
        self.docs[(index, id)] = ((cur[0] + 1) if cur else 0, dict(document))

    def get(self, index, id):
        sq, d = self.docs[(index, id)]
        return {"_source": dict(d), "_seq_no": sq, "_primary_term": 1}

    def of(self, index):
        return {i: d for (ix, i), (_, d) in self.docs.items() if ix == index}


@pytest.fixture
def es(monkeypatch):
    e = OnceES()
    monkeypatch.setattr(O, "WRITER", e)
    monkeypatch.setattr(O, "PROMPT_SET", "test")
    monkeypatch.setattr(O, "_upsert_case", lambda *a, **k: None)
    monkeypatch.setattr(O, "show", lambda *a, **k: None)
    monkeypatch.setattr(O, "finding_pair_refs", lambda f: [])
    monkeypatch.setattr(O.notify, "maybe_notify_escalation", lambda *a, **k: None)
    monkeypatch.setattr(O, "_checkpoint_seen", lambda seen: None)
    return e


def _model(monkeypatch, cls="benign"):
    v = Verdict(investigation_id="11111111-1111-4111-8111-111111111111", source_path="hunt",
                entity_type="host", entity_id="web-prod", classification=cls, confidence=90,
                rarity_score=1.0, model_id="m")
    swap_module(monkeypatch, "elasticlab.tier2.hunt_path", types.SimpleNamespace(build_hunt_path=lambda: types.SimpleNamespace(
        invoke=lambda inp, config=None: {"verdict": v, "narrative": "n"})))


def test_reluarea_dupa_audit_cazut_nu_dubleaza_verdictul(es, monkeypatch):
    _model(monkeypatch)
    f = finding()
    seen = O.BoundedSeen()
    es.fail_audits = 1
    O.process_findings([f], seen, limit=5)                 # verdict scris, auditul cade
    assert O.dedup_key_finding(f) not in seen and len(es.of(writer.VERDICTS_IDX)) == 1
    O.process_findings([finding(at=T0 + timedelta(minutes=4))], seen, limit=5)   # sweep-ul urmator
    v, a = es.of(writer.VERDICTS_IDX), es.of(writer.AUDIT_IDX)
    assert len(v) == 1 and len(a) == 1 and set(v) == set(a)                       # acelasi _id
    want = hashlib.sha256(O.finding_doc_key(O.dedup_key_finding(f), T0, "ok").encode()).hexdigest()[:40]
    assert set(v) == {want}
    assert O.dedup_key_finding(f) in seen


def test_modelul_cazut_apoi_verdictul_modelului_raman_doua_documente(es, monkeypatch):
    f = finding()
    seen = O.BoundedSeen()
    O.process_findings([f], seen, limit=5, model_ok=False)
    O.process_findings([finding(at=T0 + timedelta(minutes=4))], seen, limit=5, model_ok=False)
    # reluarile cu acelasi esec se strang intr-un singur document (inainte: unul la fiecare sweep)
    v = es.of(writer.VERDICTS_IDX)
    assert len(v) == 1 and next(iter(v.values()))["model_id"] == "none"
    _model(monkeypatch)
    O.process_findings([finding(at=T0 + timedelta(minutes=8))], seen, limit=5, model_ok=True)
    v = es.of(writer.VERDICTS_IDX)
    assert len(v) == 2 and sorted(d["model_id"] for d in v.values()) == ["m", "none"]
    assert len(es.of(writer.AUDIT_IDX)) == 2


def test_verdictul_etichetat_de_om_nu_se_suprascrie_la_reluare(es, monkeypatch):
    _model(monkeypatch)
    f = finding()
    es.fail_audits = 1
    O.process_findings([f], O.BoundedSeen(), limit=5)
    (vid, doc), = es.of(writer.VERDICTS_IDX).items()
    es.docs[(writer.VERDICTS_IDX, vid)] = (7, {**doc, "ground_truth": "benign", "label_source": "human"})
    O.process_findings([f], O.BoundedSeen(), limit=5)
    assert es.of(writer.VERDICTS_IDX)[vid]["label_source"] == "human"


def test_peste_buget_are_id_determinist_propriu(es, monkeypatch):
    _model(monkeypatch)
    fs = [finding(child=c) for c in ("a", "b")]
    O.process_findings(fs, O.BoundedSeen(), limit=1)
    v = es.of(writer.VERDICTS_IDX)
    want = hashlib.sha256(O.finding_doc_key(O.dedup_key_finding(fs[1]), T0, "over_budget").encode()).hexdigest()[:40]
    assert len(v) == 2 and want in v


def test_tier2_ramane_cu_id_aleator(es, monkeypatch):
    seen_keys = []
    real = O._record
    monkeypatch.setattr(O, "_record", lambda *a, **k: (seen_keys.append(k.get("doc_key")), real(*a, **k))[1])
    O.HuntRunner(model_ok=False).run({"case": None}, "TIER2", "e", "web-prod")
    assert seen_keys == [None]
    assert all(i.startswith("auto-") for i in es.of(writer.VERDICTS_IDX))

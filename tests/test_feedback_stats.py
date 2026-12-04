"""Faza 27 (apropierea de Arcanna): starile grupurilor, acordul analistilor (AGS), consecventa
analistului (ACS), decizia asteptata, confirmat/schimbat, acoperirea, timpul economisit. Functii pure."""
from datetime import datetime, timezone

from elasticlab.core import feedback_stats as FS
from elasticlab.eval.labeling import build_bucket_override, build_bucket_vote
from elasticlab.store import writer as W

NOW = datetime(2026, 12, 2, 12, 0, tzinfo=timezone.utc)
B1, B2, B3, B4 = ("b" + c * 24 for c in "1234")


def v(user, label, at="2026-12-01T10:00:00+00:00"):
    return {"user": user, "label": label, "at": at, "label_source": "human", "notes": ""}


def doc(bid, consensus="none", votes=(), **k):
    return {"bucket_id": bid, "pipeline": "executie_web", "dp_version": 1, "count": 10,
            "consensus": consensus, "votes": list(votes), **k}


def test_acordul_analistilor_pe_ultimul_vot_al_fiecaruia():
    assert FS.agreement_score([]) is None
    assert FS.agreement_score([v("ana", "attack")]) == 1.0
    assert FS.agreement_score([v("ana", "attack"), v("dan", "benign")]) == 0.5
    # ana se razgandeste: conteaza doar ultimul ei vot
    votes = [v("ana", "attack"), v("dan", "benign"), v("ion", "benign"),
             v("ana", "benign", "2026-12-01T11:00:00+00:00")]
    assert FS.agreement_score(votes) == 1.0
    assert FS.agreement_score([v("ana", "attack"), v("dan", "benign"), v("ion", "benign")]) == 0.6667


def test_starea_grupului_fata_de_baza_de_cunostinte():
    kb = {B1: "benign", B2: "benign"}
    assert FS.bucket_state(doc(B3), kb) == "new"
    assert FS.bucket_state(doc(B3, "tie"), kb) == "new"
    assert FS.bucket_state(doc(B3, "attack"), kb) == "analyzed"
    assert FS.bucket_state(doc(B1, "benign"), kb) == "in_kb"
    assert FS.bucket_state(doc(B2, "attack"), kb) == "analyzed_with_updates"   # omul s-a razgandit
    assert FS.bucket_state(doc(B2, "tie"), kb) == "analyzed_with_updates"
    assert FS.bucket_state(doc(B1, "benign"), None) == "analyzed"               # fara model
    # faza 29: baza de cunostinte a unui model vechi (attack/benign) se citeste ca decizii
    assert FS.kb_of({"labeled": [[B1, ["a"], "benign"]]}) == {B1: "drop"} and FS.kb_of(None) == {}


def test_decizia_asteptata_bate_votul_majoritar_si_doar_etichetele_valide():
    # faza 29: decizia asteptata se intoarce ca decizie (attack -> escalate, benign -> drop)
    assert FS.effective_consensus("benign", "attack") == "escalate"
    assert FS.effective_consensus("tie", "benign") == "drop"
    assert FS.effective_consensus("benign", None) == "benign"
    assert FS.effective_consensus("benign", "malicious") == "benign"


def test_confirmat_schimbat_numara_doar_grupurile_decise_de_om():
    docs = [doc(B1, "benign", system={"decision": "benign"}), doc(B2, "attack", system={"decision": "benign"}),
            doc(B3, "attack", system={"decision": "uncertain"}), doc(B4, "none", system={"decision": "attack"})]
    assert FS.changed_confirmed(docs) == {"confirmed": 1, "changed": 1, "undecided": 1, "confirmed_rate": 0.5}
    assert FS.changed_confirmed([])["confirmed_rate"] is None


def test_acoperirea_si_timpul_economisit():
    docs = [doc(B1, "benign", cascade_closed=3, system={"confidence": 97, "outlier": False}),
            doc(B2, "attack", override={"user": "sef"}, system={"confidence": 40, "outlier": True}),
            doc(B3, "tie"), doc(B4)]
    c = FS.coverage(docs, {B1: "benign"})
    assert c["buckets"] == 4 and c["decided"] == 2 and c["coverage"] == 0.5 and c["alert_coverage"] == 0.5
    # faza 29: numaratoarea e pe decizii; documentele vechi attack/benign intra la escalate/drop
    assert c["labels"] == {"escalate": 1, "drop": 1, "investigate": 0, "tie": 1, "none": 1}
    assert c["states"] == {"new": 2, "analyzed": 1, "in_kb": 1, "analyzed_with_updates": 0}
    assert c["cascade_closed"] == 3 and c["overridden"] == 1 and c["outliers"] == 1 and c["low_confidence"] == 1
    assert FS.time_saved_minutes(3, 10) == 30 and FS.time_saved_minutes(-1, 10) == 0
    assert FS.accuracy({"tp": 4, "fp": 1, "fn": 0, "tn": 5}) == 0.9 and FS.accuracy(None) is None


def test_consecventa_analistului_doar_pe_grupuri_judecate_de_altcineva():
    docs = [doc(B1, "benign", [v("ana", "benign"), v("dan", "benign"), v("ion", "attack")]),
            doc(B2, "attack", [v("ana", "attack")]),                                  # singura: nu se judeca
            doc(B3, "attack", [v("ion", "benign")], override={"user": "sef", "label": "attack"})]
    rows = {r["user"]: r for r in FS.analysts(docs)}
    assert rows["ana"]["votes"] == 2 and rows["ana"]["judged"] == 1 and rows["ana"]["acs"] == 1.0
    assert rows["ion"]["judged"] == 2 and rows["ion"]["acs"] == 0.0
    assert rows["dan"]["acs"] == 1.0
    d = FS.agreement_distribution(docs)
    assert d["n"] == 1 and d["bins"]["0.51-0.74"] == 1 and d["mean"] == 0.6667


def test_motivele_de_asteptare_inainte_de_reantrenare():
    kb = {B1: "benign"}
    docs = [doc(B1, "attack", [v("ana", "attack")]), doc(B2, "tie", [v("ana", "attack"), v("dan", "benign")]),
            doc(B3, "benign", [v("ana", "benign"), v("dan", "benign"), v("ion", "attack")], )]
    out = FS.retrain_blockers(docs, kb, min_change=5, min_agreement=0.7)
    assert len(out) == 4 and "doar 2 decizii" in out[0] and "egalitate" in out[2]
    assert FS.retrain_blockers([doc(B2, "attack", [v("ana", "attack")])], {}, min_change=1) == []


# ---------------- scriitorul: decizia asteptata ----------------

class FakeES:
    def __init__(self, d):
        self.d, self.seq = d, 1

    def get(self, index, id):
        from elasticsearch import NotFoundError
        if self.d is None or id != self.d["bucket_id"]:
            raise NotFoundError("nf", meta=type("M", (), {"status": 404})(), body={})
        return {"_source": dict(self.d), "_seq_no": self.seq, "_primary_term": 1}

    def index(self, index, id, document, if_seq_no=None, if_primary_term=None, op_type=None, refresh=None):
        assert index == "soc-buckets" and if_seq_no == self.seq
        self.d, self.seq = document, self.seq + 1


def test_decizia_asteptata_se_pune_se_pastreaza_la_vot_si_se_scoate():
    es = FakeES(doc(B1))
    W.add_bucket_vote(es, B1, build_bucket_vote("ana", "benign", "", NOW))
    W.add_bucket_vote(es, B1, build_bucket_vote("dan", "benign", "", NOW))
    # faza 29: in document se scrie decizia (drop / escalate), nu benign / attack
    assert es.d["consensus"] == "drop" and es.d["consensus_votes"] == "drop"
    ov = build_bucket_override("sef", "attack", "vazut in jurnale", NOW)
    assert ov["label_source"] == "human" and ov["kind"] == "override"
    W.set_bucket_override(es, B1, ov, at=NOW)
    assert es.d["consensus"] == "escalate" and es.d["consensus_votes"] == "drop"
    assert len(es.d["votes"]) == 2 and es.d["override"]["user"] == "sef"
    # un vot nou nu rastoarna decizia asteptata
    W.add_bucket_vote(es, B1, build_bucket_vote("ion", "benign", "", NOW))
    assert es.d["consensus"] == "escalate" and es.d["votes_benign"] == 3
    W.set_bucket_override(es, B1, None, at=NOW)
    assert es.d["consensus"] == "drop" and "override" not in es.d
    assert es.d["override_history"][0]["user"] == "sef"                 # istoricul ramane
    assert "ground_truth" not in es.d                                   # L2: grupul nu e verdict
    assert W.set_bucket_override(FakeES(None), B1, ov, at=NOW) is None  # grup inexistent: nimic

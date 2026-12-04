"""Faza 29 (etichete): deciziile Escalate / Drop / Investigate si aprobarea feedback-ului.

Ce se verifica aici (docs/pasi/pas-29-etichete.md):
  - tabelul deciziilor: traducerea etichetelor vechi, consensul pe trei decizii, egalitatile;
  - compatibilitatea: documentele, voturile si modelele vechi (attack / benign) se citesc corect,
    fara rescrierea indexului; configurarea surselor externe isi pastreaza hash-ul;
  - calea de verdict: DOAR Drop inchide; Escalate si Investigate escaladeaza (motive diferite);
  - clasificatorul pe trei clase (v2 pe etichete binare = v1), controlorul cel putin la fel de strict;
  - metricile pe trei clase: matricea 3x3, precizie / recall / F1, precizia cu limita Wilson;
  - aprobarea: votul "pending" nu conteaza, aprobat conteaza, respins nu, patru ochi, urma, CSRF;
  - API-ul compatibil Arcanna: cele trei decizii si etichetele vechi.
"""
import hashlib
import re
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from elasticlab.apps import label_ui
from elasticlab.contracts.learning import (DECIDED_STORED, ActiveStats, CascadeMode, CascadeStep,
                                           Consensus, ControllerInput, Decision, ExternalSourceConfig,
                                           LabeledBucket, ModelDecision, ModelRecord, ModelState,
                                           PipelinesConfig, Prediction, ShadowStats, ValidationMetrics,
                                           Vote, decision_value, is_drop, model_decision_label,
                                           to_decision)
from elasticlab.contracts.schemas import EscalationReason
from elasticlab.core import buckets as CB
from elasticlab.core import cascade as K
from elasticlab.core import classifier, controller
from elasticlab.core import feedback_stats as FS
from elasticlab.core import learning_metrics as LM
from elasticlab.eval.labeling import (VOTE_ID_RE, BucketLabelInput, LabelInput, build_bucket_override,
                                      build_bucket_vote, build_vote_review)
from elasticlab.store import buckets as B
from elasticlab.store import cases as C
from elasticlab.store import writer as W
from elasticlab.tier1.decision_source import ExternalFieldSource, external_hash
from elasticlab.tier3 import learning as L

NOW = datetime(2026, 12, 4, 12, 0, tzinfo=timezone.utc)
B1, B2, B3 = "b" + "1" * 24, "b" + "2" * 24, "b" + "3" * 24
PW = "parola-de-test-lunga"
TOKEN = "token-de-test-foarte-lung-1234567890"


# ------------------------------------------------------------------------------------------------
# tabelul deciziilor
# ------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("raw,want", [
    ("escalate", "escalate"), ("drop", "drop"), ("investigate", "investigate"),
    ("Escalate", "escalate"), (" DROP ", "drop"), ("Investigate", "investigate"),     # ca in Arcanna
    ("attack", "escalate"), ("benign", "drop"), ("ATTACK", "escalate"),              # etichetele vechi
    ("tie", None), ("none", None), ("malicious", None), ("undetermined", None), ("", None),
    (None, None), (1, None), ("x" * 50, None), (Decision.DROP, "drop"), (Consensus.ATTACK, "escalate")])
def test_traducerea_etichetelor_e_determinista(raw, want):
    assert decision_value(raw) == want
    assert is_drop(raw) is (want == "drop")


def test_enumerarile_citesc_valorile_vechi_fara_sa_le_scrie():
    assert Consensus("attack") is Consensus.ESCALATE is Consensus.ATTACK
    assert Consensus("benign") is Consensus.DROP is Consensus.BENIGN
    assert [c.value for c in Consensus] == ["escalate", "drop", "investigate", "tie", "none"]
    assert Decision("benign") is Decision.DROP
    v = Vote(user="ana", label="attack", at=NOW)
    assert v.label is Decision.ESCALATE and v.model_dump(mode="json")["label"] == "escalate" and v.counts
    with pytest.raises(ValueError):
        Vote(user="ana", label="tie", at=NOW)
    # decizia modelului in cuvintele omului (valorile ModelDecision raman cele scrise in documente)
    assert [model_decision_label(m) for m in ModelDecision] == ["drop", "escalate", "investigate", None]
    assert model_decision_label("benign") == "drop" and model_decision_label("x") is None
    assert set(DECIDED_STORED) == {"escalate", "drop", "investigate", "attack", "benign"}


def votes(*pairs, approval=None):
    return [Vote(user=u, label=lab, at=NOW + timedelta(seconds=i), approval=approval)
            for i, (u, lab) in enumerate(pairs)]


@pytest.mark.parametrize("pairs,want", [
    ([], Consensus.NONE),
    ([("a", "drop")], Consensus.DROP),
    ([("a", "escalate")], Consensus.ESCALATE),
    ([("a", "investigate")], Consensus.INVESTIGATE),
    ([("a", "drop"), ("b", "drop"), ("c", "escalate")], Consensus.DROP),
    ([("a", "drop"), ("b", "escalate")], Consensus.TIE),                  # egalitate cu Drop: nedecis
    ([("a", "drop"), ("b", "investigate")], Consensus.TIE),
    ([("a", "escalate"), ("b", "investigate")], Consensus.INVESTIGATE),   # amandoi vor om: neclar
    ([("a", "escalate"), ("b", "investigate"), ("c", "drop")], Consensus.TIE),
    ([("a", "investigate"), ("b", "investigate"), ("c", "escalate")], Consensus.INVESTIGATE),
    ([("a", "attack"), ("b", "attack"), ("c", "benign")], Consensus.ESCALATE),   # voturi vechi
    ([("a", "drop"), ("a", "escalate")], Consensus.ESCALATE),             # ultimul vot al omului
])
def test_consensul_pe_trei_decizii(pairs, want):
    assert CB.consensus_counts(votes(*pairs))[0] is want


def test_campurile_de_consens_pastreaza_si_numaratorile_vechi():
    f = CB.consensus_fields(votes(("a", "escalate"), ("b", "escalate"), ("c", "investigate")), None)
    assert f == {"consensus": "escalate", "consensus_votes": "escalate", "votes_escalate": 2,
                 "votes_drop": 0, "votes_investigate": 1, "votes_attack": 2, "votes_benign": 0,
                 "pending_votes": 0}
    # decizia asteptata (veche sau noua) e decizia finala
    assert CB.consensus_fields(votes(("a", "drop")), "attack")["consensus"] == "escalate"
    assert CB.consensus_fields(votes(("a", "drop")), "investigate")["consensus"] == "investigate"
    assert CB.consensus(votes(("a", "drop"), ("b", "escalate"))) == (Consensus.TIE, 1, 1)


# ------------------------------------------------------------------------------------------------
# compatibilitatea cu documentele vechi
# ------------------------------------------------------------------------------------------------

class BucketES:
    """soc-buckets in memorie: get / index conditionat / search pe filtrele folosite de cod."""

    def __init__(self, docs=None):
        self.docs = {d["bucket_id"]: d for d in (docs or [])}
        self.seq = {k: 1 for k in self.docs}
        self.audit = []

    def get(self, index, id):
        from elasticsearch import NotFoundError
        if id not in self.docs:
            raise NotFoundError("nf", meta=type("M", (), {"status": 404})(), body={})
        return {"_id": id, "_source": dict(self.docs[id]), "_seq_no": self.seq[id], "_primary_term": 1}

    def index(self, index, document, id=None, if_seq_no=None, if_primary_term=None, op_type=None, refresh=None):
        if index == "soc-learning-audit":
            self.audit.append(document)
            return
        assert index == "soc-buckets" and if_seq_no == self.seq.get(id)
        self.docs[id] = document
        self.seq[id] = self.seq.get(id, 0) + 1

    def _match(self, d, f):
        if "term" in f:
            (k, v), = f["term"].items()
            return d.get(k) == v
        if "terms" in f:
            (k, v), = f["terms"].items()
            return d.get(k) in v
        if "range" in f:
            (k, v), = f["range"].items()
            return isinstance(d.get(k), int) and d[k] >= v["gte"]
        if "exists" in f:
            return d.get(f["exists"]["field"]) is not None
        raise AssertionError(f)

    def search(self, index, query, size=10, sort=None, **k):
        assert index == "soc-buckets"
        filt = query["bool"]["filter"]
        rows = [d for d in self.docs.values() if all(self._match(d, f) for f in filt)]
        return {"hits": {"hits": [{"_source": dict(d)} for d in rows[:size]], "total": {"value": len(rows)}}}


def old_doc(bid, consensus, vs, **kw):
    """Un document scris inainte de faza 29: etichete attack / benign, fara campurile noi."""
    a = sum(1 for _u, lab in vs if lab == "attack")
    return {"bucket_id": bid, "pipeline": "executie_web", "dp_version": 1, "values": {"rule": "r"},
            "count": 3, "first_seen": "2026-11-20T00:00:00+00:00", "last_seen": "2026-11-27T00:00:00+00:00",
            "consensus": consensus, "consensus_votes": consensus, "votes_attack": a, "votes_benign": len(vs) - a,
            "votes": [{"user": u, "label": lab, "label_source": "human",
                       "at": (NOW - timedelta(days=3, minutes=i)).isoformat(), "notes": ""}
                      for i, (u, lab) in enumerate(vs)], "labeled_at": "2026-11-27T00:00:00+00:00", **kw}


def test_documentele_vechi_se_citesc_ca_decizii_fara_rescriere():
    es = BucketES([old_doc(B1, "attack", [("ana", "attack")]), old_doc(B2, "benign", [("ana", "benign")])])
    before = {k: dict(v) for k, v in es.docs.items()}
    assert B.consensus_of(es.docs[B1], 1) is Consensus.ESCALATE
    assert B.consensus_of(es.docs[B2], 1) is Consensus.DROP
    got, info = B.labeled_info(es, "executie_web", 1)
    assert sorted((s.bucket_id, s.label.value) for s in got) == [(B1, "escalate"), (B2, "drop")]
    assert not info["skipped"]
    assert [d["bucket_id"] for d in B.listing(es, "executie_web", "decided")] == [B1, B2]
    assert es.docs == before                                          # nicio scriere la citire
    cov = FS.coverage(es.docs.values())
    assert cov["labels"]["escalate"] == 1 and cov["labels"]["drop"] == 1 and cov["decided"] == 2
    clean = label_ui.clean_bucket(es.docs[B1])
    assert clean["consensus"] == "escalate" and clean["votes_escalate"] == 1 and clean["votes"][0]["label"] == "escalate"


def test_un_vot_nou_pe_un_document_vechi_amesteca_corect_etichetele():
    es = BucketES([old_doc(B1, "benign", [("ana", "benign"), ("dan", "benign")])])
    W.add_bucket_vote(es, B1, build_bucket_vote("ion", "investigate", "", NOW))
    d = es.docs[B1]
    assert d["consensus"] == "drop" and (d["votes_drop"], d["votes_investigate"]) == (2, 1)
    assert [v["label"] for v in d["votes"]] == ["benign", "benign", "investigate"]   # voturile vechi raman
    W.add_bucket_vote(es, B1, build_bucket_vote("dan", "escalate", "", NOW + timedelta(seconds=1)))
    assert es.docs[B1]["consensus"] == "tie"                   # drop 1 / escalate 1 / investigate 1


def test_sursa_externa_veche_isi_pastreaza_hash_ul_si_intelege_deciziile():
    old = ExternalSourceConfig(decision_field="arcanna.result.label", values={"escalate": "attack", "drop": "benign"})
    assert old.model_dump()["values"] == {"escalate": "attack", "drop": "benign"}       # nu se traduce
    assert external_hash(old) == hashlib.sha256(
        b'{"confidence_field": null, "decision_field": "arcanna.result.label", "values": {"drop": "benign", '
        b'"escalate": "attack"}}').hexdigest()
    new = ExternalSourceConfig(decision_field="arcanna.result.label",
                               values={"escalate": "escalate", "drop": "drop", "investigate": "investigate"})
    for cfg in (old, new):
        src = ExternalFieldSource(cfg, ModelState.ACTIVE)
        assert src.predict({}, {"arcanna": {"result": {"label": "Drop"}}}).decision is ModelDecision.BENIGN
        assert src.predict({}, {"arcanna": {"result": {"label": "escalate"}}}).decision is ModelDecision.ATTACK
    assert ExternalFieldSource(new).predict({}, {"arcanna": {"result": {"label": "investigate"}}}).decision \
        is ModelDecision.INVESTIGATE


def test_configurarea_pipeline_urilor_din_depozit_se_incarca():
    from elasticlab.core import pipelines
    assert isinstance(pipelines.load(), PipelinesConfig)


# ------------------------------------------------------------------------------------------------
# calea de verdict (POARTA DATORATA): doar Drop inchide
# ------------------------------------------------------------------------------------------------

def _pipe():
    from elasticlab.core import pipelines
    return pipelines.load().pipelines[0]


def _decide(cons=Consensus.NONE, pred=None, mode=CascadeMode.ON):
    p = _pipe()
    return K.decide(K.CascadeInputs(mode=mode, pipeline=p, bucket=CB.bucket_key(p.id, 1, {"rule": "r"}),
                                    consensus=cons, pipeline_active=True, model_state=ModelState.ACTIVE,
                                    prediction=pred, sample_key="cheie-in-afara-esantionului-9"))


def _pred(dec, conf=99):
    return Prediction(source="own_model", decision=dec, confidence=conf, p_attack=0.01)


def test_doar_drop_inchide_escalate_si_investigate_escaladeaza():
    # gasim o cheie in afara esantionului de control, ca inchiderea sa fie efectiva
    d = _decide(Consensus.DROP)
    assert d.would_close and d.step is CascadeStep.HUMAN_LABEL
    e = _decide(Consensus.ESCALATE)
    assert not e.would_close and e.reasons == [EscalationReason.BUCKET_LABELED_ATTACK.value] and e.applied_reasons
    i = _decide(Consensus.INVESTIGATE, pred=_pred(ModelDecision.BENIGN))
    assert not i.would_close and not i.applied
    assert i.reasons == [EscalationReason.BUCKET_LABELED_INVESTIGATE.value] and i.applied_reasons
    m = _decide(pred=_pred(ModelDecision.INVESTIGATE, 80))
    assert not m.would_close and m.reasons == [EscalationReason.MODEL_INVESTIGATE_LIKELY.value]
    a = _decide(pred=_pred(ModelDecision.ATTACK, 80))
    assert a.reasons == [EscalationReason.MODEL_ATTACK_LIKELY.value]
    # egalitatea si lipsa consensului trec la model, ca inainte
    assert _decide(Consensus.TIE, pred=_pred(ModelDecision.BENIGN)).would_close
    assert not _decide(Consensus.TIE, pred=_pred(ModelDecision.UNCERTAIN)).reasons


def test_gravitatea_cazului_ridicata_de_decizii_niciodata_coborata():
    R = EscalationReason
    assert C.severity_of("benign", [R.BUCKET_LABELED_ATTACK]) == "high"
    assert C.severity_of("benign", [R.MODEL_ATTACK_LIKELY]) == "high"
    assert C.severity_of("benign", [R.BUCKET_LABELED_INVESTIGATE]) == "medium"      # ca undetermined
    assert C.severity_of("benign", [R.MODEL_INVESTIGATE_LIKELY]) == "medium"
    assert C.severity_of("malicious", [R.BUCKET_LABELED_INVESTIGATE]) == "critical"
    assert C.severity_of("benign", []) == "low" and C.severity_of("undetermined", []) == "medium"


# ------------------------------------------------------------------------------------------------
# clasificatorul
# ------------------------------------------------------------------------------------------------

def _samples(with_investigate=False, n=160):
    import random
    rnd = random.Random(5)
    p = _pipe()
    out = {}
    for i in range(n):
        v = {d: "x" for d in p.decision_points}
        v["user_class"] = rnd.choice(["web_service", "known_admin", "root", "other"])
        v["process_class"] = rnd.choice(["shell", "package_tool", "system", "downloader"])
        v["exec_location"] = rnd.choice(["tmp", "usr", "home", "opt"])
        if v["user_class"] == "web_service" or v["process_class"] == "shell":
            lab = "escalate"
        elif with_investigate and v["process_class"] == "downloader":
            lab = "investigate"
        else:
            lab = "drop"
        k = CB.bucket_key(p.id, 1, v)
        out[k.bucket_id] = LabeledBucket(bucket_id=k.bucket_id, values=k.values, label=lab, first_seen=NOW,
                                         last_seen=NOW + timedelta(minutes=i))
    return list(out.values())


def _as_v1(art):
    """Acelasi model scris in formatul de dinainte de faza 29 (clase attack / benign)."""
    old = {"escalate": "attack", "drop": "benign"}
    v1 = dict(art, format=classifier.ALGORITHM_V1, classes=["attack", "benign"],
              class_counts={old[k]: v for k, v in art["class_counts"].items()},
              labeled=[[b, row, old[lab]] for b, row, lab in art["labeled"]])
    classifier.validate_artifact(v1)
    return v1


def test_modelul_nou_pe_etichete_binare_da_exact_predictiile_modelului_vechi():
    p = _pipe()
    s = _samples()
    art = classifier.train(p.id, 1, p.decision_points, s, p.thresholds)
    assert art["format"] == classifier.ALGORITHM and art["classes"] == ["escalate", "drop"]
    v1 = _as_v1(art)
    for x in s + [s[0].model_copy(update={"values": {d: "nevazut" for d in p.decision_points}})]:
        a, b = classifier.predict(art, x.values), classifier.predict(v1, x.values)
        assert (a.decision, a.confidence, a.p_attack, a.outlier) == (b.decision, b.confidence, b.p_attack, b.outlier)
        assert [c.weight for c in a.contributions] == [c.weight for c in b.contributions]
        assert [n.label for n in b.neighbors] == [n.label for n in a.neighbors]    # vecinii vechi = decizii
    assert classifier.evaluate(art, s) == classifier.evaluate(v1, s)


def test_modelul_pe_trei_decizii_nu_inchide_ce_omul_vrea_sa_investigheze():
    p = _pipe()
    s = _samples(with_investigate=True)
    art = classifier.train(p.id, 1, p.decision_points, s, p.thresholds)
    classifier.validate_artifact(art)
    assert art["classes"] == ["escalate", "drop", "investigate"]
    inv = [x for x in s if x.label is Decision.INVESTIGATE]
    assert inv
    for x in inv:
        pr = classifier.predict(art, x.values)
        assert pr.decision is not ModelDecision.BENIGN
        assert set(pr.p_classes) == {"escalate", "drop", "investigate"}
        assert abs(sum(pr.p_classes.values()) - 1.0) < 1e-4
    assert any(classifier.predict(art, x.values).decision is ModelDecision.INVESTIGATE for x in inv)
    val = classifier.evaluate(art, s)
    assert val.n_investigate == len(inv) and val.closed_investigate == 0 and val.closed_attacks == 0
    assert val.n == val.n_attack + val.n_benign + val.n_investigate
    assert sum(val.confusion["investigate"].values()) == len(inv)
    # un artefact cu o clasa necunoscuta e refuzat
    with pytest.raises(ValueError):
        classifier.validate_artifact({**art, "classes": ["escalate", "drop", "maybe"]})


def test_antrenarea_cere_drop_si_o_decizie_care_nu_e_drop():
    p = _pipe()
    only_inv = [x.model_copy(update={"label": Decision.INVESTIGATE}) for x in _samples()][:20]
    assert L.train_candidate(p, only_inv, NOW, None, {}, False) == (None, [])
    mixed = [x.model_copy(update={"label": Decision.DROP if i % 2 else Decision.INVESTIGATE})
             for i, x in enumerate(_samples()[:30])]
    rec, val = L.train_candidate(p, mixed, NOW, None, {"models": []}, False)
    assert rec is not None and rec.labels_investigate == 15 and rec.labels_benign == 15 and rec.labels_attack == 0


# ------------------------------------------------------------------------------------------------
# controlorul: cel putin la fel de strict pentru Drop
# ------------------------------------------------------------------------------------------------

GOOD = ValidationMetrics(n=40, n_attack=10, n_benign=30, closures=30, closures_correct=30, tp=10, tn=30,
                         precision=1.0, recall=1.0, f1=1.0)


def _rec(h, state, val=GOOD, since=NOW - timedelta(days=10)):
    return ModelRecord(pipeline="executie_web", model_hash=h * 64, algorithm=classifier.ALGORITHM, dp_version=1,
                       trained_at=since, n_train=100, n_validation=40, labels_attack=60, labels_benign=60,
                       validation=val, state=state, state_since=since)


def _inp(**kw):
    base = dict(pipeline="executie_web", now=NOW, labels_attack=60, labels_benign=60, shadow=_rec("a", ModelState.SHADOW),
                shadow_stats=ShadowStats(decisions=150, closures=60), regression_passed_for_shadow=True)
    return ControllerInput(**(base | kw))


def test_inchiderea_unui_grup_investigate_blocheaza_activarea_si_retrogradeaza():
    assert controller.activation_blockers(_inp()) == []
    bad = GOOD.model_copy(update={"closed_investigate": 1, "n_investigate": 3})
    bl = controller.activation_blockers(_inp(shadow=_rec("a", ModelState.SHADOW, val=bad)))
    assert any("investigate" in b for b in bl)
    assert not controller.not_worse(bad, GOOD) and controller.not_worse(GOOD, bad)
    # minimul de 50 ramane pe escalate si pe drop: investigate nu inlocuieste escalate
    bl = controller.activation_blockers(_inp(labels_attack=10, labels_investigate=200))
    assert any("minim 50" in b for b in bl)
    act = _inp(active=_rec("b", ModelState.ACTIVE), active_stats=ActiveStats(human_attack_on_closed_bucket=True))
    assert any(t.to_state is ModelState.SHADOW for t in controller.step(act))


def test_investigate_sau_vot_in_asteptare_pe_grup_inchis_retrogradeaza():
    since = NOW - timedelta(days=1)
    base = {"last_closed_at": NOW.isoformat(), "votes": []}
    assert not L.attack_on_closed(base, since)
    assert L.attack_on_closed({**base, "votes_investigate": 1}, since)
    assert L.attack_on_closed({**base, "consensus": "investigate"}, since)
    assert L.attack_on_closed({**base, "override": {"label": "investigate"}}, since)
    pend = {"user": "ana", "label": "escalate", "at": NOW.isoformat(), "approval": "pending"}
    assert L.attack_on_closed({**base, "votes": [pend]}, since)
    assert not L.attack_on_closed({**base, "votes": [{**pend, "approval": "rejected"}]}, since)
    assert not L.attack_on_closed({**base, "votes": [{**pend, "label": "drop"}]}, since)
    assert L.on_human_label("p", {"last_closed_at": None}, "investigate") == []        # nimic inchis


def test_esantionul_de_control_numara_investigate_ca_dezacord():
    rows = [{"cascade": {"control_sample": True, "bucket_id": b, "step": "model"}} for b in ("X", "Y", "Z")]
    docs = {"X": {"consensus": "investigate"}, "Y": {"consensus": "drop"}, "Z": {"consensus": "benign"}}
    rep = L.control_report(rows, docs)
    assert rep["labeled"] == 3 and rep["disagreements"] == 1


# ------------------------------------------------------------------------------------------------
# metricile pe trei clase
# ------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("cascade,cls,act,want", [
    ({"would_close": True}, "malicious", None, "drop"),                      # cascada a decis
    ({"applied": True}, "benign", "none", "drop"),
    ({"reasons": ["bucket_labeled_investigate"]}, "benign", "none", "investigate"),
    ({"reasons": ["model_attack_likely", "control_sample"]}, "benign", "none", "escalate"),
    (None, "malicious", "none", "escalate"), (None, "suspicious", None, "escalate"),
    (None, "undetermined", "escalate_human", "investigate"),
    (None, "benign", "escalate_human", "investigate"), (None, "benign", "none", "drop"),
    (None, None, None, None)])
def test_decizia_sistemului_pe_un_caz(cascade, cls, act, want):
    assert FS.system_decision(cascade, cls, act) == want
    if not (cascade or {}):
        assert FS.system_decision(cascade, cls, act, cascade_only=True) is None


def test_multimile_de_semnalare_sunt_aceleasi_ca_in_etichetare():
    from elasticlab.eval import labeling
    assert FS.FLAGGED_CLASSES == labeling.FLAGGED_CLASSES and FS.NON_CLOSE_ACTIONS == labeling.NON_CLOSE_ACTIONS


def test_matricea_3x3_si_precizia_pe_clasa():
    pairs = ([("drop", "drop")] * 8 + [("escalate", "drop")] + [("investigate", "drop")]
             + [("escalate", "escalate")] * 3 + [("investigate", "escalate")] + [("benign", "drop")]
             + [("attack", "investigate")] + [(None, "drop"), ("drop", None), ("tie", "drop")])
    m = FS.confusion3(pairs)
    assert m["n"] == 16 and m["matrix"]["drop"]["drop"] == 9 and m["matrix"]["escalate"]["drop"] == 1
    assert m["per_class"]["drop"] == {"precision": 0.8182, "recall": 1.0, "f1": 0.9, "support": 9, "predicted": 11}
    assert m["per_class"]["escalate"]["precision"] == 0.75 and m["per_class"]["escalate"]["recall"] == 0.6
    assert m["per_class"]["investigate"]["predicted"] == 1 and m["per_class"]["investigate"]["recall"] == 0.0
    assert m["accuracy"] == round(12 / 16, 4)
    cp = FS.class_precision(pairs, "drop")
    assert cp["n"] == 11 and cp["correct"] == 9 and cp["precision"] == 0.8182
    assert cp["wrong"] == {"escalate": 1, "investigate": 1}
    from elasticlab.core import stats
    assert cp["wilson_lower"] == stats.wilson_lower(9, 11) < cp["precision"]
    assert FS.class_precision([], "drop") == {"decision": "drop", "n": 0, "correct": 0, "precision": None,
                                              "wilson_lower": None, "wrong": {"escalate": 0, "investigate": 0}}
    assert FS.class_precision(pairs, "benign")["decision"] == "drop"        # numele vechi e acceptat
    with pytest.raises(ValueError):
        FS.class_precision(pairs, "tie")


def test_matricea_binara_numara_investigate_ca_nu_drop():
    m = LM.confusion([("investigate", True), ("escalate", False), ("drop", True), ("attack", True), ("benign", False)])
    assert m["matrix"] == {"tp": 1, "fp": 1, "fn": 2, "tn": 1}


class VerdictsES:
    """verdicts-history + soc-buckets pentru pipeline_class_precision (doar citire)."""

    def __init__(self, rows, docs):
        self.rows, self.docs = rows, docs

    def search(self, index, query, size=10, **k):
        if index == "verdicts-history":
            hits = [{"_source": r} for r in self.rows]
        else:
            ids = query["terms"]["bucket_id"]
            hits = [{"_source": self.docs[i]} for i in ids if i in self.docs]
        return {"hits": {"hits": hits, "total": {"value": len(hits)}}}


def test_precizia_drop_pe_pipeline_pentru_autonomie():
    ts = (NOW - timedelta(hours=1)).isoformat()
    rows = ([{"@timestamp": ts, "classification": "benign", "proposed_action": "none",
              "cascade": {"pipeline": "executie_web", "bucket_id": B1, "would_close": True}}] * 5
            + [{"@timestamp": ts, "classification": "benign", "proposed_action": "none", "ground_truth": "attack",
                "cascade": {"pipeline": "executie_web", "bucket_id": B2}}]
            + [{"@timestamp": ts, "classification": "malicious", "proposed_action": "escalate_human",
                "cascade": {"pipeline": "executie_web", "bucket_id": B2}}])
    docs = {B1: {"bucket_id": B1, "consensus": "drop"}, B2: {"bucket_id": B2, "consensus": "investigate"}}
    r = L.pipeline_class_precision(VerdictsES(rows, docs), "executie_web", "drop", now=NOW)
    assert (r["n"], r["correct"], r["wrong"]["escalate"], r["cases"]) == (6, 5, 1, 7)
    assert r["pipeline"] == "executie_web" and r["days"] == L.STATS_DAYS and not r["truncated"]
    assert 0 < r["wilson_lower"] < r["precision"] == round(5 / 6, 4)
    c = L.pipeline_class_precision(VerdictsES(rows, docs), "executie_web", "drop", cascade_only=True, now=NOW)
    assert (c["n"], c["correct"]) == (5, 5)                    # doar inchiderile cascadei
    pm = L.pipeline_metrics(rows, docs)
    assert pm["decisions"]["matrix"]["investigate"]["escalate"] == 1
    assert pm["decision_precision"]["all"]["drop"]["n"] == 6
    assert pm["decision_precision"]["cascade"]["drop"]["n"] == 5


# ------------------------------------------------------------------------------------------------
# aprobarea feedback-ului (scriitorul)
# ------------------------------------------------------------------------------------------------

def _bucket(bid=B1, **kw):
    return {"bucket_id": bid, "pipeline": "executie_web", "dp_version": 1, "values": {"rule": "r"}, "count": 1,
            "first_seen": NOW.isoformat(), "last_seen": NOW.isoformat(), "votes": [], "consensus": "none",
            "votes_attack": 0, "votes_benign": 0, "system": {"decision": "benign", "confidence": 97}, **kw}


def test_votul_in_asteptare_nu_conteaza_pana_la_aprobare():
    es = BucketES([_bucket()])
    v = build_bucket_vote("ana", "drop", "", NOW, pending=True)
    assert v["approval"] == "pending" and VOTE_ID_RE.match(v["vote_id"]) and v["label_source"] == "human"
    W.add_bucket_vote(es, B1, v)
    d = es.docs[B1]
    assert d["consensus"] == "none" and d["pending_votes"] == 1 and d["votes_drop"] == 0
    assert B.labeled(es, "executie_web", 1) == []                       # nu intra la antrenare
    with pytest.raises(ValueError):
        W.review_bucket_vote(es, B1, v["vote_id"], {"approval": "maybe", "reviewed_by": "sef", "reviewed_at": "x"})
    doc, res = W.review_bucket_vote(es, B1, v["vote_id"], build_vote_review("ana", True, "", NOW))
    assert (doc, res) == (None, "self") and es.docs[B1]["consensus"] == "none"     # patru ochi
    doc, res = W.review_bucket_vote(es, B1, v["vote_id"], build_vote_review("sef", True, "ok", NOW + timedelta(minutes=1)))
    assert res == "ok" and doc["consensus"] == "drop" and doc["pending_votes"] == 0
    vote = doc["votes"][0]
    assert (vote["approval"], vote["reviewed_by"], vote["label_source"]) == ("approved", "sef", "human")
    assert doc["approval_log"][-1]["approval"] == "approved" and doc["approval_log"][-1]["user"] == "ana"
    assert [s.label.value for s in B.labeled(es, "executie_web", 1)] == ["drop"]
    assert W.review_bucket_vote(es, B1, v["vote_id"], build_vote_review("sef", False, "", NOW))[1] == "not_pending"
    assert W.review_bucket_vote(es, B1, "v" + "0" * 16, build_vote_review("sef", False, "", NOW))[1] == "no_vote"
    assert W.review_bucket_vote(es, B2, v["vote_id"], build_vote_review("sef", False, "", NOW))[1] == "missing"


def test_respins_nu_conteaza_iar_votul_aprobat_anterior_ramane():
    es = BucketES([_bucket()])
    W.add_bucket_vote(es, B1, build_bucket_vote("ana", "drop", "", NOW))                     # fara aprobare
    new = build_bucket_vote("ana", "escalate", "", NOW + timedelta(minutes=1), pending=True)
    W.add_bucket_vote(es, B1, new)
    assert es.docs[B1]["consensus"] == "drop"                     # votul nou asteapta: ramane cel vechi
    doc, res = W.review_bucket_vote(es, B1, new["vote_id"], build_vote_review("sef", False, "", NOW))
    assert res == "ok" and doc["consensus"] == "drop" and doc["votes"][-1]["approval"] == "rejected"
    # un vot inlocuit de un vot mai nou al aceluiasi om nu se mai aproba
    a = build_bucket_vote("dan", "escalate", "", NOW + timedelta(minutes=2), pending=True)
    b = build_bucket_vote("dan", "investigate", "", NOW + timedelta(minutes=3), pending=True)
    W.add_bucket_vote(es, B1, a)
    W.add_bucket_vote(es, B1, b)
    assert W.review_bucket_vote(es, B1, a["vote_id"], build_vote_review("sef", True, "", NOW))[1] == "not_pending"
    doc, res = W.review_bucket_vote(es, B1, b["vote_id"], build_vote_review("sef", True, "", NOW))
    assert res == "ok" and doc["consensus"] == "tie"                       # drop 1 / investigate 1


def test_istoricul_pastreaza_votul_aprobat_al_fiecarui_om():
    pairs = []
    for i in range(W.MAX_VOTES + 5):
        x = build_bucket_vote(f"u{i}" if i else "ana", "drop", "", NOW + timedelta(seconds=i))
        pairs.append((x, W._vote_obj(x)))
    later = build_bucket_vote("ana", "escalate", "", NOW + timedelta(hours=1), pending=True)
    pairs.append((later, W._vote_obj(later)))
    kept = W._compact_votes(pairs)
    assert later in kept and pairs[0][0] in kept                 # si votul care conteaza al Anei


def test_decizia_asteptata_nu_trece_prin_aprobare():
    ov = build_bucket_override("sef", "Investigate", "", NOW)
    assert ov["label"] == "investigate" and "approval" not in ov and "vote_id" not in ov and ov["kind"] == "override"
    es = BucketES([_bucket()])
    W.set_bucket_override(es, B1, ov, at=NOW)
    assert es.docs[B1]["consensus"] == "investigate"


def test_intrarile_omului():
    assert BucketLabelInput(bucket_ids=[B1], label="Escalate").label is Decision.ESCALATE
    assert BucketLabelInput(bucket_ids=[B1], label="benign").label is Decision.DROP
    with pytest.raises(ValueError):
        BucketLabelInput(bucket_ids=[B1], label="malicious")
    # pe verdict ramane adevarul binar; escalate / drop sunt acceptate ca nume, investigate nu
    assert LabelInput(doc_id="d1", ground_truth="drop").ground_truth == "benign"
    assert LabelInput(doc_id="d1", ground_truth="Escalate").ground_truth == "attack"
    with pytest.raises(ValueError):
        LabelInput(doc_id="d1", ground_truth="investigate")
    with pytest.raises(ValueError):
        build_bucket_vote("ana", "tie", "", NOW)
    with pytest.raises(ValueError):
        build_vote_review("RAU!", True, "", NOW)


# ------------------------------------------------------------------------------------------------
# interfata si API-ul
# ------------------------------------------------------------------------------------------------

def make(es, approval, users=None, admins=frozenset({"sef", "robot"}), demotions=None):
    app = label_ui.create_app(password=PW, es=es, learning_es=es, session_secret="s" * 32, users=users,
                              admins=set(admins), api_tokens={hashlib.sha256(TOKEN.encode()).hexdigest(): "robot"},
                              on_attack_label=lambda p, d, l: (demotions if demotions is not None else []).append(l),
                              train=lambda pid: [{"pipeline": pid}], feedback_approval=approval)
    return TestClient(app, follow_redirects=False)


def login(c, user=None, pw=PW):
    r = c.post("/login", data={"password": pw} | ({"username": user} if user else {}))
    assert r.status_code == 303
    return re.search(r'name="csrf" value="([^"]+)"', c.get("/buckets?view=all").text).group(1)


USERS = {u: label_ui.hash_password(f"parola-{u}-lunga1", iterations=100_000) for u in ("ana", "sef", "ion")}


def test_configurarea_aprobarii():
    assert label_ui.parse_feedback_approval(None) is False and label_ui.parse_feedback_approval("off") is False
    assert label_ui.parse_feedback_approval(" ON ") is True
    with pytest.raises(label_ui.ConfigError):
        label_ui.parse_feedback_approval("da")


def test_butoanele_si_paginile_arata_cele_trei_decizii_si_ascund_sistemul():
    es = BucketES([_bucket(), old_doc(B2, "attack", [("ion", "attack")])])
    c = make(es, False)
    csrf = login(c)
    page = c.get("/buckets?view=all").text
    for v in ("escalate", "drop", "investigate"):
        assert f'name="label" value="{v}"' in page
    assert 'value="attack"' not in page
    b = c.get(f"/b/{B1}").text
    assert 'value="investigate"' in b and "Ce a decis sistemul" not in b          # anti-ancorare
    assert c.post(f"/b/{B1}/label", data={"label": "Investigate", "csrf": csrf}).status_code == 303
    assert es.docs[B1]["consensus"] == "investigate"
    b = c.get(f"/b/{B1}").text
    assert "Ce a decis sistemul" in b and "<dd>drop / 97" in b                          # benign al modelului = drop
    # documentul vechi: decizia finala apare tradusa
    assert '<span class="escalate">escalate</span>' in c.get("/buckets?view=decided").text


def test_fluxul_de_aprobare_in_interfata():
    es = BucketES([_bucket(), _bucket(B2)])
    demotions = []
    ana, sef, ion = (make(es, True, users=USERS, demotions=demotions) for _ in range(3))
    ca, cs, ci = (login(x, u, f"parola-{u}-lunga1") for x, u in ((ana, "ana"), (sef, "sef"), (ion, "ion")))
    assert "Votul tau conteaza dupa ce il aproba un administrator" in ana.get(f"/b/{B1}").text
    ana.post(f"/b/{B1}/label", data={"label": "drop", "csrf": ca})
    sef.post(f"/b/{B2}/label", data={"label": "escalate", "csrf": cs})
    assert es.docs[B1]["consensus"] == "none" and es.docs[B1]["votes"][0]["approval"] == "pending"
    assert demotions == ["escalate"]               # retrogradarea nu asteapta aprobarea (directia sigura)
    # coada: doar administratorii
    assert ana.get("/approvals").status_code == 403 and ion.get("/approvals").status_code == 403
    page = sef.get("/approvals").text
    vid1 = es.docs[B1]["votes"][0]["vote_id"]
    vid2 = es.docs[B2]["votes"][0]["vote_id"]
    assert f"/approvals/{B1}/{vid1}" in page and f"/approvals/{B2}/{vid2}" not in page   # propriul vot: fara buton
    assert "il revizuieste alt administrator" in page
    # CSRF, rol, intrari
    assert sef.post(f"/approvals/{B1}/{vid1}", data={"decision": "approve"}).status_code == 403
    assert ana.post(f"/approvals/{B1}/{vid1}", data={"decision": "approve", "csrf": ca}).status_code == 403
    assert sef.post(f"/approvals/{B1}/x", data={"decision": "approve", "csrf": cs}).status_code == 400
    assert sef.post(f"/approvals/{B1}/{vid1}", data={"decision": "da", "csrf": cs}).status_code == 400
    assert es.docs[B1]["consensus"] == "none"
    r = sef.post(f"/approvals/{B2}/{vid2}", data={"decision": "approve", "csrf": cs})
    assert r.headers["location"] == "/approvals?msg=self" and es.docs[B2]["consensus"] == "none"
    r = sef.post(f"/approvals/{B1}/{vid1}", data={"decision": "approve", "csrf": cs, "notes": "verificat"})
    assert r.status_code == 303 and r.headers["location"] == "/approvals?msg=ok"
    assert es.docs[B1]["consensus"] == "drop" and es.docs[B1]["votes"][0]["reviewed_by"] == "sef"
    assert es.audit and es.audit[-1]["type"] == "feedback_approval" and es.audit[-1]["reviewed_by"] == "sef"
    assert es.audit[-1]["user"] == "ana" and es.audit[-1]["approval"] == "approved"
    assert sef.post(f"/approvals/{B1}/{vid1}", data={"decision": "reject", "csrf": cs}).headers["location"] \
        == "/approvals?msg=not_pending"
    page = sef.get("/approvals?msg=ok").text
    assert "aprobat" in page and f"/approvals/{B1}/{vid1}" not in page      # urma, fara buton
    assert "aprobat" not in sef.get(f"/b/{B1}").text      # sef n-a votat B1: istoricul ramane ascuns
    assert "aprobat</span> <span class=\"mut\">de sef" in ana.get(f"/b/{B1}").text


def test_api_compatibil_arcanna_cu_cele_trei_decizii():
    es = BucketES([_bucket(), _bucket(B2), _bucket(B3)])
    c = make(es, False)
    h = {"x-arcanna-api-key": TOKEN}
    assert c.get("/api/v1/jobs/executie_web/labels", headers=h).json() == ["escalate", "drop", "investigate"]
    for bid, fb, want in ((B1, "Investigate", "investigate"), (B2, "attack", "escalate"), (B3, "benign", "drop")):
        r = c.put(f"/api/v1/buckets/executie_web/{bid}/feedback", headers=h, json={"feedback": fb})
        assert r.status_code == 200 and r.json()["feedback"] == want and r.json()["approval"] is None
        assert es.docs[bid]["consensus"] == want and es.docs[bid]["votes"][-1]["user"] == "robot"
    assert c.put(f"/api/v1/buckets/executie_web/{B1}/feedback", headers=h, json={"feedback": "tie"}).status_code == 400
    b = c.get(f"/api/v1/buckets/executie_web/{B1}", headers=h).json()
    assert b["result"] == "drop" and b["consensus"] == "investigate"
    d = c.get(f"/api/decision/{B2}", headers=h).json()
    assert d["consensus"] == "escalate" and d["votes_escalate"] == 1 and d["votes_attack"] == 1
    # clientii vechi pe /api/feedback, cu aprobarea pornita: votul asteapta
    c2 = make(es, True)
    r = c2.post("/api/feedback", headers={"Authorization": f"Bearer {TOKEN}"},
                json={"bucket_ids": [B1], "label": "attack"})
    assert r.status_code == 200 and r.json()["approval"] == "pending" and r.json()["label"] == "escalate"
    assert es.docs[B1]["consensus"] == "investigate" and es.docs[B1]["pending_votes"] == 1


def test_coada_de_aprobare_merge_si_fara_campul_pending_votes_in_mapping():
    d = _bucket(votes=[build_bucket_vote("ana", "drop", "", NOW, pending=True)], labeled_at=NOW.isoformat())
    es = BucketES([d])                                   # fara pending_votes in document
    rows, info = B.pending_info(es)
    assert [r["bucket_id"] for r in rows] == [B1] and not info["truncated"]

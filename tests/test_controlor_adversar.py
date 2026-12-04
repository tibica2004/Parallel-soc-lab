"""Decizia invatata, teste adversariale: controlorul (secvente aleatoare), manifestul (scriitori
concurenti, tranzitii vechi), documentul de grup (voturi, decizia asteptata), bucla din tier3
(trunchiere vizibila, statistici, regresia pe setul de aur)."""
import json
import multiprocessing
import random
import threading
from datetime import datetime, timedelta, timezone

import pytest

from elasticlab.contracts.learning import (ActiveStats, ControllerInput, ModelRecord, ModelState,
                                           ShadowStats, Transition, ValidationMetrics)
from elasticlab.core import classifier, controller as C, pipelines
from elasticlab.eval.labeling import build_bucket_override, build_bucket_vote
from elasticlab.store import buckets as B
from elasticlab.store import models as M
from elasticlab.store import writer as W
from elasticlab.tier3 import learning as L
from tests.test_controlor import GOOD, NOW, FakeES, P, bucket_docs, ready, rec, samples
from tests.test_scriitor import ES as BucketES
from tests.test_scriitor import KEY, dec

BID = KEY.bucket_id


def states(m, pid=P.id):
    return sorted((r.model_hash[0], r.state.value) for r in M.records(m, pid))


def count(m, st, pid=P.id):
    return sum(1 for r in M.records(m, pid) if r.state is st)


# ---------------- controlorul: proprietati pe secvente aleatoare ----------------

def _rand_input(rnd, m, now):
    cands = [r for r in M.records(m, P.id) if r.state in (ModelState.CANDIDATE, ModelState.RETIRED)]
    good = rnd.random() < 0.6
    return ControllerInput(
        pipeline=P.id, now=now,
        labels_attack=rnd.choice([0, 49, 50, 80]), labels_benign=rnd.choice([0, 49, 50, 80]),
        candidate=rnd.choice(cands) if cands and rnd.random() < 0.7 else None,
        shadow=M.in_state(m, P.id, ModelState.SHADOW), active=M.in_state(m, P.id, ModelState.ACTIVE),
        shadow_stats=ShadowStats(decisions=rnd.choice([0, 99, 100, 500]), closures=rnd.choice([0, 19, 20, 200]),
                                 contradicted=rnd.choice([0, 0, 0, 1, 50]),
                                 closures_on_attack_buckets=rnd.choice([0, 0, 0, 1])),
        active_stats=ActiveStats(human_attack_on_closed_bucket=rnd.random() < 0.15,
                                 control_labeled=rnd.choice([0, 10, 100]),
                                 control_disagreements=rnd.choice([0, 0, 1, 20]),
                                 new_bucket_rate=rnd.choice([None, 0.1, 0.9]),
                                 outlier_rate=rnd.choice([None, 0.1, 0.9]),
                                 hash_mismatch=rnd.random() < 0.1),
        shadow_validation_now=rnd.choice([None, GOOD, GOOD.model_copy(update={"closed_attacks": 1}),
                                          GOOD.model_copy(update={"closures": 1, "closures_correct": 1})]),
        regression_passed_for_shadow=good, labels_changed_since_shadow=rnd.choice([0, 4, 5, 50]),
        shadow_hash_ok=rnd.random() < 0.9)


@pytest.mark.parametrize("seed", range(12))
def test_dupa_orice_secventa_e_cel_mult_un_activ_si_o_umbra_si_nicio_poarta_sarita(tmp_path, seed):
    rnd = random.Random(seed)
    m = M.empty_manifest()
    art = classifier.train(P.id, 1, P.decision_points, samples(), P.thresholds)
    real = M.save_artifact(tmp_path, art)                 # un singur artefact real, pentru reveniri
    now = NOW
    letters = "abcdef0123456789"
    activated_by_controller = 0
    for stepno in range(250):
        now += timedelta(hours=rnd.choice([1, 5, 30, 200]))
        op = rnd.random()
        if op < 0.25:                                      # un candidat nou (antrenarea orara)
            h = real if rnd.random() < 0.2 else rnd.choice(letters) * 64
            if M.find(m, P.id, h) is None:
                val = rnd.choice([GOOD, GOOD.model_copy(update={"closed_attacks": 2}), ValidationMetrics()])
                M.upsert(m, rec("a", ModelState.CANDIDATE, since=now, val=val).model_copy(update={"model_hash": h}))
        elif op < 0.35:                                    # revenirea ceruta de om
            r = rnd.choice(M.records(m, P.id) or [None])
            if r is not None:
                try:
                    M.rollback(tmp_path, m, P.id, r.model_hash, now)
                except (ValueError, KeyError, OSError, M.HashMismatch):
                    pass                                    # niciodata activ / fara artefact: refuzata
        elif op < 0.45:                                    # votul attack pe un grup inchis
            a = M.in_state(m, P.id, ModelState.ACTIVE)
            if a is not None:
                ts = C.step(ControllerInput(pipeline=P.id, now=now, active=a,
                                            shadow=M.in_state(m, P.id, ModelState.SHADOW),
                                            active_stats=ActiveStats(human_attack_on_closed_bucket=True)))
                assert ts and ts[-1].to_state is ModelState.SHADOW and ts[-1].model_hash == a.model_hash
                M.apply_transitions(m, ts)
                assert M.in_state(m, P.id, ModelState.ACTIVE) is None
        else:                                              # pasul controlorului
            inp = _rand_input(rnd, m, now)
            before_active = inp.active
            ts = C.step(inp)
            for t in ts:
                assert t.actor == "controller" and t.pipeline == P.id
            to_active = [t for t in ts if t.to_state is ModelState.ACTIVE]
            if before_active is not None and C.demotion_reasons(inp):
                # retrogradarea castiga: activul pleaca si NIMIC nu se activeaza in acelasi pas
                assert not to_active
                assert any(t.model_hash == before_active.model_hash and t.to_state is ModelState.SHADOW for t in ts)
            for t in to_active:
                # singura cale spre activ: din umbra, cu TOATE portile trecute
                assert t.from_state is ModelState.SHADOW and inp.shadow is not None
                assert t.model_hash == inp.shadow.model_hash and C.activation_blockers(inp) == []
                assert inp.regression_passed_for_shadow and inp.shadow_hash_ok
                assert inp.now - inp.shadow.state_since >= timedelta(days=C.MIN_SHADOW_DAYS)
                activated_by_controller += 1
            for t in ts:
                if t.from_state is ModelState.CANDIDATE:
                    assert t.to_state is ModelState.SHADOW          # candidatul nu sare direct la activ
            M.apply_transitions(m, ts)
        assert count(m, ModelState.ACTIVE) <= 1 and count(m, ModelState.SHADOW) <= 1, (stepno, states(m))
        assert M.invariant_violations(m) == []
        for r in M.records(m, P.id):
            assert r.state is not ModelState.ACTIVE or r.ever_active
    json.dumps(m)                                           # manifestul ramane JSON curat


def test_exista_o_secventa_care_ajunge_la_activ():
    # (testul de mai sus n-ar spune nimic daca activarea ar fi imposibila)
    m = M.empty_manifest()
    M.upsert(m, rec("a", ModelState.CANDIDATE, since=NOW - timedelta(days=30)))
    M.apply_transitions(m, C.step(ControllerInput(pipeline=P.id, now=NOW - timedelta(days=9),
                                                  candidate=M.records(m, P.id)[0])))
    sh = M.in_state(m, P.id, ModelState.SHADOW)
    assert sh is not None
    ts = C.step(ready(shadow=sh))
    M.apply_transitions(m, ts)
    assert M.in_state(m, P.id, ModelState.ACTIVE).model_hash == sh.model_hash


def test_candidatul_nu_ajunge_activ_intr_un_singur_pas_chiar_cu_toate_portile():
    c = rec("c", ModelState.CANDIDATE)
    ts = C.step(ready(shadow=None, candidate=c))
    assert [(t.from_state.value, t.to_state.value) for t in ts] == [("candidate", "shadow")]
    # o inregistrare data ca "umbra" dar care nu e in umbra nu se activeaza
    fake = rec("a", ModelState.CANDIDATE)
    assert C.step(ready(shadow=fake)) == [] and any("nu e in umbra" in b for b in C.activation_blockers(ready(shadow=fake)))


def test_modelul_retrogradat_pentru_hash_nu_se_reactiveaza():
    act = rec("b", ModelState.ACTIVE, ever=True)
    ts = C.step(ControllerInput(pipeline=P.id, now=NOW, active=act, active_stats=ActiveStats(hash_mismatch=True)))
    m = M.empty_manifest()
    M.upsert(m, act)
    M.apply_transitions(m, ts)
    sh = M.in_state(m, P.id, ModelState.SHADOW)
    later = ready(shadow=sh, now=NOW + timedelta(days=30), shadow_hash_ok=False)
    assert C.step(later) == [] and any("hash" in b for b in C.activation_blockers(later))


def test_limita_wilson_si_portile_pe_esantioane_mici():
    assert C.wilson_lower(0, 0) is None
    assert C.wilson_lower(2, 2) < 0.4 < C.wilson_lower(19, 19) < 0.95 < C.wilson_lower(100, 100)
    tiny = ValidationMetrics(n=2, n_attack=0, n_benign=2, closures=2, closures_correct=2, tn=2)
    assert tiny.closure_precision() == 1.0                  # "perfect" pe doua grupuri
    bl = C.activation_blockers(ready(shadow=rec("a", ModelState.SHADOW, val=tiny), shadow_validation_now=None))
    assert any("nu e masurata" in b for b in bl) and any("atacuri in" in b for b in bl)
    assert C.step(ready(shadow=rec("a", ModelState.SHADOW, val=tiny), shadow_validation_now=None)) == []
    # zero inchideri in umbra: "0% contrazise" nu e o masuratoare
    assert C.step(ready(shadow_stats=ShadowStats(decisions=1000, closures=0))) == []


# ---------------- manifestul: lacat, atomicitate, tranzitii vechi ----------------

def _manifest_with(tmp_path, *recs):
    m = M.empty_manifest()
    for r in recs:
        M.upsert(m, r)
    M.save_manifest(tmp_path, m)
    return m


def test_tranzitia_calculata_pe_un_manifest_vechi_nu_se_aplica():
    m = M.empty_manifest()
    M.upsert(m, rec("a", ModelState.SHADOW))
    M.upsert(m, rec("b", ModelState.ACTIVE, ever=True))
    promote = C.step(ready(shadow=M.find(m, P.id, "a" * 64), active=M.find(m, P.id, "b" * 64)))
    assert [t.to_state.value for t in promote] == ["retired", "active"]
    # intre timp, votul unui om retrogradeaza activul (si retrage umbra)
    demote = C.step(ControllerInput(pipeline=P.id, now=NOW, active=M.find(m, P.id, "b" * 64),
                                    shadow=M.find(m, P.id, "a" * 64),
                                    active_stats=ActiveStats(human_attack_on_closed_bucket=True)))
    M.apply_transitions(m, demote)
    before = json.dumps(m, sort_keys=True)
    with pytest.raises(M.ManifestConflict):
        M.apply_transitions(m, promote)                   # promovarea veche nu trece peste retrogradare
    assert json.dumps(m, sort_keys=True) == before        # tot sau nimic
    assert M.in_state(m, P.id, ModelState.ACTIVE) is None
    with pytest.raises(KeyError):
        M.apply_transitions(m, [Transition(pipeline=P.id, model_hash="f" * 64, from_state=ModelState.SHADOW,
                                           to_state=ModelState.ACTIVE, reason="x", at=NOW)])


def test_lotul_impune_un_singur_activ_si_o_singura_umbra_chiar_pe_un_manifest_stricat():
    m = M.empty_manifest()
    for h in "abc":
        M.upsert(m, rec(h, ModelState.ACTIVE, ever=True))
    assert M.invariant_violations(m)
    M.upsert(m, rec("d", ModelState.SHADOW))
    M.apply_transitions(m, [Transition(pipeline=P.id, model_hash="d" * 64, from_state=ModelState.SHADOW,
                                       to_state=ModelState.ACTIVE, reason="x", at=NOW)])
    assert states(m) == [("a", "retired"), ("b", "retired"), ("c", "retired"), ("d", "active")]
    assert M.invariant_violations(m) == []
    assert sum(1 for t in m["transitions"] if "invariant" in t["reason"]) == 3


def _writer_proc(root, n, tag):
    from pathlib import Path
    for i in range(n):
        M.update_manifest(Path(root), lambda m: M.record_regression(
            m, pipeline="executie_web", model_hash="a" * 64, prompt_set=f"{tag}-{i}", passed=True,
            at=datetime(2026, 1, 1, tzinfo=timezone.utc), details={}))


def test_scriitori_concurenti_nu_pierd_nimic(tmp_path):
    # 4 procese + 4 fire, fiecare cu citeste-modifica-scrie pe acelasi MANIFEST.json
    ctx = multiprocessing.get_context("fork")
    procs = [ctx.Process(target=_writer_proc, args=(str(tmp_path), 25, f"p{i}")) for i in range(4)]
    threads = [threading.Thread(target=_writer_proc, args=(str(tmp_path), 25, f"t{i}")) for i in range(4)]
    for x in procs + threads:
        x.start()
    for x in procs + threads:
        x.join(60)
    assert all(p.exitcode == 0 for p in procs)
    m = M.load_manifest(tmp_path)
    assert len(m["regressions"]) == 200 and len({r["prompt_set"] for r in m["regressions"]}) == 200
    assert not list(tmp_path.glob("*.tmp"))               # niciun temporar ramas


def test_scrierea_fara_lacat_ar_fi_pierdut_actualizari_iar_exceptia_nu_scrie_nimic(tmp_path):
    _manifest_with(tmp_path, rec("a", ModelState.SHADOW))
    before = (tmp_path / "MANIFEST.json").read_text()

    def bad(m):
        m["models"].clear()
        raise RuntimeError("la jumatate")
    with pytest.raises(RuntimeError):
        M.update_manifest(tmp_path, bad)
    assert (tmp_path / "MANIFEST.json").read_text() == before
    # lacatul tinut de altcineva: asteptare cu limita, nu blocaj la nesfarsit
    with M.manifest_lock(tmp_path):
        with pytest.raises(M.ManifestLockTimeout):
            M.update_manifest(tmp_path, lambda m: None, timeout=0.1)
    M.update_manifest(tmp_path, lambda m: None, timeout=0.1)           # eliberat dupa


def test_votul_omului_nu_se_pierde_in_fata_rularii_orare(tmp_path):
    """Rularea orara citeste manifestul, calculeaza indelung, apoi scrie. Intre timp omul voteaza
    attack pe un grup inchis. Inainte: rularea orara rescria manifestul vechi si retrogradarea
    disparea (sau promova umbra peste ea)."""
    s = samples()
    art = classifier.train(P.id, 1, P.decision_points, s, P.thresholds)
    h = M.save_artifact(tmp_path, art)
    act = rec("a", ModelState.ACTIVE, since=NOW - timedelta(days=1), ever=True).model_copy(update={"model_hash": h})
    _manifest_with(tmp_path, act)
    es = FakeES(bucket_docs(s))
    orig, fired = es.search, []

    def search(index, **kw):
        if index == "verdicts-history" and not fired:      # in mijlocul rularii orare
            fired.append(L.on_human_label(P.id, {"last_closed_at": (NOW - timedelta(hours=1)).isoformat()},
                                          "attack", now=NOW, root=tmp_path, effects=L.Effects(tmp_path, write=False)))
        return orig(index, **kw)
    es.search = search
    rep = L.run(write=True, train=False, es=es, root=tmp_path, effects=L.Effects(tmp_path, write=False),
                now=NOW, only=P.id)[0]
    assert fired and [t.to_state.value for t in fired[0]] == ["shadow"]
    m = M.load_manifest(tmp_path)
    assert M.in_state(m, P.id, ModelState.ACTIVE) is None                 # retrogradarea a ramas
    assert M.find(m, P.id, h).state is ModelState.SHADOW
    assert "error" not in rep


def test_promovarea_veche_e_refuzata_la_scriere_si_raportata(tmp_path, monkeypatch):
    s = samples()
    h_sh = M.save_artifact(tmp_path, classifier.train(P.id, 1, P.decision_points, s, P.thresholds))
    h_act = M.save_artifact(tmp_path, classifier.train(P.id, 1, P.decision_points, s[:20], P.thresholds))
    _manifest_with(tmp_path,
                   rec("a", ModelState.SHADOW).model_copy(update={"model_hash": h_sh}),
                   rec("b", ModelState.ACTIVE, ever=True).model_copy(update={"model_hash": h_act}))
    # controlorul ar promova umbra (toate portile trecute, pe copia veche)
    monkeypatch.setattr(L.controller, "step", lambda inp: [
        Transition(pipeline=P.id, model_hash=h_act, from_state=ModelState.ACTIVE, to_state=ModelState.RETIRED,
                   reason="inlocuit", at=inp.now),
        Transition(pipeline=P.id, model_hash=h_sh, from_state=ModelState.SHADOW, to_state=ModelState.ACTIVE,
                   reason="toate conditiile", at=inp.now)])
    es = FakeES(bucket_docs(s))
    orig, done = es.count, []

    def count_(index, query):
        if not done:                                        # alt scriitor: omul revine la modelul vechi... si
            done.append(M.update_manifest(tmp_path, lambda m: M.apply_transitions(m, [   # garda retrage umbra
                Transition(pipeline=P.id, model_hash=h_sh, from_state=ModelState.SHADOW,
                           to_state=ModelState.RETIRED, reason="alt scriitor", at=NOW)])))
        return orig(index, query)
    es.count = count_
    eff = L.Effects(tmp_path, write=False)
    rep = L.run(write=True, train=True, es=es, root=tmp_path, effects=eff, now=NOW, only=P.id)[0]
    assert "conflict" in rep and rep["transitions"] == []
    m = M.load_manifest(tmp_path)
    assert M.find(m, P.id, h_act).state is ModelState.ACTIVE and M.find(m, P.id, h_sh).state is ModelState.RETIRED
    assert not [d for d in eff.sent if d.get("type") == "cascade_transition"]   # nicio notificare falsa


def test_revenirea_nu_invie_un_model_cu_hash_stricat_sau_pe_alta_versiune(tmp_path):
    s = samples()
    art = classifier.train(P.id, 1, P.decision_points, s, P.thresholds)
    h = M.save_artifact(tmp_path, art)
    old = classifier.train(P.id, 1, list(P.decision_points)[:-1], s, P.thresholds)      # alta definitie
    h_old = M.save_artifact(tmp_path, old)
    _manifest_with(tmp_path,
                   rec("a", ModelState.RETIRED, ever=True).model_copy(update={"model_hash": h}),
                   rec("c", ModelState.RETIRED, ever=True).model_copy(update={"model_hash": h_old}),
                   rec("d", ModelState.RETIRED, ever=True),                              # fara artefact
                   rec("e", ModelState.RETIRED, ever=False),
                   rec("f", ModelState.RETIRED, ever=True).model_copy(update={"dp_version": 7}))
    eff = L.Effects(tmp_path, write=False)
    for bad in (h_old, "d" * 64, "e" * 64, "f" * 64, "9" * 64):
        with pytest.raises((ValueError, KeyError)):
            L.rollback_cmd(P.id, bad, root=tmp_path, effects=eff)
    with pytest.raises(KeyError):
        L.rollback_cmd("nu_exista", h, root=tmp_path, effects=eff)
    path = M.artifact_path(tmp_path, P.id, h)
    good_text = path.read_text()
    path.write_text(good_text.replace('"alpha":1.0', '"alpha":3.0'))                     # cineva il modifica
    with pytest.raises(ValueError):
        L.rollback_cmd(P.id, h, root=tmp_path, effects=eff)
    assert count(M.load_manifest(tmp_path), ModelState.ACTIVE) == 0 and eff.sent == []
    path.write_text(good_text)
    ts = L.rollback_cmd(P.id, h, root=tmp_path, effects=eff)
    assert [t["to_state"] for t in ts] == ["active"] and ts[0]["actor"] == "human"
    assert M.in_state(M.load_manifest(tmp_path), P.id, ModelState.ACTIVE).model_hash == h


def test_revenirea_pastreaza_cel_mult_un_activ_si_o_umbra(tmp_path):
    s = samples()
    hs = [M.save_artifact(tmp_path, classifier.train(P.id, 1, P.decision_points, s[:n], P.thresholds))
          for n in (20, 30, 40)]
    m = _manifest_with(tmp_path,
                       rec("a", ModelState.ACTIVE, ever=True).model_copy(update={"model_hash": hs[0]}),
                       rec("b", ModelState.SHADOW, ever=True).model_copy(update={"model_hash": hs[1]}),
                       rec("c", ModelState.RETIRED, ever=True).model_copy(update={"model_hash": hs[2]}))
    M.rollback(tmp_path, m, P.id, hs[1], NOW)             # umbra devine activa, activul trece in umbra
    assert M.in_state(m, P.id, ModelState.ACTIVE).model_hash == hs[1]
    assert M.in_state(m, P.id, ModelState.SHADOW).model_hash == hs[0]
    M.rollback(tmp_path, m, P.id, hs[2], NOW)             # al treilea: umbra veche se retrage
    assert count(m, ModelState.ACTIVE) == 1 and count(m, ModelState.SHADOW) == 1
    assert M.find(m, P.id, hs[0]).state is ModelState.RETIRED
    assert M.rollback(tmp_path, m, P.id, hs[2], NOW) == []   # deja activ: nimic


def test_registrul_nu_creste_la_nesfarsit(tmp_path):
    m = M.empty_manifest()
    M.upsert(m, rec("a", ModelState.ACTIVE, ever=True))
    M.upsert(m, rec("b", ModelState.SHADOW))
    M.upsert(m, rec("c", ModelState.RETIRED, ever=True))
    for i in range(60):
        h = f"{i:064x}"
        st = ModelState.CANDIDATE if i % 2 else ModelState.RETIRED
        M.upsert(m, rec("0", st, since=NOW + timedelta(minutes=i)).model_copy(update={"model_hash": h}))
        p = M.artifact_path(tmp_path, P.id, h)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("{}")
    keep = f"{59:064x}"
    assert M.prune(m, tmp_path, P.id, keep_candidate=None) and count(m, ModelState.CANDIDATE) == 30
    dropped = M.prune(m, tmp_path, P.id, keep_candidate=keep)
    assert len(dropped) == 29
    left = {r.model_hash for r in M.records(m, P.id)}
    assert {"a" * 64, "b" * 64, "c" * 64, keep} <= left and len(left) == 4 + M.KEEP_RETIRED
    assert not M.artifact_path(tmp_path, P.id, f"{1:064x}").exists()
    assert M.artifact_path(tmp_path, P.id, keep).exists()


def test_rularea_orara_repetata_nu_aduna_candidati(tmp_path):
    s = samples()
    for i in range(6):                                     # la fiecare ora, alta impartire -> alt candidat
        cur = [x.model_copy(update={"last_seen": x.last_seen + timedelta(hours=i * (int(x.bucket_id[1:5], 16) % 7))})
               for x in s]
        es = FakeES(bucket_docs(cur))
        L.run(write=True, es=es, root=tmp_path, effects=L.Effects(tmp_path, write=False),
              now=NOW + timedelta(hours=i), only=P.id)
    m = M.load_manifest(tmp_path)
    assert count(m, ModelState.SHADOW) == 1 and count(m, ModelState.CANDIDATE) <= 1
    files = list((tmp_path / P.id).glob("*.json"))
    assert len(files) <= 2 and (tmp_path / "MANIFEST.lock").exists()


def test_artefactul_altui_pipeline_nu_se_incarca(tmp_path):
    art = classifier.train("webroot", 1, P.decision_points, samples(), P.thresholds)
    h = M.save_artifact(tmp_path, art)
    src = M.artifact_path(tmp_path, "webroot", h)
    dst = M.artifact_path(tmp_path, P.id, h)
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_text(src.read_text())                        # hash corect, dar copiat sub alt pipeline
    with pytest.raises(M.HashMismatch):
        M.load_artifact(tmp_path, P.id, h)
    for bad in ("[]", "null", "{}"):
        dst.write_text(bad)
        with pytest.raises((M.HashMismatch, ValueError)):
            M.load_artifact(tmp_path, P.id, h)


# ---------------- documentul de grup ----------------

def _new_bucket(es, at=NOW):
    W.observe_bucket(es, KEY, dec(), at=at, alert_count=1, examples=[], chain_id=None, final_classification=None)


def test_un_om_care_a_votat_demult_nu_dispare_din_consens_la_taierea_istoricului():
    es = BucketES()
    _new_bucket(es)
    t = NOW
    W.add_bucket_vote(es, BID, build_bucket_vote("ana", "attack", "", t))
    W.add_bucket_vote(es, BID, build_bucket_vote("ion", "attack", "", t))
    for i in range(120):                                   # dan se razgandeste de 120 de ori
        W.add_bucket_vote(es, BID, build_bucket_vote("dan", "benign", "", t + timedelta(minutes=i + 1)))
    d = es.docs[BID]
    assert len(d["votes"]) <= W.MAX_VOTES
    assert {v["user"] for v in d["votes"]} == {"ana", "ion", "dan"}
    assert d["consensus"] == "escalate" and d["votes_attack"] == 2 and d["votes_benign"] == 1


def test_acelasi_om_votand_de_doua_ori_repede_conteaza_o_data_cu_ultimul_vot():
    es = BucketES()
    _new_bucket(es)
    W.add_bucket_vote(es, BID, build_bucket_vote("ana", "attack", "", NOW))
    W.add_bucket_vote(es, BID, build_bucket_vote("ana", "benign", "", NOW))        # acelasi moment
    d = es.docs[BID]
    assert d["consensus"] == "drop" and (d["votes_attack"], d["votes_benign"]) == (0, 1)
    assert len(d["votes"]) == 2                                                    # istoricul ramane


def test_votul_concurent_cu_observarea_nu_pierde_nici_votul_nici_contorul():
    es = BucketES()
    _new_bucket(es)
    orig = es.index
    injected = []

    def index(index, id, document, if_seq_no=None, if_primary_term=None, op_type=None, refresh=None):
        if not injected:                                   # orchestratorul scrie intre get si index-ul votului
            injected.append(1)
            cur = dict(es.docs[id])
            cur["count"] = cur["count"] + 5
            es.docs[id], es.seq[id] = cur, es.seq[id] + 1
        if if_seq_no is not None and if_seq_no != es.seq[id]:
            from elasticsearch import ConflictError
            raise ConflictError("c", meta=type("M", (), {"status": 409})(), body={})
        return orig(index, id, document, if_seq_no=if_seq_no, if_primary_term=if_primary_term, op_type=op_type)
    es.index = index
    W.add_bucket_vote(es, BID, build_bucket_vote("ana", "attack", "", NOW))
    assert es.docs[BID]["count"] == 6 and es.docs[BID]["consensus"] == "escalate"


def test_momentele_din_grup_se_compara_ca_momente_nu_ca_text():
    es = BucketES()
    _new_bucket(es, at=datetime(2026, 11, 27, 10, 0, 0, 500000, tzinfo=timezone.utc))
    es.docs[BID]["last_seen"] = "2026-11-27T10:00:00.500000Z"          # scris de alt cod, cu Z
    es.docs[BID]["first_seen"] = "2026-11-27T12:00:00+02:00"           # = 10:00 UTC
    # ca text: "…10:00:00Z" > "…10:00:00.5Z" si "…12:00:00+02:00" > "…11:00…" — amandoua gresite
    W.observe_bucket(es, KEY, dec(), at=datetime(2026, 11, 27, 10, 0, 1, tzinfo=timezone.utc), alert_count=1,
                     examples=[], chain_id=None, final_classification=None)
    d = es.docs[BID]
    assert d["last_seen"] == "2026-11-27T10:00:01+00:00" and d["first_seen"] == "2026-11-27T10:00:00+00:00"
    W.observe_bucket(es, KEY, dec(), at=datetime(2026, 11, 27, 11, 30, tzinfo=timezone(timedelta(hours=2))),
                     alert_count=1, examples=[], chain_id=None, final_classification=None)   # 09:30 UTC
    d = es.docs[BID]
    assert d["first_seen"] == "2026-11-27T09:30:00+00:00" and d["last_seen"] == "2026-11-27T10:00:01+00:00"
    es.docs[BID]["last_seen"] = "nu e data"
    W.observe_bucket(es, KEY, dec(), at=NOW, alert_count=1, examples=[], chain_id=None, final_classification=None)
    assert es.docs[BID]["last_seen"] == NOW.isoformat()
    W.observe_bucket(es, KEY, dec(), at=datetime(2026, 11, 28), alert_count=1, examples=[], chain_id=None,
                     final_classification=None)                         # naiv = UTC
    assert es.docs[BID]["last_seen"] == "2026-11-28T00:00:00+00:00"


def test_voturile_cu_momente_amestecate_si_un_vot_stricat_nu_blocheaza_grupul():
    es = BucketES()
    _new_bucket(es)
    es.docs[BID]["votes"] = [
        {"user": "ana", "label": "attack", "at": "2026-11-27T10:00:00"},            # naiv
        {"user": "dan", "label": "attack", "at": "2026-11-27T10:00:00Z"},           # Z
        {"user": "Robot Rau", "label": "attack", "at": "2026-11-27T10:00:00Z"},     # om invalid
        {"label": "benign"}, "text", {"user": "ion", "label": "maybe", "at": "x"}]
    W.add_bucket_vote(es, BID, build_bucket_vote("ion", "benign", "", NOW))
    d = es.docs[BID]
    assert (d["votes_attack"], d["votes_benign"], d["consensus"]) == (2, 1, "escalate")
    assert {v["user"] for v in d["votes"]} == {"ana", "dan", "ion"}
    with pytest.raises((ValueError, KeyError)):
        W.add_bucket_vote(es, BID, {"user": "ana", "label": "malicious", "at": NOW.isoformat()})
    with pytest.raises((ValueError, KeyError)):
        W.add_bucket_vote(es, BID, {"user": "ana", "label": "attack", "at": "ieri"})


def test_exemplele_si_istoricul_raman_marginite():
    es = BucketES()
    for i in range(40):
        W.observe_bucket(es, KEY, dec(), at=NOW, alert_count=1,
                         examples=[{"index": "i", "id": f"a{i}", "x": "y" * 5000, **{f"k{j}": j for j in range(30)}}] * 9,
                         chain_id=None, final_classification="benign")
    d = es.docs[BID]
    assert len(d["examples"]) == W.MAX_EXAMPLES and d["count"] == 40
    assert all(len(e) <= W.MAX_EXAMPLE_FIELDS + 3 and len(str(e)) < 3000 for e in d["examples"])
    for i in range(80):
        W.set_bucket_override(es, BID, build_bucket_override("sef", "attack" if i % 2 else "benign", "", NOW), at=NOW)
    assert len(es.docs[BID]["override_history"]) <= W.MAX_VOTES


# ---------------- decizia asteptata (faza 27) in antrenare, cascada, retrogradare ----------------

def test_decizia_asteptata_invalida_e_respinsa_si_nu_schimba_grupul():
    es = BucketES()
    _new_bucket(es)
    W.add_bucket_vote(es, BID, build_bucket_vote("ana", "benign", "", NOW))
    before = json.dumps(es.docs[BID], sort_keys=True)
    for bad in ({"user": "sef", "label": "malicious", "at": NOW.isoformat()},
                {"user": "Sef Mare", "label": "attack", "at": NOW.isoformat()},
                {"user": "sef", "label": "attack"}, {"label": "attack", "at": NOW.isoformat()}):
        with pytest.raises((ValueError, KeyError)):
            W.set_bucket_override(es, BID, bad, at=NOW)
    assert json.dumps(es.docs[BID], sort_keys=True) == before


def test_decizia_asteptata_e_eticheta_de_antrenare_si_consensul_cascadei():
    es = BucketES()
    _new_bucket(es)
    W.add_bucket_vote(es, BID, build_bucket_vote("ana", "benign", "", NOW))
    W.add_bucket_vote(es, BID, build_bucket_vote("dan", "benign", "", NOW))
    W.set_bucket_override(es, BID, build_bucket_override("sef", "attack", "", NOW), at=NOW)
    doc = es.docs[BID]
    assert doc["consensus"] == "escalate" and doc["consensus_votes"] == "drop" and doc["votes_attack"] == 0
    # pasul 2 al cascadei: grup attack (motiv), nu inchidere
    from elasticlab.contracts.learning import Consensus
    assert B.consensus_of(doc, 1) is Consensus.ATTACK and B.consensus_of(doc, 2) is Consensus.NONE
    # antrenarea: eticheta e decizia asteptata

    class S:
        def search(self, **k):
            return {"hits": {"hits": [{"_source": doc}], "total": {"value": 1}}}
    got, info = B.labeled_info(S(), KEY.pipeline, 1)
    assert [x.label for x in got] == ["escalate"] and not info["truncated"]      # faza 29: decizia
    # scoasa: revine votul majoritar
    W.set_bucket_override(es, BID, None, at=NOW)
    assert es.docs[BID]["consensus"] == "drop" and B.consensus_of(es.docs[BID], 1) is Consensus.BENIGN   # faza 29
    # decizia asteptata pe un grup fara niciun vot e tot decizie finala
    es2 = BucketES()
    _new_bucket(es2)
    W.set_bucket_override(es2, BID, build_bucket_override("sef", "benign", "", NOW), at=NOW)
    assert es2.docs[BID]["consensus"] == "drop" and es2.docs[BID]["consensus_votes"] == "none"   # faza 29
    W.set_bucket_override(es2, BID, None, at=NOW)
    assert es2.docs[BID]["consensus"] == "none"


def test_retrogradarea_vede_decizia_asteptata_attack_fara_niciun_vot():
    since = NOW - timedelta(days=2)
    closed = (NOW - timedelta(hours=3)).isoformat()
    ov_attack = {"last_closed_at": closed, "votes_attack": 0, "consensus": "attack",
                 "override": {"user": "sef", "label": "attack"}}
    assert L.attack_on_closed(ov_attack, since)
    assert L.attack_on_closed({"last_closed_at": closed, "votes_attack": 0, "consensus": "attack"}, since)
    assert L.attack_on_closed({"last_closed_at": closed, "votes_attack": 1, "consensus": "benign",
                               "override": {"label": "benign"}}, since)          # votul attack ramane declansator
    assert not L.attack_on_closed({"last_closed_at": closed, "votes_attack": 0, "consensus": "benign",
                                   "override": {"label": "benign"}}, since)
    assert not L.attack_on_closed({"votes_attack": 3, "consensus": "attack"}, since)        # niciodata inchis
    assert not L.attack_on_closed({**ov_attack, "last_closed_at": (since - timedelta(hours=1)).isoformat()}, since)
    assert L.attack_on_closed({**ov_attack, "last_closed_at": "necitibil"}, since)          # conservator
    assert L.attack_on_closed({"last_closed_at": closed.replace("+00:00", "Z"), "votes_attack": "x"}, since)
    act = rec("b", ModelState.ACTIVE, since=since, ever=True)
    st = L.active_stats([], [], {"b" + "7" * 24: ov_attack}, act, 0, True)
    assert st.human_attack_on_closed_bucket
    assert C.demotion_reasons(ControllerInput(pipeline=P.id, now=NOW, active=act, active_stats=st))


def test_retrogradarea_imediata_la_decizia_asteptata_attack(tmp_path):
    s = samples()
    h = M.save_artifact(tmp_path, classifier.train(P.id, 1, P.decision_points, s, P.thresholds))
    _manifest_with(tmp_path, rec("a", ModelState.ACTIVE, since=NOW - timedelta(days=1), ever=True).model_copy(
        update={"model_hash": h}))
    doc = {"last_closed_at": (NOW - timedelta(hours=1)).isoformat(), "votes_attack": 0, "consensus": "attack",
           "override": {"user": "sef", "label": "attack"}}
    eff = L.Effects(tmp_path, write=False)
    ts = L.on_human_label(P.id, doc, "attack", now=NOW, root=tmp_path, effects=eff)
    assert [(t.from_state.value, t.to_state.value) for t in ts] == [("active", "shadow")]
    assert L.on_human_label(P.id, doc, "attack", now=NOW, root=tmp_path, effects=eff) == []   # idempotent
    # fara manifest: nimic, si nu se creeaza nimic pe disc
    empty = tmp_path / "gol"
    assert L.on_human_label(P.id, doc, "attack", now=NOW, root=empty) == [] and not empty.exists()
    # manifest stricat: nu ridica (votul omului e deja scris)
    (tmp_path / "MANIFEST.json").write_text("{")
    assert L.on_human_label(P.id, doc, "attack", now=NOW, root=tmp_path, effects=eff) == []


# ---------------- tier3/learning: trunchiere vizibila, statistici ----------------

class BigES(FakeES):
    """Raporteaza mai multe potriviri decat intoarce (limita de citire atinsa)."""

    def __init__(self, *a, extra=0, **k):
        super().__init__(*a, **k)
        self.extra = extra
        self.asked = []

    def search(self, index, query=None, size=10, **k):
        self.asked.append((index, size, k))
        r = super().search(index, query=query, size=size, **k)
        r["hits"]["total"] = {"value": len(r["hits"]["hits"]) + self.extra}
        return r


def test_trunchierea_citirilor_apare_in_raport_si_opreste_antrenarea(tmp_path):
    s = samples()
    verdicts = [{"@timestamp": NOW.isoformat(), "classification": "benign", "cascade": {"pipeline": P.id}}]
    es = BigES(bucket_docs(s), verdicts=verdicts, extra=7)
    eff = L.Effects(tmp_path, write=False)
    rep = L.run(write=False, es=es, root=tmp_path, effects=eff, now=NOW, only=P.id)[0]
    assert rep["truncated"]["labeled"]["total"] == len(s) + 7 and rep["truncated"]["verdicts"]["fetched"] == 1
    assert "train_skipped" in rep and "candidate" not in rep
    metric = next(d for d in eff.sent if d.get("type") == "cascade_metrics")
    assert metric["truncated_queries"] == ["labeled", "verdicts"]
    # fara trunchiere: nimic in raport, antrenarea merge
    es2 = BigES(bucket_docs(s), verdicts=verdicts, extra=0)
    rep2 = L.run(write=False, es=es2, root=tmp_path, effects=L.Effects(tmp_path, write=False), now=NOW, only=P.id)[0]
    assert "truncated" not in rep2 and rep2.get("candidate")
    # verdictele se cer cele mai noi primele (trunchierea pierde ce e vechi, nu la intamplare)
    vq = next(k for i, _s, k in es2.asked if i == "verdicts-history")
    assert vq["sort"] == [{"@timestamp": "desc"}] and vq["track_total_hits"] is True


def test_documentele_de_grup_stricate_sunt_numarate_nu_inghitite(tmp_path):
    s = samples()
    broken = [{"bucket_id": "nu-e-id", "pipeline": P.id, "dp_version": 1, "values": {}, "consensus": "attack",
               "first_seen": "x", "last_seen": "y"},
              {"bucket_id": "b" + "e" * 24, "pipeline": P.id, "dp_version": 9, "values": s[0].values,
               "consensus": "benign", "first_seen": NOW.isoformat(), "last_seen": NOW.isoformat()}]
    got, info = B.labeled_info(FakeES(bucket_docs(s, broken)), P.id, 1)
    assert len(got) == len(s) and info["skipped"] == 2
    rep = L.run(write=False, es=FakeES(bucket_docs(s, broken)), root=tmp_path,
                effects=L.Effects(tmp_path, write=False), now=NOW, only=P.id)[0]
    assert rep["labels_skipped"] == 2


def test_grupurile_se_citesc_pe_bucati_iar_verdictul_fara_moment_nu_darama_pipeline_ul(tmp_path, monkeypatch):
    monkeypatch.setattr(L, "TERMS_CHUNK", 3)
    s = samples()
    verdicts = [{"@timestamp": NOW.isoformat(), "classification": "benign",
                 "cascade": {"pipeline": P.id, "bucket_id": x.bucket_id}} for x in s[:10]]
    verdicts += [{"classification": "benign", "cascade": {"pipeline": P.id}},              # fara @timestamp
                 {"@timestamp": "stricat", "cascade": {"pipeline": P.id}},
                 {"@timestamp": NOW.isoformat().replace("+00:00", "Z"), "cascade": {"pipeline": P.id, "bucket_id": 5}}]
    es = BigES(bucket_docs(s), verdicts=verdicts)
    rep = L.run(write=False, es=es, root=tmp_path, effects=L.Effects(tmp_path, write=False), now=NOW, only=P.id)[0]
    assert "error" not in rep and rep["metrics"]["cases"] == 11
    chunks = [sz for i, sz, k in es.asked if i == "soc-buckets" and "sort" not in k]
    assert chunks == [3, 3, 3, 1]


def test_antrenarea_pe_o_singura_clasa_dupa_impartire_nu_da_candidat(tmp_path):
    s = samples()
    benign = [x for x in s if x.label == "benign"]
    attack = [x for x in s if x.label == "attack"]
    # toate atacurile sunt cele mai noi -> ajung in validare; antrenarea ar ramane doar cu benign
    cur = [x.model_copy(update={"last_seen": NOW}) for x in benign] + \
          [x.model_copy(update={"last_seen": NOW + timedelta(days=1)}) for x in attack[:3]]
    m = M.empty_manifest()
    assert L.train_candidate(P, cur, NOW, tmp_path, m, write=True) == (None, [])
    assert m["models"] == [] and not list(tmp_path.glob("*/*.json"))
    assert L.train_candidate(P, benign, NOW, tmp_path, m, write=True) == (None, [])
    assert L.train_candidate(P, s[:5], NOW, tmp_path, m, write=True) == (None, [])


def test_statisticile_umbrei_nu_numara_inchiderile_efective_ca_necontrazise():
    h = "a" * 64

    def r(cls, **c):
        return {"@timestamp": NOW.isoformat(), "classification": cls, "cascade": {"bucket_id": "b" + "1" * 24, **c}}
    rows = [
        r("benign", shadow_model_hash=h, shadow_would_close=True, applied=True, would_close=True),   # nejudecat
        r("benign", shadow_model_hash=h, shadow_would_close=True, applied=False, would_close=False),
        r("malicious", shadow_model_hash=h, shadow_would_close=True, applied=False),
        r("benign", shadow_model_hash=h, shadow_would_close=False),
        r("suspicious", step="human_label", would_close=True),          # pasul 2, contrazis de calea completa
        r("benign", step="human_label", would_close=True, applied=True),
        r("benign", step="human_label", would_close=False),
        r("malicious", step="fast_path"),
    ]
    st = L.shadow_stats(rows, {}, h)
    assert (st.decisions, st.closures, st.contradicted, st.unjudged) == (4, 3, 2, 2)
    # 100 de inchideri efective si niciuna judecata: poarta ramane inchisa
    only_applied = [r("benign", shadow_model_hash=h, shadow_would_close=True, applied=True)] * 150
    st2 = L.shadow_stats(only_applied, {}, h)
    assert st2.decisions == 150 and st2.closures == 0 and st2.unjudged == 150
    assert any("inchideri judecate" in b for b in C.activation_blockers(ready(shadow_stats=st2)))
    # inchiderea pe grup etichetat attack se numara si cand a fost efectiva
    st3 = L.shadow_stats(only_applied[:1], {"b" + "1" * 24: {"consensus": "attack"}}, h)
    assert st3.closures_on_attack_buckets == 1


def test_modelul_activ_nefolosibil_e_retrogradat_de_garda(tmp_path):
    s = samples()
    art = classifier.train(P.id, 1, list(P.decision_points)[:-1], s, P.thresholds)      # alta definitie
    h = M.save_artifact(tmp_path, art)
    _manifest_with(tmp_path, rec("a", ModelState.ACTIVE, ever=True).model_copy(update={"model_hash": h}))
    rep = L.run(write=True, train=False, es=FakeES(bucket_docs(s)), root=tmp_path,
                effects=L.Effects(tmp_path, write=False), now=NOW, only=P.id)[0]
    assert [t["to_state"] for t in rep["transitions"]] == ["shadow"] and "hash" in rep["transitions"][0]["reason"]
    m = M.load_manifest(tmp_path)
    assert M.in_state(m, P.id, ModelState.ACTIVE) is None
    # si ramane blocat in umbra, oricat ar trece
    rep2 = L.run(write=True, train=False, es=FakeES(bucket_docs(s)), root=tmp_path,
                 effects=L.Effects(tmp_path, write=False), now=NOW + timedelta(days=30), only=P.id)[0]
    assert rep2["transitions"] == [] and any("hash" in b for b in rep2["activation_blockers"])


def test_sursa_externa_cu_configurarea_schimbata_e_retrogradata_si_inlocuita(tmp_path):
    from elasticlab.contracts.learning import ExternalSourceConfig, PipelineConfig
    from elasticlab.tier1.decision_source import external_hash
    old = ExternalSourceConfig(decision_field="a.label", values={"drop": "benign"})
    new = ExternalSourceConfig(decision_field="a.label", values={"drop": "benign", "ok": "benign"})
    p = PipelineConfig(id="arcanna_web", rules=["R"], decision_points=["rule", "user_class"],
                       decision_points_version=1, decision_source="external", external=new)
    m = M.empty_manifest()
    M.upsert(m, rec("a", ModelState.ACTIVE, ever=True, val=ValidationMetrics()).model_copy(
        update={"pipeline": p.id, "model_hash": external_hash(old), "algorithm": "external-field"}))
    docs = [{"bucket_id": "b" + f"{i:024x}", "pipeline": p.id, "dp_version": 1, "consensus": "benign",
             "system": {"decision": "benign", "confidence": 95, "outlier": False}} for i in range(4)]
    docs.append({"bucket_id": "b" + "f" * 24, "pipeline": p.id, "dp_version": 2, "consensus": "attack",
                 "system": {"decision": "benign", "confidence": 95}})               # alta versiune: nu conteaza
    rep = L.run_pipeline(FakeES(docs), p, now=NOW, root=tmp_path, manifest=m,
                         effects=L.Effects(tmp_path, write=False), train=True)
    assert [(t["from_state"], t["to_state"]) for t in rep["transitions"]] == [("active", "shadow")]
    assert M.find(m, p.id, external_hash(new)).validation.closed_attacks == 0
    rep2 = L.run_pipeline(FakeES(docs), p, now=NOW, root=tmp_path, manifest=m,
                          effects=L.Effects(tmp_path, write=False), train=True)
    assert [(t["model_hash"], t["to_state"]) for t in rep2["transitions"]] == [
        (external_hash(old), "retired"), (external_hash(new), "shadow")]


def test_efectele_cazute_nu_opresc_tranzitia_si_se_vad(tmp_path):
    class Down:
        def index(self, **k):
            raise RuntimeError("ES jos")
    eff = L.Effects(tmp_path / "nu" / "exista", write=True, notify=lambda *a, **k: 1 / 0,
                    metrics_es=Down(), audit_es=Down())
    t = Transition(pipeline=P.id, model_hash="a" * 64, from_state=ModelState.ACTIVE, to_state=ModelState.SHADOW,
                   reason="x", at=NOW)
    eff.transition(t)
    eff.metric({"type": "cascade_metrics"})
    assert eff.failed == 4 and len(eff.sent) == 2
    assert (tmp_path / "nu" / "exista" / "audit.jsonl").read_text().count("cascade_transition") == 1


# ---------------- regresia pe setul de aur si sonda ----------------

def test_regresia_nu_trece_pe_dovezi_goale():
    ok_llm = [{"ground_truth": "attack", "flagged": True}, {"ground_truth": "benign", "flagged": False}]
    atk = [{"ground_truth": "attack", "would_close": False}]
    assert L.gold_verdict(ok_llm, atk)[0]
    # Tier 1 cazut pe o alerta: "semnalata" din eroare nu e dovada
    passed, det = L.gold_verdict([{"ground_truth": "attack", "flagged": True, "error": True}], atk)
    assert not passed and det["llm_errors"] == 1
    # niciun atac din setul de aur pe regulile pipeline-ului: nimic verificat
    passed, det = L.gold_verdict(ok_llm, [{"ground_truth": "benign", "would_close": True}])
    assert not passed and det["cascade_attacks"] == 0 and det["cascade_closed_benign"] == 1
    assert not L.gold_verdict(ok_llm, [])[0]
    assert not L.gold_verdict(ok_llm, atk + [{"ground_truth": "attack", "would_close": True}])[0]


class _Probe:
    def __init__(self, doc=None, boom=False):
        self.doc, self.boom = doc, boom

    def search(self, **k):
        if self.boom:
            raise RuntimeError("jos")
        return {"hits": {"hits": [{"_source": self.doc}] if self.doc is not None else []}}


def test_sonda_veche_din_viitor_sau_necitibila_e_nesanatoasa():
    ok = {"@timestamp": (NOW - timedelta(minutes=2)).isoformat(), "ok": True, "consecutive_failures": 0}
    assert L.probe_healthy(_Probe(ok), NOW) == (True, "ok")
    assert L.probe_healthy(_Probe({**ok, "@timestamp": (NOW - timedelta(minutes=2)).strftime("%Y-%m-%dT%H:%M:%SZ")}), NOW)[0]
    assert L.probe_healthy(_Probe({**ok, "@timestamp": (NOW - timedelta(minutes=2)).replace(tzinfo=None).isoformat()}), NOW)[0]
    for bad in ({**ok, "@timestamp": (NOW - timedelta(minutes=11)).isoformat()},
                {**ok, "@timestamp": (NOW + timedelta(minutes=30)).isoformat()},
                {**ok, "@timestamp": "ieri"}, {"ok": True}, {**ok, "ok": "false"}, {**ok, "ok": 1},
                {**ok, "consecutive_failures": 2}, {**ok, "consecutive_failures": "multe"}, {}):
        assert not L.probe_healthy(_Probe(bad), NOW)[0], bad
    assert not L.probe_healthy(_Probe(boom=True), NOW)[0] and not L.probe_healthy(_Probe(None), NOW)[0]


def _gold_env(tmp_path, monkeypatch, *, golden, probe=True, t1=None):
    from elasticlab.eval import regression as RG
    s = samples()
    h = M.save_artifact(tmp_path, classifier.train(P.id, 1, P.decision_points, s, P.thresholds))
    _manifest_with(tmp_path, rec("a", ModelState.SHADOW).model_copy(update={"model_hash": h}))
    gp = tmp_path / "golden.ndjson"
    if golden is not None:
        gp.write_text(golden)
    monkeypatch.setattr(RG, "GOLDEN", gp)
    doc = {"@timestamp": datetime.now(timezone.utc).isoformat(), "ok": probe, "consecutive_failures": 0}
    monkeypatch.setattr(L.writer, "_client", lambda var, timeout=30: _Probe(doc))
    monkeypatch.setattr(L, "default_effects", lambda root, write: L.Effects(root, write=False))
    calls = []

    def run_set(items):
        calls.append(len(items))
        return t1(items) if t1 else {it["key"]: {"classification": "malicious", "flagged": True} for it in items}
    monkeypatch.setattr(RG, "_run_set", run_set)
    return h, calls


GOLD_LINE = json.dumps({"verdict_id": "v1", "ground_truth": "attack",
                        "alert": {"kibana.alert.rule.name": "RCE: Web server spawns shell"}})


def test_regresia_pe_aur_fara_set_cu_sonda_cazuta_sau_set_stricat_nu_inregistreaza_nimic(tmp_path, monkeypatch):
    h, calls = _gold_env(tmp_path, monkeypatch, golden=None)
    assert "lipseste" in L.regression_gold(write=True, root=tmp_path)[0]["skipped"]
    h, calls = _gold_env(tmp_path, monkeypatch, golden=GOLD_LINE, probe=False)
    assert "sonda" in L.regression_gold(write=True, root=tmp_path)[0]["skipped"]
    for bad in ("{nu e json\n", json.dumps({"verdict_id": "v", "ground_truth": "poate", "alert": {}}),
                json.dumps({"ground_truth": "attack", "alert": {}}), json.dumps(["x"])):
        h, calls = _gold_env(tmp_path, monkeypatch, golden=bad)
        assert "error" in L.regression_gold(write=True, root=tmp_path)[0]
    h, calls = _gold_env(tmp_path, monkeypatch, golden="\n\n")
    assert "gol" in L.regression_gold(write=True, root=tmp_path)[0]["skipped"]
    assert calls == [] and M.load_manifest(tmp_path)["regressions"] == []
    # fara niciun model in umbra/activ: nu se cheama modelul de limbaj degeaba
    empty = tmp_path / "fara-modele"
    assert "niciun model" in L.regression_gold(write=True, root=empty)[0]["skipped"]


def test_regresia_pe_aur_se_inregistreaza_sub_lacat_si_pica_la_erori_de_model(tmp_path, monkeypatch):
    h, calls = _gold_env(tmp_path, monkeypatch, golden=GOLD_LINE + "\n")
    monkeypatch.setattr("elasticlab.tier1.fast_path.build_context", lambda a: {
        "rule_name": "RCE: Web server spawns shell", "execution": {"user": "www-data", "process": "sh"}})
    out = L.regression_gold(write=True, root=tmp_path)
    assert calls == [1] and out[0]["model_hash"] == h and out[0]["cascade_attacks"] == 1
    assert out[0]["passed"] is True
    m = M.load_manifest(tmp_path)
    assert len(m["regressions"]) == 1 and M.last_regression(m, P.id, h, out[0]["prompt_set"])["passed"]
    assert M.find(m, P.id, h).state is ModelState.SHADOW          # regresia nu schimba starea
    # modelul de limbaj cade in timpul rularii: _run_set marcheaza "semnalat" + eroare -> picat
    h, calls = _gold_env(tmp_path, monkeypatch, golden=GOLD_LINE, t1=lambda items: {
        it["key"]: {"classification": "undetermined", "flagged": True, "error": "timeout"} for it in items})
    out = L.regression_gold(write=False, root=tmp_path)
    assert out[0]["passed"] is False and out[0]["llm_errors"] == 1
    assert len(M.load_manifest(tmp_path)["regressions"]) == 0     # manifest refacut de _gold_env; fara --scrie nimic

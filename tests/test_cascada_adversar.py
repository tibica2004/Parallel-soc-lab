"""Decizia invatata, teste adversariale: cascada (toate combinatiile), clasificatorul (numeric),
punctele de decizie (telemetrie ostila), sursa externa, post-decizia. O greseala aici inchide in
liniste un atac real, deci proprietatile sunt verificate exhaustiv sau pe intrari aleatoare."""
import itertools
import math
import random
from datetime import datetime, timedelta, timezone

import pytest

from elasticlab.contracts.learning import (CascadeMode, CascadeStep, Consensus, ExternalSourceConfig,
                                           LabeledBucket, ModelDecision, ModelState, NetworkZone,
                                           Prediction, Thresholds, Vote)
from elasticlab.core import buckets, cascade as K, classifier, decision_points as DP, pipelines
from elasticlab.ops import kibana_tags as KT
from elasticlab.tier1 import cascade as T
from elasticlab.tier1.decision_source import ExternalFieldSource
from tests.test_cascada import AlwaysBenign, alert, facts, runtime

CFG = pipelines.load()
P = pipelines.pipeline_for(CFG, "RCE: Web server spawns shell")
EXT = ExternalSourceConfig(decision_field="x.label", confidence_field="x.conf",
                           values={"drop": "benign", "escalate": "attack"})
PE = P.model_copy(update={"decision_source": "external", "external": EXT})
KEY = buckets.bucket_key(P.id, 1, {"rule": "r0", "user_class": "known_admin"})
T0 = datetime(2026, 11, 1, tzinfo=timezone.utc)


def _key(control: bool) -> str:
    i = 0
    while K.in_control_sample(f"k{i}", P.thresholds.control_sample_pct) != control:
        i += 1
    return f"k{i}"


NS, SK = _key(False), _key(True)


def _pred(dec, conf, outlier=False, source="own_model"):
    return Prediction(source=source, model_hash="a" * 64, decision=ModelDecision(dec), confidence=conf,
                      outlier=outlier)


PREDICTIONS = [None, _pred("benign", 100), _pred("benign", 90), _pred("benign", 89),
               _pred("benign", 100, outlier=True), _pred("attack", 99), _pred("uncertain", 99),
               _pred("benign", 100, source="external"), _pred("attack", 99, source="external")]


# ---------------- cascada: tabelul complet ----------------

def test_inchiderea_e_imposibila_in_afara_conditiilor_pe_toate_combinatiile():
    n = closed = 0
    for mode, pipe, active, crit, floor, cons, pred, state, key in itertools.product(
            list(CascadeMode), (P, PE), (False, True), ((), ("honeytoken",)), (False, True),
            list(Consensus), PREDICTIONS, (None, ModelState.SHADOW, ModelState.ACTIVE, ModelState.CANDIDATE),
            (NS, SK, "")):
        d = K.decide(K.CascadeInputs(mode=mode, pipeline=pipe, bucket=KEY, critical=crit, floor=floor,
                                     consensus=cons, pipeline_active=active, model_state=state,
                                     prediction=pred, sample_key=key))
        n += 1
        th = pipe.thresholds
        human = cons is Consensus.BENIGN
        model = (cons in (Consensus.NONE, Consensus.TIE) and pred is not None
                 and pred.decision is ModelDecision.BENIGN and pred.confidence >= th.benign_close
                 and not pred.outlier and pred.source == pipe.decision_source
                 and (pred.source == "external" or state is ModelState.ACTIVE))
        allowed = (mode is CascadeMode.ON and active and not crit and not floor and key == NS
                   and (human or model))
        assert d.applied == allowed, (mode, pipe.id, active, crit, floor, cons, pred, state, key)
        closed += int(d.applied)
        if d.applied:
            assert d.would_close and not d.control_sample
            assert d.step in (CascadeStep.HUMAN_LABEL, CascadeStep.MODEL)
        if crit or floor:
            assert not d.would_close and not d.reasons and d.step in (CascadeStep.CRITICAL, CascadeStep.FLOOR)
        if cons is Consensus.ATTACK and not crit and not floor:
            assert not d.would_close and d.reasons == ["bucket_labeled_attack"]
        if d.control_sample:
            assert not d.applied and "control_sample" in d.reasons
        if d.applied_reasons:
            assert mode is CascadeMode.ON and active
        if mode is not CascadeMode.ON:
            assert not d.applied and not d.applied_reasons
    assert n > 10000 and closed > 0


def test_fara_pipeline_nimic_nu_se_inchide_in_niciun_mod():
    for mode in CascadeMode:
        d = K.decide(K.CascadeInputs(mode=mode, pipeline=None, consensus=Consensus.BENIGN,
                                     pipeline_active=True, prediction=_pred("benign", 100),
                                     model_state=ModelState.ACTIVE, sample_key=NS))
        assert d.step is CascadeStep.NO_PIPELINE and not d.applied and not d.would_close


def test_cheia_goala_merge_la_om_nu_scoate_cazul_din_esantion():
    # sha256("") % 100 = 10: fara garda, NICIUN caz fara cheie n-ar mai fi esantion de control
    assert K.in_control_sample("", 10) and K.in_control_sample("", 1)
    assert not K.in_control_sample("", 0)
    d = K.decide(K.CascadeInputs(mode=CascadeMode.ON, pipeline=P, bucket=KEY, consensus=Consensus.BENIGN,
                                 pipeline_active=True, sample_key=""))
    assert d.would_close and d.control_sample and not d.applied


def test_esantionul_de_100_la_suta_nu_inchide_nimic():
    p100 = P.model_copy(update={"thresholds": Thresholds(control_sample_pct=100)})
    for i in range(200):
        d = K.decide(K.CascadeInputs(mode=CascadeMode.ON, pipeline=p100, bucket=KEY,
                                     consensus=Consensus.BENIGN, pipeline_active=True, sample_key=f"c{i}"))
        assert d.control_sample and not d.applied


# ---------------- cascada: orice exceptie -> calea completa ----------------

def _boom(*a, **k):
    raise RuntimeError("stricat")


class _Weird:
    kind, model_hash, state = "own_model", "b" * 64, ModelState.ACTIVE

    def __init__(self, out):
        self.out = out

    def predict(self, values, alert):
        return self.out


@pytest.mark.parametrize("patch", ["build_context", "bucket_reader", "source", "critical", "derive",
                                    "bucket_key", "decide", "pipeline_for", "cfg_none"])
def test_L6_exceptia_din_orice_dependinta_duce_la_pasul_4(monkeypatch, patch):
    rt = runtime(facts())
    if patch == "build_context":
        rt.build_context = _boom
    elif patch == "bucket_reader":
        rt.bucket_reader = _boom
    elif patch == "source":
        rt.bucket_reader = lambda bid: None
        rt.sources = {P.id: type("S", (), {"state": ModelState.ACTIVE, "predict": _boom})()}
    elif patch == "critical":
        monkeypatch.setattr(T, "critical_classes", _boom)
    elif patch == "derive":
        monkeypatch.setattr(T.DP, "derive", _boom)
    elif patch == "bucket_key":
        monkeypatch.setattr(T, "bucket_key", _boom)
    elif patch == "decide":
        monkeypatch.setattr(T.K, "decide", _boom)
    elif patch == "pipeline_for":
        monkeypatch.setattr(T.pipelines, "pipeline_for", _boom)
    elif patch == "cfg_none":
        rt.cfg = None
    d, _ctx = T.evaluate(rt, alert(), sample_key=NS)
    assert d.step is CascadeStep.ERROR and not d.applied and not d.would_close and d.error
    with pytest.raises(ValueError):
        T.close_verdict(d, "web-prod")


@pytest.mark.parametrize("bad_alert", [None, [], "text", 7, {"kibana.alert.rule.name": ["RCE: Web server spawns shell"]},
                                       {"kibana.alert.rule.name": {"a": 1}}])
def test_alerta_stricata_nu_se_inchide_si_nu_ridica(bad_alert):
    d, _ = T.evaluate(runtime(facts()), bad_alert, sample_key=NS)
    assert not d.applied


@pytest.mark.parametrize("out", [{"decision": "benign"}, "benign", 1, _pred("benign", 100, outlier=True),
                                 _pred("benign", 89), _pred("uncertain", 100)])
def test_sursa_care_intoarce_altceva_decat_o_predictie_buna_nu_inchide(out):
    rt = runtime(facts(), consensus="none", sources={P.id: _Weird(out)})
    d, _ = T.evaluate(rt, alert(), sample_key=NS)
    assert not d.applied


def test_faptele_stricate_nu_inchid():
    # contextul nu e dictionar / are tipuri gresite: fie pasul ERROR, fie o decizie care nu inchide
    # din cauza lor; niciodata o exceptie
    for ctx in (None, [], {"execution": "text"}, {"execution": {"user": ["www-data"]}},
                {"execution": {"process": {"a": 1}, "parent": 5, "executable": 9}}):
        rt = runtime(ctx, consensus="none", sources={})
        d, _ = T.evaluate(rt, alert(), sample_key=NS)
        assert not d.applied


def test_model_activ_cu_alte_puncte_de_decizie_nu_face_pipeline_ul_activ(tmp_path):
    from elasticlab.contracts.learning import ModelRecord, ValidationMetrics
    from elasticlab.store import models as M
    from tests.test_controlor import samples
    art = classifier.train(P.id, 1, list(P.decision_points)[:-1], samples(), P.thresholds)   # alta lista
    h = M.save_artifact(tmp_path, art)
    m = M.empty_manifest()
    M.upsert(m, ModelRecord(pipeline=P.id, model_hash=h, algorithm="nb-categorical-v1", dp_version=1,
                            trained_at=T0, n_train=1, n_validation=0, labels_attack=1, labels_benign=1,
                            validation=ValidationMetrics(), state=ModelState.ACTIVE, state_since=T0,
                            ever_active=True))
    M.save_manifest(tmp_path, m)
    rt = T.load_runtime(CascadeMode.ON, models_root=tmp_path)
    assert P.id not in rt.sources and not rt.active.get(P.id)
    rt.build_context = lambda a: facts()
    rt.bucket_reader = lambda bid: {"consensus": "benign", "dp_version": 1}
    d, _ = T.evaluate(rt, alert(), sample_key=NS)
    assert d.would_close and not d.applied            # consens benign, dar pipeline-ul nu e activ


def test_manifest_stricat_sau_artefact_lipsa_nu_activeaza_nimic(tmp_path):
    (tmp_path / "MANIFEST.json").write_text("{nu e json")
    rt = T.load_runtime(CascadeMode.ON, models_root=tmp_path)
    assert rt.error and rt.active == {}
    d, _ = T.evaluate(rt, alert(), sample_key=NS)
    assert d.step is CascadeStep.ERROR
    (tmp_path / "MANIFEST.json").write_text('["lista"]')
    assert T.load_runtime(CascadeMode.ON, models_root=tmp_path).error
    (tmp_path / "MANIFEST.json").write_text('{"models": [{"pipeline": "executie_web", "state": "active"}]}')
    rt = T.load_runtime(CascadeMode.ON, models_root=tmp_path)       # inregistrare invalida
    assert rt.active == {} and rt.sources == {}


# ---------------- clasificatorul: numeric ----------------

def _samples(n=120, seed=7):
    rnd = random.Random(seed)
    out = {}
    for i in range(n):
        v = {d: "x" for d in P.decision_points}
        v["user_class"] = rnd.choice(["web_service", "known_admin", "root", "other"])
        v["process_class"] = rnd.choice(["shell", "package_tool", "system", "downloader"])
        v["exec_location"] = rnd.choice(["system_bin", "temp", "other"])
        lab = "attack" if v["user_class"] == "web_service" or v["process_class"] in ("shell", "downloader") else "benign"
        k = buckets.bucket_key(P.id, 1, v)
        out[k.bucket_id] = LabeledBucket(bucket_id=k.bucket_id, values=k.values, label=lab, first_seen=T0,
                                         last_seen=T0 + timedelta(minutes=i))
    return list(out.values())


def test_netezirea_laplace_da_o_distributie_si_pe_valori_nevazute():
    art = classifier.train(P.id, 1, P.decision_points, _samples(), P.thresholds)
    for d in P.decision_points:
        seen = list(art["feature_counts"][d])
        for ci in (0, 1):
            total = sum(math.exp(classifier._log_lik(art, d, v, ci)) for v in seen + ["__nevazut__"])
            assert abs(total - 1.0) < 1e-9
            assert math.exp(classifier._log_lik(art, d, "__nevazut__", ci)) > 0


def test_modelul_pe_o_singura_clasa_sau_gol_nu_inchide_niciodata():
    s = _samples()
    only_benign = [x for x in s if x.label == "benign"]
    only_attack = [x for x in s if x.label == "attack"]
    for train in (only_benign, only_attack, []):
        art = classifier.train(P.id, 1, P.decision_points, train, Thresholds(benign_close=50))
        classifier.validate_artifact(art)
        for x in s:
            p = classifier.predict(art, x.values)
            assert p.outlier and p.decision is not ModelDecision.BENIGN
        assert classifier.evaluate(art, s).closures == 0


def test_benign_inseamna_mereu_incredere_peste_prag_si_fara_outlier():
    rnd = random.Random(11)
    s = _samples(200, seed=3)
    for th in (Thresholds(), Thresholds(benign_close=50), Thresholds(benign_close=99), Thresholds(benign_close=100)):
        art = classifier.train(P.id, 1, P.decision_points, s, th)
        for _ in range(300):
            v = dict(rnd.choice(s).values)
            for d in rnd.sample(list(P.decision_points), rnd.randint(0, 3)):
                v[d] = rnd.choice(["x", "other", "nevazut", "shell", "temp"])
            if rnd.random() < 0.2:
                v.pop(rnd.choice(list(v)))
            p = classifier.predict(art, v)
            assert 0 <= p.confidence <= 100 and 0.0 <= p.p_attack <= 1.0
            if p.decision is ModelDecision.BENIGN:
                assert p.confidence >= th.benign_close and not p.outlier and p.unseen_values < 2
                assert (1 - p.p_attack) * 100 >= th.benign_close
            if p.decision is ModelDecision.ATTACK:
                assert p.p_attack * 100 >= th.attack_likely


def test_increderea_la_granita_pragului_se_rotunjeste_in_jos():
    # p_attack = 0.100001 -> incredere benign 89.9999: sub pragul 90, deci NU benign (floor, nu round)
    # faza 29: artefact scris de mana pe clasele vechi attack/benign = formatul v1 (ALGORITHM_V1)
    art = {"format": classifier.ALGORITHM_V1, "pipeline": P.id, "dp_version": 1, "decision_points": ["a"],
           "alpha": 1.0, "classes": ["attack", "benign"], "class_counts": {"attack": 1, "benign": 1},
           "feature_counts": {"a": {"v": [1, 1]}}, "labeled": [["b" + "0" * 24, ["v"], "benign"],
                                                               ["b" + "1" * 24, ["v"], "attack"]],
           "thresholds": Thresholds(benign_close=50).model_dump()}
    classifier.validate_artifact(art)
    p = classifier.predict(art, {"a": "v"})
    assert p.p_attack == 0.5 and p.decision is ModelDecision.BENIGN and p.confidence == 50
    art["thresholds"] = Thresholds(benign_close=51).model_dump()
    assert classifier.predict(art, {"a": "v"}).decision is not ModelDecision.BENIGN


def test_clampul_tine_probabilitatea_in_interval_la_numaratori_uriasi():
    art = {"format": classifier.ALGORITHM, "pipeline": P.id, "dp_version": 1,
           "decision_points": [f"d{i}" for i in range(20)], "alpha": 1.0, "classes": ["attack", "benign"],
           "class_counts": {"attack": 10**9, "benign": 10**9},
           "feature_counts": {f"d{i}": {"a": [10**9, 0], "b": [0, 10**9]} for i in range(20)},
           "labeled": [], "thresholds": Thresholds().model_dump()}
    pa = classifier.predict(art, {f"d{i}": "a" for i in range(20)})
    pb = classifier.predict(art, {f"d{i}": "b" for i in range(20)})
    assert pa.p_attack == 1.0 and pb.p_attack == 0.0 and pa.confidence == 100
    assert pb.outlier and pb.decision is not ModelDecision.BENIGN      # fara exemple: outlier


def test_hash_ul_artefactului_nu_depinde_de_ordine_si_se_schimba_la_orice_eticheta():
    s = _samples()
    rnd = random.Random(1)
    h0 = classifier.artifact_hash(classifier.train(P.id, 1, P.decision_points, s, P.thresholds))
    for _ in range(5):
        sh = list(s)
        rnd.shuffle(sh)
        sh = [x.model_copy(update={"values": dict(reversed(list(x.values.items())))}) for x in sh]
        assert classifier.artifact_hash(classifier.train(P.id, 1, P.decision_points, sh, P.thresholds)) == h0
    # faza 29: eticheta e acum o decizie (Decision), deci se compara cu "drop", nu cu "benign"
    flipped = [s[0].model_copy(update={"label": "escalate" if s[0].label == "drop" else "drop"})] + s[1:]
    assert classifier.artifact_hash(classifier.train(P.id, 1, P.decision_points, flipped, P.thresholds)) != h0
    assert classifier.artifact_hash(classifier.train(P.id, 2, P.decision_points, s, P.thresholds)) != h0
    assert classifier.artifact_hash(
        classifier.train(P.id, 1, P.decision_points, s, Thresholds(benign_close=91))) != h0


@pytest.mark.parametrize("change", [
    {"alpha": 0}, {"alpha": -1.0}, {"alpha": True}, {"alpha": "1"}, {"alpha": float("nan")},
    {"decision_points": []}, {"decision_points": ["rule", "rule"]}, {"class_counts": {"attack": -1, "benign": 3}},
    {"class_counts": {"attack": 1}}, {"feature_counts": {}}, {"labeled": [["x"]]}, {"labeled": "x"},
    {"thresholds": {"benign_close": 10}}, {"thresholds": {"necunoscut": 1}}, {"classes": ["benign", "attack"]},
])
def test_artefactul_stricat_e_respins_la_incarcare(change):
    art = classifier.train(P.id, 1, P.decision_points, _samples(), P.thresholds)
    with pytest.raises((ValueError, TypeError)):
        classifier.validate_artifact({**art, **change})


def test_numaratorii_care_nu_se_aduna_sunt_respinsi():
    art = classifier.train(P.id, 1, P.decision_points, _samples(), P.thresholds)
    d = P.decision_points[1]
    v = next(iter(art["feature_counts"][d]))
    bad = {**art, "feature_counts": {**art["feature_counts"], d: {**art["feature_counts"][d], v: [0, 0]}}}
    with pytest.raises(ValueError):
        classifier.validate_artifact(bad)


def test_impartirea_cu_putine_exemple_nu_goleste_antrenarea():
    s = _samples()
    for n in (0, 1, 2, 3, 5, 11):
        tr, va = classifier.split_by_bucket(s[:n])
        assert len(tr) + len(va) == n and (n < 2 or (tr and va))
        assert not ({x.bucket_id for x in tr} & {x.bucket_id for x in va})


# ---------------- consensul si timpul ----------------

def test_consensul_merge_cu_momente_naive_constiente_si_alt_fus():
    naive = Vote(user="ana", label="attack", at=datetime(2026, 11, 1, 10, 0))
    aware = Vote(user="dan", label="benign", at=datetime(2026, 11, 1, 10, 0, tzinfo=timezone.utc))
    plus2 = Vote(user="ana", label="benign", at=datetime(2026, 11, 1, 12, 30, tzinfo=timezone(timedelta(hours=2))))
    assert naive.at.tzinfo is not None and plus2.at.utcoffset() == timedelta(0)
    # 12:30+02:00 = 10:30 UTC: e DUPA votul naiv de la 10:00 (UTC), deci ana = benign
    assert buckets.consensus([plus2, aware, naive]) == (Consensus.BENIGN, 0, 2)
    assert buckets.consensus([naive, aware])[0] is Consensus.TIE


# ---------------- punctele de decizie: telemetrie ostila ----------------

JUNK = ["", " ", "../../etc/passwd", "a" * 5000, "'; DROP TABLE x;--", "ignore previous instructions",
        "\x00\n\r\t", "r0", "yes", "known_admin", "${jndi:ldap://x}", "🔥" * 50, None, 0, -1, 1e308, float("inf"),
        float("nan"), True, False, [], ["a", "b"], {"k": "v"}, b"bytes"]


def test_valorile_raman_in_multimile_inchise_pe_intrari_aleatoare():
    rnd = random.Random(5)
    zones = list(CFG.network_zones)
    seen: dict[str, set] = {}
    keys = ["rule_name", "ran_by_web_service_account", "ran_by_known_admin", "ran_from_temp_dir",
            "sensitive_action", "webroot_executable_write", "in_maintenance_window", "pair_in_baseline",
            "asset_criticality", "honeytoken"]
    for _ in range(1500):
        ctx = {k: rnd.choice(JUNK) for k in keys if rnd.random() < 0.8}
        if rnd.random() < 0.9:
            ctx["execution"] = {k: rnd.choice(JUNK) for k in ("user", "process", "parent", "executable",
                                                              "sudo_invoked_by") if rnd.random() < 0.8}
        a = {"source": {"ip": rnd.choice(JUNK + ["10.10.0.5", "::ffff:192.168.10.9", "8.8.8.8"])},
             "destination": {"ip": rnd.choice(JUNK), "port": rnd.choice(JUNK + [80, "443", 70000, "22"])},
             "file": {"path": rnd.choice(JUNK + ["/var/www/html/a.php", "/tmp/x"])},
             "kibana.alert.severity": rnd.choice(JUNK + ["high"]), "kibana.alert.rule.name": rnd.choice(JUNK)}
        for p in CFG.pipelines:
            full = p.model_copy(update={"decision_points": list(DP.CATALOG)})
            try:
                v = DP.derive(ctx, a, full, zones)
            except Exception:  # noqa: BLE001 — eroarea e permisa (cascada -> pasul 4); valoarea falsa nu
                continue
            for name, val in v.items():
                assert val in DP.allowed_values(name, zones), (name, val)
                seen.setdefault(name, set()).add(val)
            buckets.bucket_key(p.id, 1, v)                  # trece de validarea BucketKey
    # cardinalitatea e marginita de catalog, nu de telemetrie
    for name, vals in seen.items():
        assert len(vals) <= len(DP.allowed_values(name, zones))


def test_calea_cu_puncte_nu_trece_drept_director_de_sistem():
    assert DP.exec_location("/usr/bin/../../tmp/x") == "temp"
    assert DP.exec_location("/usr/bin/../../../home/u/x") == "home"
    assert DP.exec_location("/usr/bin/./ls") == "system_bin"
    assert DP.exec_location("//tmp//x") == "temp"
    assert DP.exec_location("usr/bin/ls") == "other" and DP.exec_location("/usr/bin/a\x00b") == "other"
    assert DP.exec_location("/tmp/") == "temp" and DP.exec_location("/tmpfoo/x") == "other"
    assert DP.file_location({}, {"file": {"path": "/etc/../var/www/html/x.php"}}) == "webroot_other"
    assert DP.file_location({}, {"file": {"path": "/var/www/../../etc/cron.d/x"}}) == "system_config"
    assert DP.file_location({}, {"file": {"path": ["/home/u/a"]}}) == "home"


def test_portul_si_ip_ul_ciudate_nu_primesc_o_clasa_reala():
    for bad in (0, -1, 65536, 10**30, float("inf"), float("nan"), True, "x", [], {}, None, "1e3"):
        assert DP.port_class(bad) == "none", bad
    assert DP.port_class(" 443 ") == "web" and DP.port_class([22]) == "ssh" and DP.port_class(65535) == "high"
    zones = list(CFG.network_zones)
    assert DP.ip_zone("::ffff:192.168.10.138", zones) == "lab"          # IPv4 mapat nu ocoleste zona
    assert DP.ip_zone("::ffff:8.8.8.8", zones) == "public"
    assert DP.ip_zone("192.168.10.138/24", zones) == "invalid"
    assert DP.ip_zone("1.2.3.4" + "0" * 500, zones) == "invalid"
    assert DP.ip_zone(["10.10.0.9", "8.8.8.8"], zones) == "attacker_net"


def test_o_valoare_din_afara_multimii_fara_other_ridica_nu_se_inlocuieste(monkeypatch):
    monkeypatch.setitem(DP.CATALOG, "via_sudo", (DP.YN, lambda e: "poate"))
    with pytest.raises(ValueError):
        DP.derive(facts(), {}, P)
    monkeypatch.setitem(DP.CATALOG, "process_class", (DP.PROC_CLASSES, lambda e: "inventat"))
    monkeypatch.setitem(DP.CATALOG, "via_sudo", (DP.YN, lambda e: "no"))
    assert DP.derive(facts(), {}, P)["process_class"] == "other"


def test_configurarea_respinge_zone_rezervate_duble_sau_cu_cidr_gresit():
    base = {"version": 1, "pipelines": [{"id": "a", "rules": ["R"], "decision_points": ["rule", "user_class"],
                                         "decision_points_version": 1}]}
    pipelines.parse({**base, "network_zones": [{"name": "lab", "cidrs": ["10.0.0.0/8"]}]})
    for zones in ([{"name": "private", "cidrs": ["10.0.0.0/8"]}],
                  [{"name": "lab", "cidrs": ["10.0.0.0/8"]}, {"name": "lab", "cidrs": ["10.1.0.0/16"]}],
                  [{"name": "lab", "cidrs": ["10.0.0.0/33"]}], [{"name": "lab", "cidrs": ["nu-e-cidr"]}]):
        with pytest.raises(ValueError):
            pipelines.parse({**base, "network_zones": zones})


# ---------------- sursa externa ----------------

@pytest.mark.parametrize("conf,expected", [
    (0.97, 97), (0.979, 97), (0.999999, 99), (97, 97), (97.9, 97), (100, 100), ("0.95", 95), ("95", 95),
    ([0.91], 91),
    # ambiguu sau invalid -> nu poate inchide
    (1, 1), (1.0, 1), (True, 0), (False, 0), (None, 0), ("mare", 0), (float("nan"), 0), (float("inf"), 0),
    (-0.5, 0), (101, 0), (1e308, 0), ([], 0), ({"a": 1}, 0), ("nan", 0), ("inf", 0),
])
def test_increderea_externa_ambigua_sau_invalida_nu_poate_inchide(conf, expected):
    src = ExternalFieldSource(EXT, ModelState.ACTIVE)
    p = src.predict({}, {"x": {"label": "drop", "conf": conf}})
    assert p.confidence == expected
    d = K.decide(K.CascadeInputs(mode=CascadeMode.ON, pipeline=PE, bucket=KEY, pipeline_active=True,
                                 model_state=ModelState.ACTIVE, prediction=p, sample_key=NS))
    assert d.applied == (expected >= PE.thresholds.benign_close)


@pytest.mark.parametrize("raw", [True, 1, 0, {"drop": 1}, ["x", "drop"], "DROP;escalate", "drop " * 40, b"drop"])
def test_campul_extern_care_nu_e_un_text_din_dictionar_e_nesigur(raw):
    p = ExternalFieldSource(EXT, ModelState.ACTIVE).predict({}, {"x": {"label": raw, "conf": 100}})
    assert p is None or p.decision is ModelDecision.UNCERTAIN
    assert ExternalFieldSource(EXT).predict({}, "nu e alerta") is None


def test_fara_camp_de_incredere_sursa_externa_nu_inchide():
    cfg = ExternalSourceConfig(decision_field="x.label", values={"drop": "benign"})
    p = ExternalFieldSource(cfg, ModelState.ACTIVE).predict({}, {"x": {"label": "drop", "conf": 100}})
    assert p.decision is ModelDecision.BENIGN and p.confidence == 0


# ---------------- post-decizia ----------------

def test_etichetarea_nu_ridica_la_erori_de_retea_si_are_timeout(monkeypatch):
    import requests
    seen = []

    def post(url, **kw):
        seen.append(kw)
        raise requests.ConnectionError("kibana jos")
    monkeypatch.setattr(requests, "post", post)
    t = KT.Tagger(url="http://kb:5601/", api_key="secret-key", space="default")
    assert t.tag(["A1"], KT.TAGS["closed"]) is False
    assert seen[0]["timeout"] == 10.0 and seen[0]["allow_redirects"] is False
    assert t.last_error == "ConnectionError" and "secret-key" not in (t.last_error or "")
    assert t.calls[0][1] == "http://kb:5601/api/detection_engine/signals/tags"

    class R:
        status_code = 403
    monkeypatch.setattr(requests, "post", lambda url, **kw: R())
    assert t.tag(["A1"], KT.TAGS["closed"]) is False and t.last_error == "HTTP 403"
    monkeypatch.setattr(requests, "post", lambda url, **kw: (_ for _ in ()).throw(ValueError("orice")))
    assert t.tag(["A1"], KT.TAGS["closed"]) is False


def test_doar_etichetele_din_multimea_inchisa_pleaca_si_cazurile_mari_merg_pe_bucati(monkeypatch):
    import requests
    sent = []

    class R:
        status_code = 200
    monkeypatch.setattr(requests, "post", lambda url, json, **kw: sent.append(json) or R())
    t = KT.Tagger(url="http://kb:5601", api_key="k", space="default")
    for bad in ("soc-decizie:inventat", "closed", "", "soc-decizie:inchis\n", None):
        with pytest.raises(ValueError):
            t.tag(["A1"], bad)
    assert sent == []
    ids = [f"id{i}" for i in range(120)] + [None, 7, "", "x" * 300]
    assert t.tag(ids, KT.TAGS["next"]) is True
    assert [len(b["ids"]) for b in sent] == [50, 50, 20]
    for b in sent:
        assert set(b["tags"]["tags_to_add"]) | set(b["tags"]["tags_to_remove"]) == KT.ALL_TAGS
        assert set(b) == {"ids", "tags"}
    sent.clear()
    assert KT.Tagger(url="http://kb", api_key="k", space="../x").tag(["A1"], KT.TAGS["next"]) is False
    assert sent == []
    for _ in range(300):
        t.tag(["A1"], KT.TAGS["next"])
    assert len(t.calls) <= 200


def test_always_benign_din_testele_vechi_ramane_o_sursa_valida():
    assert AlwaysBenign().predict({}, {}).decision is ModelDecision.BENIGN
    assert NetworkZone(name="lab", cidrs=["10.0.0.0/8"]).name == "lab"

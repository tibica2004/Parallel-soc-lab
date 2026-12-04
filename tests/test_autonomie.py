"""Faza 29 (autoinchidere): core/autonomy.py, functii pure — toate combinatiile mod / SHADOW_MODE /
fisier de oprire / criteriu, cazurile de margine Wilson, calea de inchidere, adaptorul de precizie."""
from __future__ import annotations

import itertools
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from pydantic import ValidationError

from elasticlab.contracts.autonomy import (AutonomyAuditRecord, AutonomyEvent, AutonomyKind,
                                           AutonomyMode, AutonomyOutcome, AutonomyReason, ClosePath,
                                           EarnedEvidence)
from elasticlab.core import autonomy as A
from elasticlab.core import controller, executor, policy, stats

K = AutonomyKind.AUTO_CLOSE
NOW = datetime(2026, 12, 4, 12, tzinfo=timezone.utc)
GOOD = EarnedEvidence(labels=80, correct=80)            # Wilson(80/80) = 0.954 >= 0.95


def env(mode=None, shadow=None, **extra):
    e = dict(extra)
    if mode is not None:
        e["AUTONOMY_AUTO_CLOSE"] = mode
    if shadow is not None:
        e["SHADOW_MODE"] = shadow
    return e


# ---------------------------------------------------------------------------------------------
# pragurile: aceleasi ca executorul si controlorul
# ---------------------------------------------------------------------------------------------

def test_pragurile_sunt_ale_executorului_si_controlorului():
    assert A.MIN_LABELS == executor.MIN_LABELS == 50
    assert A.MIN_PRECISION == executor.MIN_PRECISION == controller.MIN_CLOSURE_PRECISION == 0.95
    assert A.thresholds(K, {}) == (50, 0.95)


@pytest.mark.parametrize("n,p,want", [
    ("100", "0.99", (100, 0.99)),          # mai strict: acceptat
    ("10", "0.5", (50, 0.95)),             # mai slab: ignorat
    ("x", "1.5", (50, 0.95)),              # invalid: ignorat
])
def test_pragurile_din_mediu_doar_mai_stricte(n, p, want):
    assert A.thresholds(K, {"AUTONOMY_AUTO_CLOSE_MIN_LABELS": n, "AUTONOMY_AUTO_CLOSE_MIN_PRECISION": p}) == want


# ---------------------------------------------------------------------------------------------
# modul, umbra globala, fisierul de oprire
# ---------------------------------------------------------------------------------------------

@pytest.mark.parametrize("raw,want", [(None, AutonomyMode.OFF), ("", AutonomyMode.OFF), ("off", AutonomyMode.OFF),
                                      ("SHADOW", AutonomyMode.SHADOW), (" on ", AutonomyMode.ON),
                                      ("true", AutonomyMode.OFF), ("1", AutonomyMode.OFF)])
def test_modul_lipsa_sau_necunoscut_e_off(raw, want):
    assert A.mode_from_env(K, env(raw)) is want


@pytest.mark.parametrize("raw", [None, "", "true", "1", "yes", "False ", "FALSE", "false", "no"])
def test_umbra_globala_are_regula_lui_policy(monkeypatch, raw):
    if raw is None:
        monkeypatch.delenv("SHADOW_MODE", raising=False)
    else:
        monkeypatch.setenv("SHADOW_MODE", raw)
    import os
    assert A.global_shadow(os.environ) is policy.shadow_mode()


def test_fisierul_de_oprire_cale_implicita_si_configurabila(tmp_path):
    assert A.kill_switch_path(K, {}, tmp_path) == tmp_path / "data" / "autonomy-auto-close.disabled"
    assert A.kill_switch_path(AutonomyKind.WAF_ENFORCE, {}, tmp_path).name == "autonomy-waf-enforce.disabled"
    p = tmp_path / "x"
    assert A.kill_switch_path(K, {"AUTONOMY_AUTO_CLOSE_KILL_FILE": str(p)}, tmp_path) == p
    assert A.kill_switch_active(p) is False
    p.write_text("")
    assert A.kill_switch_active(p) is True


def test_fisierul_de_oprire_neverificabil_inseamna_oprit():
    class Bad(type(Path())):
        def exists(self):
            raise PermissionError("nu")
    assert A.kill_switch_active(Bad("/nu/conteaza")) is True


MODES = [None, "off", "shadow", "on", "altceva"]
SHADOWS = [None, "true", "false"]
KILLS = [False, True]
EVIDENCE = [None, GOOD, EarnedEvidence(labels=10, correct=10),
            EarnedEvidence(labels=80, correct=76), EarnedEvidence(labels=80, correct=80, recent_contradictions=1),
            EarnedEvidence(labels=80, correct=80, demoted=True)]


@pytest.mark.parametrize("mode,shadow,kill,ev", list(itertools.product(MODES, SHADOWS, KILLS, EVIDENCE)))
def test_tabelul_de_adevar_complet(mode, shadow, kill, ev):
    d = A.decide(K, env(mode, shadow), kill_switch=kill, evidence=ev)
    m = A.mode_from_env(K, env(mode))
    glob = shadow != "false"
    ok = ev is GOOD
    # ALLOWED doar cu TOATE conditiile; altfel nimic nu se executa
    assert d.execute is (m is AutonomyMode.ON and not kill and not glob and ok)
    assert d.earned is ok
    if m is AutonomyMode.OFF:
        assert (d.outcome, d.reason) == (AutonomyOutcome.REFUSED, AutonomyReason.MODE_OFF)
    elif kill:
        assert (d.outcome, d.reason) == (AutonomyOutcome.REFUSED, AutonomyReason.KILL_SWITCH)
    elif glob:
        assert (d.outcome, d.reason) == (AutonomyOutcome.SHADOW, AutonomyReason.GLOBAL_SHADOW)
    elif m is AutonomyMode.SHADOW:
        assert (d.outcome, d.reason) == (AutonomyOutcome.SHADOW, AutonomyReason.MODE_SHADOW)
    elif not ok:
        assert d.outcome is AutonomyOutcome.REFUSED and d.reason is d.earned_reason
    else:
        assert (d.outcome, d.reason) == (AutonomyOutcome.ALLOWED, AutonomyReason.EARNED)
    assert d.global_shadow is glob and d.kill_switch is kill and d.kind is K


@pytest.mark.parametrize("ev,reason", [
    (None, AutonomyReason.EVIDENCE_UNAVAILABLE),
    (EarnedEvidence(labels=0, correct=0), AutonomyReason.NOT_ENOUGH_LABELS),
    (EarnedEvidence(labels=49, correct=49), AutonomyReason.NOT_ENOUGH_LABELS),
    (EarnedEvidence(labels=50, correct=50), AutonomyReason.PRECISION_TOO_LOW),   # Wilson 0.929
    (EarnedEvidence(labels=72, correct=72), AutonomyReason.PRECISION_TOO_LOW),
    (EarnedEvidence(labels=73, correct=73), AutonomyReason.EARNED),              # prima trecere
    (EarnedEvidence(labels=200, correct=199), AutonomyReason.EARNED),
    (EarnedEvidence(labels=200, correct=195), AutonomyReason.PRECISION_TOO_LOW),
    (EarnedEvidence(labels=500, correct=500, recent_contradictions=1), AutonomyReason.DEMOTION_TRIGGER),
    (EarnedEvidence(labels=500, correct=500, demoted=True), AutonomyReason.DEMOTION_TRIGGER),
])
def test_criteriul_wilson_si_marginile(ev, reason):
    ok, why, prec, lo = A.earned(ev, 50, 0.95)
    assert why is reason and ok is (reason is AutonomyReason.EARNED)
    if ev is not None and ev.labels:
        assert lo == stats.wilson_lower(ev.correct, ev.labels) and prec == round(ev.correct / ev.labels, 4)
    if ev is not None and ev.labels == 0:
        assert prec is None and lo is None


def test_wilson_pragul_exact():
    # Precizia punctuala 1.0 nu ajunge: decide limita inferioara.
    assert stats.wilson_lower(72, 72) < 0.95 <= stats.wilson_lower(73, 73)


def test_cifre_inconsistente_refuzate():
    with pytest.raises(ValidationError):
        EarnedEvidence(labels=3, correct=4)
    with pytest.raises(ValidationError):
        EarnedEvidence(labels=-1, correct=0)


def test_decide_from_os_citeste_fisierul(tmp_path):
    e = env("on", "false")
    assert A.decide_from_os(K, tmp_path, GOOD, e).execute is True
    (tmp_path / "data").mkdir()
    (tmp_path / "data" / "autonomy-auto-close.disabled").write_text("")
    d = A.decide_from_os(K, tmp_path, GOOD, e)
    assert d.execute is False and d.reason is AutonomyReason.KILL_SWITCH


# ---------------------------------------------------------------------------------------------
# calea de inchidere: doar benign clar
# ---------------------------------------------------------------------------------------------

BASE = dict(classification="benign", model_id="m", proposed_action="none", escalate=False, failed=False)


def test_benign_clar_tier1_si_cascada():
    assert A.close_path(**BASE)[0] is ClosePath.TIER1
    assert A.close_path(**BASE, cascade_step="fast_path")[0] is ClosePath.TIER1
    assert A.close_path(**{**BASE, "model_id": "cascade:own:abc"}, cascade_step="model",
                        cascade_applied=True)[0] is ClosePath.CASCADE
    assert A.close_path(**{**BASE, "proposed_action": "enrich_only"})[0] is ClosePath.TIER1


@pytest.mark.parametrize("change", [
    {"classification": "undetermined"}, {"classification": "suspicious"}, {"classification": "malicious"},
    {"model_id": "none"}, {"model_id": ""}, {"model_id": None}, {"failed": True},
    {"escalate": True}, {"proposed_action": "escalate_human"}, {"proposed_action": "block_ip_ttl"},
    {"cascade_step": "critical"}, {"cascade_step": "floor"}, {"cascade_step": "error"},
    {"critical": True}, {"control_sample": True}, {"cascade_control": True},
])
def test_niciodata_inchis(change):
    assert A.close_path(**{**BASE, **change})[0] is None


def test_clasa_critica_bate_si_inchiderea_cascadei():
    assert A.close_path(**BASE, cascade_step="critical", cascade_applied=True)[0] is None


# ---------------------------------------------------------------------------------------------
# adaptorul de precizie (clasa benign / Drop) si contrazicerile
# ---------------------------------------------------------------------------------------------

def bdoc(cons, dropped=True, labeled_at=NOW, how="model"):
    d = {"consensus": cons, "labeled_at": labeled_at.isoformat(), "system": {}, "examples": []}
    if dropped and how == "model":
        d["system"] = {"decision": "benign"}
    elif dropped and how == "tier1":
        d["examples"] = [{"final_classification": "benign"}]
    elif dropped and how == "cascade":
        d["cascade_closed"] = 2
    else:
        d["system"] = {"decision": "attack"}
        d["examples"] = [{"final_classification": "suspicious"}]
    return d


def test_precizia_drop_pe_grupuri():
    docs = ([bdoc("benign") for _ in range(8)] + [bdoc("benign", how="tier1"), bdoc("drop", how="cascade")]
            + [bdoc("attack", labeled_at=NOW - timedelta(days=30)), bdoc("investigate", labeled_at=NOW - timedelta(days=30))]
            + [bdoc("attack", dropped=False), bdoc("none"), bdoc("tie")])
    assert A.drop_precision(docs) == (10, 12)
    ev = A.drop_evidence(docs, NOW)
    assert (ev.correct, ev.labels, ev.recent_contradictions, ev.demoted) == (10, 12, 0, False)


def test_contrazicere_recenta_opreste_autonomia():
    docs = [bdoc("benign") for _ in range(200)] + [bdoc("escalate", labeled_at=NOW - timedelta(days=2))]
    ev = A.drop_evidence(docs, NOW)
    assert ev.recent_contradictions == 1
    assert A.decide(K, env("on", "false"), kill_switch=False, evidence=ev).reason is AutonomyReason.DEMOTION_TRIGGER
    old = [bdoc("benign") for _ in range(200)] + [bdoc("escalate", labeled_at=NOW - timedelta(days=9))]
    assert A.drop_evidence(old, NOW).recent_contradictions == 0


def test_moment_necitibil_e_recent():
    d = bdoc("attack")
    d["labeled_at"] = "ieri"
    assert A.drop_evidence([d], NOW).recent_contradictions == 1


def test_retrogradare_recenta_din_tranzitii():
    t = [{"pipeline": "p", "from_state": "active", "to_state": "shadow", "at": (NOW - timedelta(days=1)).isoformat()}]
    assert A.recently_demoted(t, "p", NOW) is True
    assert A.recently_demoted(t, "q", NOW) is False
    assert A.recently_demoted([{**t[0], "at": (NOW - timedelta(days=8)).isoformat()}], "p", NOW) is False
    assert A.recently_demoted([{**t[0], "from_state": "shadow", "to_state": "active"}], "p", NOW) is False


def test_timpul_economisit_numara_doar_inchideri_reale():
    assert A.time_saved_cases(4, 0, 0) == 4
    assert A.time_saved_cases(4, 3, 1) == 6
    assert A.time_saved_cases(0, 1, 5) == 0


# ---------------------------------------------------------------------------------------------
# inregistrarea de audit
# ---------------------------------------------------------------------------------------------

def test_inregistrarea_de_audit_granita():
    d = A.decide(K, env("shadow"), kill_switch=False, evidence=GOOD)
    r = AutonomyAuditRecord(kind=K, event=AutonomyEvent.WOULD_CLOSE, at=NOW, decision=d,
                            path=ClosePath.TIER1, pipeline="executie_web", alert_ids=["a" * 64])
    doc = r.document()
    assert doc["record_type"] == "autonomy" and "investigation_id" not in doc
    assert doc["autonomy"]["decision"]["outcome"] == "shadow"
    for bad in ({"alert_ids": ["a b"]}, {"alert_ids": ['x"']}, {"pipeline": "Rau!"}, {"extra": 1},
                {"bucket_id": "nu"}, {"actor": "Root User"}):
        with pytest.raises(ValidationError):
            AutonomyAuditRecord(kind=K, event=AutonomyEvent.CLOSED, at=NOW, **bad)

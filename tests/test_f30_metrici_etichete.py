"""Faza 30 (metrici): eticheta Kibana separata pentru motivele Investigate (`soc-decizie:de-investigat`),
compatibila cu alertele etichetate deja `atac-probabil` (o re-etichetare le scoate pe celelalte)."""
from elasticlab.contracts.learning import CascadeDecision, CascadeMode, CascadeStep
from elasticlab.contracts.schemas import EscalationReason
from elasticlab.ops import kibana_tags as KT
from elasticlab.store import cases


def dec(**kw):
    base = dict(mode=CascadeMode.ON, pipeline="executie_web", step=CascadeStep.MODEL, pipeline_active=True)
    base.update(kw)
    return CascadeDecision(**base)


def test_motivele_investigate_primesc_eticheta_lor():
    for r in (EscalationReason.MODEL_INVESTIGATE_LIKELY, EscalationReason.BUCKET_LABELED_INVESTIGATE):
        step = CascadeStep.HUMAN_LABEL if r is EscalationReason.BUCKET_LABELED_INVESTIGATE else CascadeStep.MODEL
        assert KT.tag_for(dec(step=step, applied_reasons=True, reasons=[r.value])) == "soc-decizie:de-investigat"


def test_motivele_de_atac_raman_atac_probabil_si_atacul_castiga_la_amestec():
    for r in (EscalationReason.MODEL_ATTACK_LIKELY, EscalationReason.BUCKET_LABELED_ATTACK):
        assert KT.tag_for(dec(applied_reasons=True, reasons=[r.value])) == "soc-decizie:atac-probabil"
    mixed = [EscalationReason.MODEL_INVESTIGATE_LIKELY.value, EscalationReason.MODEL_ATTACK_LIKELY.value]
    assert KT.tag_for(dec(applied_reasons=True, reasons=mixed)) == "soc-decizie:atac-probabil"
    # motive fara lista (forma veche): ca inainte
    assert KT.tag_for(dec(applied_reasons=True, reasons=[])) == "soc-decizie:atac-probabil"


def test_investigate_fara_efect_nu_eticheteaza_si_ordinea_ramane():
    r = [EscalationReason.MODEL_INVESTIGATE_LIKELY.value]
    assert KT.tag_for(dec(mode=CascadeMode.SHADOW, applied_reasons=False, reasons=r)) is None
    assert KT.tag_for(dec(pipeline_active=False, applied_reasons=True, reasons=r)) is None
    # motiv fara efect (applied_reasons=False): pasul 4, ca inainte
    assert KT.tag_for(dec(applied_reasons=False, reasons=r)) == "soc-decizie:pasul-4"
    # esantionul de control are prioritate
    assert KT.tag_for(dec(control_sample=True, would_close=True, applied_reasons=True,
                          reasons=[*r, EscalationReason.CONTROL_SAMPLE.value])) == "soc-decizie:esantion-control"


def test_aceeasi_sursa_de_adevar_ca_gravitatea_cazului():
    assert KT.INVESTIGATE_REASONS == {r.value for r in cases.INVESTIGATE_REASONS}
    assert not KT.INVESTIGATE_REASONS & {r.value for r in cases.ESCALATE_REASONS}


def test_reetichetarea_scoate_eticheta_veche_atac_probabil_si_invers():
    b = KT.body(["A1"], KT.TAGS["investigate"])
    assert b["tags"]["tags_to_add"] == ["soc-decizie:de-investigat"]
    assert "soc-decizie:atac-probabil" in b["tags"]["tags_to_remove"]
    b = KT.body(["A1"], KT.TAGS["attack"])
    assert "soc-decizie:de-investigat" in b["tags"]["tags_to_remove"]
    # nicio cerere nu atinge etichetele inchiderii automate (ops/kibana_close.py)
    for tag in KT.ALL_TAGS:
        rm = KT.body(["A1"], tag)["tags"]["tags_to_remove"]
        assert "soc-decizie:auto-closed" not in rm and "soc-decizie:redeschis" not in rm
        assert set(rm) | {tag} == KT.ALL_TAGS


def test_eticheta_noua_respecta_forma_multimii_inchise():
    assert len(KT.ALL_TAGS) == len(KT.TAGS) == 5
    for t in KT.ALL_TAGS:
        assert t.startswith(KT.PREFIX) and t == t.strip() and len(t) < 64

"""
ETICHETARE UMANA — logica pura, fara web si fara Elasticsearch.

Singurul loc din cod care construieste ground_truth si label_source="human".
Il apeleaza DOAR interfata de etichetare (label_ui.py), la actiunea unui om.
Niciun alt modul nu are voie sa scrie aceste campuri (vezi tests/test_labeling.py).

Omul spune ADEVARUL (attack | benign). Rezultatul TP/FP/FN/TN il calculeaza
codul, fata de verdict, cu aceeasi regula ca harness-ul: un verdict e "semnalat"
daca e malicious/suspicious sau daca actiunea nu inchide cazul.
"""

from __future__ import annotations

import re
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

# Aceleasi multimi ca in harness.py (ALERT_CLASSES, NON_CLOSE_ACTIONS).
# Un test verifica ca outcome() si harness.score_verdict() dau acelasi rezultat.
FLAGGED_CLASSES = {"malicious", "suspicious"}
NON_CLOSE_ACTIONS = {"escalate_human", "block_ip_ttl", "freeze_process",
                     "quarantine_file", "isolate_host", "kill_process"}

# ID-urile generate de Elasticsearch: base64 url-safe, ~20 caractere.
# \Z, nu $: `$` accepta si un "\n" la sfarsit ("abc\n" ar trece drept identificator valid).
DOC_ID_RE = re.compile(r"^[A-Za-z0-9_\-]{1,64}\Z")
_CONTROL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")   # permite \t si \n in note


def normalize_notes(v):
    """Sfarsiturile de rand ale formularelor HTML (un <textarea> trimite "\r\n") devin "\n" INAINTE
    de verificarea lungimii si a caracterelor de control; altfel orice nota pe doua randuri scrisa
    in browser era respinsa ("\r" e caracter de control)."""
    return v.replace("\r\n", "\n").replace("\r", "\n") if isinstance(v, str) else v


def clean_notes(v: str) -> str:
    """Nota unui om: fara spatii la capete, fara caractere de control. ValueError daca le are."""
    v = normalize_notes(v).strip()
    if _CONTROL_RE.search(v):
        raise ValueError("caractere de control in note")
    return v

GroundTruth = Literal["attack", "benign"]
Outcome = Literal["TP", "FP", "FN", "TN"]


class LabelInput(BaseModel):
    """Ce trimite omul din formular. Validat inainte de orice scriere."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    doc_id: str
    ground_truth: GroundTruth
    # Notele omului ajung, trunchiate, in contextul Tier 1 (lookup_history).
    # Scurte, fara caractere de control.
    notes: str = Field(default="", max_length=500)

    @field_validator("doc_id")
    @classmethod
    def _valid_doc_id(cls, v: str) -> str:
        if not DOC_ID_RE.match(v):
            raise ValueError("doc_id respins")
        return v

    @field_validator("notes", mode="before")
    @classmethod
    def _newlines(cls, v):
        return normalize_notes(v)

    @field_validator("notes")
    @classmethod
    def _clean_notes(cls, v: str) -> str:
        return clean_notes(v)


def is_flagged(classification: str | None, proposed_action: str | None) -> bool:
    return (classification in FLAGGED_CLASSES) or (proposed_action in NON_CLOSE_ACTIONS)


def outcome(verdict_doc: dict, ground_truth: GroundTruth) -> Outcome:
    """TP/FP/FN/TN pentru un verdict salvat in verdicts-history."""
    flagged = is_flagged(verdict_doc.get("classification"), verdict_doc.get("proposed_action"))
    if ground_truth == "attack":
        return "TP" if flagged else "FN"
    return "FP" if flagged else "TN"


def build_label_update(verdict_doc: dict, label: LabelInput, now: datetime) -> dict:
    """
    Campurile de scris in documentul din verdicts-history.

    Eticheta anterioara (daca exista) nu se pierde: trece in label_history,
    ca o reetichetare sa ramana auditabila.
    """
    history = list(verdict_doc.get("label_history") or [])
    if verdict_doc.get("ground_truth"):
        history.append({
            "ground_truth": verdict_doc.get("ground_truth"),
            "label_source": verdict_doc.get("label_source"),   # None la etichetele vechi
            "label_outcome": verdict_doc.get("label_outcome"),
            "labeled_at": verdict_doc.get("labeled_at"),
            "notes": verdict_doc.get("notes"),
        })
    return {
        "ground_truth": label.ground_truth,
        "label_source": "human",
        "label_outcome": outcome(verdict_doc, label.ground_truth),
        "labeled_at": now.isoformat(),
        "notes": label.notes or None,
        "label_history": history[-20:],
    }


# ------------------------------------------------------------------------------------------------
# Faza 24: eticheta pe GRUP (soc-buckets). Tot aici, singurul loc care construieste label_source.
# Grupul primeste VOTUL omului; verdictele (alertele) din grup NU primesc ground_truth (L2).
# ------------------------------------------------------------------------------------------------

USER_RE = re.compile(r"^[a-z][a-z0-9_.\-]{0,31}\Z")
BUCKET_RE = re.compile(r"^b[0-9a-f]{24}\Z")
MAX_BULK = 200


class BucketLabelInput(BaseModel):
    """Ce trimite omul pentru unul sau mai multe grupuri (etichetare in bloc)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    bucket_ids: list[str] = Field(min_length=1, max_length=MAX_BULK)
    label: GroundTruth
    notes: str = Field(default="", max_length=500)

    @field_validator("bucket_ids")
    @classmethod
    def _valid_ids(cls, v: list[str]) -> list[str]:
        out = []
        for b in v:
            if not isinstance(b, str) or not BUCKET_RE.match(b):
                raise ValueError("bucket_id respins")
            if b not in out:
                out.append(b)
        return out

    @field_validator("notes", mode="before")
    @classmethod
    def _newlines(cls, v):
        return normalize_notes(v)

    @field_validator("notes")
    @classmethod
    def _clean(cls, v: str) -> str:
        return clean_notes(v)


def build_bucket_vote(user: str, label: GroundTruth, notes: str, now: datetime) -> dict:
    """Votul unui om AUTENTIFICAT (user din sesiune/token, nu din formular). Il apeleaza doar
    label_ui, la actiunea omului; store/writer.add_bucket_vote doar il adauga in document."""
    if not USER_RE.match(user or ""):
        raise ValueError("utilizator respins")
    if label not in ("attack", "benign"):
        raise ValueError("eticheta respinsa")
    return {"user": user, "label": label, "label_source": "human", "at": now.isoformat(),
            "notes": clean_notes(notes or "")[:500]}


def build_bucket_override(user: str, label: GroundTruth, notes: str, now: datetime) -> dict:
    """Decizia asteptata pe grup (faza 27; "overwrite" in Arcanna): un ADMINISTRATOR autentificat
    fixeaza decizia finala peste votul majoritar. Tot eticheta umana (L2/L3); o apeleaza doar
    label_ui, dupa ce a verificat rolul."""
    return {**build_bucket_vote(user, label, notes, now), "kind": "override"}

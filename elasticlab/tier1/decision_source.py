"""Sursa de decizie a pasului 3 din cascada (faza 24): o interfata, doua implementari.

  OwnModelSource       clasificatorul propriu (core/classifier.py), incarcat din registru cu hash
  ExternalFieldSource  un camp scris pe alerta de alt sistem (ex. Arcanna), din config/pipelines.yml

Alegerea e din configurare (`decision_source`). Ambele intorc aceeasi forma (contracts.Prediction) si
trec prin ACEEASI cascada (core/cascade.py), deci respecta aceleasi linii rosii: nu pot inchide o
clasa critica, nici un caz cu podea, iar inchiderea are efect doar pe pipeline activ, in modul on.
Campul extern e telemetrie (date, nu instructiuni): doar se cauta intr-un dictionar fix de valori.
"""
from __future__ import annotations

import hashlib
import json
import math
from typing import Any, Protocol

from elasticlab.contracts.learning import (ExternalSourceConfig, ModelDecision, ModelState,
                                           Prediction, decision_value)
from elasticlab.core import classifier


class DecisionSource(Protocol):
    kind: str
    model_hash: str | None
    state: ModelState | None

    def predict(self, values: dict[str, str], alert: dict) -> Prediction | None: ...


class OwnModelSource:
    kind = "own_model"

    def __init__(self, artifact: dict, model_hash: str, state: ModelState):
        classifier.validate_artifact(artifact)
        self.artifact = artifact
        self.model_hash = model_hash
        self.state = state

    def predict(self, values: dict[str, str], alert: dict) -> Prediction | None:
        return classifier.predict(self.artifact, values, self.model_hash)


def _g(d: dict, path: str) -> Any:
    if path in d:
        return d[path]
    cur: Any = d
    for p in path.split("."):
        if not isinstance(cur, dict) or p not in cur:
            return None
        cur = cur[p]
    return cur


def external_hash(cfg: ExternalSourceConfig) -> str:
    """Identitatea sursei externe (pentru registru si regresie): hash-ul configurarii ei."""
    return hashlib.sha256(json.dumps(cfg.model_dump(), sort_keys=True).encode()).hexdigest()


class ExternalFieldSource:
    kind = "external"

    def __init__(self, cfg: ExternalSourceConfig, state: ModelState | None = None):
        self.cfg = cfg
        self.model_hash = external_hash(cfg)
        self.state = state
        self.values = {str(k).strip().lower(): v for k, v in cfg.values.items()}

    def _confidence(self, alert: dict) -> int:
        """Increderea din campul extern, 0..100. Campul e telemetrie scrisa de alt sistem: orice
        nu e un numar finit si neambiguu da 0 (iar cu 0 cascada nu inchide).
          - (0, 1)   fractie -> procente;
          - [1, 100] procente; valoarea exacta 1 e tratata ca 1%, nu 100% (conservator: nu se
                     stie pe ce scara scrie sursa, iar 100% ar permite o inchidere);
          - bool, text nenumeric, NaN, infinit, negativ, peste 100 -> 0."""
        if not self.cfg.confidence_field:
            return 0
        c = _g(alert, self.cfg.confidence_field)
        if isinstance(c, list):
            c = c[0] if c else None
        if isinstance(c, bool) or c is None:
            return 0
        try:
            c = float(c)
        except (TypeError, ValueError, OverflowError):
            return 0
        if not math.isfinite(c) or c < 0.0 or c > 100.0:
            return 0
        return int(math.floor(c * 100.0 + 1e-9)) if c < 1.0 else int(math.floor(c + 1e-9))

    def predict(self, values: dict[str, str], alert: dict) -> Prediction | None:
        if not isinstance(alert, dict):
            return None
        raw = _g(alert, self.cfg.decision_field)
        if isinstance(raw, list):
            raw = raw[0] if raw else None
        if raw is None:
            return None                       # campul lipseste: pasul 4
        # Doar un text scurt se cauta in dictionarul fix; un obiect/numar/bool nu e o decizie.
        label = self.values.get(raw.strip().lower()[:64]) if isinstance(raw, str) else None
        conf = self._confidence(alert)
        # Faza 29 (etichete): valorile din configurare pot fi deciziile noi sau cele vechi.
        d = decision_value(label)
        if d == "drop":
            dec = ModelDecision.BENIGN
        elif d == "escalate":
            dec = ModelDecision.ATTACK
        elif d == "investigate":
            dec = ModelDecision.INVESTIGATE
        else:
            dec = ModelDecision.UNCERTAIN
        return Prediction(source="external", model_hash=self.model_hash, decision=dec,
                          confidence=conf, p_attack=None, outlier=False)

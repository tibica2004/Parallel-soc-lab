"""Post-decizia (faza 24): decizia cascadei scrisa pe alerta, ca ETICHETA (tag), prin API-ul oficial
Kibana al versiunii instalate (9.5): POST /api/detection_engine/signals/tags.

  - doar pentru pipeline-urile cu model activ, in modul on (decizia are efect doar acolo);
  - NU scrie direct in indexul de alerte si NU schimba starea alertei (deschisa/inchisa): API-ul
    folosit adauga/scoate doar etichete (`tags_to_add` / `tags_to_remove`), nimic altceva;
  - etichetele vin dintr-o multime inchisa (TAGS), niciodata din telemetrie;
  - cheia: KIBANA_ALERT_TAGS_API_KEY (rol dedicat, creat de deploy/install.sh admin). Fara cheie:
    dry-run (cererea se inregistreaza, nu se trimite);
  - esecul nu atinge verdictul: `Tagger.tag` nu ridica exceptii la erori de retea sau de Kibana
    (intoarce False si tine minte ultima eroare, fara cheie in ea); timeout pe fiecare cerere;
    redirectarile nu se urmeaza (cheia nu pleaca spre alta adresa);
  - un caz cu multe alerte se eticheteaza pe bucati de MAX_IDS, pana la MAX_ALERTS.

Faza 30: motivele Investigate (grup etichetat investigate de om, model "investigate probabil")
primesc eticheta lor, `soc-decizie:de-investigat`; pana acum primeau `atac-probabil`, ca Escalate.
Compatibilitate cu alertele etichetate deja: fiecare cerere scoate TOATE celelalte etichete din
multimea inchisa (`tags_to_remove`), deci o re-etichetare a unei alerte vechi `atac-probabil` cu
`de-investigat` (sau invers) lasa exact o eticheta `soc-decizie:` a cascadei. Alertele vechi care
nu se mai re-eticheteaza raman cu `atac-probabil` (nu se rescriu retroactiv: o cautare pe ambele
etichete le prinde pe toate). Etichetele inchiderii automate (ops/kibana_close.py:
`auto-closed` / `redeschis`) NU sunt in multime si nu se ating de aici.
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field

from elasticlab.contracts.learning import CascadeDecision, CascadeMode, CascadeStep
from elasticlab.store.cases import INVESTIGATE_REASONS as _CASE_INVESTIGATE

TAGS_API = "/api/detection_engine/signals/tags"
PREFIX = "soc-decizie:"
TAGS = {
    "closed": PREFIX + "inchis",
    "attack": PREFIX + "atac-probabil",
    "investigate": PREFIX + "de-investigat",     # faza 30: Investigate nu mai e "atac-probabil"
    "control": PREFIX + "esantion-control",
    "next": PREFIX + "pasul-4",
}
ALL_TAGS = frozenset(TAGS.values())
MAX_IDS = 50                 # id-uri pe cerere
MAX_ALERTS = 500             # id-uri pe caz (cazurile au cel mult CASE_MAX_REFS referinte)
SPACE_RE = re.compile(r"^[a-z0-9_-]{1,64}$")
# Motivele cascadei care inseamna Investigate (neclar), nu Escalate: aceeasi sursa ca gravitatea
# cazului (store/cases.INVESTIGATE_REASONS), ca valori text (CascadeDecision.reasons).
INVESTIGATE_REASONS = frozenset(r.value for r in _CASE_INVESTIGATE)


def tag_for(d: CascadeDecision) -> str | None:
    """Eticheta deciziei, sau None cand nu se scrie nimic (pipeline neactiv, mod diferit de on,
    pas care nu e al cascadei)."""
    if d.mode is not CascadeMode.ON or not d.pipeline_active:
        return None
    if d.step in (CascadeStep.NO_PIPELINE, CascadeStep.ERROR):
        return None
    if d.applied:
        return TAGS["closed"]
    if d.control_sample:
        return TAGS["control"]
    if d.applied_reasons:
        # Investigate doar cand TOATE motivele sunt de investigatie: orice motiv de atac castiga
        # (eticheta mai grava; cascada da oricum un singur motiv).
        if d.reasons and set(d.reasons) <= INVESTIGATE_REASONS:
            return TAGS["investigate"]
        return TAGS["attack"]
    return TAGS["next"]


def body(alert_ids: list[str], tag: str) -> dict:
    if tag not in ALL_TAGS:
        raise ValueError("eticheta nepermisa")
    ids = [i for i in alert_ids if isinstance(i, str) and 0 < len(i) <= 255][:MAX_IDS]
    return {"ids": ids, "tags": {"tags_to_add": [tag], "tags_to_remove": sorted(ALL_TAGS - {tag})}}


@dataclass
class Tagger:
    url: str = field(default_factory=lambda: os.environ.get("KIBANA_URL", "http://localhost:5601"))
    api_key: str | None = field(default_factory=lambda: os.environ.get("KIBANA_ALERT_TAGS_API_KEY"))
    space: str = field(default_factory=lambda: os.environ.get("KIBANA_ALERTS_SPACE", "default"))
    calls: list = field(default_factory=list)
    timeout: float = 10.0

    @property
    def dry_run(self) -> bool:
        return not self.api_key

    last_error: str | None = None

    def tag(self, alert_ids: list[str], tag: str) -> bool:
        """Pune eticheta pe alerte. True doar daca TOATE cererile au reusit. O eticheta din afara
        multimii inchise ridica ValueError inainte de orice cerere (eroare de cod, nu de retea)."""
        if tag not in ALL_TAGS:
            raise ValueError("eticheta nepermisa")
        ids = [i for i in alert_ids if isinstance(i, str) and 0 < len(i) <= 255][:MAX_ALERTS]
        if not ids:
            return False
        if self.space not in ("", "default") and not SPACE_RE.match(self.space):
            self.last_error = "spatiu Kibana invalid"
            return False
        prefix = "" if self.space in ("", "default") else f"/s/{self.space}"
        url = f"{self.url.rstrip('/')}{prefix}{TAGS_API}"
        ok = True
        for k in range(0, len(ids), MAX_IDS):
            b = body(ids[k:k + MAX_IDS], tag)
            self.calls.append(("POST", url, b))
            del self.calls[:-200]                    # serviciul ruleaza luni: jurnalul ramane mic
            if self.dry_run:
                ok = False
                continue
            try:
                import requests
                r = requests.post(url, json=b, timeout=self.timeout, allow_redirects=False,
                                  headers={"kbn-xsrf": "soc", "Authorization": f"ApiKey {self.api_key}",
                                           "elastic-api-version": "2023-10-31"})
                if not 200 <= r.status_code < 300:
                    ok, self.last_error = False, f"HTTP {r.status_code}"
            except Exception as e:  # noqa: BLE001 — post-decizia nu atinge ciclul (nici verdictul)
                ok, self.last_error = False, type(e).__name__
        return ok

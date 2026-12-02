"""Registrul modelelor (faza 24): artefacte ca DATE (JSON, fara cod executabil) si manifestul cu hash.

Pe disc, in data/models (SOC_MODELS_DIR), nu in git (data/ e ignorat): modelele se reantreneaza orar
si sunt reproductibile din etichete (antrenare determinista).

    data/models/<pipeline>/<sha256>.json   artefactul, JSON canonic; numele = sha256 al continutului
    data/models/MANIFEST.json              ModelRecord pentru fiecare model + istoricul tranzitiilor
                                           + rezultatele regresiei pe setul de aur

La incarcare, hash-ul continutului se recalculeaza si se compara cu numele si cu manifestul; o
nepotrivire inseamna ca modelul nu se foloseste (cascada trece la pasul 4, L6) si controlorul il
retrogradeaza. Orchestratorul doar citeste.

Scriitorii manifestului sunt mai multi si pot rula in acelasi timp: rularea orara (soc-learn), garda
la 5 minute (soc-learn-guard), regresia zilnica, votul din interfata (retrogradarea imediata),
antrenarea si revenirea cerute din interfata. De aceea:

  - ORICE scriere trece prin `update_manifest` (citeste-modifica-scrie sub un lacat fcntl exclusiv
    pe MANIFEST.lock), deci nicio tranzitie nu se pierde intre doi scriitori;
  - calculul lung (antrenare, interogari) se face INAINTE de lacat, pe o copie; sub lacat se
    reciteste manifestul si se aplica doar tranzitiile care mai corespund starii de pe disc
    (`apply_transition` verifica `from_state`; nepotrivire = ManifestConflict, nimic aplicat);
  - scrierea e atomica: fisier temporar unic in acelasi director, fsync, rename. Un cititor vede
    fie manifestul vechi, fie cel nou, niciodata unul pe jumatate.
"""
from __future__ import annotations

import fcntl
import json
import os
import tempfile
import time
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Callable, Iterator, TypeVar

from elasticlab.contracts.learning import ModelRecord, ModelState, Transition
from elasticlab.core import classifier
from elasticlab.paths import REPO_ROOT

MANIFEST_VERSION = 1
LOCK_NAME = "MANIFEST.lock"
LOCK_TIMEOUT_S = 30.0
ORPHAN_AGE_S = 86400
KEEP_RETIRED = 20            # modele retrase care n-au fost niciodata active, pastrate per pipeline

T = TypeVar("T")


class HashMismatch(Exception):
    """Continutul artefactului nu corespunde hash-ului din nume/manifest."""


class ManifestConflict(Exception):
    """Tranzitia nu mai corespunde starii din manifest (alt scriitor a schimbat-o intre timp)."""


class ManifestLockTimeout(Exception):
    """Lacatul manifestului nu s-a putut lua in timpul dat."""


def models_dir(env=None) -> Path:
    env = env if env is not None else os.environ
    return Path(env.get("SOC_MODELS_DIR") or REPO_ROOT / "data" / "models")


def _atomic_write(path: Path, text: str) -> None:
    """Fisier temporar UNIC in acelasi director (doi scriitori nu isi calca temporarul), fsync,
    rename atomic, fsync pe director (rename-ul supravietuieste unei caderi de curent)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=path.name + ".", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    try:
        dfd = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    except OSError:
        pass


@contextmanager
def manifest_lock(root: Path, timeout: float = LOCK_TIMEOUT_S) -> Iterator[None]:
    """Lacat exclusiv intre procese SI intre fire (fiecare apel isi deschide descriptorul lui, iar
    flock e pe descriptor). Se elibereaza singur daca procesul moare."""
    root.mkdir(parents=True, exist_ok=True)
    fd = os.open(root / LOCK_NAME, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        deadline = time.monotonic() + max(0.0, timeout)
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise ManifestLockTimeout(f"lacatul manifestului ocupat peste {timeout:.0f} s") from None
                time.sleep(0.02)
        try:
            yield
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


def update_manifest(root: Path, change: Callable[[dict], T], *, timeout: float = LOCK_TIMEOUT_S) -> T:
    """Citeste-modifica-scrie sub lacat. `change` primeste manifestul PROASPAT de pe disc si il
    modifica pe loc; ce intoarce el intoarce si functia. Daca `change` ridica o exceptie, nu se
    scrie nimic (totul sau nimic)."""
    with manifest_lock(root, timeout):
        m = load_manifest(root)
        out = change(m)
        save_manifest(root, m)
        return out


def artifact_path(root: Path, pipeline: str, model_hash: str) -> Path:
    return root / pipeline / f"{model_hash}.json"


def save_artifact(root: Path, artifact: dict) -> str:
    classifier.validate_artifact(artifact)
    h = classifier.artifact_hash(artifact)
    p = artifact_path(root, artifact["pipeline"], h)
    if not p.exists():
        _atomic_write(p, classifier.canonical_json(artifact))
    return h


def load_artifact(root: Path, pipeline: str, model_hash: str) -> dict:
    p = artifact_path(root, pipeline, model_hash)
    art = json.loads(p.read_text(encoding="utf-8"))
    if not isinstance(art, dict) or classifier.artifact_hash(art) != model_hash:
        raise HashMismatch(f"{pipeline}/{model_hash[:12]}")
    classifier.validate_artifact(art)
    if art.get("pipeline") != pipeline:
        raise HashMismatch(f"{pipeline}/{model_hash[:12]}: artefactul e al altui pipeline")
    return art


def empty_manifest() -> dict:
    return {"version": MANIFEST_VERSION, "models": [], "transitions": [], "regressions": []}


def load_manifest(root: Path) -> dict:
    p = root / "MANIFEST.json"
    if not p.exists():
        return empty_manifest()
    m = json.loads(p.read_text(encoding="utf-8"))
    if not isinstance(m, dict):
        raise ValueError("manifest invalid: nu e un obiect JSON")
    for k, v in empty_manifest().items():
        m.setdefault(k, v)
        if not isinstance(m[k], type(v)):
            raise ValueError(f"manifest invalid: campul {k}")
    return m


def save_manifest(root: Path, manifest: dict) -> None:
    """Scriere atomica, FARA lacat: pentru un manifest construit de la zero (teste, unelte).
    Codul care modifica un manifest existent foloseste `update_manifest`."""
    _atomic_write(root / "MANIFEST.json", json.dumps(manifest, indent=1, sort_keys=True, default=str) + "\n")


def records(manifest: dict, pipeline: str | None = None) -> list[ModelRecord]:
    out = [ModelRecord.model_validate(r) for r in manifest.get("models", [])]
    return [r for r in out if pipeline is None or r.pipeline == pipeline]


def find(manifest: dict, pipeline: str, model_hash: str) -> ModelRecord | None:
    return next((r for r in records(manifest, pipeline) if r.model_hash == model_hash), None)


def in_state(manifest: dict, pipeline: str, state: ModelState) -> ModelRecord | None:
    """Cel mai recent model din starea ceruta (cel mult unul activ si unul in umbra per pipeline)."""
    rs = [r for r in records(manifest, pipeline) if r.state is state]
    return max(rs, key=lambda r: (r.state_since, r.model_hash)) if rs else None


def upsert(manifest: dict, rec: ModelRecord) -> None:
    rows = [r for r in manifest["models"]
            if not (r["pipeline"] == rec.pipeline and r["model_hash"] == rec.model_hash)]
    rows.append(rec.model_dump(mode="json"))
    manifest["models"] = sorted(rows, key=lambda r: (r["pipeline"], r["trained_at"], r["model_hash"]))


def apply_transition(manifest: dict, t: Transition) -> ModelRecord:
    """Aplica o tranzitie. Verifica starea de plecare: o tranzitie calculata pe un manifest vechi
    (alt scriitor a retrogradat sau a inlocuit modelul intre timp) NU se aplica — altfel o promovare
    veche ar putea trece peste o retrogradare noua. Codul de productie aplica loturi intregi prin
    `apply_transitions`, care impune si "cel mult unul activ si unul in umbra"."""
    rec = find(manifest, t.pipeline, t.model_hash)
    if rec is None:
        raise KeyError(f"model necunoscut: {t.pipeline}/{t.model_hash[:12]}")
    if rec.state is not t.from_state:
        raise ManifestConflict(f"{t.pipeline}/{t.model_hash[:12]}: e {rec.state.value}, "
                               f"tranzitia pleaca din {t.from_state.value}")
    rec.state = t.to_state
    rec.state_since = t.at
    if t.to_state is ModelState.ACTIVE:
        rec.ever_active = True
    upsert(manifest, rec)
    manifest["transitions"].append(t.model_dump(mode="json"))
    manifest["transitions"] = manifest["transitions"][-2000:]
    return rec


def _enforce_single(manifest: dict, ts: list[Transition]) -> None:
    """Dupa un lot: cel mult un model activ si unul in umbra per pipeline. Ramane cel adus de lot in
    acea stare (ultimul), altfel cel mai recent; restul sunt retrase, cu tranzitie in istoric."""
    last = ts[-1]
    prefer = {t.to_state: t.model_hash for t in ts}
    for state in (ModelState.ACTIVE, ModelState.SHADOW):
        rows = [r for r in records(manifest, last.pipeline) if r.state is state]
        if len(rows) <= 1:
            continue
        keep = prefer.get(state) if any(r.model_hash == prefer.get(state) for r in rows) else \
            max(rows, key=lambda r: (r.state_since, r.model_hash)).model_hash
        for other in rows:
            if other.model_hash == keep:
                continue
            fix = Transition(pipeline=last.pipeline, model_hash=other.model_hash, from_state=state,
                             to_state=ModelState.RETIRED, at=last.at, actor=last.actor,
                             reason=f"invariant: un singur model {state.value} per pipeline")
            apply_transition(manifest, fix)


def apply_transitions(manifest: dict, ts: list[Transition]) -> None:
    """Un lot de tranzitii ale aceluiasi pipeline (un pas de controlor sau o revenire): toate sau
    niciuna. La ManifestConflict manifestul ramane neatins (se lucreaza pe o copie, copiata inapoi
    doar la reusita). La sfarsit se impune "cel mult unul activ si unul in umbra"."""
    if not ts:
        return
    if len({t.pipeline for t in ts}) != 1:
        raise ValueError("un lot de tranzitii e al unui singur pipeline")
    trial = json.loads(json.dumps(manifest, default=str))
    for t in ts:
        apply_transition(trial, t)
    _enforce_single(trial, ts)
    manifest.clear()
    manifest.update(trial)


def invariant_violations(manifest: dict) -> list[str]:
    """Pipeline-urile cu mai mult de un model activ sau in umbra (nu ar trebui sa existe)."""
    seen: dict[tuple[str, str], int] = {}
    for r in manifest.get("models", []):
        if r.get("state") in (ModelState.ACTIVE.value, ModelState.SHADOW.value):
            k = (str(r.get("pipeline")), str(r.get("state")))
            seen[k] = seen.get(k, 0) + 1
    return [f"{p}: {n} modele {st}" for (p, st), n in sorted(seen.items()) if n > 1]


def prune(manifest: dict, root: Path | None, pipeline: str, *, keep_candidate: str | None = None,
          keep_retired: int = KEEP_RETIRED) -> list[str]:
    """Curatenie, ca registrul sa nu creasca la nesfarsit (reantrenarea orara da un candidat nou la
    fiecare schimbare de etichete sau de impartire): raman candidatul curent, modelul activ, cel din
    umbra, tot ce a fost vreodata activ (revenire) si ultimele `keep_retired` retrase. Restul ies
    din manifest si, cu `root`, li se sterge artefactul. Intoarce hash-urile scoase."""
    rows = records(manifest, pipeline)
    retired = sorted((r for r in rows if r.state is ModelState.RETIRED and not r.ever_active),
                     key=lambda r: (r.state_since, r.model_hash), reverse=True)
    drop = {r.model_hash for r in retired[max(0, keep_retired):]}
    if keep_candidate is not None:           # doar o rulare care a antrenat stie care e candidatul curent
        drop |= {r.model_hash for r in rows if r.state is ModelState.CANDIDATE and not r.ever_active
                 and r.model_hash != keep_candidate}
    manifest["models"] = [r for r in manifest["models"]
                          if not (r["pipeline"] == pipeline and r["model_hash"] in drop)]
    if root is not None:
        for h in drop:
            try:
                artifact_path(root, pipeline, h).unlink()
            except OSError:
                pass
        # Artefacte orfane (salvate de o rulare care n-a mai apucat sa le inregistreze): sterse dupa
        # o zi, ca o rulare concurenta care tocmai si-a salvat candidatul sa nu il piarda.
        known = {r["model_hash"] for r in manifest["models"] if r["pipeline"] == pipeline}
        try:
            for f in (root / pipeline).glob("*.json"):
                if f.stem not in known and time.time() - f.stat().st_mtime > ORPHAN_AGE_S:
                    f.unlink()
        except OSError:
            pass
    return sorted(drop)


def rollback(root: Path, manifest: dict, pipeline: str, model_hash: str, now: datetime) -> list[Transition]:
    """Revenirea la o versiune anterioara (comanda omului): modelul cerut, care a mai fost activ si
    al carui hash se verifica, devine activ; cel activ acum trece in umbra. Nu ocoleste controlorul:
    acesta il retrogradeaza la urmatoarea rulare daca un declansator se aplica."""
    target = find(manifest, pipeline, model_hash)
    if target is None:
        raise KeyError(f"model necunoscut: {pipeline}/{model_hash[:12]}")
    if not target.ever_active:
        raise ValueError("revenirea e permisa doar la un model care a mai fost activ")
    load_artifact(root, pipeline, model_hash)          # verifica hash-ul inainte de orice schimbare
    out: list[Transition] = []
    cur = in_state(manifest, pipeline, ModelState.ACTIVE)
    if cur is not None and cur.model_hash == model_hash:
        return out
    if cur is not None:
        out.append(Transition(pipeline=pipeline, model_hash=cur.model_hash, from_state=cur.state,
                              to_state=ModelState.SHADOW, reason="revenire la o versiune anterioara",
                              at=now, actor="human"))
    sh = in_state(manifest, pipeline, ModelState.SHADOW)
    # Umbra veche se retrage doar cand activul de acum ii ia locul; fara activ, ramane in umbra.
    if cur is not None and sh is not None and sh.model_hash not in (model_hash, cur.model_hash):
        out.append(Transition(pipeline=pipeline, model_hash=sh.model_hash, from_state=sh.state,
                              to_state=ModelState.RETIRED, reason="inlocuit la revenire", at=now,
                              actor="human"))
    out.append(Transition(pipeline=pipeline, model_hash=model_hash, from_state=target.state,
                          to_state=ModelState.ACTIVE, reason="revenire ceruta de om", at=now,
                          actor="human"))
    apply_transitions(manifest, out)
    return out


def record_regression(manifest: dict, *, pipeline: str, model_hash: str, prompt_set: str | None,
                      passed: bool, at: datetime, details: dict) -> None:
    manifest["regressions"].append({"pipeline": pipeline, "model_hash": model_hash,
                                    "prompt_set": prompt_set, "passed": bool(passed),
                                    "at": at.isoformat(), "details": details})
    manifest["regressions"] = manifest["regressions"][-500:]


def last_regression(manifest: dict, pipeline: str, model_hash: str, prompt_set: str | None) -> dict | None:
    """Ultima regresie pentru ACEST model si ACEST set de prompturi (alt prompt_set = nu conteaza)."""
    rs = [r for r in manifest.get("regressions", [])
          if r["pipeline"] == pipeline and r["model_hash"] == model_hash and r["prompt_set"] == prompt_set]
    return rs[-1] if rs else None

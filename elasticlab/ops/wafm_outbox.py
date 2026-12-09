"""Faza 33: coada durabila (outbox) a deciziilor spre WAF Manager, pe disc, sub data/.

De ce pe disc si nu in Elasticsearch: coada trebuie sa supravietuiasca exact cazurilor in care ceva e
cazut (Manager-ul, reteaua, chiar Elasticsearch); ca livrarea WAF de dinainte (data/waf-push-state.json),
starea emitatorului e locala, in directorul pe care unitatea il poate scrie (ReadWritePaths=data).

    <radacina>/pending/<cheie>.json   de trimis: decizia + incercari, urmatoarea incercare, ultima eroare
    <radacina>/sent/<cheie>           trimisa (201 accepted / 200 duplicate): marcaj mic, cu id-ul Manager-ului
    <radacina>/dead/<cheie>.json      refuzata definitiv (4xx care nu se repara prin reincercare, sau
                                      expirata local): decizia + motivul, pentru om; nu se mai trimite
    <radacina>/shadow/<cheie>         WAFM_EMIT=shadow: decizia AR fi fost trimisa (o singura data)
    <radacina>/cursor.json            pana unde s-au citit verdictele / etichetele
    <radacina>/.lock                  un singur emitator odata (flock)

Cheia = sha256(source, job_id, event_id, decided_at) (wafm_map.idempotency_key): o decizie ajunge o
singura data in coada, oricate rulari o vad (suprapunerea cursorului e deci sigura). Scrierile sunt
atomice (fisier temporar + fsync + rename), cu drepturi 0600: coada nu contine secrete, dar contine
fapte din telemetrie. Marcajele `sent` / `shadow` se sterg dupa SENT_KEEP (decizia oricum n-ar mai fi
primita de Manager: max_age_h = 168 h); cele `dead` dupa DEAD_KEEP.
"""
from __future__ import annotations

import fcntl
import json
import os
import re
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterator

KEY_RE = re.compile(r"^[0-9a-f]{64}$")
STATES = ("pending", "sent", "dead", "shadow")
SENT_KEEP = timedelta(days=8)
DEAD_KEEP = timedelta(days=30)


class OutboxError(RuntimeError):
    """Coada nu se poate folosi (alt emitator ruleaza, director necitibil, fisier corupt)."""


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat()


def _parse(v) -> datetime | None:
    try:
        dt = datetime.fromisoformat(str(v))
    except (TypeError, ValueError):
        return None
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt


def _write_atomic(path: Path, data: dict) -> None:
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=True, sort_keys=True, separators=(",", ":"))
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
        raise
    dfd = os.open(path.parent, os.O_RDONLY)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)


@dataclass
class Pending:
    key: str
    decision: dict
    queued_at: datetime
    attempts: int = 0
    next_at: datetime | None = None
    last_error: str | None = None
    meta: dict = field(default_factory=dict)       # verdict_id, alert_id, kind (pentru audit)

    def to_json(self) -> dict:
        return {"key": self.key, "decision": self.decision, "queued_at": _iso(self.queued_at),
                "attempts": self.attempts, "next_at": _iso(self.next_at) if self.next_at else None,
                "last_error": self.last_error, "meta": self.meta}

    @classmethod
    def from_json(cls, d: dict) -> "Pending":
        key = d.get("key")
        q = _parse(d.get("queued_at"))
        if not isinstance(key, str) or not KEY_RE.match(key) or not isinstance(d.get("decision"), dict) or q is None:
            raise ValueError("intrare de coada invalida")
        att = d.get("attempts")
        if not isinstance(att, int) or isinstance(att, bool) or att < 0:
            raise ValueError("incercari invalide")
        return cls(key=key, decision=d["decision"], queued_at=q, attempts=att,
                   next_at=_parse(d.get("next_at")) if d.get("next_at") else None,
                   last_error=d.get("last_error") if isinstance(d.get("last_error"), str) else None,
                   meta=d.get("meta") if isinstance(d.get("meta"), dict) else {})


class Outbox:
    def __init__(self, root: Path):
        self.root = Path(root)

    def _dir(self, state: str) -> Path:
        return self.root / state

    def ensure(self) -> None:
        for s in STATES:
            self._dir(s).mkdir(mode=0o700, parents=True, exist_ok=True)

    @contextmanager
    def locked(self) -> Iterator["Outbox"]:
        """Un singur emitator pe coada (timerul si o rulare de mana nu se calca). Fara asteptare."""
        self.ensure()
        fd = os.open(self.root / ".lock", os.O_RDWR | os.O_CREAT, 0o600)
        try:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise OutboxError("alt emitator foloseste coada (lacatul .lock e luat)") from None
            yield self
        finally:
            os.close(fd)

    # ---------------------------------------------------------------- stare per cheie

    def state_of(self, key: str) -> str | None:
        if not KEY_RE.match(key):
            raise ValueError("cheie invalida")
        if (self._dir("pending") / f"{key}.json").exists():
            return "pending"
        if (self._dir("sent") / key).exists():
            return "sent"
        if (self._dir("dead") / f"{key}.json").exists():
            return "dead"
        if (self._dir("shadow") / key).exists():
            return "shadow"
        return None

    def enqueue(self, key: str, decision: dict, now: datetime, meta: dict | None = None) -> bool:
        """Adauga decizia o singura data. False = cheia exista deja (in orice stare)."""
        if self.state_of(key) is not None:
            return False
        _write_atomic(self._dir("pending") / f"{key}.json",
                      Pending(key, decision, now, meta=dict(meta or {})).to_json())
        return True

    def mark_shadow(self, key: str, now: datetime, info: dict | None = None) -> bool:
        if self.state_of(key) is not None:
            return False
        _write_atomic(self._dir("shadow") / key, {"at": _iso(now), **(info or {})})
        return True

    def pending(self) -> list[Pending]:
        """Intrarile de trimis, cele mai vechi primele. O intrare corupta e mutata in dead (nu blocheaza coada)."""
        out: list[Pending] = []
        for p in sorted(self._dir("pending").glob("*.json")):
            try:
                out.append(Pending.from_json(json.loads(p.read_text(encoding="utf-8"))))
            except (ValueError, OSError, json.JSONDecodeError):
                bad = self._dir("dead") / f"{p.stem}.corrupt.json"
                os.replace(p, bad)
        out.sort(key=lambda x: (x.queued_at, x.key))
        return out

    def update(self, item: Pending) -> None:
        _write_atomic(self._dir("pending") / f"{item.key}.json", item.to_json())

    def mark_sent(self, item: Pending, now: datetime, info: dict) -> None:
        _write_atomic(self._dir("sent") / item.key, {"at": _iso(now), **info})
        (self._dir("pending") / f"{item.key}.json").unlink(missing_ok=True)

    def mark_dead(self, item: Pending, now: datetime, reason: str, info: dict | None = None) -> None:
        d = item.to_json() | {"dead_at": _iso(now), "reason": reason[:500], **(info or {})}
        _write_atomic(self._dir("dead") / f"{item.key}.json", d)
        (self._dir("pending") / f"{item.key}.json").unlink(missing_ok=True)

    def counts(self) -> dict[str, int]:
        return {s: sum(1 for p in self._dir(s).iterdir() if not p.name.startswith("."))
                for s in STATES if self._dir(s).exists()}

    def prune(self, now: datetime) -> int:
        """Sterge marcajele vechi (sent / shadow dupa SENT_KEEP, dead dupa DEAD_KEEP), dupa mtime."""
        n = 0
        for state, keep in (("sent", SENT_KEEP), ("shadow", SENT_KEEP), ("dead", DEAD_KEEP)):
            limit = (now - keep).timestamp()
            for p in self._dir(state).iterdir():
                if p.name.startswith("."):
                    continue
                try:
                    if p.stat().st_mtime < limit:
                        p.unlink()
                        n += 1
                except FileNotFoundError:
                    continue
        return n

    # ---------------------------------------------------------------- cursorul

    def load_cursor(self) -> dict[str, datetime]:
        p = self.root / "cursor.json"
        if not p.exists():
            return {}
        try:
            raw = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as e:
            raise OutboxError(f"cursorul {p} e corupt ({type(e).__name__}); nu il ghicim: repara-l sau sterge-l") from None
        out = {}
        for k, v in (raw.items() if isinstance(raw, dict) else ()):
            dt = _parse(v)
            if dt is None:
                raise OutboxError(f"cursorul {p}: valoare invalida pentru {k!r}")
            out[str(k)] = dt
        return out

    def save_cursor(self, cur: dict[str, datetime]) -> None:
        _write_atomic(self.root / "cursor.json", {k: _iso(v) for k, v in sorted(cur.items())})

"""Faza 33: coada durabila a emitatorului (ops/wafm_outbox.py): o decizie intra o singura data, supravietuieste
rularilor (Manager-ul cazut), iese doar trimisa sau refuzata definitiv; fisierele sunt private (0600 / 0700)."""
from __future__ import annotations

import json
import os
import stat
from datetime import timedelta

import pytest

from elasticlab.ops.wafm_outbox import Outbox, OutboxError
from wafm_fakes import NOW

K1, K2, K3 = "a" * 64, "b" * 64, "c" * 64
DEC = {"format": "waf-decision/1", "decision": {"job_id": "soc-tier1"}}


def _box(tmp_path) -> Outbox:
    b = Outbox(tmp_path / "outbox")
    b.ensure()
    return b


def test_o_decizie_intra_o_singura_data_in_orice_stare(tmp_path):
    b = _box(tmp_path)
    assert b.enqueue(K1, DEC, NOW, {"verdict_id": "v1"})
    assert not b.enqueue(K1, DEC, NOW)
    assert b.state_of(K1) == "pending"
    item = b.pending()[0]
    b.mark_sent(item, NOW, {"status": 201})
    assert b.state_of(K1) == "sent" and not b.enqueue(K1, DEC, NOW) and b.pending() == []
    assert b.mark_shadow(K2, NOW) and not b.mark_shadow(K2, NOW) and not b.enqueue(K2, DEC, NOW)


def test_coada_supravietuieste_unei_rulari_noi(tmp_path):
    b = _box(tmp_path)
    b.enqueue(K1, DEC, NOW, {"kind": "system"})
    item = b.pending()[0]
    item.attempts, item.next_at, item.last_error = 2, NOW + timedelta(minutes=2), "HTTP 503"
    b.update(item)
    again = Outbox(tmp_path / "outbox").pending()[0]
    assert (again.key, again.attempts, again.next_at, again.last_error, again.meta) == \
        (K1, 2, NOW + timedelta(minutes=2), "HTTP 503", {"kind": "system"})
    assert again.decision == DEC


def test_ordinea_e_cea_a_intrarii(tmp_path):
    b = _box(tmp_path)
    b.enqueue(K3, DEC, NOW)
    b.enqueue(K1, DEC, NOW + timedelta(seconds=1))
    b.enqueue(K2, DEC, NOW - timedelta(seconds=1))
    assert [p.key for p in b.pending()] == [K2, K3, K1]


def test_refuzul_definitiv_pastreaza_motivul(tmp_path):
    b = _box(tmp_path)
    b.enqueue(K1, DEC, NOW)
    b.mark_dead(b.pending()[0], NOW, "HTTP 422 invalid_decision", {"status": 422})
    d = json.loads((tmp_path / "outbox" / "dead" / f"{K1}.json").read_text())
    assert d["reason"].startswith("HTTP 422") and d["status"] == 422 and d["decision"] == DEC
    assert b.counts() == {"pending": 0, "sent": 0, "dead": 1, "shadow": 0}


def test_intrarea_corupta_nu_blocheaza_coada(tmp_path):
    b = _box(tmp_path)
    b.enqueue(K1, DEC, NOW)
    (tmp_path / "outbox" / "pending" / f"{K2}.json").write_text("{stricat")
    assert [p.key for p in b.pending()] == [K1]
    assert (tmp_path / "outbox" / "dead" / f"{K2}.corrupt.json").exists()


def test_fisierele_sunt_private(tmp_path):
    b = _box(tmp_path)
    b.enqueue(K1, DEC, NOW)
    assert stat.S_IMODE((tmp_path / "outbox" / "pending").stat().st_mode) == 0o700
    assert stat.S_IMODE((tmp_path / "outbox" / "pending" / f"{K1}.json").stat().st_mode) == 0o600


def test_cheile_invalide_sunt_refuzate(tmp_path):
    with pytest.raises(ValueError):
        _box(tmp_path).enqueue("../x", DEC, NOW)


def test_lacatul_e_exclusiv(tmp_path):
    b = _box(tmp_path)
    with b.locked():
        with pytest.raises(OutboxError):
            with Outbox(tmp_path / "outbox").locked():
                pass
    with b.locked():                      # eliberat la iesire
        pass


def test_curatenia_dupa_varsta(tmp_path):
    b = _box(tmp_path)
    b.mark_shadow(K1, NOW)
    b.enqueue(K2, DEC, NOW)
    b.mark_sent(b.pending()[0], NOW, {})
    b.enqueue(K3, DEC, NOW)
    b.mark_dead(b.pending()[0], NOW, "x")
    old = (NOW - timedelta(days=10)).timestamp()
    for p in (tmp_path / "outbox" / "shadow" / K1, tmp_path / "outbox" / "sent" / K2,
              tmp_path / "outbox" / "dead" / f"{K3}.json"):
        os.utime(p, (old, old))
    assert b.prune(NOW) == 2                                   # dead se pastreaza 30 de zile
    assert b.counts() == {"pending": 0, "sent": 0, "dead": 1, "shadow": 0}


def test_cursorul(tmp_path):
    b = _box(tmp_path)
    assert b.load_cursor() == {}
    b.save_cursor({"system": NOW, "human": NOW - timedelta(hours=1)})
    assert b.load_cursor() == {"system": NOW, "human": NOW - timedelta(hours=1)}
    (tmp_path / "outbox" / "cursor.json").write_text("{stricat")
    with pytest.raises(OutboxError):
        b.load_cursor()
    (tmp_path / "outbox" / "cursor.json").write_text('{"system": "ieri"}')
    with pytest.raises(OutboxError):
        b.load_cursor()

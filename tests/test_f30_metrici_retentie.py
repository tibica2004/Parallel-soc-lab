"""Faza 30 (metrici): retentia data/tier3/ — sterge DOAR rapoartele generate cunoscute, mai vechi de
TIER3_RETENTION_DAYS (implicit 30, 0 = oprit), niciodata in afara directorului."""
import ast
import os
import time
from pathlib import Path

import pytest

from elasticlab.tier3 import retention as RT

NOW = time.time()
DAY = 86400


def touch(p: Path, age_days: float, text: str = "{}") -> Path:
    p.write_text(text, encoding="utf-8")
    t = NOW - age_days * DAY
    os.utime(p, (t, t))
    return p


def test_sterge_doar_rapoartele_vechi_cunoscute(tmp_path):
    # faza 33: si rapoartele vechi ale pasului scos (`waf`, LEGACY_PREFIXES) se sterg
    old = [touch(tmp_path / f"{p}-2026-10-01-0300.json", 40) for p in RT.KNOWN_PREFIXES + RT.LEGACY_PREFIXES]
    new = touch(tmp_path / "incidente-2026-12-03-0300.json", 1)
    states = [touch(tmp_path / n, 400) for n in ("vanatoare-stare.json", "expunere-stare.json",
                                                   "reguli-procesate.json")]
    other = [touch(tmp_path / n, 400) for n in ("note.txt", "incidente-2026-10-01-0300.json.bak",
                                                "necunoscut-2026-10-01-0300.json", "incidente-2026-10-01.json",
                                                "x-incidente-2026-10-01-0300.json")]
    sub = tmp_path / "subdir"
    sub.mkdir()
    deep = touch(sub / "incidente-2026-10-01-0300.json", 400)
    r = RT.prune(tmp_path, 30, now=NOW)
    assert r.deleted == len(old) and not any(p.exists() for p in old)
    assert r.kept == 1 and new.exists()
    assert all(p.exists() for p in states + other) and deep.exists()   # nerecursiv
    assert r.skipped == len(states) + len(other) + 1 and not r.errors
    assert "sterse 10" in r.line(30, "data/tier3")


def test_legaturile_simbolice_nu_se_urmeaza_si_nu_se_sterg(tmp_path):
    outside = tmp_path / "afara"
    outside.mkdir()
    target = touch(outside / "incidente-2026-10-01-0300.json", 400)
    d = tmp_path / "tier3"
    d.mkdir()
    link = d / "incidente-2026-10-02-0300.json"
    link.symlink_to(target)
    os.utime(link, (NOW - 400 * DAY, NOW - 400 * DAY), follow_symlinks=False)
    r = RT.prune(d, 30, now=NOW)
    assert r.deleted == 0 and r.skipped == 1
    assert link.is_symlink() and target.exists()


def test_zero_sau_director_lipsa_nu_face_nimic(tmp_path):
    f = touch(tmp_path / "waf-2026-01-01-0000.json", 400)
    assert RT.prune(tmp_path, 0, now=NOW).deleted == 0 and f.exists()
    assert RT.prune(tmp_path / "nu-exista", 30, now=NOW).deleted == 0


@pytest.mark.parametrize("raw,days", [(None, 30), ("", 30), ("7", 7), ("0", 0), ("-1", 30),
                                      ("treizeci", 30), ("99999", 30)])
def test_variabila_din_mediu(raw, days):
    env = {} if raw is None else {"TIER3_RETENTION_DAYS": raw}
    assert RT.retention_days(env) == days


def test_doar_directorul_data_tier3_al_proiectului(tmp_path, monkeypatch):
    d = tmp_path / "data" / "tier3"
    d.mkdir(parents=True)
    f = touch(d / "reguli-2026-01-01-0000.json", 400)
    monkeypatch.setattr(RT, "TIER3_DIR", d)
    other = tmp_path / "results"
    other.mkdir()
    g = touch(other / "reguli-2026-01-01-0000.json", 400)
    assert RT.prune_tier3_dir(other, env={}, now=NOW) is None and g.exists()       # results/ neatins
    assert RT.prune_tier3_dir(d, env={"TIER3_RETENTION_DAYS": "0"}, now=NOW) is None and f.exists()
    r = RT.prune_tier3_dir(d, env={}, now=NOW)
    assert r is not None and r.deleted == 1 and not f.exists()


def test_eroarea_pe_un_fisier_nu_opreste_restul(tmp_path, monkeypatch):
    a = touch(tmp_path / "waf-2026-01-01-0000.json", 400)
    b = touch(tmp_path / "nday-2026-01-01-0000.json", 400)
    real = os.unlink

    def unlink(p, *a_, **kw):
        if str(p).endswith("waf-2026-01-01-0000.json"):
            raise PermissionError("ro")
        return real(p, *a_, **kw)
    monkeypatch.setattr(RT.os, "unlink", unlink)
    r = RT.prune(tmp_path, 30, now=NOW)
    assert r.deleted == 1 and a.exists() and not b.exists()
    assert r.errors and "PermissionError" in r.errors[0]


def test_prefixele_cunoscute_acopera_toate_rapoartele_tier3():
    """Orice save("<prefix>", ...) din tier3.main trebuie sa fie in KNOWN_PREFIXES (altfel rapoartele
    noi s-ar strange iar), si invers (nimic in plus de sters)."""
    src = Path(RT.__file__).with_name("tier3.py").read_text(encoding="utf-8")
    found = set()
    for node in ast.walk(ast.parse(src)):
        if isinstance(node, ast.Call) and getattr(node.func, "id", None) == "save":
            arg = node.args[0]
            if isinstance(arg, ast.Constant):
                found.add(arg.value)
            elif isinstance(arg, ast.IfExp):
                found |= {arg.body.value, arg.orelse.value}
    assert found == set(RT.KNOWN_PREFIXES)


def test_tier3_main_curata_doar_data_tier3(tmp_path, monkeypatch, capsys):
    from elasticlab.tier3 import tier3 as T3
    d = tmp_path / "data" / "tier3"
    d.mkdir(parents=True)
    f = touch(d / "incidente-2026-01-01-0000.json", 400)
    monkeypatch.setattr(T3, "ROOT", tmp_path)
    monkeypatch.setattr(RT, "TIER3_DIR", d)
    monkeypatch.setattr(T3, "run_once", lambda *a, **k: [])
    monkeypatch.setattr("sys.argv", ["tier3.py", "--once", "--fara-naratiune", "--iesire", "data/tier3"])
    assert T3.main() == 0
    out = capsys.readouterr().out
    assert not f.exists() and "[retentie] data/tier3: sterse 1" in out

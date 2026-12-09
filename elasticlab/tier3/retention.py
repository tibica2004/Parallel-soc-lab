"""
RETENTIA data/tier3/ (faza 30) — rapoartele JSON ale rularilor Tier 3 nu se mai strang la nesfarsit
(8848 de fisiere pe es-node-1 la 2026-12-04, niciunul sters vreodata).

Ce se sterge: DOAR fisierele generate cunoscute, adica `<prefix>-AAAA-LL-ZZ-HHMM.json` cu prefixul
unui raport scris de `tier3.py` (KNOWN_PREFIXES; `save()` din tier3.main), mai vechi de
TIER3_RETENTION_DAYS zile (dupa mtime). NU se ating:
  - starile (vanatoare-stare.json, expunere-stare.json, reguli-procesate.json): nu au data in nume;
  - orice alt fisier, subdirector sau legatura simbolica (nici urmata, nici stearsa);
  - nimic in afara directorului dat (fara recursivitate, numele potrivit nu are separatori).
Directorul insusi se curata doar daca e chiar data/tier3 al proiectului (apelantul verifica:
`--iesire results` ramane neatins, results/ e in git).

TIER3_RETENTION_DAYS: implicit 30; 0 = dezactivat; valoare invalida -> implicitul, cu avertisment in
jurnal (core/envcfg). Numarul sters ajunge in jurnal (journald, prin unitatea care a rulat tier3.py).
"""
from __future__ import annotations

import os
import re
import stat
import time
from dataclasses import dataclass, field
from pathlib import Path

from elasticlab.core import envcfg
from elasticlab.paths import REPO_ROOT

TIER3_DIR = REPO_ROOT / "data" / "tier3"
DEFAULT_DAYS = 30
MAX_DAYS = 3650
# Prefixele rapoartelor scrise de tier3.main (save("<prefix>", ...)); un test le tine la zi.
KNOWN_PREFIXES = ("incidente", "reguli", "ciclu-reguli", "vanatoare", "nday", "expunere",
                  "invatare", "invatare-garda", "regresie-aur")
# Rapoarte ale pasilor scosi (faza 33: `--waf`, generarea regulilor WAF): nu se mai scriu, dar cele
# vechi din data/tier3 se sterg in continuare la retentie.
LEGACY_PREFIXES = ("waf",)
NAME_RE = re.compile(r"^(?:" + "|".join(re.escape(p) for p in sorted(KNOWN_PREFIXES + LEGACY_PREFIXES,
                                                                     key=len, reverse=True))
                     + r")-\d{4}-\d{2}-\d{2}-\d{4}\.json$")


def retention_days(env=None) -> int:
    """Zilele de pastrare din TIER3_RETENTION_DAYS (0 = dezactivat)."""
    return envcfg.env_int("TIER3_RETENTION_DAYS", DEFAULT_DAYS, lo=0, hi=MAX_DAYS, env=env)


def is_generated(name: str) -> bool:
    return bool(NAME_RE.fullmatch(name))


@dataclass
class PruneResult:
    deleted: int = 0
    kept: int = 0           # rapoarte cunoscute, inca in termen
    skipped: int = 0        # alte fisiere / directoare / legaturi (neatinse)
    errors: list[str] = field(default_factory=list)

    def line(self, days: int, where: str) -> str:
        s = (f"[retentie] {where}: sterse {self.deleted} rapoarte mai vechi de {days} zile; "
             f"pastrate {self.kept}, alte intrari neatinse {self.skipped}")
        return s + (f"; {len(self.errors)} erori ({self.errors[0]})" if self.errors else "")


def prune(directory: Path, days: int, now: float | None = None) -> PruneResult:
    """Sterge din `directory` (nerecursiv) rapoartele generate mai vechi de `days` zile.
    days <= 0 -> nimic. Un director lipsa -> nimic. Erorile pe un fisier nu opresc restul. """
    res = PruneResult()
    if days <= 0:
        return res
    now = time.time() if now is None else now
    limit = now - days * 86400
    try:
        it = os.scandir(directory)
    except FileNotFoundError:
        return res
    except OSError as e:
        res.errors.append(f"{type(e).__name__}")
        return res
    with it:
        for entry in it:
            try:
                st = entry.stat(follow_symlinks=False)
                if not (stat.S_ISREG(st.st_mode) and is_generated(entry.name)):
                    res.skipped += 1
                    continue
                if st.st_mtime >= limit:
                    res.kept += 1
                    continue
                # numele a trecut de NAME_RE: fara '/' sau '..', deci ramane in director
                os.unlink(os.path.join(directory, entry.name))
                res.deleted += 1
            except FileNotFoundError:
                continue            # sters intre timp (alta rulare)
            except OSError as e:
                res.errors.append(f"{entry.name[:60]}: {type(e).__name__}")
    return res


def prune_tier3_dir(out_dir: Path, env=None, now: float | None = None) -> PruneResult | None:
    """Curatenia pentru tier3.main: doar cand directorul de iesire e chiar data/tier3 al proiectului.
    Intoarce None cand nu s-a facut nimic (alt director sau retentie dezactivata)."""
    try:
        if Path(out_dir).resolve() != TIER3_DIR.resolve():
            return None
    except OSError:
        return None
    days = retention_days(env)
    if days <= 0:
        return None
    return prune(TIER3_DIR.resolve(), days, now=now)

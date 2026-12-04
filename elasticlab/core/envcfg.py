"""
VARIABILE NUMERICE DIN MEDIU, citite fara sa opreasca importul (faza 29, defect din pas-28).

Inainte: `int(<valoarea din mediu>)` la nivel de modul. O valoare gresita in soc.env
(`CASE_TIMEOUT_FAST_S=90s`) oprea serviciul la IMPORT cu o urma de stiva, iar unitatea repornea in
bucla (Restart=on-failure) pana o corecta cineva.

Acum: valoarea invalida (nenumerica sau in afara intervalului) se inlocuieste cu implicitul, iar
problema se TINE MINTE aici. Orchestratorul o citeste la pornire (startup_problems) si REFUZA sa
porneasca cu un mesaj clar si codul 2 (RestartPreventExitStatus: fara bucla de reporniri). Modulele
care nu au verificare de pornire (unelte, timere) merg mai departe cu implicitul si un avertisment
in jurnal.

Valorile se citesc tot la import (o schimbare in soc.env cere repornirea unitatii, ca inainte);
doar esecul nu mai e o exceptie.
"""
from __future__ import annotations

import logging
import math
import os

log = logging.getLogger("soc.envcfg")

_PROBLEMS: dict[str, str] = {}


def _bad(name: str, raw: str, why: str, default) -> None:
    msg = f"{name}={raw[:40]!r} {why}; se foloseste implicitul {default}"
    if _PROBLEMS.get(name) != msg:
        log.warning("%s", msg)
    _PROBLEMS[name] = msg


def _num(name: str, default, conv, lo=None, hi=None, env=None):
    env = os.environ if env is None else env
    raw = env.get(name)
    if raw is None or not str(raw).strip():
        _PROBLEMS.pop(name, None)
        return default
    raw = str(raw).strip()
    try:
        val = conv(raw)
    except (TypeError, ValueError):
        _bad(name, raw, "nu e numar", default)
        return default
    if isinstance(val, float) and not math.isfinite(val):
        _bad(name, raw, "nu e numar finit", default)
        return default
    if (lo is not None and val < lo) or (hi is not None and val > hi):
        _bad(name, raw, f"in afara intervalului [{lo}, {hi}]", default)
        return default
    _PROBLEMS.pop(name, None)
    return val


def env_int(name: str, default: int, lo: int | None = None, hi: int | None = None, env=None) -> int:
    """Intreg din mediu; lipsa -> implicit; invalid -> implicit + problema inregistrata."""
    return _num(name, default, int, lo, hi, env)


def env_float(name: str, default: float, lo: float | None = None, hi: float | None = None,
              env=None) -> float:
    """Numar real din mediu; lipsa -> implicit; invalid -> implicit + problema inregistrata."""
    return _num(name, default, float, lo, hi, env)


def env_choice(name: str, default: str, choices: tuple[str, ...], env=None) -> str:
    """Valoare dintr-o lista inchisa (ex. on|off); invalida -> implicit + problema inregistrata."""
    env = os.environ if env is None else env
    raw = str(env.get(name) or "").strip().lower()
    if not raw:
        _PROBLEMS.pop(name, None)
        return default
    if raw not in choices:
        _bad(name, raw, f"nu e una din {'|'.join(choices)}", default)
        return default
    _PROBLEMS.pop(name, None)
    return raw


def problems() -> list[str]:
    """Variabilele invalide vazute pana acum (pentru refuzul de pornire)."""
    return [v for _, v in sorted(_PROBLEMS.items())]

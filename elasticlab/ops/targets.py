"""config/targets.yml: verificarea fisierului gazdelor monitorizate (sectiunea `monitored:`).

Istoric: in faza 29 (waf-livrare) fisierul tinea si tintele pe care SOC-ul livra pachete de reguli WAF
(`soc_host`, `never_block`, `own_nets`, `targets:`) si politica blocarii pe IP (WAF_BLOCKABLE_NETS, faza
30). Faza 33 le-a scos: SOC-ul nu mai face si nu mai livreaza reguli WAF, ci emite decizii
`waf-decision/1` spre WAF Manager (ops/wafm_emit.py); tintele, never_block si retelele blocabile sunt
acum in configul WAF Manager-ului ([[targets]], [network]).

Incarcarea valideaza forma cu Pydantic (extra="forbid"): o cheie necunoscuta (si cheile vechi ale
livrarii WAF) sau o gazda invalida sunt o eroare, nu se ignora. Codul de executie citeste sectiunea
`monitored:` prin core/monitored.py (care ignora restul fisierului); acest modul e verificarea omului:

    python -m elasticlab.ops.targets                    # verifica fisierul si listeaza gazdele
"""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, field_validator

from elasticlab.core import monitored as M
from elasticlab.paths import REPO_ROOT

CONFIG_PATH = REPO_ROOT / "config" / "targets.yml"


class TargetsConfig(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: Literal[1] = 1
    # Faza 30 (tinte): gazdele monitorizate (core/monitored.py: host.name, rol, IP-uri, senzori).
    # Lipsa/gol = implicitul web-prod (comportamentul de dinainte).
    monitored: tuple[M.MonitoredHost, ...] = ()

    _mon = field_validator("monitored", mode="before")(lambda v: M.validate_hosts(v))


def parse(data: dict | None) -> TargetsConfig:
    return TargetsConfig.model_validate(data or {})


def config_path() -> Path:
    return Path(os.environ.get("WAF_TARGETS_CONFIG") or CONFIG_PATH)


def load(path: Path | None = None) -> TargetsConfig:
    with open(path or config_path(), encoding="utf-8") as f:
        return parse(yaml.safe_load(f))


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="gazdele monitorizate din config/targets.yml")
    ap.add_argument("--fisier", type=Path, default=None)
    a = ap.parse_args(argv)
    try:
        cfg = load(a.fisier)
    except Exception as e:  # noqa: BLE001 - configurare invalida: mesaj clar, cod 2
        print(f"targets.yml invalid: {e}", file=sys.stderr)
        return 2
    for h in cfg.monitored or (M.LEGACY,):
        print(f"monitorizat {h.host_name:20s} rol={h.role} ips={','.join(h.ips) or '-'} "
              f"senzori={','.join(h.sensors) or '-'}{' ABSENT' if h.absent else ''}"
              f"{'' if cfg.monitored else ' (implicit)'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

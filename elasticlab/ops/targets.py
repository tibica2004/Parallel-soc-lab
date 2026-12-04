"""Faza 29 (waf-livrare): tintele monitorizate pe care SOC-ul livreaza reguli WAF (config/targets.yml).

Incarcarea valideaza forma cu Pydantic (extra="forbid"): o cheie necunoscuta, un nume care nu
respecta TARGET_RE, un IP invalid sau o tinta dubla opresc livrarea (exceptie), nu sunt ignorate.

Semantica "all": o regula WAF cu target "all" se DIFUZEAZA la toate tintele ACTIVATE (enabled: true);
una cu numele unei tinte ajunge doar la ea (si doar daca e activata). Numele "all" e rezervat: nu
poate fi numele unei tinte.

    python -m elasticlab.ops.targets                    # verifica fisierul si listeaza tintele
    python -m elasticlab.ops.targets never-block srv-web1   # lista never_block pentru install.sh pe tinta
"""
from __future__ import annotations

import argparse
import ipaddress
import os
import sys
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from elasticlab.contracts.waf import TARGET_RE, USER_RE
from elasticlab.core import monitored as M
from elasticlab.paths import REPO_ROOT

CONFIG_PATH = REPO_ROOT / "config" / "targets.yml"
BROADCAST = "all"
MAX_TARGETS = 50
MAX_NEVER_BLOCK = 100


def _ip(v: str) -> str:
    return str(ipaddress.ip_address(str(v).strip()))          # ValueError -> respins de Pydantic


def _net(v: str) -> str:
    """IP sau CIDR (pentru @ipMatch). Forma canonica: IP simplu fara /32, retea fara biti de host."""
    s = str(v).strip()
    if "/" not in s:
        return _ip(s)
    return str(ipaddress.ip_network(s, strict=True))


class Target(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    name: str = Field(pattern=TARGET_RE)
    ip: str
    ssh_user: str = Field(default="soc-waf", pattern=USER_RE)
    waf: Literal["modsecurity2"] = "modsecurity2"
    enabled: bool = False
    never_block: tuple[str, ...] = Field(default=(), max_length=MAX_NEVER_BLOCK)

    _ipv = field_validator("ip", mode="before")(lambda v: _ip(v))
    _nb = field_validator("never_block", mode="before")(lambda v: tuple(_net(x) for x in (v or ())))

    @model_validator(mode="after")
    def _rezervat(self) -> "Target":
        if self.name == BROADCAST:
            raise ValueError(f"numele {BROADCAST!r} e rezervat (difuzare), nu poate fi o tinta")
        return self


class TargetsConfig(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: Literal[1] = 1
    soc_host: str = "192.168.10.121"
    never_block: tuple[str, ...] = Field(default=(), max_length=MAX_NEVER_BLOCK)
    targets: tuple[Target, ...] = Field(default=(), max_length=MAX_TARGETS)
    # Faza 30 (tinte): gazdele monitorizate (core/monitored.py: host.name, rol, IP-uri, senzori).
    # Lipsa/gol = implicitul web-prod (comportamentul de dinainte).
    monitored: tuple[M.MonitoredHost, ...] = ()

    _ipv = field_validator("soc_host", mode="before")(lambda v: _ip(v))
    _nb = field_validator("never_block", mode="before")(lambda v: tuple(_net(x) for x in (v or ())))
    _mon = field_validator("monitored", mode="before")(lambda v: M.validate_hosts(v))

    @model_validator(mode="after")
    def _unic(self) -> "TargetsConfig":
        names = [t.name for t in self.targets]
        ips = [t.ip for t in self.targets]
        if len(set(names)) != len(names):
            raise ValueError("nume de tinta duplicat in targets.yml")
        if len(set(ips)) != len(ips):
            raise ValueError("IP de tinta duplicat in targets.yml")
        # Faza 30: o gazda monitorizata legata de o tinta WAF trebuie sa fie aceeasi masina
        # (tinta exista si IP-ul ei e printre IP-urile gazdei): o singura sursa, fara derive.
        for h in self.monitored:
            if h.waf_target is None:
                continue
            t = self.get(h.waf_target)
            if t is None:
                raise ValueError(f"monitored {h.host_name}: waf_target {h.waf_target!r} nu e in targets")
            if t.ip not in h.ips:
                raise ValueError(f"monitored {h.host_name}: IP-ul tintei {h.waf_target} ({t.ip}) lipseste din ips")
        return self

    def get(self, name: str) -> Target | None:
        return next((t for t in self.targets if t.name == name), None)

    def enabled(self) -> list[Target]:
        return [t for t in self.targets if t.enabled]


def parse(data: dict | None) -> TargetsConfig:
    return TargetsConfig.model_validate(data or {})


def config_path() -> Path:
    return Path(os.environ.get("WAF_TARGETS_CONFIG") or CONFIG_PATH)


def load(path: Path | None = None) -> TargetsConfig:
    with open(path or config_path(), encoding="utf-8") as f:
        return parse(yaml.safe_load(f))


def rule_applies(rule_target: str, target_name: str) -> bool:
    """O regula cu tinta `rule_target` se livreaza pe `target_name`? ("all" = difuzare)."""
    return rule_target == BROADCAST or rule_target == target_name


def expand(cfg: TargetsConfig, rule_target: str) -> list[str]:
    """Tintele ACTIVATE la care ajunge o regula: "all" -> toate; un nume -> el, daca e activat."""
    if rule_target == BROADCAST:
        return [t.name for t in cfg.enabled()]
    t = cfg.get(rule_target)
    return [t.name] if t is not None and t.enabled else []


def never_block_for(cfg: TargetsConfig, name: str) -> list[str]:
    """Lista never_block a unei tinte: soc_host + lista comuna + lista tintei, fara dubluri, in ordine."""
    t = cfg.get(name)
    if t is None:
        raise KeyError(f"tinta necunoscuta: {name}")
    out: list[str] = []
    for x in (cfg.soc_host, *cfg.never_block, *t.never_block):
        if x not in out:
            out.append(x)
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="tintele WAF din config/targets.yml")
    ap.add_argument("--fisier", type=Path, default=None)
    ap.add_argument("comanda", nargs="?", default="list", choices=("list", "never-block"))
    ap.add_argument("tinta", nargs="?")
    a = ap.parse_args(argv)
    try:
        cfg = load(a.fisier)
    except Exception as e:  # noqa: BLE001 - configurare invalida: mesaj clar, cod 2
        print(f"targets.yml invalid: {e}", file=sys.stderr)
        return 2
    if a.comanda == "never-block":
        if not a.tinta or cfg.get(a.tinta) is None:
            print("tinta necunoscuta (vezi `python -m elasticlab.ops.targets`)", file=sys.stderr)
            return 2
        print(",".join(never_block_for(cfg, a.tinta)))
        return 0
    print(f"soc_host={cfg.soc_host} never_block={','.join(cfg.never_block) or '-'}")
    for t in cfg.targets:
        print(f"{t.name:12s} {t.ip:15s} user={t.ssh_user} waf={t.waf} "
              f"enabled={'da' if t.enabled else 'nu'} never_block={','.join(t.never_block) or '-'}")
    for h in cfg.monitored or (M.LEGACY,):
        print(f"monitorizat {h.host_name:20s} rol={h.role} ips={','.join(h.ips) or '-'} "
              f"senzori={','.join(h.sensors) or '-'}{' ABSENT' if h.absent else ''}"
              f"{'' if cfg.monitored else ' (implicit)'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""Faza 29 (waf-livrare): tintele monitorizate pe care SOC-ul livreaza reguli WAF (config/targets.yml).

Incarcarea valideaza forma cu Pydantic (extra="forbid"): o cheie necunoscuta, un nume care nu
respecta TARGET_RE, un IP invalid sau o tinta dubla opresc livrarea (exceptie), nu sunt ignorate.

Semantica "all": o regula WAF cu target "all" se DIFUZEAZA la toate tintele ACTIVATE (enabled: true);
una cu numele unei tinte ajunge doar la ea (si doar daca e activata). Numele "all" e rezervat: nu
poate fi numele unei tinte.

    python -m elasticlab.ops.targets                    # verifica fisierul si listeaza tintele
    python -m elasticlab.ops.targets never-block srv-web1   # lista never_block pentru install.sh pe tinta
    python -m elasticlab.ops.targets retele                 # faza 30: WAF_BLOCKABLE_NETS validat (sau motivul)

Faza 30 (waf-retele): `own_nets` (retelele proprii SOC / tinte) si `waf_ip_policy()`: retelele private
blocabile pe IP din WAF_BLOCKABLE_NETS (implicit niciuna), refuzate la incarcare daca ating o adresa
sau o retea proprie; never_block (soc_host + listele din fisier + NEVER_BLOCK_IPS) castiga mereu.
"""
from __future__ import annotations

import argparse
import ipaddress
import os
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from elasticlab.contracts.waf import TARGET_RE, USER_RE, ip_block_refusal, parse_blockable_nets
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
    # faza 30 (waf-retele): retelele PROPRII (SOC, tinte, IP-urile flotante); o retea din
    # WAF_BLOCKABLE_NETS care le atinge e refuzata la incarcare. Nu intra in preambulul tintei.
    own_nets: tuple[str, ...] = Field(default=(), max_length=MAX_NEVER_BLOCK)

    _ipv = field_validator("soc_host", mode="before")(lambda v: _ip(v))
    _nb = field_validator("never_block", mode="before")(lambda v: tuple(_net(x) for x in (v or ())))
    _mon = field_validator("monitored", mode="before")(lambda v: M.validate_hosts(v))
    _on = field_validator("own_nets", mode="before")(lambda v: tuple(_net(x) for x in (v or ())))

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


# ------------------------------------------------------------------ faza 30 (waf-retele)

BLOCKABLE_VAR = "WAF_BLOCKABLE_NETS"


def _env_ips(env, var: str) -> list[str]:
    """IP-urile / retelele valide dintr-o variabila (virgula sau spatiu); restul se ignora."""
    out = []
    for x in (env.get(var) or "").replace(",", " ").split():
        try:
            out.append(_net(x))
        except ValueError:
            continue
    return out


def own_addresses(cfg: TargetsConfig, env=None) -> list[str]:
    """Adresele si retelele PROPRII, care nu pot fi declarate blocabile: soc_host, IP-urile tintelor
    (si ale celor dezactivate), own_nets, IP-urile gazdelor din `monitored:`, plus HOST_IP si WP_SELF_IPS din mediu, daca sunt setate."""
    env = os.environ if env is None else env
    out: list[str] = []
    for x in (cfg.soc_host, *(t.ip for t in cfg.targets), *cfg.own_nets,
              *(ip for h in cfg.monitored for ip in h.ips),     # faza 30 integrare: gazdele monitorizate
              *_env_ips(env, "HOST_IP"), *_env_ips(env, "WP_SELF_IPS")):
        if x not in out:
            out.append(x)
    return out


def never_block_all(cfg: TargetsConfig | None, env=None) -> tuple[str, ...]:
    """never_block pentru regulile pe IP (care merg la "all"): NEVER_BLOCK_IPS din mediu + (daca e dat
    fisierul) soc_host, lista comuna si listele TUTUROR tintelor. IP-uri sau CIDR-uri."""
    env = os.environ if env is None else env
    out: list[str] = []
    src = [*_env_ips(env, "NEVER_BLOCK_IPS")]
    if cfg is not None:
        src += [cfg.soc_host, *cfg.never_block, *(x for t in cfg.targets for x in t.never_block)]
    for x in src:
        if x not in out:
            out.append(x)
    return tuple(out)


@dataclass(frozen=True)
class WafIpPolicy:
    """Politica blocarii pe IP (WAF): retelele private blocabile + never_block. Implicit (nimic
    declarat) = regula fazei 29: niciun IP privat nu se blocheaza."""
    nets: tuple[str, ...] = ()
    never_block: tuple[str, ...] = ()

    def in_never_block(self, ip: str) -> bool:
        try:
            a = ipaddress.ip_address(str(ip).strip())
        except ValueError:
            return True
        for x in self.never_block:
            n = ipaddress.ip_network(x, strict=False)
            if n.version == a.version and a in n:
                return True
        return False

    def refusal(self, ip: str | None) -> str | None:
        """Motivul pentru care IP-ul NU se blocheaza (None = se poate). never_block castiga."""
        if not ip:
            return "fara IP"
        try:
            ipaddress.ip_address(str(ip).strip())
        except ValueError:
            return "IP invalid"
        if self.in_never_block(ip):
            return "never_block"
        return ip_block_refusal(ip, self.nets)


def waf_ip_policy(env=None, cfg: TargetsConfig | None = None) -> WafIpPolicy:
    """WAF_BLOCKABLE_NETS validat. Gol: nicio retea (fisierul tintelor nu se citeste daca nu e dat).
    Altfel citeste config/targets.yml (WAF_TARGETS_CONFIG) si refuza, cu motiv (ValueError), orice
    retea invalida, prea larga (< /16 IPv4, < /48 IPv6), nu privata, care atinge loopback / link-local /
    multicast / rezervat sau care se suprapune cu o adresa / retea proprie (own_addresses)."""
    env = os.environ if env is None else env
    raw = (env.get(BLOCKABLE_VAR) or "").strip()
    if not raw:
        return WafIpPolicy(never_block=never_block_all(cfg, env))
    if cfg is None:
        path = Path(env["WAF_TARGETS_CONFIG"]) if env.get("WAF_TARGETS_CONFIG") else CONFIG_PATH
        try:
            cfg = load(path)
        except Exception as e:  # noqa: BLE001 - fara retelele proprii nu se poate verifica nimic
            raise ValueError(f"{BLOCKABLE_VAR}: {path} necitibil ({type(e).__name__}); "
                             "retelele proprii nu se pot verifica") from None
    try:
        nets = parse_blockable_nets(raw, own_addresses(cfg, env))
    except ValueError as e:
        raise ValueError(f"{BLOCKABLE_VAR}: {e}") from None
    return WafIpPolicy(nets=tuple(str(n) for n in nets), never_block=never_block_all(cfg, env))


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="tintele WAF din config/targets.yml")
    ap.add_argument("--fisier", type=Path, default=None)
    ap.add_argument("comanda", nargs="?", default="list", choices=("list", "never-block", "retele"))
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
    if a.comanda == "retele":
        try:
            pol = waf_ip_policy(cfg=cfg)
        except ValueError as e:
            print(f"refuzat: {e}", file=sys.stderr)
            return 2
        print(f"{BLOCKABLE_VAR}={','.join(pol.nets) or '-'} (proprii: {','.join(own_addresses(cfg))})")
        print(f"never_block={','.join(pol.never_block) or '-'}")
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

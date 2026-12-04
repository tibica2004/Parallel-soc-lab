"""Faza 30 (operare): docker-compose.yml are rotatia jurnalelor json-file pe FIECARE serviciu."""
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent


def test_fiecare_serviciu_are_jurnale_rotite():
    doc = yaml.safe_load((ROOT / "docker-compose.yml").read_text())
    services = doc["services"]
    assert {"es01", "kibana"} <= set(services)
    for name, svc in services.items():
        log = svc.get("logging") or {}
        opts = log.get("options") or {}
        assert log.get("driver") == "json-file", name
        assert opts.get("max-size", "").endswith("m") and int(opts["max-size"][:-1]) <= 100, name
        assert 1 <= int(opts.get("max-file", 0)) <= 10, name

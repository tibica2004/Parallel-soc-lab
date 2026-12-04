"""Faza 29 (waf-livrare): scriptul de pe tinta (deploy/targets/waf/soc-waf-apply), rulat local intr-un
director temporar: apachectl si systemctl sunt falsi (in PATH), caile sunt mutate sub
SOC_WAF_APPLY_ROOT (onorat doar cand scriptul NU ruleaza ca root)."""
import json
import os
import subprocess
import sys
from datetime import datetime, timezone

import pytest

from elasticlab.contracts.waf import WafApplyResult, WafParams, WafRule, WafState, WafTemplate
from elasticlab.ops import waf_conf as C
from elasticlab.ops import waf_push as P
from elasticlab.paths import REPO_ROOT

APPLY = REPO_ROOT / "deploy" / "targets" / "waf" / "soc-waf-apply"
INSTALL = REPO_ROOT / "deploy" / "targets" / "waf" / "install.sh"
NOW = datetime(2026, 12, 4, 12, 0, tzinfo=timezone.utc)

pytestmark = pytest.mark.skipif(os.geteuid() == 0, reason="ca root scriptul ar scrie in /etc (caile reale)")

FAKE = """#!/bin/sh
# fals pentru teste: inregistreaza apelul; esueaza daca fisierul SOC contine markerul din $FAKE_DIR/{name}-fail
echo "{name} $*" >> "$FAKE_DIR/calls"
if [ -f "$FAKE_DIR/{name}-fail" ] && grep -qF "$(cat "$FAKE_DIR/{name}-fail")" "$SOC_WAF_APPLY_ROOT/etc/modsecurity/soc/soc-waf.conf"; then
    echo "eroare simulata" >&2
    exit 1
fi
exit 0
"""


def rule(rid, path="/x", state=WafState.ENFORCE):
    text = f'SecRule REQUEST_FILENAME "@streq {path}" "id:{rid},phase:1,deny,status:403,log"'
    return WafRule(proposal_id=f"w{rid:024x}", rule_id=rid, target="srv-web1", template=WafTemplate.BLOCK_PATH,
                   params=WafParams(path=path), state=state, created_at=NOW, approved_by="ana",
                   rule_text=text, rule_sha256=C.sha256_text(text))


def bundle(serial, *rules, shadow=False) -> dict:
    b = P.build_bundle("srv-web1", list(rules), serial=serial, now=NOW, shadow=shadow)
    return json.loads(b.model_dump_json())


def resign(b: dict) -> dict:
    b["bundle_sha256"] = C.sha256_text(b["conf_text"])
    return b


class Target:
    def __init__(self, tmp_path):
        self.root, self.fake = tmp_path / "root", tmp_path / "fake"
        self.bin = tmp_path / "bin"
        for d in ("etc/modsecurity/soc", "etc/soc", "var/lib/soc-waf", "var/log/soc"):
            (self.root / d).mkdir(parents=True)
        (self.root / "etc/soc/waf-target").write_text("srv-web1\n")
        self.conf = self.root / "etc/modsecurity/soc/soc-waf.conf"
        self.conf.write_text("")
        self.fake.mkdir()
        self.bin.mkdir()
        for name in ("apachectl", "systemctl"):
            f = self.bin / name
            f.write_text(FAKE.replace("{name}", name))
            f.chmod(0o755)

    def run(self, payload):
        data = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
        env = {"PATH": f"{self.bin}:/usr/bin:/bin", "SOC_WAF_APPLY_ROOT": str(self.root),
               "FAKE_DIR": str(self.fake), "SSH_ORIGINAL_COMMAND": "rm -rf /"}
        r = subprocess.run([sys.executable, str(APPLY)], input=data, env=env, capture_output=True, timeout=60)
        res = WafApplyResult.model_validate_json(r.stdout.decode().strip().splitlines()[-1]) if r.stdout.strip() else None
        return r.returncode, res

    def calls(self):
        p = self.fake / "calls"
        out = p.read_text().splitlines() if p.exists() else []
        p.unlink(missing_ok=True)
        return out

    def state(self):
        p = self.root / "var/lib/soc-waf/state.json"
        return json.loads(p.read_text()) if p.exists() else None

    def log(self):
        return [WafApplyResult.model_validate_json(x) for x in
                (self.root / "var/log/soc/waf-apply.ndjson").read_text().splitlines()]


@pytest.fixture
def tgt(tmp_path):
    return Target(tmp_path)


def test_aplicare_reusita_apoi_neschimbat(tgt):
    b = bundle(1, rule(9290001), rule(9290002, "/y"))
    rc, res = tgt.run(b)
    assert rc == 0 and res.outcome == "applied" and res.serial == 1 and res.rules_count == 2
    assert tgt.conf.read_text() == b["conf_text"]
    assert (tgt.root / "etc/modsecurity/soc/soc-waf.conf.prev").read_text() == ""
    assert tgt.calls() == ["apachectl configtest", "systemctl reload apache2"]
    assert tgt.state()["last_serial"] == 1 and tgt.state()["last_sha256"] == b["bundle_sha256"]
    assert tgt.log()[-1].outcome == "applied" and tgt.log()[-1].bundle_sha256 == b["bundle_sha256"]
    rc, res = tgt.run(b)                                          # aceeasi livrare, reluata
    assert rc == 0 and res.outcome == "unchanged" and tgt.calls() == []
    # un pachet nou pastreaza copia anterioara
    b2 = bundle(2, rule(9290001))
    assert tgt.run(b2)[1].outcome == "applied"
    assert (tgt.root / "etc/modsecurity/soc/soc-waf.conf.prev").read_text() == b["conf_text"]
    assert len(tgt.log()) == 3


def test_pachetul_gol_scoate_toate_regulile(tgt):
    tgt.run(bundle(1, rule(9290001)))
    rc, res = tgt.run(bundle(2))
    assert rc == 0 and res.outcome == "applied" and res.rules_count == 0 and tgt.conf.read_text() == ""


def test_configtest_esuat_revine_la_copia_anterioara(tgt):
    b1 = bundle(1, rule(9290001))
    tgt.run(b1)
    tgt.calls()
    (tgt.fake / "apachectl-fail").write_text("/rupe-configtest")
    rc, res = tgt.run(bundle(2, rule(9290001), rule(9290002, "/rupe-configtest")))
    assert rc == 3 and res.outcome == "configtest_failed" and "revenit" in res.detail
    assert tgt.conf.read_text() == b1["conf_text"]
    assert tgt.calls() == ["apachectl configtest", "apachectl configtest", "systemctl reload apache2"]
    assert tgt.state()["last_serial"] == 1                        # starea nu avanseaza


def test_reload_esuat_revine_si_reincarca(tgt):
    b1 = bundle(1, rule(9290001))
    tgt.run(b1)
    tgt.calls()
    (tgt.fake / "systemctl-fail").write_text("/rupe-reload")
    rc, res = tgt.run(bundle(2, rule(9290002, "/rupe-reload")))
    assert rc == 3 and res.outcome == "reload_failed_rolled_back"
    assert tgt.conf.read_text() == b1["conf_text"]
    assert tgt.calls() == ["apachectl configtest", "systemctl reload apache2",
                           "apachectl configtest", "systemctl reload apache2"]
    assert tgt.state()["last_serial"] == 1


def test_id_in_afara_intervalului_e_respins(tgt):
    b = bundle(1, rule(9290001))
    b["conf_text"] = b["conf_text"].replace("id:9290001", "id:942100")
    rc, res = tgt.run(resign(b))
    assert rc == 2 and res.outcome == "rejected_invalid" and "interval" in res.detail
    assert tgt.conf.read_text() == "" and tgt.calls() == [] and tgt.state() is None


@pytest.mark.parametrize("extra", ["SecRuleEngine Off", "Include /etc/passwd", "SecRuleRemoveById 949110",
                                   'SecRule ARGS "x" "id:9290009,phase:1,ctl:ruleEngine=Off"',
                                   'SecAction "id:9290009,phase:1,deny"'])
def test_directiva_nepermisa_e_respinsa(tgt, extra):
    b = bundle(1, rule(9290001))
    b["conf_text"] += extra + "\n"
    rc, res = tgt.run(resign(b))
    assert rc == 2 and res.outcome == "rejected_invalid"
    assert tgt.conf.read_text() == "" and tgt.calls() == []


def test_hash_gresit_e_respins(tgt):
    b = bundle(1, rule(9290001))
    b["bundle_sha256"] = "0" * 64
    rc, res = tgt.run(b)
    assert rc == 2 and res.outcome == "rejected_hash" and res.serial == 1
    b = bundle(1, rule(9290001))
    b["rules"][0]["rule_text"] += " "                              # textul regulii nu mai e cel semnat
    assert tgt.run(b)[1].outcome == "rejected_hash"
    b = bundle(1, rule(9290001))
    b["conf_text"] += "# adaugat\n"                                # continut schimbat, hash vechi
    assert tgt.run(b)[1].outcome == "rejected_hash"
    assert tgt.conf.read_text() == "" and tgt.calls() == []


def test_serial_reluat_e_respins(tgt):
    tgt.run(bundle(5, rule(9290001)))
    tgt.calls()
    rc, res = tgt.run(bundle(4, rule(9290001), rule(9290002, "/y")))     # mai vechi
    assert rc == 2 and res.outcome == "rejected_serial" and "ultimul aplicat 5" in res.detail
    rc, res = tgt.run(bundle(5, rule(9290002, "/y")))                     # acelasi serial, alt continut
    assert rc == 2 and res.outcome == "rejected_serial"
    assert tgt.calls() == [] and tgt.state()["last_serial"] == 5


def test_kill_switch_local_instaleaza_fisier_gol(tgt):
    b1 = bundle(1, rule(9290001))
    tgt.run(b1)
    tgt.calls()
    (tgt.root / "etc/soc/waf-disabled").touch()
    rc, res = tgt.run(bundle(2, rule(9290001), rule(9290002, "/y")))
    assert rc == 0 and res.outcome == "kill_switch" and res.serial == 2
    assert tgt.conf.read_text() == "" and tgt.calls() == ["apachectl configtest", "systemctl reload apache2"]
    assert tgt.state()["last_serial"] == 1                        # pachetul nu e consumat
    assert tgt.run(b"gunoi")[1].outcome == "kill_switch"          # orice ar veni
    assert tgt.calls() == []                                      # deja gol: fara reload
    (tgt.root / "etc/soc/waf-disabled").unlink()
    rc, res = tgt.run(b1)                                         # acelasi pachet, din nou aplicat
    assert rc == 0 and res.outcome == "applied" and tgt.conf.read_text() == b1["conf_text"]


@pytest.mark.parametrize("mutate,outcome", [
    (lambda b: b.update(target="srv-web2"), "rejected_target"),
    (lambda b: b.update(extra=1), "rejected_invalid"),
    (lambda b: b.pop("generated_at"), "rejected_invalid"),
    (lambda b: b.update(serial=0), "rejected_invalid"),
    (lambda b: b.update(serial=True), "rejected_invalid"),
    (lambda b: b.update(schema_version=2), "rejected_invalid"),
    (lambda b: b["rules"][0].update(rule_id=9299999), "rejected_invalid"),
    (lambda b: b["rules"][0].update(state="proposed"), "rejected_invalid"),
    (lambda b: b["rules"][0].update(target="srv-web2"), "rejected_invalid"),
    (lambda b: b["rules"].append(dict(b["rules"][0])), "rejected_invalid"),
])
def test_schema_minimala(tgt, mutate, outcome):
    b = bundle(1, rule(9290001))
    mutate(b)
    rc, res = tgt.run(b)
    assert rc == 2 and res.outcome == outcome and tgt.conf.read_text() == ""


def test_intrare_necitibila(tgt):
    rc, res = tgt.run(b"{nu e json")
    assert rc == 2 and res.outcome == "rejected_invalid" and res.serial == 0
    rc, res = tgt.run(b"x" * (8 * 1024 * 1024 + 2))
    assert rc == 2 and res.detail == "pachet prea mare"


def test_fara_numele_tintei_iese_cu_4(tgt):
    (tgt.root / "etc/soc/waf-target").unlink()
    rc, res = tgt.run(bundle(1, rule(9290001)))
    assert rc == 4 and res is None and tgt.conf.read_text() == ""


def test_pachetul_shadow_al_soc_ului_trece_pe_tinta(tgt):
    """Compatibilitatea capat la capat: ce construieste waf_push (retrogradat) accepta tinta."""
    rc, res = tgt.run(bundle(1, rule(9290001), rule(9290002, "/y", WafState.SHADOW), shadow=True))
    assert rc == 0 and res.outcome == "applied" and C.blocking_ids(tgt.conf.read_text()) == []


def test_scripturile_tintei():
    assert APPLY.read_text().startswith("#!/usr/bin/python3 -I\n") and os.access(APPLY, os.X_OK)
    assert subprocess.run(["sh", "-n", str(INSTALL)]).returncode == 0
    text = INSTALL.read_text()
    assert ('command="/usr/bin/sudo -n %s",from="%s",no-pty,no-port-forwarding,no-agent-forwarding,'
            'no-X11-forwarding,restrict') in text
    assert 'NOPASSWD: %s ""' in text and "visudo -cf" in text
    assert text.index("cp -a /etc/apache2") < text.index("useradd")           # copia inainte de orice
    assert "ctl:ruleRemoveById=9290000-9299989" in text and "id:9299999" in text
    enf = (REPO_ROOT / "deploy" / "targets" / "waf" / "soc-crs-enforce.conf").read_text()
    assert "SecRuleEngine On" in enf and "inbound_anomaly_score_threshold=10000" in enf
    assert "id:9299998,phase:5,pass" in enf and "Inbound Anomaly Score Exceeded (Total Score:" in enf

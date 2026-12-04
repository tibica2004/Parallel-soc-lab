"""Faza 29 (waf-livrare): lista alba a textului ModSecurity livrat, retrogradarea la pass,log si
identitatea validatorului dintre SOC (ops/waf_conf.py) si tinta (deploy/targets/waf/soc-waf-apply)."""
import pytest

from elasticlab.contracts import waf as W
from elasticlab.ops import waf_conf as C
from elasticlab.paths import REPO_ROOT

APPLY = REPO_ROOT / "deploy" / "targets" / "waf" / "soc-waf-apply"

GOOD = (
    'SecRule REQUEST_FILENAME "@streq /xmlrpc.php" '
    "\"id:9290001,phase:1,deny,status:403,log,msg:'SOC WAF w1: block, path',tag:'soc-waf'\"\n"
    '# comentariu\n'
    '\n'
    'SecAction "id:9290002,phase:1,nolog,pass,initcol:ip=%{REMOTE_ADDR}"\n'
    'SecRule REQUEST_FILENAME "@streq /wp-login.php" "id:9290003,phase:2,chain,drop,log,msg:\'rate\'"\n'
    '  SecRule IP:soc_wplogin "@gt 10" "setvar:ip.soc_wplogin=+1,expirevar:ip.soc_wplogin=60"\n'
    'SecRule ARGS:log "!@detectSQLi" \\\n'
    '    "id:9290004,phase:2,block,t:none,t:urlDecodeUni"\n'
)

BAD = [
    "Include /etc/passwd",
    "IncludeOptional /tmp/*.conf",
    "SecRuleEngine Off",
    "SecRuleRemoveById 942100",
    "SecRuleRemoveByTag attack-sqli",
    "SecDefaultAction \"phase:2,pass\"",
    "SecMarker END",
    '"SecRule" ARGS "x" "id:9290001,pass"',
    'SecRule ARGS "@rx x" "id:9290001,phase:1,ctl:ruleEngine=Off"',
    'SecRule ARGS "@rx x" "id:9290001,phase:1,ctl:ruleRemoveById=942100"',
    'SecRule ARGS "@rx x" "id:9290001,phase:1,exec:/bin/sh"',
    'SecRule ARGS "@rx x" "id:9290001,phase:1,allow"',
    'SecRule ARGS "@rx x" "id:9290001,phase:1,skipAfter:END"',
    'SecRule ARGS "@rx x" "id:9290001,phase:1,setenv:x=1"',
    'SecRule ARGS "@rx x" "id:9290001,phase:1,redirect:http://x"',
    'SecRule ARGS "x" "id:9290001,setvar:tx.inbound_anomaly_score_threshold=99999"',
    'SecRule ARGS "x" "id:9290001,setvar:tx.paranoia_level=0"',
    'SecRule ARGS "x" "id:9290001,initcol:resource=x"',
    'SecRule ARGS "@inspectFile /x.sh" "id:9290001,deny"',
    'SecRule ARGS "@pmFromFile /etc/x" "id:9290001,deny"',
    'SecAction "id:9290001,phase:1,deny"',                     # blocare neconditionata
    'SecAction "id:9290001,phase:1,pass,chain"',
    'SecRule ARGS "@rx x" "id:1,phase:1,deny"',                # in afara intervalului
    'SecRule ARGS "@rx x" "id:9289999,phase:1,deny"',
    'SecRule ARGS "@rx x" "id:9299990,phase:1,deny"',          # rezervat tintei
    'SecRule ARGS "@rx x" "id:9299999,phase:1,pass"',          # preambulul never_block
    'SecRule ARGS "@rx x" "phase:1,deny"',                     # fara id
    'SecRule ARGS "@rx x" "id:9290001,id:9290002,deny"',
    'SecRule ARGS "@rx x" "id:9290001,deny,drop"',
    'SecRule ARGS "@rx x" "id:9290001,deny"\nSecRule ARGS "@rx y" "id:9290001,deny"',   # duplicat
    'SecRule ARGS "@rx x" "id:9290001,chain,deny"\nSecRule ARGS "y" "id:9290002"',     # id in lant
    'SecRule ARGS "@rx x" "id:9290001,chain,deny"\nSecRule ARGS "y" "deny"',           # disruptiv in lant
    'SecRule ARGS "@rx x" "id:9290001,chain,deny"',                                   # lant neterminat
    "SecRule ARGS \"x\" \"id:9290001,pass,msg:'vezi id:1'\"",  # id: in afara intervalului, si in mesaj
    'SecRule ARGS "x" "id:9290001,pass',                       # ghilimele neinchise
    "SecRule ARGS \"x\" \"id:9290001,pass,msg:'neinchis\"",
    'SecRule ARGS "x" "id:9290001,pass"\\',                    # continuare la sfarsit
    'SecRule ARGS "x" "id:9290001,pass"\x00',
    'SecRule ARGS "x" "id:9290001,pass,msg:\'ă\'"',      # non-ASCII
    'SecRule ARGS "x"',
    'SecRule ARGS "x" id:9290001,pass',                        # actiuni neincadrate
    'SecRule ARGS "x" "id:9290001,,pass"',
    'SecRule ARGS "x" "id:9290001,pass"x',
]


def test_textul_bun_trece_si_id_urile_sunt_in_ordine():
    assert C.validate_conf(GOOD) == [9290001, 9290002, 9290003, 9290004]
    assert C.blocking_ids(GOOD) == [9290001, 9290003, 9290004]
    assert C.validate_conf("") == []


@pytest.mark.parametrize("text", BAD)
def test_textul_nepermis_e_respins(text):
    with pytest.raises(C.ConfError):
        C.validate_conf(text)


def test_retrogradarea_scoate_blocarea_si_pastreaza_id_urile():
    d = C.downgrade(GOOD)
    assert C.validate_conf(d) == C.validate_conf(GOOD)
    assert C.blocking_ids(d) == []
    assert "status:403" not in d and ",deny" not in d and ",drop" not in d and ",block" not in d
    # regula care bloca jurnalizeaza; cea care nu bloca (SecAction nolog) ramane neatinsa
    assert "id:9290001,phase:1,pass,log,msg:'SOC WAF w1: block, path'" in d
    assert 'SecAction "id:9290002,phase:1,nolog,pass,initcol:ip=%{REMOTE_ADDR}"' in d
    assert '"id:9290004,phase:2,pass,t:none,t:urlDecodeUni,log"' in d
    # continuarea de lant si comentariile raman
    assert '  SecRule IP:soc_wplogin "@gt 10"' in d and "# comentariu" in d
    assert C.downgrade(d) == d                                   # idempotenta
    with pytest.raises(C.ConfError):
        C.downgrade("SecRuleEngine Off")


def test_constantele_validatorului_sunt_ale_contractului():
    assert C.ID_MIN == W.WAF_RULE_ID_MIN and C.ID_MAX == W.WAF_RULE_ID_MAX
    assert C.ID_MIN < C.BUNDLE_ID_MAX < C.ID_MAX
    assert C.MAX_CONF_CHARS == W.WafBundle.model_fields["conf_text"].metadata[0].max_length
    # orice id acceptat de validator e acceptat si de functia contractului
    assert all(W.WAF_RULE_ID_MIN <= i <= W.WAF_RULE_ID_MAX for i in W.rule_ids_in_conf(GOOD))


def _region(text: str) -> str:
    a = text.index("# --- VALIDATOR START")
    a = text.index("\n", a) + 1
    return text[a:text.index("# --- VALIDATOR END ---")]


def test_validatorul_tintei_e_identic_cu_cel_al_soc_ului():
    """Ca lista alba reader.py <-> soc-reader-gate: o singura definitie, doua copii identice."""
    mine = _region((REPO_ROOT / "elasticlab" / "ops" / "waf_conf.py").read_text())
    theirs = _region(APPLY.read_text())
    assert mine == theirs and "def parse_conf" in mine

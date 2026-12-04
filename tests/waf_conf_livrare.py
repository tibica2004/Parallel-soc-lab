# COPIE (faza 29, waf-generare) a elasticlab/ops/waf_conf.py de pe ramura faza-29-waf-livrare (agentul 4),
# folosita DOAR de tests/test_waf_render.py cat timp ramurile nu sunt contopite. La integrare: se sterge
# (testul foloseste atunci elasticlab.ops.waf_conf).
"""Faza 29 (waf-livrare): textul ModSecurity al unui pachet WAF — compunere, validare, retrogradare.

Functii pure (fara retea, fara disc). Le folosesc:
- ops/waf_push.py: compune `conf_text` din `rule_text`-urile regulilor (in ordinea rule_id), il
  RETROGRADEAZA la `pass,log` cand trebuie (SHADOW_MODE sau regula in starea shadow) si il valideaza
  INAINTE de livrare (refuza ce tinta ar refuza);
- deploy/targets/waf/soc-waf-apply (scriptul de pe tinta, Python 3 stdlib): ACEEASI validare, copiata
  intre marcajele `VALIDATOR`; tests/test_waf_conf.py verifica ca cele doua copii sunt identice
  caracter cu caracter (ca lista alba reader.py <-> soc-reader-gate).

Ce accepta validarea (lista ALBA, totul in afara ei e respins):
- doar caractere ASCII tiparibile, tab si linie noua; linii goale si comentarii `#`;
- doar directivele SecRule si SecAction (orice altceva — Include, SecRuleEngine, SecRuleRemove*,
  SecDefaultAction, SecMarker... — e respins);
- fiecare regula de inceput (nu continuare de `chain`) are EXACT un `id:` in intervalul livrabil
  [9290000, 9299989]; continuarile de lant nu au id; id-urile sunt unice; orice `id:N` din text
  (si din mesaje) e in intervalul rezervat SOC si nu in sub-intervalul tintei [9299990, 9299999]
  (preambulul never_block 9299999 si regula senzorului 9299998 sunt ale tintei);
- doar actiunile din ALLOWED_ACTIONS (fara ctl, exec, allow, skip/skipAfter, setenv, proxy, redirect):
  o regula SOC nu poate opri CRS-ul, schimba motorul sau rula programe;
- setvar/expirevar doar pe variabile `ip|tx|global.soc_*` (nu pot atinge pragurile CRS), initcol doar
  `ip=%{REMOTE_ADDR}` sau `global=global`;
- operatori doar din ALLOWED_OPERATORS (fara @inspectFile, @rbl, fisiere externe);
- SecAction (se potriveste MEREU) nu are voie cu actiune disruptiva alta decat pass: nicio regula nu
  poate bloca tot traficul neconditionat; o singura actiune disruptiva per regula.

Retrogradarea (`downgrade`) e o transformare VALIDATA: in regulile de inceput inlocuieste actiunile
disruptive (deny, drop, block) cu `pass`, scoate `status:`, transforma `nolog` in `log` (si adauga `log`
daca lipseste) — doar in regulile care blocau, ca lovitura sa se vada in jurnal; id-urile, numarul de directive si restul textului raman neschimbate, iar rezultatul
trece din nou prin validare. Nota de integrare (agentul 3, randatorul din tier3): regulile in starea
shadow vin deja randate `pass,log`; aici retrogradarea e plasa de siguranta si calea SHADOW_MODE.
"""
from __future__ import annotations

import hashlib

# --- VALIDATOR START (copiat identic in deploy/targets/waf/soc-waf-apply; nu edita doar o copie) ---
import re

ID_MIN = 9290000                 # = contracts.waf.WAF_RULE_ID_MIN
ID_MAX = 9299999                 # = contracts.waf.WAF_RULE_ID_MAX
BUNDLE_ID_MAX = 9299989          # 9299990..9299999: rezervate tintei (preambul, senzor)
MAX_CONF_CHARS = 2000000         # = WafBundle.conf_text max_length
MAX_DIRECTIVES = 3000
DIRECTIVES = ("SecRule", "SecAction")
DISRUPTIVE = frozenset({"deny", "drop", "block", "pass"})
BLOCKING = frozenset({"deny", "drop", "block"})
ALLOWED_ACTIONS = frozenset({
    "id", "phase", "pass", "deny", "drop", "block", "status", "log", "nolog", "auditlog",
    "noauditlog", "msg", "tag", "severity", "t", "chain", "capture", "setvar", "expirevar",
    "initcol", "logdata", "ver", "rev", "maturity", "accuracy", "multiMatch",
})
ALLOWED_OPERATORS = frozenset({
    "streq", "beginsWith", "endsWith", "contains", "containsWord", "within", "ipMatch",
    "detectSQLi", "detectXSS", "eq", "ge", "gt", "le", "lt", "rx", "pm", "strmatch",
})
_VAR_ACTION_RE = re.compile(r"^'?!?(ip|tx|global)\.soc_[A-Za-z0-9_]{1,48}(=[^,']{0,64})?'?$")
_INITCOL_OK = frozenset({"ip=%{REMOTE_ADDR}", "global=global", "'ip=%{REMOTE_ADDR}'", "'global=global'"})
_ID_ANY_RE = re.compile(r"\bid:'?(\d+)'?")
_OP_RE = re.compile(r"^!?@([A-Za-z]+)")


class ConfError(ValueError):
    """Textul pachetului nu respecta lista alba."""


def _check_chars(text):
    for i, c in enumerate(text):
        o = ord(c)
        if not (32 <= o <= 126 or c in "\n\t"):
            raise ConfError("caracter nepermis (cod %d) la pozitia %d" % (o, i))


def logical_lines(text):
    """[(linie_logica, [linii_sursa])]: continuarile `\\` de la sfarsitul liniei se lipesc."""
    out, cur, raw = [], "", []
    for line in text.split("\n"):
        raw.append(line)
        if line.endswith("\\"):
            cur += line[:-1]
            continue
        out.append((cur + line, raw))
        cur, raw = "", []
    if raw:
        raise ConfError("continuare `\\` la sfarsitul textului")
    return out


def split_args(line):
    """Argumentele unei directive: [(text, intre_ghilimele)]. Ghilimele duble, cu escape `\\`."""
    args, i, n = [], 0, len(line)
    while i < n:
        while i < n and line[i] in " \t":
            i += 1
        if i >= n:
            break
        if line[i] == '"':
            j = i + 1
            while j < n and line[j] != '"':
                j += 2 if line[j] == "\\" else 1
            if j >= n:
                raise ConfError("ghilimele neinchise")
            args.append((line[i + 1:j], True))
            i = j + 1
            if i < n and line[i] not in " \t":
                raise ConfError("text lipit dupa ghilimele")
        else:
            j = i
            while j < n and line[j] not in " \t":
                if line[j] == '"':
                    raise ConfError("ghilimele in argument neincadrat")
                j += 1
            args.append((line[i:j], False))
            i = j
    return args


def split_actions(s):
    """Lista de actiuni `nume[:valoare]`, separate prin virgula in afara apostrofurilor."""
    out, cur, q, i = [], [], False, 0
    while i < len(s):
        c = s[i]
        if c == "\\" and i + 1 < len(s):
            cur.append(s[i:i + 2])
            i += 2
            continue
        if c == "'":
            q = not q
        if c == "," and not q:
            out.append("".join(cur).strip())
            cur = []
        else:
            cur.append(c)
        i += 1
    if q:
        raise ConfError("apostrof neinchis in actiuni")
    out.append("".join(cur).strip())
    if any(a == "" for a in out):
        raise ConfError("actiune goala")
    return out


def action_name(a):
    return a.split(":", 1)[0].strip()


def parse_conf(text):
    """Directivele textului: [{'kind','args','actions','starter','id','raw','line'}]. ConfError la
    orice abatere de la lista alba. Pur."""
    if not isinstance(text, str):
        raise ConfError("textul nu e sir")
    if len(text) > MAX_CONF_CHARS:
        raise ConfError("text prea mare")
    _check_chars(text)
    out, in_chain, ids = [], False, set()
    for line, raw in logical_lines(text):
        s = line.strip()
        if not s or s.startswith("#"):
            out.append({"kind": None, "raw": raw, "line": line})
            continue
        args = split_args(s)
        kind = args[0][0]
        if args[0][1] or kind not in DIRECTIVES:
            raise ConfError("directiva nepermisa: %s" % kind[:40])
        if kind == "SecRule" and len(args) != 4:
            raise ConfError("SecRule cere exact: variabile, operator, actiuni")
        if kind == "SecAction" and len(args) != 2:
            raise ConfError("SecAction cere exact: actiuni")
        if not args[-1][1]:
            raise ConfError("actiunile trebuie intre ghilimele")
        actions = split_actions(args[-1][0])
        names = [action_name(a) for a in actions]
        for a, nm in zip(actions, names):
            if nm not in ALLOWED_ACTIONS:
                raise ConfError("actiune nepermisa: %s" % nm[:40])
            if nm in ("setvar", "expirevar") and not _VAR_ACTION_RE.match(a.split(":", 1)[1] if ":" in a else ""):
                raise ConfError("%s doar pe variabile ip|tx|global.soc_*" % nm)
            if nm == "initcol" and (a.split(":", 1)[1] if ":" in a else "") not in _INITCOL_OK:
                raise ConfError("initcol doar ip=%{REMOTE_ADDR} sau global=global")
        if kind == "SecRule":
            op = args[2][0]
            m = _OP_RE.match(op)
            if m is None and op.lstrip("!").startswith("@"):
                raise ConfError("operator necitibil")
            if m is not None and m.group(1) not in ALLOWED_OPERATORS:
                raise ConfError("operator nepermis: %s" % m.group(1)[:40])
        disr = [nm for nm in names if nm in DISRUPTIVE]
        rid = [a for a, nm in zip(actions, names) if nm == "id"]
        starter = not in_chain
        if starter:
            if len(rid) != 1:
                raise ConfError("regula fara id sau cu mai multe id-uri")
            v = rid[0].split(":", 1)[1].strip().strip("'") if ":" in rid[0] else ""
            if not v.isdigit():
                raise ConfError("id nenumeric")
            n = int(v)
            if not ID_MIN <= n <= BUNDLE_ID_MAX:
                raise ConfError("id %d in afara intervalului livrabil" % n)
            if n in ids:
                raise ConfError("id %d duplicat" % n)
            ids.add(n)
            if len(disr) > 1:
                raise ConfError("mai multe actiuni disruptive in regula %d" % n)
            if kind == "SecAction" and (set(disr) - {"pass"} or "chain" in names):
                raise ConfError("SecAction %d nu poate bloca si nu poate inlantui" % n)
        else:
            if kind != "SecRule":
                raise ConfError("continuarea unui lant trebuie sa fie SecRule")
            if rid or disr:
                raise ConfError("continuarea unui lant nu are id si nici actiune disruptiva")
            n = None
        in_chain = "chain" in names
        out.append({"kind": kind, "args": args, "actions": actions, "starter": starter,
                    "id": n, "raw": raw, "line": line})
        if sum(1 for d in out if d["kind"]) > MAX_DIRECTIVES:
            raise ConfError("prea multe directive")
    if in_chain:
        raise ConfError("lant neterminat la sfarsitul textului")
    for m in _ID_ANY_RE.findall(text):
        if not ID_MIN <= int(m) <= BUNDLE_ID_MAX:
            raise ConfError("id:%s in afara intervalului livrabil" % m)
    return out


def validate_conf(text):
    """Id-urile regulilor de inceput, in ordine; ConfError daca textul nu trece lista alba."""
    return [d["id"] for d in parse_conf(text) if d["kind"] and d["starter"]]


def blocking_ids(text):
    """Id-urile regulilor care blocheaza (deny/drop/block)."""
    return [d["id"] for d in parse_conf(text)
            if d["kind"] and d["starter"] and BLOCKING & {action_name(a) for a in d["actions"]}]
# --- VALIDATOR END ---


def _render(d: dict, actions: list[str]) -> str:
    parts = []
    for text, quoted in d["args"][:-1]:
        parts.append(f'"{text}"' if quoted else text)
    parts.append('"' + ",".join(actions) + '"')
    return " ".join(parts)


def downgrade(text: str) -> str:
    """Retrogradeaza la `pass,log`: regulile de inceput nu mai blocheaza. Transformare validata (vezi
    docstring-ul modulului); ConfError daca intrarea sau rezultatul nu trec validarea. Idempotenta."""
    directives = parse_conf(text)
    out: list[str] = []
    for d in directives:
        if not d["kind"] or not d["starter"]:
            out.extend(d["raw"])
            continue
        names = [action_name(a) for a in d["actions"]]
        if not (BLOCKING & set(names)):
            out.extend(d["raw"])            # nu blocheaza: ramane exact cum e (si nolog-ul lui)
            continue
        new: list[str] = []
        placed = False
        for a, nm in zip(d["actions"], names):
            if nm in DISRUPTIVE:
                if not placed:
                    new.append("pass")
                    placed = True
                continue
            if nm == "status":
                continue
            new.append("log" if nm == "nolog" else a)
        if not placed:
            new.append("pass")
        if "log" not in new:
            new.append("log")
        out.append(_render(d, new))
    res = "\n".join(out)
    before = [x["id"] for x in directives if x["kind"] and x["starter"]]
    after = validate_conf(res)
    if after != before or blocking_ids(res):
        raise ConfError("retrogradarea a schimbat id-urile sau a lasat o regula care blocheaza")
    if sum(1 for x in directives if x["kind"]) != sum(1 for x in parse_conf(res) if x["kind"]):
        raise ConfError("retrogradarea a schimbat numarul de directive")
    return res


def join_rules(texts: list[str]) -> str:
    """`conf_text` = textele regulilor (deja in ordinea rule_id), fiecare terminat cu linie noua."""
    return "".join(t if t.endswith("\n") else t + "\n" for t in texts)


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()

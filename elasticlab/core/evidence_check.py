"""Suportul VERIFICAT al unui verdict Tier 2 (doar masuratoare).

Increderea Tier 2 se deriva din `support_score`: cate semnale din campul `evidence` a marcat
modelul `true`. Promptul ii cere sa marcheze doar ce a confirmat prin unelte, dar codul nu verifica.
Aici se numara, din urma cazului, cate dintre semnalele DECLARATE au in spate un apel de unealta
care putea sa le dovedeasca si care a adus efectiv ceva (outcome = success).

NU intra in incredere, in rutarea spre al doilea investigator sau in verdict: se scrie langa
suportul declarat, in soc-traces, ca sa se vada cat de des se sprijina increderea pe afirmatii
neacoperite, INAINTE sa hotarasca cineva ca verificarea sa conteze (ar schimba verdicte, deci ar
cere poarta de regresie).

Limita cunoscuta: `process_chain` poate fi adevarat si doar din contextul preadus de cod
(parintele si copilul vin in samanta); aici conteaza ca neacoperit daca nicio unealta nu l-a
confirmat. De aceea cifra e un semnal de urmarit, nu o acuzatie.

Functii pure peste evenimentele din tracing.CaseTrace (dictionare), fara alte dependinte.
"""
from __future__ import annotations

import json

# Aceleasi semnale ca tier2.hunt_path.support_score (fereastra de mentenanta nu e semnal de atac).
ATTACK_SIGNALS = ("process_chain", "new_egress", "file_write", "http_precursor")

# Ce unealta poate dovedi fiecare semnal. Pentru tool_eql_pattern conteaza si tiparul.
_EQL_FOR = {
    "process_chain": {"webshell_write_then_exec", "web_child_then_egress", "tmp_write_then_exec",
                      "cron_write_then_exec"},
    "new_egress": {"web_child_then_egress"},
    "file_write": {"webshell_write_then_exec", "tmp_write_then_exec", "cron_write_then_exec"},
    "http_precursor": set(),
}
_TOOLS_FOR = {
    "process_chain": {"tool_process_tree"},
    "new_egress": {"tool_egress_for_host"},
    "file_write": set(),
    "http_precursor": {"tool_apache_requests"},
}
EQL_TOOL = "tool_eql_pattern"


def _succeeded(ev: dict) -> bool:
    """Apel care a adus ceva. Urmele vechi nu au `outcome`: acolo, randuri > 0 fara eroare."""
    o = ev.get("outcome")
    if o is not None:
        return o == "success"
    return not ev.get("error") and bool(ev.get("rows"))


def _eql_pattern(ev: dict) -> str | None:
    """Tiparul cerut, din argumentele inregistrate (JSON trunchiat la 500 de caractere)."""
    try:
        v = json.loads(ev.get("args") or "{}").get("pattern_id")
    except (ValueError, AttributeError, TypeError):
        return None
    return v if isinstance(v, str) else None


def backs(signal: str, ev: dict) -> bool:
    """Evenimentul de unealta `ev` poate sustine semnalul? Pur."""
    if ev.get("type") != "tool" or not _succeeded(ev):
        return False
    name = ev.get("name")
    if name in _TOOLS_FOR.get(signal, ()):
        return True
    if name == EQL_TOOL:
        pat = _eql_pattern(ev)
        # Argumente necitibile (trunchiate): nu se poate spune ce tipar a fost -> se accepta.
        return pat is None or pat in _EQL_FOR.get(signal, ())
    return False


def verified_support(evidence: object, tool_events: list[dict]) -> dict:
    """Suportul declarat de model fata de cel acoperit de unelte. Pur.

      claimed   cate semnale de atac a marcat modelul `true` (= support_score)
      verified  cate dintre ele au un apel reusit al unei unelte care le poate dovedi
      unbacked  semnalele declarate si neacoperite (lista de nume)"""
    ev = evidence if isinstance(evidence, dict) else {}
    tools = [e for e in (tool_events or []) if isinstance(e, dict) and e.get("type") == "tool"]
    claimed = [k for k in ATTACK_SIGNALS if ev.get(k) is True]
    ok = [k for k in claimed if any(backs(k, e) for e in tools)]
    return {"claimed": len(claimed), "verified": len(ok),
            "unbacked": [k for k in claimed if k not in ok]}


def split_by_investigator(events: list[dict]) -> dict[str, list[dict]]:
    """Apelurile de unealta ale fiecarui investigator. Urma e comuna, dar ordonata: un apel de
    unealta apartine investigatorului al carui apel de model il preceda. Pur."""
    out: dict[str, list[dict]] = {"a": [], "b": []}
    who = "a"
    for e in events or []:
        if not isinstance(e, dict):
            continue
        if e.get("type") == "llm":
            who = {"investigator_a": "a", "investigator_b": "b"}.get(e.get("role"), who)
        elif e.get("type") == "tool":
            out[who].append(e)
    return out


def support_record(draft_a: object, draft_b: object, events: list[dict]) -> dict:
    """Ce se scrie in soc-traces pentru un caz Tier 2. Pur.

    support_claimed / support_verified urmeaza regula lui merge_corroboration: cu doi investigatori
    conteaza maximul (fiecare judecat pe PROPRIILE apeluri de unealta), altfel doar A."""
    per = split_by_investigator(list(events or []))
    a = verified_support((draft_a or {}).get("evidence") if isinstance(draft_a, dict) else None, per["a"])
    rec = {"support_claimed": a["claimed"], "support_verified": a["verified"],
           "support_unbacked": list(a["unbacked"]), "support_a": a}
    if isinstance(draft_b, dict):
        b = verified_support(draft_b.get("evidence"), per["b"])
        rec["support_b"] = b
        rec["support_claimed"] = max(a["claimed"], b["claimed"])
        rec["support_verified"] = max(a["verified"], b["verified"])
        rec["support_unbacked"] = sorted(set(a["unbacked"]) | set(b["unbacked"]))
    return rec

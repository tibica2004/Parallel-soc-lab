"""Faza 29 (waf-generare): pagina /waf din interfata de etichetare, intr-un modul separat.

label_ui.create_app il include cu un singur apel (`register`), dandu-i functiile lui de sesiune,
CSRF si administrator (aceleasi reguli ca la revenirea modelului din pas-27):
  GET  /waf                       regulile pe stari (orice om autentificat)
  GET  /waf/r/{proposal_id}       regula: parametri, dovezi (legaturi), text randat (escapat), istoric
  POST /waf/r/{proposal_id}/{act} approve | reject | promote | rollback — DOAR administrator + CSRF;
                                  promote si rollback cer si bifa de confirmare (fara scripturi)
  GET  /waf/bundle/{target}       previzualizarea pachetului curent al tintei (text, doar citire)

Tot ce se afiseaza poate veni din telemetrie (cai, argumente): sablonul are autoescape fortat, fara
|safe. Scrierile trec prin tier3/waf.human_action -> store/writer (conditionat) + soc-audit.
Clientul ES: `app.state.waf_es` (teste) sau cheia ES_WAF_WRITER_API_KEY.
"""
from __future__ import annotations

import logging
import re
from datetime import datetime, timezone
from urllib.parse import urlencode

from fastapi import FastAPI, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response

from elasticlab.contracts.waf import TARGET_RE, WafState
from elasticlab.store import waf_rules as WR
from elasticlab.store import writer as W
from elasticlab.tier3 import waf as WAF
from elasticlab.tier3 import waf_autonomy as A

log = logging.getLogger("label_ui.waf")

VIEWS = {"proposed": ("proposed", "approved"), "active": ("shadow", "enforce"),
         "closed": ("expired", "rolled_back", "rejected"), "all": None}
ACTIONS = ("approve", "reject", "promote", "rollback")
CONFIRM = ("promote", "rollback")
MSGS = {"ok": "Facut.", "state": "Regula nu mai e in starea care permite actiunea (pagina era veche).",
        "conflict": "Regula s-a schimbat intre timp: reincarca si incearca din nou.",
        "neconfirmat": "NU s-a facut nimic: bifeaza confirmarea.", "esuat": "Scrierea a esuat (vezi jurnalul).",
        "missing": "Regula nu exista.",
        "protejat": "NU s-a facut nimic: IP-ul regulii e acum protejat (never_block / intern).",
        "configurare": "NU s-a facut nimic: WAF_BLOCKABLE_NETS e refuzat (vezi pagina /waf); "
                       "doar respingerea si retragerea merg."}


def register(app: FastAPI, *, env, authed, csrf_ok, is_admin, user, error, bad_csrf, to_login,
             action=None) -> None:
    tpl = env.get_template("waf_ui.html")
    action = action or WAF.human_action

    def _es():
        es = getattr(app.state, "waf_es", None)
        if es is None:
            es = W.waf_client()
            app.state.waf_es = es
        return es

    def _page(request: Request, view: str, status_code: int = 200, **ctx) -> HTMLResponse:
        ctx.update(view=view, csrf=request.session.get("csrf", ""), user=user(request),
                   is_admin=is_admin(request))
        return HTMLResponse(tpl.render(**ctx), status_code=status_code)

    @app.get("/waf", response_class=HTMLResponse)
    def waf_list(request: Request, state: str = "proposed"):
        if not authed(request):
            return to_login()
        state = state if state in VIEWS else "proposed"
        es = _es()
        if es is None:
            return _page(request, "list", rows=[], state=state, views=list(VIEWS), targets=[],
                         gates={}, error="ES_WAF_WRITER_API_KEY lipseste (pasul admin): nu exista reguli de aratat.")
        rows = WR.list_rules(es, states=VIEWS[state])
        allr = WR.list_rules(es, states=None)
        cfg = WAF.WafConfig.from_env()
        targets = sorted({d.get("target") for d in allr if isinstance(d.get("target"), str)
                          and re.match(TARGET_RE, d["target"])} | set(cfg.targets))
        gates = {g.kind: g for g in (A.gate(A.KIND_SHADOW, allr), A.gate(A.KIND_ENFORCE, allr))}
        return _page(request, "list", rows=rows, state=state, views=list(VIEWS), targets=targets,
                     gates=gates, error="", nets=list(cfg.ip_policy.nets), nets_error=cfg.ip_policy_error)

    @app.get("/waf/r/{proposal_id}", response_class=HTMLResponse)
    def waf_rule(request: Request, proposal_id: str, msg: str = ""):
        if not authed(request):
            return to_login()
        es = _es()
        got = WR.load(es, proposal_id) if es is not None else None
        if got is None:
            return error(request, 404, "Regula WAF nu exista.")
        doc = got[0]
        st = doc.get("state")
        allowed = [a for a in ACTIONS if st in {s.value for s in WAF.HUMAN_ACTIONS[a][0]}]
        # faza 30 (waf-retele): IP-ul regulii nu (mai) e blocabil -> fara aprobare / promovare
        ip = (doc.get("params") or {}).get("src_ip") if isinstance(doc.get("params"), dict) else None
        cfg = WAF.WafConfig.from_env()
        ip_status = (WAF.ip_protection(str(ip), cfg) if ip else None) or \
            (f"WAF_BLOCKABLE_NETS refuzat ({cfg.ip_policy_error})" if ip and cfg.ip_policy_error else None)
        if ip_status:
            allowed = [a for a in allowed if a not in ("approve", "promote")]
        return _page(request, "rule", r=doc, allowed=allowed, confirm=CONFIRM,
                     msg=MSGS.get(msg, ""), msg_ok=msg == "ok", ip_status=ip_status)

    @app.post("/waf/r/{proposal_id}/{act}")
    def waf_act(request: Request, proposal_id: str, act: str, csrf: str = Form(""),
                confirm: str = Form("")):
        if not authed(request):
            return to_login()
        if not csrf_ok(request, csrf):
            return bad_csrf(request)
        if not is_admin(request):
            return error(request, 403, "Doar administratorii aproba, resping, promoveaza sau retrag reguli WAF.")
        if act not in ACTIONS or not WR.valid_id(proposal_id):
            return error(request, 400, "Actiune sau regula invalida.")
        if act in CONFIRM and confirm != "da":
            return RedirectResponse(f"/waf/r/{proposal_id}?msg=neconfirmat", status_code=303)
        es = _es()
        if es is None:
            return error(request, 503, "ES_WAF_WRITER_API_KEY lipseste: nimic nu s-a scris.")
        try:
            res, _ = action(es, proposal_id, act, user(request), datetime.now(timezone.utc))
        except Exception:  # noqa: BLE001 — detaliile in jurnal, nu in pagina
            log.exception("actiunea %s pe regula WAF %s a esuat", act, proposal_id)
            res = "esuat"
        if res == "missing":
            return error(request, 404, "Regula WAF nu exista.")
        return RedirectResponse(f"/waf/r/{proposal_id}?" + urlencode({"msg": res if res in MSGS else "esuat"}),
                                status_code=303)

    @app.get("/waf/bundle/{target}")
    def waf_bundle(request: Request, target: str):
        if not authed(request):
            return to_login()
        if not re.match(TARGET_RE, target or ""):
            return error(request, 400, "Tinta invalida.")
        es = _es()
        if es is None:
            return error(request, 503, "ES_WAF_WRITER_API_KEY lipseste.")
        text, sha, n = WAF.bundle_preview(WR.list_rules(es, states=(WafState.SHADOW, WafState.ENFORCE),
                                                        target=target), target, WAF.WafConfig.from_env())
        head = (f"# soc-waf PREVIZUALIZARE (doar citire) pentru tinta {target}: {n} reguli active, "
                f"sha256(conf_text)={sha}\n# Pachetul real (serial, livrare, configtest) il face ops/waf_push.\n")
        return Response(head + text, media_type="text/plain; charset=utf-8",
                        headers={"Content-Disposition": f'attachment; filename="soc-waf-{target}-preview.conf"'})

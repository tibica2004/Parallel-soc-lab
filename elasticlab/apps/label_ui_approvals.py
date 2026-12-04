"""Faza 29 (etichete): coada de aprobare a feedback-ului in interfata de etichetare.

Cu FEEDBACK_APPROVAL=on, votul unui om pe un grup pleaca "pending" si NU conteaza la consens si la
antrenare pana cand un ADMINISTRATOR (LABEL_UI_ADMINS), alt om decat votantul, il aproba. Aprobarea
e tot o actiune umana (principiul 5): o construieste eval/labeling.build_vote_review, o scrie
store/writer.review_bucket_vote (conditionat, if_seq_no), cu urma pe vot (cine, cand) si pe grup
(approval_log), plus un document in soc-learning-audit (type=feedback_approval).

Aceleasi tipare ca decizia asteptata si revenirea (faza 27): sesiune, CSRF pe POST, rol de
administrator verificat pe server, identificatori validati inainte de orice citire, nicio urma de
stiva spre browser. Rutele sunt aici, nu in label_ui.py, ca fisierul comun sa ramana neatins.
"""
from __future__ import annotations

from datetime import datetime, timezone

from fastapi import FastAPI, Form, Request
from fastapi.responses import RedirectResponse

from elasticlab.eval.labeling import VOTE_ID_RE, build_vote_review
from elasticlab.store import buckets as BK
from elasticlab.store import writer as W

MSGS = ("ok", "self", "not_pending", "missing", "failed")


def _when(v) -> float:
    """Momentul unui vot ca numar (ordinea pe MOMENT, nu pe text). Necitibil = cel mai vechi."""
    try:
        d = datetime.fromisoformat(str(v).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return float("-inf")
    return (d.replace(tzinfo=timezone.utc) if d.tzinfo is None else d).timestamp()


def open_votes(doc: dict) -> list[dict]:
    """Voturile de revizuit dintr-un grup: in asteptare SI ultimul vot al omului respectiv (un vot
    mai nou al aceluiasi om il inlocuieste pe cel vechi, care nu se mai aproba). Pur."""
    votes = [v for v in doc.get("votes") or [] if isinstance(v, dict)]
    last: dict[str, dict] = {}
    for v in sorted(votes, key=lambda x: (_when(x.get("at")), str(x.get("user") or ""))):
        last[str(v.get("user") or "")] = v
    return [v for v in last.values() if v.get("approval") == "pending"]


def audit_doc(doc: dict, bucket_id: str, vote_id: str, review: dict) -> dict:
    """Documentul de audit (soc-learning-audit) al unei aprobari. Pur."""
    vote = next((v for v in doc.get("votes") or [] if isinstance(v, dict) and v.get("vote_id") == vote_id), {})
    return {"@timestamp": review["reviewed_at"], "type": "feedback_approval", "actor": "human",
            "pipeline": doc.get("pipeline"), "bucket_id": bucket_id, "vote_id": vote_id,
            "user": vote.get("user"), "label": vote.get("label"), "approval": review["approval"],
            "reviewed_by": review["reviewed_by"],
            "reason": f"vot {vote.get('label')} al lui {vote.get('user')}: {review['approval']} de "
                      f"{review['reviewed_by']}"[:300]}


def register(app: FastAPI, ui) -> None:
    """`ui`: ajutoarele din label_ui.create_app (sesiune, CSRF, randare, clientul de invatare)."""

    @app.get("/approvals")
    def approvals(request: Request, msg: str = ""):
        if not ui.authed(request):
            return ui.to_login()
        if not ui.is_admin(request):
            return ui.error(request, 403, "Doar administratorii aproba feedback-ul.")
        try:
            rows, info = BK.pending_info(ui.les())
            error = None
        except Exception:  # noqa: BLE001 — index lipsa, ES cazut: pagina cu mesaj, nu 500
            ui.log.exception("voturile in asteptare nu au putut fi citite")
            rows, info = [], {}
            error = "Voturile in asteptare nu pot fi citite (Elasticsearch nu raspunde sau indexul soc-buckets lipseste)."
        rows = [{**r, "_pending": open_votes(r)} for r in rows if ui.bid_ok(str(r.get("bucket_id") or ""))]
        rows = [r for r in rows if r["_pending"]]
        return ui.render(request, "approvals", rows=rows, info=info, error=error,
                         recent=info.get("recent_reviews") or [], msg=msg if msg in MSGS else "")

    @app.post("/approvals/{bucket_id}/{vote_id}")
    def approval_decide(request: Request, bucket_id: str, vote_id: str, decision: str = Form(""),
                        notes: str = Form(""), csrf: str = Form("")):
        if not ui.authed(request):
            return ui.to_login()
        if not ui.csrf_ok(request, csrf):
            return ui.bad_csrf(request)
        if not ui.is_admin(request):
            return ui.error(request, 403, "Doar administratorii aproba feedback-ul.")
        if not ui.bid_ok(bucket_id) or not VOTE_ID_RE.match(vote_id or "") or decision not in ("approve", "reject"):
            return ui.error(request, 400, "Cerere invalida.")
        try:
            review = build_vote_review(ui.user(request), decision == "approve", notes,
                                       datetime.now(timezone.utc))
        except ValueError:
            return ui.error(request, 400, "Nota invalida (cel mult 500 de caractere, fara caractere de control).")
        try:
            doc, result = W.review_bucket_vote(ui.les(), bucket_id, vote_id, review)
        except Exception:  # noqa: BLE001
            ui.log.exception("aprobarea votului %s pe grupul %s nu a putut fi scrisa", vote_id, bucket_id)
            return RedirectResponse("/approvals?msg=failed", status_code=303)
        if result != "ok" or doc is None:
            return RedirectResponse(f"/approvals?msg={'missing' if result in ('missing', 'no_vote') else result}",
                                    status_code=303)
        ui.remember(doc)
        try:   # urma e deja pe grup (vot + approval_log); auditul separat nu are voie sa piarda decizia
            W.index_learning_audit(ui.les(), audit_doc(doc, bucket_id, vote_id, review))
        except Exception:  # noqa: BLE001
            ui.log.exception("auditul aprobarii %s nu a putut fi scris", vote_id)
        return RedirectResponse("/approvals?msg=ok", status_code=303)

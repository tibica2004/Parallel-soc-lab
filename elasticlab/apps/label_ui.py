#!/usr/bin/env python3
"""
INTERFATA DE ETICHETARE — omul marcheaza verdictele cu adevarul (attack | benign).

Singura cale prin care ground_truth si label_source="human" ajung in
verdicts-history. Logica de etichetare sta in labeling.py; aici e doar web-ul.

Securitate, pe scurt:
  - parola din mediu (LABEL_UI_PASSWORD, minim 12 caractere), comparata in timp
    constant; limita de incercari esuate per IP
  - sesiune semnata (cookie SameSite=Strict), token CSRF pe orice POST
  - tot textul afisat (naratiuni, nume de reguli, entitati) poate veni din
    telemetrie controlata de atacator: Jinja cu autoescape fortat, fara |safe,
    CSP fara scripturi
  - interogari Query DSL cu term/filter; doc_id validat inainte de orice citire
  - scrie cu ES_WRITER_API_KEY, doar campurile de eticheta, cu control de
    concurenta (if_seq_no), deci doua etichetari simultane nu se calca

Faza 24 (decizia invatata): etichetarea pe GRUP (soc-buckets), unul cate unul sau in bloc, dintr-o
coada ordonata de cod (incertitudine x volum); verdictul sistemului e ascuns pana cand omul curent a
votat. Mai multi oameni: LABEL_UI_USERS="nume:sare:hash,..." (pbkdf2-sha256, generat cu
--hash-parola); fiecare vot poarta numele din sesiune, consensul e votul majoritar. Fara
LABEL_UI_USERS ramane parola unica (utilizatorul "operator"). API JSON autentificat cu token
(LABEL_UI_API_TOKENS="nume:sha256(token),..."): POST /api/feedback, POST /api/train,
GET /api/decision/{bucket_id}. Votul pe grup NU pune ground_truth pe alertele din grup (L2).

Faza 27 (apropierea de Arcanna, docs/pasi/pas-27.md): pagina pipeline-urilor (/pipelines) si
ansamblul fiecaruia (/p/{id}: indicatori, matricea de confuzie, istoricul modelelor cu revenire,
statisticile echipei), starile grupurilor si acordul analistilor in pagina de feedback, explicatia
deciziei, decizia asteptata pusa de un administrator (LABEL_UI_ADMINS="nume,nume"; cu parola unica,
"operator" e administrator) si API-ul cu aceleasi cai ca al Arcanna (/api/v1/jobs..., /api/v2/metrics/job).

    source env.sh   # LABEL_UI_PASSWORD trebuie sa existe acolo
    python3 label_ui.py                       # LABEL_UI_HOST:8088 (es-node-1)
    python3 label_ui.py --host 127.0.0.1      # doar local
    python3 label_ui.py --hash-parola NUME    # intrarea pentru LABEL_UI_USERS (parola citita ascuns)
    python3 label_ui.py --token-nou NUME      # token API nou (afisat o singura data) + intrarea lui
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import os
import re
import secrets
import time
from collections import defaultdict, deque
from datetime import datetime, timezone
from pathlib import Path

from elasticsearch import ConflictError, Elasticsearch, NotFoundError
from fastapi import FastAPI, Form, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from fastapi.templating import Jinja2Templates
from jinja2 import Environment, FileSystemLoader
from pydantic import ValidationError
from starlette.middleware.sessions import SessionMiddleware

from elasticlab.contracts.learning import ModelState
from elasticlab.core import classifier
from elasticlab.core import feedback_stats as FS
from elasticlab.core import pipelines as PL
from elasticlab.store import cases as C
from elasticlab.eval.labeling import (DOC_ID_RE, BucketLabelInput, LabelInput, USER_RE,
                                     build_bucket_override, build_bucket_vote, build_label_update,
                                     outcome)
from elasticlab.paths import REPO_ROOT
from elasticlab.store import buckets as BK
from elasticlab.store import models as M
from elasticlab.store import writer as W

VERDICTS_IDX = "verdicts-history"
AUDIT_IDX = "soc-audit"
TRACES_IDX = "soc-traces"
PAGE_SIZE = 50
MAX_PAGE = 100
MIN_PASSWORD_LEN = 12
LOGIN_MAX_FAILS = 5          # incercari esuate permise...
LOGIN_WINDOW_S = 300         # ...in fereastra asta, per IP
SESSION_MAX_AGE_S = 8 * 3600

METRICS_IDX = "soc-metrics"
PIPELINE_RE = r"[a-z][a-z0-9_]{0,39}"
HASH_RE = r"[0-9a-f]{64}"
DEFAULT_MINUTES_PER_CASE = 10.0   # timpul unui om pe un caz inchis de cascada (SOC_MINUTES_PER_CASE)

STATUSES = ("unlabeled", "labeled", "all")
SOURCES = ("all", "fast", "hunt")

SECURITY_HEADERS = {
    "Content-Security-Policy": ("default-src 'self'; style-src 'self' 'unsafe-inline'; "
                                "script-src 'none'; frame-ancestors 'none'; form-action 'self'"),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}


def _writer() -> Elasticsearch:
    key = os.environ.get("ES_WRITER_API_KEY")
    if not key:
        raise RuntimeError("ES_WRITER_API_KEY lipseste")
    return Elasticsearch(os.environ.get("ES_URL", "http://localhost:9200"),
                         api_key=key, request_timeout=30)


PBKDF2_ITER = 200_000
LEGACY_USER = "operator"


def hash_password(password: str, salt: bytes | None = None) -> str:
    """`sare:hash` (hex) pentru LABEL_UI_USERS. pbkdf2-sha256, 200k iteratii."""
    salt = salt or secrets.token_bytes(16)
    return salt.hex() + ":" + hashlib.pbkdf2_hmac("sha256", password.encode(), salt, PBKDF2_ITER).hex()


def check_password(password: str, entry: str) -> bool:
    try:
        salt_hex, h = entry.split(":", 1)
        got = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt_hex), PBKDF2_ITER).hex()
    except ValueError:
        return False
    return hmac.compare_digest(got, h)


def parse_users(raw: str | None) -> dict[str, str]:
    """LABEL_UI_USERS="nume:sare:hash,..." -> {nume: "sare:hash"}. Intrarile invalide se ignora."""
    out: dict[str, str] = {}
    for part in (raw or "").split(","):
        bits = part.strip().split(":")
        if len(bits) == 3 and USER_RE.match(bits[0]):
            out[bits[0]] = f"{bits[1]}:{bits[2]}"
    return out


def parse_tokens(raw: str | None) -> dict[str, str]:
    """LABEL_UI_API_TOKENS="nume:sha256hex,..." -> {sha256hex: nume}. Tokenul in clar nu se tine."""
    out: dict[str, str] = {}
    for part in (raw or "").split(","):
        bits = part.strip().split(":")
        if len(bits) == 2 and USER_RE.match(bits[0]) and re.fullmatch(r"[0-9a-f]{64}", bits[1]):
            out[bits[1]] = bits[0]
    return out


def parse_admins(raw: str | None) -> set[str]:
    """LABEL_UI_ADMINS="nume,nume" -> multimea administratorilor. Intrarile invalide se ignora."""
    return {x.strip() for x in (raw or "").split(",") if USER_RE.match(x.strip())}


def _minutes_per_case(env=None) -> float:
    try:
        v = float((env if env is not None else os.environ).get("SOC_MINUTES_PER_CASE") or DEFAULT_MINUTES_PER_CASE)
    except ValueError:
        return DEFAULT_MINUTES_PER_CASE
    return v if 0 <= v <= 480 else DEFAULT_MINUTES_PER_CASE


def _list_query(status: str, source: str) -> dict:
    filt: list[dict] = []
    must_not: list[dict] = []
    if status == "unlabeled":
        must_not.append({"exists": {"field": "ground_truth"}})
    elif status == "labeled":
        filt.append({"exists": {"field": "ground_truth"}})
    if source != "all":
        filt.append({"term": {"source_path.keyword": source}})
    return {"bool": {"filter": filt, "must_not": must_not}}


def create_app(password: str | None = None, es: Elasticsearch | None = None,
               session_secret: str | None = None, users: dict[str, str] | None = None,
               learning_es=None, api_tokens: dict[str, str] | None = None,
               on_attack_label=None, train=None, admins: set[str] | None = None,
               pipelines_cfg=None, models_root: Path | None = None, rollback=None,
               minutes_per_case: float | None = None) -> FastAPI:
    users = users if users is not None else parse_users(os.environ.get("LABEL_UI_USERS"))
    admins = admins if admins is not None else parse_admins(os.environ.get("LABEL_UI_ADMINS"))
    if not users:
        admins = admins | {LEGACY_USER}      # parola unica = un singur om, care e si administrator
    minutes_per_case = minutes_per_case if minutes_per_case is not None else _minutes_per_case()
    api_tokens = api_tokens if api_tokens is not None else parse_tokens(os.environ.get("LABEL_UI_API_TOKENS"))
    password = password if password is not None else os.environ.get("LABEL_UI_PASSWORD", "")
    if not users and len(password) < MIN_PASSWORD_LEN:
        raise RuntimeError(f"LABEL_UI_PASSWORD lipseste sau are sub {MIN_PASSWORD_LEN} caractere")
    es = es or _writer()
    # Grupurile (soc-buckets): cheia de invatare; fara ea, paginile de grupuri arata ca lipsesc.
    les = learning_es if learning_es is not None else (W.learning_client() or es)
    if on_attack_label is None:
        def on_attack_label(pipeline, doc, label):
            from elasticlab.tier3 import learning
            return learning.on_human_label(pipeline, doc, label)
    if train is None:
        def train(pipeline):
            from elasticlab.tier3 import learning
            return learning.run(write=True, train=True, only=pipeline)
    if rollback is None:
        def rollback(pipeline, model_hash):
            from elasticlab.tier3 import learning
            return learning.rollback_cmd(pipeline, model_hash)
    # Fara LABEL_UI_SECRET, cheia sesiunii e noua la fiecare pornire: o repornire
    # delogheaza pe toata lumea. Acceptabil pentru un singur om in laborator.
    secret = session_secret or os.environ.get("LABEL_UI_SECRET") or secrets.token_hex(32)

    env = Environment(loader=FileSystemLoader(str(REPO_ROOT / "templates")),
                      autoescape=True)   # fortat: tot ce afisam poate veni din telemetrie
    templates = Jinja2Templates(env=env)
    fails: dict[str, deque] = defaultdict(deque)

    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    app.add_middleware(SessionMiddleware, secret_key=secret, session_cookie="soc_label",
                       max_age=SESSION_MAX_AGE_S, same_site="strict", https_only=False)

    @app.middleware("http")
    async def _headers(request: Request, call_next):
        resp = await call_next(request)
        for k, v in SECURITY_HEADERS.items():
            resp.headers[k] = v
        return resp

    def _authed(request: Request) -> bool:
        return request.session.get("auth") is True

    def _csrf_ok(request: Request, token: str) -> bool:
        expected = request.session.get("csrf") or ""
        return bool(expected) and hmac.compare_digest(expected, token or "")

    def _render(request: Request, view: str, status_code: int = 200, **ctx) -> HTMLResponse:
        ctx.update(view=view, csrf=request.session.get("csrf", ""), user=request.session.get("user"),
                   is_admin=request.session.get("user") in admins)
        return templates.TemplateResponse(request, "label_ui.html", ctx, status_code=status_code)

    def _to_login() -> RedirectResponse:
        return RedirectResponse("/login", status_code=303)

    # ---------------- autentificare ----------------

    @app.get("/login", response_class=HTMLResponse)
    def login_form(request: Request):
        return _render(request, "login", multi=bool(users))

    def _throttled(request: Request) -> bool:
        ip = request.client.host if request.client else "?"
        q = fails[ip]
        now = time.monotonic()
        while q and now - q[0] > LOGIN_WINDOW_S:
            q.popleft()
        return len(q) >= LOGIN_MAX_FAILS

    def _fail(request: Request) -> None:
        fails[request.client.host if request.client else "?"].append(time.monotonic())

    @app.post("/login")
    def login(request: Request, password_in: str = Form("", alias="password"),
              username: str = Form("")):
        if _throttled(request):
            return _render(request, "login", status_code=429, multi=bool(users),
                           error="Prea multe incercari. Reincearca peste cateva minute.")
        if users:
            entry = users.get(username.strip())
            ok = entry is not None and check_password(password_in, entry)
            who = username.strip()
        else:
            ok = hmac.compare_digest(password_in.encode(), password.encode())
            who = LEGACY_USER
        if not ok:
            _fail(request)
            return _render(request, "login", status_code=401, multi=bool(users),
                           error="Utilizator sau parola gresita." if users else "Parola gresita.")
        fails[request.client.host if request.client else "?"].clear()
        request.session.clear()
        request.session.update(auth=True, user=who, csrf=secrets.token_urlsafe(32))
        return RedirectResponse("/", status_code=303)

    @app.post("/logout")
    def logout(request: Request, csrf: str = Form("")):
        if _authed(request) and _csrf_ok(request, csrf):
            request.session.clear()
        return _to_login()

    # ---------------- lista ----------------

    @app.get("/", response_class=HTMLResponse)
    def index(request: Request, status: str = "unlabeled", source: str = "all", page: int = 0):
        if not _authed(request):
            return _to_login()
        status = status if status in STATUSES else "unlabeled"
        source = source if source in SOURCES else "all"
        page = max(0, min(page, MAX_PAGE))
        r = es.search(index=VERDICTS_IDX, size=PAGE_SIZE, from_=page * PAGE_SIZE,
                      query=_list_query(status, source), sort=[{"@timestamp": "desc"}],
                      # global: contorul de etichete nu depinde de filtrul listei
                      aggs={"g": {"global": {}, "aggs": {"labeled": {
                          "filter": {"exists": {"field": "ground_truth"}},
                          "aggs": {"out": {"terms": {"field": "label_outcome.keyword"}}}}}}},
                      track_total_hits=True)
        rows = [dict(h["_source"], _id=h["_id"]) for h in r["hits"]["hits"]]
        agg = r.get("aggregations", {}).get("g", {}).get("labeled", {})
        outcomes = {b["key"]: b["doc_count"] for b in agg.get("out", {}).get("buckets", [])}
        return _render(request, "list", rows=rows, total=r["hits"]["total"]["value"],
                       status=status, source=source, page=page, page_size=PAGE_SIZE,
                       labeled_count=agg.get("doc_count", 0), outcomes=outcomes)

    # ---------------- detaliu + etichetare ----------------

    def _load(doc_id: str):
        if not DOC_ID_RE.match(doc_id):
            return None
        try:
            return es.get(index=VERDICTS_IDX, id=doc_id)
        except NotFoundError:
            return None

    def _audit_for(src: dict) -> dict | None:
        inv = src.get("investigation_id")
        if not inv:
            return None
        r = es.search(index=AUDIT_IDX, size=1, sort=[{"@timestamp": "desc"}],
                      query={"bool": {"filter": [{"term": {"investigation_id.keyword": inv}}]}})
        hits = r["hits"]["hits"]
        return hits[0]["_source"] if hits else None

    def _trace_for(src: dict) -> dict | None:
        inv = src.get("investigation_id")
        if not inv:
            return None
        try:
            r = es.search(index=TRACES_IDX, size=1, sort=[{"@timestamp": "desc"}],
                          query={"bool": {"filter": [{"term": {"investigation_id.keyword": inv}}]}})
        except Exception:
            return None   # indexul lipseste sau cheia n-are drept: pagina merge si fara urma
        hits = r["hits"]["hits"]
        return hits[0]["_source"] if hits else None

    @app.get("/v/{doc_id}", response_class=HTMLResponse)
    def detail(request: Request, doc_id: str, error: str | None = None):
        if not _authed(request):
            return _to_login()
        doc = _load(doc_id)
        if doc is None:
            return _render(request, "notfound", status_code=404)
        src = doc["_source"]
        return _render(request, "detail", doc_id=doc_id, v=src, audit=_audit_for(src),
                       trace=_trace_for(src),
                       if_attack=outcome(src, "attack"), if_benign=outcome(src, "benign"),
                       error=error)

    @app.post("/v/{doc_id}/label")
    def label(request: Request, doc_id: str, ground_truth: str = Form(""),
              notes: str = Form(""), csrf: str = Form(""), source: str = Form("all")):
        if not _authed(request):
            return _to_login()
        if not _csrf_ok(request, csrf):
            return Response("CSRF invalid", status_code=403)
        try:
            lab = LabelInput(doc_id=doc_id, ground_truth=ground_truth, notes=notes)
        except ValidationError:
            return Response("Eticheta invalida", status_code=400)
        doc = _load(lab.doc_id)
        if doc is None:
            return _render(request, "notfound", status_code=404)
        fields = build_label_update(doc["_source"], lab, datetime.now(timezone.utc))
        try:
            W.update_verdict_label(es, lab.doc_id, fields, seq_no=doc["_seq_no"],
                                   primary_term=doc["_primary_term"])
        except ConflictError:
            return RedirectResponse(f"/v/{lab.doc_id}?error=conflict", status_code=303)
        # Urmatorul neetichetat din aceeasi sursa, ca omul sa lucreze in sir.
        source = source if source in SOURCES else "all"
        nxt = es.search(index=VERDICTS_IDX, size=1, sort=[{"@timestamp": "desc"}],
                        query=_list_query("unlabeled", source))["hits"]["hits"]
        return RedirectResponse(f"/v/{nxt[0]['_id']}" if nxt else "/", status_code=303)

    # ---------------- cazuri (plann.md A1): coada omului; inchiderea doar de aici ----------------

    def _cases_es():
        return C.client() or es

    @app.get("/cases", response_class=HTMLResponse)
    def case_list(request: Request, state: str = "escalated"):
        if not _authed(request):
            return _to_login()
        state = state if state in {s.value for s in C.CaseState} | {"all"} else "escalated"
        q = {"match_all": {}} if state == "all" else {"term": {"state": state}}
        try:
            r = _cases_es().search(index=C.INDEX, size=PAGE_SIZE, query=q,
                                   sort=[{"updated_at": "desc"}], track_total_hits=True)
        except Exception:
            return _render(request, "cases", rows=[], total=0, state=state, error="indexul soc-cases lipseste")
        rows = [dict(h["_source"], _id=h["_id"]) for h in r["hits"]["hits"]]
        return _render(request, "cases", rows=rows, total=r["hits"]["total"]["value"], state=state,
                       reasons=[x.value for x in C.CloseReason], error=None)

    @app.post("/cases/{case_id}/close")
    def case_close(request: Request, case_id: str, reason: str = Form(""), notes: str = Form(""),
                   csrf: str = Form("")):
        if not _authed(request):
            return _to_login()
        if not _csrf_ok(request, csrf):
            return Response("CSRF invalid", status_code=403)
        if not re.match(C.CHAIN_ID_RE, case_id):
            return Response("caz invalid", status_code=400)
        try:
            why = C.CloseReason(reason)
        except ValueError:
            return Response("motiv invalid", status_code=400)
        ces = _cases_es()
        rec = C.load(ces, case_id)
        if rec is None:
            return _render(request, "notfound", status_code=404)
        C.save(ces, C.close_by_human(rec, why, notes, datetime.now(timezone.utc)))
        return RedirectResponse("/cases", status_code=303)

    # ---------------- faza 24: grupuri (soc-buckets) ----------------

    def _user(request: Request) -> str:
        return request.session.get("user") or LEGACY_USER

    def _vote(user: str, lab: BucketLabelInput) -> tuple[list[str], list[str]]:
        """Votul unui om autentificat pe grupuri. Intoarce (votate, negasite)."""
        now = datetime.now(timezone.utc)
        done, missing = [], []
        for bid in lab.bucket_ids:
            doc = W.add_bucket_vote(les, bid, build_bucket_vote(user, lab.label, lab.notes, now))
            if doc is None:
                missing.append(bid)
                continue
            done.append(bid)
            if lab.label == "attack":
                try:   # retrogradarea imediata: attack pe un grup inchis de cascada
                    on_attack_label(doc.get("pipeline"), doc, "attack")
                except Exception:  # noqa: BLE001 — votul e scris; controlorul il prinde si la ora
                    pass
        return done, missing

    # ---- faza 27: configurarea, modelele si cifrele unui pipeline (doar citire) ----

    def _cfg():
        if pipelines_cfg is not None:
            return pipelines_cfg
        try:
            return PL.load()
        except Exception:  # noqa: BLE001 — configurare lipsa/invalida: paginile arata ca nu exista pipeline-uri
            return None

    def _root() -> Path:
        return models_root if models_root is not None else M.models_dir()

    def _manifest() -> dict:
        try:
            return M.load_manifest(_root())
        except Exception:  # noqa: BLE001 — manifest stricat: fara modele in pagina, nu eroare 500
            return M.empty_manifest()

    def _current_model(manifest: dict, pid: str):
        """Modelul curent al pipeline-ului (activ, altfel cel din umbra) si artefactul lui verificat."""
        rec = M.in_state(manifest, pid, ModelState.ACTIVE) or M.in_state(manifest, pid, ModelState.SHADOW)
        if rec is None:
            return None, None
        try:
            return rec, M.load_artifact(_root(), pid, rec.model_hash)
        except Exception:  # noqa: BLE001 — artefact lipsa sau cu hash gresit: nu se foloseste
            return rec, None

    def _kb_cached(cache: dict, manifest: dict, pid: str) -> dict[str, str]:
        if pid not in cache:
            cache[pid] = FS.kb_of(_current_model(manifest, pid)[1])
        return cache[pid]

    def _decorate(rows: list[dict], user: str) -> list[dict]:
        """Starea, acordul analistilor si (doar pe grupurile votate de omul curent) decizia sistemului."""
        manifest, cache = _manifest(), {}
        for d in rows:
            d["_state"] = FS.bucket_state(d, _kb_cached(cache, manifest, str(d.get("pipeline"))))
            d["_ags"] = FS.agreement_score(d.get("votes"))
            d["_voted"] = BK.user_voted(d, user)
        return rows

    def _last_metrics(pid: str) -> dict | None:
        try:
            r = les.search(index=METRICS_IDX, size=1, sort=[{"@timestamp": "desc"}],
                           query={"bool": {"filter": [{"term": {"type.keyword": "cascade_metrics"}},
                                                      {"term": {"pipeline": pid}}]}})
            hits = r["hits"]["hits"]
            return hits[0]["_source"] if hits else None
        except Exception:  # noqa: BLE001 — fara drept sau fara index: pagina merge fara aceste cifre
            return None

    def _overview(p, with_metrics: bool = True) -> dict:
        manifest = _manifest()
        try:
            docs = BK.listing(les, p.id, "all")
            error = None
        except Exception:  # noqa: BLE001
            docs, error = [], "indexul soc-buckets lipseste"
        docs = [d for d in docs if d.get("dp_version") == p.decision_points_version]
        rec, art = _current_model(manifest, p.id)
        kb = FS.kb_of(art)
        cov = FS.coverage(docs, kb)
        m = _last_metrics(p.id) if with_metrics else None
        casc = (m or {}).get("cascade") or {}
        modes = [(d.get("system") or {}).get("mode") for d in docs if (d.get("system") or {}).get("mode")]
        active = M.in_state(manifest, p.id, ModelState.ACTIVE)
        shadow = M.in_state(manifest, p.id, ModelState.SHADOW)
        models = sorted(M.records(manifest, p.id), key=lambda r: (r.trained_at, r.model_hash), reverse=True)
        return {"p": p, "error": error, "cov": cov, "cc": FS.changed_confirmed(docs),
                "agreement": FS.agreement_distribution(docs), "analysts": FS.analysts(docs),
                "metrics": m, "matrix": casc.get("matrix"), "per_class": {k: casc.get(k) for k in ("attack", "benign")},
                "accuracy": FS.accuracy(casc.get("matrix")), "steps": (m or {}).get("steps") or {},
                "blockers": (m or {}).get("blockers"), "retrain_blockers": FS.retrain_blockers(docs, kb),
                "time_saved": FS.time_saved_minutes(cov["cascade_closed"], minutes_per_case),
                "minutes_per_case": minutes_per_case, "models": models, "current": rec,
                "active": active, "shadow": shadow, "kb_size": len(kb),
                "mode": modes[0] if modes else None,
                "status": "activ" if active else "in umbra" if shadow else "neantrenat",
                "transitions": [t for t in manifest.get("transitions", []) if t.get("pipeline") == p.id][-10:][::-1]}

    def _is_admin(request: Request) -> bool:
        return _user(request) in admins

    @app.get("/pipelines", response_class=HTMLResponse)
    def pipeline_list(request: Request):
        if not _authed(request):
            return _to_login()
        cfg = _cfg()
        rows = [_overview(p) for p in cfg.pipelines] if cfg else []
        return _render(request, "pipelines", rows=rows,
                       error=None if cfg else "config/pipelines.yml lipseste sau e invalid")

    @app.get("/p/{pid}", response_class=HTMLResponse)
    def pipeline_overview(request: Request, pid: str, msg: str = ""):
        if not _authed(request):
            return _to_login()
        cfg = _cfg()
        p = PL.by_id(cfg, pid) if cfg and re.fullmatch(PIPELINE_RE, pid) else None
        if p is None:
            return _render(request, "notfound", status_code=404)
        return _render(request, "pipeline", o=_overview(p),
                       msg=msg if msg in ("antrenat", "revenit", "esuat") else "")

    @app.post("/p/{pid}/train")
    def pipeline_train(request: Request, pid: str, csrf: str = Form("")):
        if not _authed(request):
            return _to_login()
        if not _csrf_ok(request, csrf):
            return Response("CSRF invalid", status_code=403)
        if not _is_admin(request):
            return Response("doar administratorii", status_code=403)
        cfg = _cfg()
        if not (cfg and re.fullmatch(PIPELINE_RE, pid) and PL.by_id(cfg, pid)):
            return _render(request, "notfound", status_code=404)
        try:
            train(pid)
            msg = "antrenat"
        except Exception:  # noqa: BLE001
            msg = "esuat"
        return RedirectResponse(f"/p/{pid}?msg={msg}", status_code=303)

    @app.post("/p/{pid}/rollback")
    def pipeline_rollback(request: Request, pid: str, model_hash: str = Form(""), csrf: str = Form("")):
        """Revenirea la un model care a mai fost activ (aceeasi comanda ca tier3.py --model-revenire).
        Nu ocoleste controlorul: acesta retrogradeaza modelul la urmatoarea rulare daca e cazul."""
        if not _authed(request):
            return _to_login()
        if not _csrf_ok(request, csrf):
            return Response("CSRF invalid", status_code=403)
        if not _is_admin(request):
            return Response("doar administratorii", status_code=403)
        cfg = _cfg()
        if not (cfg and re.fullmatch(PIPELINE_RE, pid) and PL.by_id(cfg, pid)):
            return _render(request, "notfound", status_code=404)
        if not re.fullmatch(HASH_RE, model_hash):
            return Response("model invalid", status_code=400)
        try:
            rollback(pid, model_hash)
            msg = "revenit"
        except Exception:  # noqa: BLE001 — model necunoscut, niciodata activ sau hash nepotrivit
            msg = "esuat"
        return RedirectResponse(f"/p/{pid}?msg={msg}", status_code=303)

    @app.get("/buckets", response_class=HTMLResponse)
    def bucket_queue(request: Request, pipeline: str = "", view: str = "queue"):
        if not _authed(request):
            return _to_login()
        pipeline = pipeline if re.fullmatch(PIPELINE_RE, pipeline or "") else ""
        view = view if view in BK.VIEWS else "queue"
        try:
            # coada = ordinea data de cod (incertitudine x volum); celelalte vederi = cele mai recente
            rows = (BK.queue(les, pipeline or None) if view == "queue"
                    else BK.listing(les, pipeline or None, view, size=200))
        except Exception:
            return _render(request, "buckets", rows=[], pipeline=pipeline, view_name=view,
                           error="indexul soc-buckets lipseste")
        return _render(request, "buckets", rows=_decorate(rows, _user(request)), pipeline=pipeline,
                       view_name=view, error=None)

    @app.get("/b/{bucket_id}", response_class=HTMLResponse)
    def bucket_detail(request: Request, bucket_id: str):
        if not _authed(request):
            return _to_login()
        doc = BK.load(les, bucket_id) if BK.valid_id(bucket_id) else None
        if doc is None:
            return _render(request, "notfound", status_code=404)
        voted = BK.user_voted(doc, _user(request))
        manifest = _manifest()
        rec, art = _current_model(manifest, str(doc.get("pipeline")))
        explain = None
        if voted and art is not None and art.get("dp_version") == doc.get("dp_version"):
            try:   # explicatia: contributia fiecarui punct de decizie + cele mai apropiate grupuri invatate
                explain = classifier.predict(art, doc.get("values") or {}, rec.model_hash)
            except Exception:  # noqa: BLE001
                explain = None
        return _render(request, "bucket", b=doc, voted=voted,
                       # verdictul sistemului si voturile celorlalti: ascunse pana la votul omului curent
                       system=doc.get("system") if voted else None,
                       votes=doc.get("votes") if voted else None,
                       state=FS.bucket_state(doc, FS.kb_of(art)), ags=FS.agreement_score(doc.get("votes")),
                       explain=explain, model=rec)

    @app.post("/b/{bucket_id}/override")
    def bucket_override(request: Request, bucket_id: str, label: str = Form(""), notes: str = Form(""),
                        csrf: str = Form("")):
        """Decizia asteptata: un administrator fixeaza (sau scoate, label=clear) decizia finala a
        grupului peste votul majoritar. E tot eticheta umana; se vede cine si cand a pus-o."""
        if not _authed(request):
            return _to_login()
        if not _csrf_ok(request, csrf):
            return Response("CSRF invalid", status_code=403)
        if not _is_admin(request):
            return Response("doar administratorii", status_code=403)
        if not BK.valid_id(bucket_id) or label not in ("attack", "benign", "clear"):
            return Response("Eticheta invalida", status_code=400)
        now = datetime.now(timezone.utc)
        try:
            ov = None if label == "clear" else build_bucket_override(
                _user(request), label, BucketLabelInput(bucket_ids=[bucket_id], label=label, notes=notes).notes, now)
        except (ValidationError, ValueError):
            return Response("Eticheta invalida", status_code=400)
        doc = W.set_bucket_override(les, bucket_id, ov, at=now)
        if doc is None:
            return _render(request, "notfound", status_code=404)
        if label == "attack":
            try:   # aceeasi retrogradare imediata ca la vot
                on_attack_label(doc.get("pipeline"), doc, "attack")
            except Exception:  # noqa: BLE001
                pass
        return RedirectResponse(f"/b/{bucket_id}", status_code=303)

    def _next_in_queue(after: str) -> str:
        try:
            rows = [r for r in BK.queue(les, None, size=5) if r.get("bucket_id") != after]
        except Exception:
            rows = []
        return f"/b/{rows[0]['bucket_id']}" if rows else "/buckets"

    @app.post("/b/{bucket_id}/label")
    def bucket_label(request: Request, bucket_id: str, label: str = Form(""), notes: str = Form(""),
                     csrf: str = Form("")):
        if not _authed(request):
            return _to_login()
        if not _csrf_ok(request, csrf):
            return Response("CSRF invalid", status_code=403)
        try:
            lab = BucketLabelInput(bucket_ids=[bucket_id], label=label, notes=notes)
        except ValidationError:
            return Response("Eticheta invalida", status_code=400)
        done, _missing = _vote(_user(request), lab)
        if not done:
            return _render(request, "notfound", status_code=404)
        return RedirectResponse(_next_in_queue(bucket_id), status_code=303)

    @app.post("/buckets/label")
    async def bucket_bulk(request: Request):
        if not _authed(request):
            return _to_login()
        form = await request.form()
        if not _csrf_ok(request, str(form.get("csrf") or "")):
            return Response("CSRF invalid", status_code=403)
        try:
            lab = BucketLabelInput(bucket_ids=[str(x) for x in form.getlist("bucket_ids")],
                                   label=str(form.get("label") or ""), notes=str(form.get("notes") or ""))
        except ValidationError:
            return Response("Eticheta invalida", status_code=400)
        _vote(_user(request), lab)
        return RedirectResponse("/buckets", status_code=303)

    # ---------------- API JSON (token; fara cookie, deci fara CSRF) ----------------

    def _api_user(request: Request) -> str | None:
        auth = request.headers.get("authorization") or ""
        # Faza 27: si antetul folosit de clientii Arcanna (acelasi token, acelasi hash in soc.env).
        alt = (request.headers.get("x-arcanna-api-key") or "").strip()
        if not (auth.lower().startswith("bearer ") or alt) or _throttled(request):
            return None
        tok = auth[7:].strip() if auth.lower().startswith("bearer ") else alt
        user = api_tokens.get(hashlib.sha256(tok.encode()).hexdigest()) if tok else None
        if user is None:
            _fail(request)
        return user

    def _denied() -> JSONResponse:
        return JSONResponse({"error": "neautentificat"}, status_code=401)

    @app.post("/api/feedback")
    async def api_feedback(request: Request):
        user = _api_user(request)
        if user is None:
            return _denied()
        try:
            body = await request.json()
            lab = BucketLabelInput.model_validate(body if isinstance(body, dict) else {})
        except Exception:
            return JSONResponse({"error": "cerere invalida"}, status_code=400)
        done, missing = _vote(user, lab)
        return JSONResponse({"voted": done, "missing": missing, "user": user})

    @app.post("/api/train")
    async def api_train(request: Request):
        user = _api_user(request)
        if user is None:
            return _denied()
        try:
            body = await request.json()
        except Exception:
            body = {}
        pid = (body or {}).get("pipeline") if isinstance(body, dict) else None
        if pid is not None and not re.fullmatch(r"[a-z][a-z0-9_]{0,39}", str(pid)):
            return JSONResponse({"error": "pipeline invalid"}, status_code=400)
        try:
            rep = train(pid)
        except Exception as e:
            return JSONResponse({"error": f"antrenare esuata: {type(e).__name__}"}, status_code=500)
        return JSONResponse({"requested_by": user, "report": rep}, status_code=200)

    @app.get("/api/decision/{bucket_id}")
    def api_decision(request: Request, bucket_id: str):
        if _api_user(request) is None:
            return _denied()
        doc = BK.load(les, bucket_id) if BK.valid_id(bucket_id) else None
        if doc is None:
            return JSONResponse({"error": "grup inexistent"}, status_code=404)
        return JSONResponse({k: doc.get(k) for k in (
            "bucket_id", "pipeline", "dp_version", "values", "count", "first_seen", "last_seen",
            "consensus", "votes_attack", "votes_benign", "system", "cascade_closed", "control_samples")})

    # ---------------- faza 27: API cu aceleasi cai ca al Arcanna (job = pipeline) ----------------
    # Feedback-ul e pe GRUP (unitatea de decizie), iar omul e cel al tokenului, nu un camp din cerere.

    def _job(pid: str):
        cfg = _cfg()
        return PL.by_id(cfg, pid) if cfg and re.fullmatch(PIPELINE_RE, pid or "") else None

    def _job_view(p) -> dict:
        o = _overview(p, with_metrics=False)
        return {"job_id": p.id, "title": p.id, "description": p.description, "type": "decision_intelligence",
                "status": o["status"], "cascade_mode": o["mode"], "labels": list(FS.LABELS),
                "rules": list(p.rules), "decision_points": list(p.decision_points),
                "decision_points_version": p.decision_points_version, "decision_source": p.decision_source,
                "active_model_id": o["active"].model_hash if o["active"] else None,
                "shadow_model_id": o["shadow"].model_hash if o["shadow"] else None,
                "total_buckets": o["cov"]["buckets"], "total_events": o["cov"]["alerts"]}

    @app.get("/api/v1/jobs")
    @app.get("/api/v1/jobs/")
    def api_jobs(request: Request):
        if _api_user(request) is None:
            return _denied()
        cfg = _cfg()
        return JSONResponse([_job_view(p) for p in cfg.pipelines] if cfg else [])

    @app.get("/api/v1/jobs/{job_id}")
    def api_job(request: Request, job_id: str):
        if _api_user(request) is None:
            return _denied()
        p = _job(job_id)
        return JSONResponse(_job_view(p)) if p else JSONResponse({"error": "pipeline inexistent"}, status_code=404)

    @app.get("/api/v1/jobs/{job_id}/labels")
    def api_job_labels(request: Request, job_id: str):
        if _api_user(request) is None:
            return _denied()
        return (JSONResponse(list(FS.LABELS)) if _job(job_id)
                else JSONResponse({"error": "pipeline inexistent"}, status_code=404))

    @app.post("/api/v1/jobs/{job_id}/train")
    def api_job_train(request: Request, job_id: str):
        user = _api_user(request)
        if user is None:
            return _denied()
        if _job(job_id) is None:
            return JSONResponse({"error": "pipeline inexistent"}, status_code=404)
        try:
            rep = train(job_id)
        except Exception as e:
            return JSONResponse({"error": f"antrenare esuata: {type(e).__name__}"}, status_code=500)
        return JSONResponse({"requested_by": user, "report": rep})

    def _bucket_for(job_id: str, bucket_id: str) -> dict | None:
        doc = BK.load(les, bucket_id) if (_job(job_id) and BK.valid_id(bucket_id)) else None
        return doc if doc and doc.get("pipeline") == job_id else None

    def _bucket_view(doc: dict) -> dict:
        sysv = doc.get("system") or {}
        _rec, art = _current_model(_manifest(), str(doc.get("pipeline")))
        return {"job_id": doc.get("pipeline"), "bucket_id": doc.get("bucket_id"),
                "result": sysv.get("decision"), "result_label": sysv.get("decision"),
                "confidence_score": sysv.get("confidence"), "outlier": sysv.get("outlier"),
                "bucket_state": FS.bucket_state(doc, FS.kb_of(art)), "consensus": doc.get("consensus"),
                "agreement_score": FS.agreement_score(doc.get("votes")),
                "overwritten": bool(doc.get("override")), "events": doc.get("count"),
                "cascade_step": sysv.get("step"), "model_id": sysv.get("model_hash")}

    @app.get("/api/v1/buckets/{job_id}/{bucket_id}")
    def api_bucket(request: Request, job_id: str, bucket_id: str):
        if _api_user(request) is None:
            return _denied()
        doc = _bucket_for(job_id, bucket_id)
        return JSONResponse(_bucket_view(doc)) if doc else JSONResponse({"error": "grup inexistent"}, status_code=404)

    @app.put("/api/v1/buckets/{job_id}/{bucket_id}/feedback")
    async def api_bucket_feedback(request: Request, job_id: str, bucket_id: str):
        user = _api_user(request)
        if user is None:
            return _denied()
        try:
            body = await request.json()
            body = body if isinstance(body, dict) else {}
            lab = BucketLabelInput(bucket_ids=[bucket_id], label=body.get("feedback"),
                                   notes=str(body.get("notes") or ""))
        except Exception:
            return JSONResponse({"error": "cerere invalida"}, status_code=400)
        if _bucket_for(job_id, bucket_id) is None:
            return JSONResponse({"error": "grup inexistent"}, status_code=404)
        done, _missing = _vote(user, lab)
        return JSONResponse({"status": "ok" if done else "missing", "user": user, "bucket_id": bucket_id})

    @app.post("/api/v2/metrics/job")
    async def api_metrics_job(request: Request):
        if _api_user(request) is None:
            return _denied()
        try:
            body = await request.json()
            p = _job(str(body.get("job_id") or "")) if isinstance(body, dict) else None
        except Exception:
            p = None
        if p is None:
            return JSONResponse({"error": "pipeline inexistent"}, status_code=404)
        o = _overview(p)
        pc = o["per_class"]
        return JSONResponse({
            "job_id": p.id, "confusion_matrix": o["matrix"], "overall_accuracy": o["accuracy"],
            "metrics_per_decision": pc, "time_saved_minutes": o["time_saved"],
            "active_model_id": o["active"].model_hash if o["active"] else None,
            "all_model_ids": [r.model_hash for r in o["models"]],
            "total_events": o["cov"]["alerts"], "total_buckets": o["cov"]["buckets"],
            "total_buckets_in_knowledge_base": o["kb_size"],
            "total_buckets_with_consensus": o["cov"]["decided"],
            "total_events_with_consensus": o["cov"]["decided_alerts"],
            "changed_consensus_after_training": o["cov"]["states"]["analyzed_with_updates"],
            "confirmed_decisions": o["cc"]["confirmed"], "changed_decisions": o["cc"]["changed"],
            "bucket_states": o["cov"]["states"], "agreement_score_mean": o["agreement"]["mean"],
            "metrics_at": (o["metrics"] or {}).get("@timestamp")})

    return app


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default=os.environ.get("LABEL_UI_HOST", "192.168.10.121"))
    ap.add_argument("--port", type=int, default=8088)
    ap.add_argument("--hash-parola", metavar="NUME", help="intrarea LABEL_UI_USERS pentru NUME")
    ap.add_argument("--token-nou", metavar="NUME", help="token API nou pentru NUME")
    args = ap.parse_args()
    if args.hash_parola or args.token_nou:
        name = args.hash_parola or args.token_nou
        if not USER_RE.match(name):
            print("nume invalid (litere mici, cifre, . _ -)")
            return 1
        if args.hash_parola:
            import getpass
            pw = getpass.getpass("parola: ")
            if len(pw) < MIN_PASSWORD_LEN or pw != getpass.getpass("din nou: "):
                print(f"parolele difera sau au sub {MIN_PASSWORD_LEN} caractere")
                return 1
            print(f"{name}:{hash_password(pw)}")
            return 0
        tok = secrets.token_urlsafe(32)
        # Tokenul se afiseaza O SINGURA DATA, omului care l-a cerut; in soc.env intra doar hash-ul.
        print(f"token (pastreaza-l, nu se mai afiseaza): {tok}")
        print(f"intrare LABEL_UI_API_TOKENS: {name}:{hashlib.sha256(tok.encode()).hexdigest()}")
        return 0
    import uvicorn
    uvicorn.run(create_app(), host=args.host, port=args.port,
                server_header=False, proxy_headers=False, access_log=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

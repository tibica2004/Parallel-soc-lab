"""Faza 29 (waf-generare): un Elasticsearch FALS in memorie pentru testele WAF (fara retea).

Intelege doar ce folosesc tier3/waf.py, store/waf_rules.py si store/writer.py: get, index (create /
if_seq_no), search (ids, bool cu filter/should/must_not, term/terms/range/exists/match_phrase, sort,
agregari max/terms), count. Orice alt tip de interogare ridica AssertionError: asa se vede si o
interogare care nu ar fi parametrizata (principiul 3)."""
from __future__ import annotations

import fnmatch
import itertools
from datetime import datetime


def _err(cls_name: str, status: int):
    import elasticsearch
    cls = getattr(elasticsearch, cls_name)
    return cls(cls_name, meta=type("M", (), {"status": status})(), body={})


def _get(doc, path):
    if path in doc:
        return doc[path]
    cur = doc
    for p in path.split("."):
        if not isinstance(cur, dict):
            return None
        cur = cur.get(p)
    return cur


def _vals(doc, field):
    v = _get(doc, field[:-8] if field.endswith(".keyword") else field)
    if v is None:
        return []
    return v if isinstance(v, list) else [v]


def _cmp(a):
    if isinstance(a, (int, float)):
        return a
    try:
        return datetime.fromisoformat(str(a).replace("Z", "+00:00")).timestamp()
    except ValueError:
        return str(a)


def match(doc, q) -> bool:
    if not q:
        return True
    (k, v), = q.items()
    if k == "bool":
        allowed = {"filter", "must", "should", "must_not", "minimum_should_match"}
        assert set(v) <= allowed, v
        req = list(v.get("filter", [])) + list(v.get("must", []))
        if not all(match(doc, x) for x in req):
            return False
        if any(match(doc, x) for x in v.get("must_not", [])):
            return False
        sh = v.get("should", [])
        if sh:
            msm = v.get("minimum_should_match", 0 if req else 1)
            return sum(match(doc, x) for x in sh) >= msm
        return True
    if k == "term":
        (f, val), = v.items()
        return val in _vals(doc, f)
    if k == "terms":
        (f, vals), = v.items()
        assert isinstance(vals, list)
        return any(x in vals for x in _vals(doc, f))
    if k == "range":
        (f, r), = v.items()
        xs = _vals(doc, f)
        if not xs:
            return False
        x = _cmp(xs[0])
        return all({"gte": x >= _cmp(b), "lte": x <= _cmp(b), "gt": x > _cmp(b), "lt": x < _cmp(b)}[op]
                   for op, b in r.items())
    if k == "exists":
        return bool(_vals(doc, v["field"]))
    if k == "match_phrase":
        (f, phrase), = v.items()
        return any(phrase.lower() in str(x).lower() for x in _vals(doc, f))
    raise AssertionError(f"interogare neasteptata: {k}")


class FakeES:
    def __init__(self):
        self.data: dict[str, dict[str, list]] = {}      # index -> id -> [source, seq_no]
        self.seq = itertools.count(1)
        self.ids = itertools.count(1)
        self.writes: list[tuple[str, str, str]] = []    # (index, id, fel)
        self.searches: list[tuple[str, dict]] = []
        self.conflict_next: set[str] = set()            # id-uri care primesc un conflict la urmatoarea scriere

    # ---- ajutoare pentru teste ----
    def put(self, index, doc, id=None):
        id = id or f"doc{next(self.ids):06d}"
        self.data.setdefault(index, {})[id] = [dict(doc), next(self.seq)]
        return id

    def docs(self, index):
        return {i: d for i, (d, _) in self.data.get(index, {}).items()}

    def _indices(self, pattern):
        return [n for n in self.data if fnmatch.fnmatch(n, pattern)]

    # ---- API ----
    def get(self, index, id):
        got = self.data.get(index, {}).get(id)
        if got is None:
            raise _err("NotFoundError", 404)
        return {"_index": index, "_id": id, "_source": dict(got[0]), "_seq_no": got[1], "_primary_term": 1}

    def index(self, index, document, id=None, op_type=None, if_seq_no=None, if_primary_term=None,
              refresh=None):
        assert "*" not in index
        id = id or f"auto{next(self.ids):06d}"
        cur = self.data.get(index, {}).get(id)
        if id in self.conflict_next:
            self.conflict_next.discard(id)
            raise _err("ConflictError", 409)
        if op_type == "create" and cur is not None:
            raise _err("ConflictError", 409)
        if if_seq_no is not None and (cur is None or cur[1] != if_seq_no or if_primary_term != 1):
            raise _err("ConflictError", 409)
        self.data.setdefault(index, {})[id] = [dict(document), next(self.seq)]
        self.writes.append((index, id, "create" if op_type == "create" else
                            "cond" if if_seq_no is not None else "blind"))
        return {"_id": id, "result": "created"}

    def _hits(self, index, query):
        out = []
        for n in self._indices(index):
            for i, (d, s) in self.data[n].items():
                if query and "ids" in query:
                    if i in query["ids"]["values"]:
                        out.append((n, i, d, s))
                elif match(d, query):
                    out.append((n, i, d, s))
        return out

    def search(self, index, query=None, size=10, sort=None, source=None, aggs=None,
               seq_no_primary_term=False, track_total_hits=None, **kw):
        self.searches.append((index, query))
        hits = self._hits(index, query)
        for s in reversed(sort or []):
            (f, o), = s.items()
            o = o if isinstance(o, str) else o.get("order", "asc")
            hits.sort(key=lambda h: (_cmp((_vals(h[2], f) or [0])[0])), reverse=o == "desc")
        res = {"hits": {"total": {"value": len(hits)}, "hits": [
            {"_index": n, "_id": i, "_source": dict(d), **({"_seq_no": s, "_primary_term": 1} if seq_no_primary_term else {})}
            for n, i, d, s in hits[:size]]}}
        if aggs:
            res["aggregations"] = {}
            for name, a in aggs.items():
                if "max" in a:
                    xs = [x for h in hits for x in _vals(h[2], a["max"]["field"]) if isinstance(x, (int, float))]
                    res["aggregations"][name] = {"value": max(xs) if xs else None}
                elif "terms" in a:
                    cnt: dict = {}
                    for h in hits:
                        for x in _vals(h[2], a["terms"]["field"]):
                            cnt[x] = cnt.get(x, 0) + 1
                    res["aggregations"][name] = {"buckets": [{"key": k, "doc_count": c} for k, c in cnt.items()]}
                else:
                    raise AssertionError(a)
        return res

    def count(self, index, query=None):
        return {"count": len(self._hits(index, query))}

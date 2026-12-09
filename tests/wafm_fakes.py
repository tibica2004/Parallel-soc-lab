"""Faza 33: date si dubluri comune testelor emitatorului WAF (tests/test_wafm_*.py).

Alertele au forma documentelor din .alerts-security.alerts-* (campuri Kibana PLATE `kibana.alert.*`,
ECS imbricat), verdictele forma din verdicts-history. FakeES intelege doar interogarile pe care le
face emitatorul (bool/filter cu term / range, ids), nimic altceva: o interogare noua il face sa cada.
"""
from __future__ import annotations

import copy
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

from elasticlab.contracts import waf_decision as WD

NOW = datetime(2026, 12, 9, 12, 0, 0, tzinfo=timezone.utc)
ALERTS_INDEX = ".internal.alerts-security.alerts-default-000001"


def iso(dt: datetime) -> str:
    return dt.isoformat()


def sqli_alert(*, at: datetime = NOW - timedelta(minutes=5), host: str = "Srv-Web1",
               ip: str = "203.0.113.7", query: str = "p=1%27%20UNION%20SELECT%201--&lang=ro") -> dict:
    return {"@timestamp": iso(at + timedelta(seconds=30)),
            "kibana.alert.original_time": iso(at),
            "kibana.alert.rule.rule_id": "soc-web-sqli-attempt",
            "kibana.alert.rule.name": "SOC - incercare de injectie SQL",
            "host": {"name": host}, "source": {"ip": ip},
            "url": {"domain": "srv1.licenta.dev", "path": "/index.php", "query": query,
                    "original": f"/index.php?{query}"},
            "http": {"request": {"method": "get"}, "response": {"status_code": 200}},
            "user_agent": {"original": "sqlmap/1.8.11#stable (https://sqlmap.org)"}}


def modsec_alert(*, at: datetime = NOW - timedelta(minutes=4), blocked: bool = False) -> dict:
    head = ("ModSecurity: Access denied with code 403 (phase 2)." if blocked
            else "ModSecurity: Warning. detected XSS using libinjection.")
    msg = (f'[client 198.51.100.23:51432] {head} [file "/etc/modsecurity/crs/REQUEST-941.conf"] '
           '[id "941100"] [msg "XSS Attack Detected via libinjection"] [data "Matched Data: XSS data '
           'found within ARGS:q: <script>"] [id "949110"] [hostname "srv1.licenta.dev"] '
           '[uri "/search.php"] [unique_id "aaa"]')
    return {"@timestamp": iso(at), "kibana.alert.rule.rule_id": "soc-modsec-anomaly",
            "kibana.alert.rule.name": "SOC - anomalie ModSecurity",
            "host": {"name": "srv-web1"}, "message": msg}


def process_alert(*, at: datetime = NOW - timedelta(minutes=6)) -> dict:
    """O alerta care nu e web (proces): nu produce decizie."""
    return {"@timestamp": iso(at), "kibana.alert.rule.rule_id": "soc-proc-webshell-child",
            "kibana.alert.rule.name": "SOC - copil al serverului web", "host": {"name": "srv-web1"},
            "process": {"name": "sh"}}


def verdict(*, at: datetime = NOW - timedelta(minutes=2), classification: str = "malicious",
            confidence: int = 93, path: str = "fast", action: str = "escalate_human",
            alerts: tuple[str, ...] = ("a-sqli-1",), cascade: dict | None = None,
            bucket: str | None = "b-web-sqli-srv-web1", **extra) -> dict:
    v = {"@timestamp": iso(at), "classification": classification, "confidence": confidence,
         "source_path": path, "proposed_action": action,
         "evidence_refs": [{"index": ALERTS_INDEX, "doc_id": a} for a in alerts],
         "mitre_techniques": ["T1190"], "narrative": "Text liber al modelului: NU intra in decizie."}
    if bucket is not None:
        v["bucket_id"] = bucket
    if cascade is not None:
        v["cascade"] = cascade
    v.update(extra)
    return v


def human_label(v: dict, label: str, at: datetime) -> dict:
    return {**v, "ground_truth": label, "label_source": "human", "labeled_at": iso(at)}


# ------------------------------------------------------------------ schema JSON (validare independenta)

def schema_validator():
    import pytest
    jsonschema = pytest.importorskip("jsonschema")
    schema = json.loads(WD.SCHEMA_FILE.read_text(encoding="utf-8"))
    cls = jsonschema.validators.validator_for(schema)
    cls.check_schema(schema)
    return cls(schema, format_checker=cls.FORMAT_CHECKER)


def assert_schema_valid(body: dict) -> None:
    errs = sorted(schema_validator().iter_errors(body), key=lambda e: list(e.path))
    assert not errs, [f"{list(e.path)}: {e.message}" for e in errs]


# ------------------------------------------------------------------ Elasticsearch fals

def _get(doc: dict, field: str):
    if field in doc:
        return doc[field]
    cur = doc
    for p in field.split("."):
        if not isinstance(cur, dict):
            return None
        cur = cur.get(p)
    return cur


class FakeES:
    """Doar interogarile emitatorului: verdicts-history (bool/filter: term + range, sort asc) si
    alertele (ids). Inregistreaza cererile; `fail` = exceptia de aruncat la orice cautare."""

    def __init__(self, verdicts: dict[str, dict] | None = None, alerts: dict[str, dict] | None = None):
        self.verdicts = dict(verdicts or {})
        self.alerts = dict(alerts or {})
        self.calls: list[dict] = []
        self.fail: Exception | None = None

    def search(self, *, index: str, size: int, query: dict, sort=None, source=None):
        self.calls.append({"index": index, "size": size, "query": copy.deepcopy(query), "sort": sort})
        if self.fail is not None:
            raise self.fail
        if index == ".alerts-security.alerts-*":
            ids = query["ids"]["values"]
            hits = [{"_id": i, "_index": ALERTS_INDEX, "_source": self.alerts[i]} for i in ids if i in self.alerts]
            return {"hits": {"hits": hits[:size]}}
        assert index == "verdicts-history", index
        assert set(query) == {"bool"} and set(query["bool"]) == {"filter"}, query
        docs = list(self.verdicts.items())
        sort_field = None
        for f in query["bool"]["filter"]:
            if "term" in f:
                (fld, val), = f["term"].items()
                fld = fld.removesuffix(".keyword")
                docs = [(i, d) for i, d in docs if _get(d, fld) == val]
            elif "range" in f:
                (fld, rng), = f["range"].items()
                sort_field = fld
                lo, hi = WD.parse_date(rng["gte"]), WD.parse_date(rng["lte"])
                docs = [(i, d) for i, d in docs
                        if (t := WD.parse_date(_get(d, fld))) is not None and lo <= t <= hi]
            else:
                raise AssertionError(f"filtru neasteptat: {f}")
        assert sort and list(sort[0]) == [sort_field], sort
        docs.sort(key=lambda x: (WD.parse_date(_get(x[1], sort_field)), x[0]))
        return {"hits": {"hits": [{"_id": i, "_index": "verdicts-history", "_source": d} for i, d in docs[:size]]}}


def write_secret(path: Path, text: str, mode: int = 0o600) -> Path:
    path.write_text(text, encoding="ascii")
    path.chmod(mode)
    return path


# ------------------------------------------------------------------ PKI de unica folosinta (openssl)

def make_pki(d: Path) -> dict[str, Path]:
    """CA-ul de test, certificatul serverului (localhost / 127.0.0.1, serverAuth), certificatul de client
    `soc` (CN si SAN DNS = soc, clientAuth, ca la step-ca `clienti-api`) si un client semnat de ALT CA.
    Cheile EC P-256, 0600. Sare testul daca openssl lipseste."""
    import shutil
    import subprocess

    import pytest
    if shutil.which("openssl") is None:
        pytest.skip("openssl lipseste")
    d.mkdir(parents=True, exist_ok=True)

    def run(*args: str) -> None:
        subprocess.run(["openssl", *args], check=True, capture_output=True, cwd=d)

    def key(name: str) -> None:
        run("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", f"{name}.key")
        (d / f"{name}.key").chmod(0o600)

    def ca(name: str) -> None:
        key(name)
        run("req", "-x509", "-new", "-key", f"{name}.key", "-out", f"{name}.crt", "-days", "2",
            "-subj", f"/CN=test {name}", "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign")

    def leaf(name: str, issuer: str, cn: str, san: str, eku: str) -> None:
        key(name)
        run("req", "-new", "-key", f"{name}.key", "-out", f"{name}.csr", "-subj", f"/CN={cn}")
        (d / f"{name}.ext").write_text(f"subjectAltName={san}\nextendedKeyUsage={eku}\n"
                                       "basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\n")
        run("x509", "-req", "-in", f"{name}.csr", "-CA", f"{issuer}.crt", "-CAkey", f"{issuer}.key",
            "-CAcreateserial", "-out", f"{name}.crt", "-days", "1", "-extfile", f"{name}.ext")

    ca("ca")
    ca("rogue-ca")
    leaf("server", "ca", "localhost", "DNS:localhost,IP:127.0.0.1", "serverAuth")
    leaf("client", "ca", "soc", "DNS:soc", "clientAuth")
    leaf("rogue", "rogue-ca", "soc", "DNS:soc", "clientAuth")
    return {n: d / n for n in ("ca.crt", "server.crt", "server.key", "client.crt", "client.key",
                                "rogue.crt", "rogue.key", "rogue-ca.crt")}

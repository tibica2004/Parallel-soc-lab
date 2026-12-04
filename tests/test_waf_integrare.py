"""Faza 29 (integrare): o regula randata de generare (tier3/waf_render) trece prin livrare
(ops/waf_push.build_bundle): fiecare sablon, in umbra si in blocare, cu si fara SHADOW_MODE."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from elasticlab.contracts.waf import WafParams, WafRule, WafState, WafTemplate as T
from elasticlab.ops import waf_conf as C
from elasticlab.ops import waf_push as P
from elasticlab.tier3 import waf_render as R

NOW = datetime(2026, 12, 4, 12, tzinfo=timezone.utc)
PARAMS = {
    T.BLOCK_SRC_IP: WafParams(src_ip="45.33.32.156"),
    T.BLOCK_PATH: WafParams(path="/wp-content/x.php"),
    T.BLOCK_PATH_PREFIX: WafParams(path="/wp-content/uploads/"),
    T.BLOCK_ARG_SQLI: WafParams(path="/index.php", arg="id"),
    T.BLOCK_ARG_XSS: WafParams(path="/index.php", arg="s"),
    T.BLOCK_USER_AGENT: WafParams(user_agent_token="sqlmap"),
    T.RATE_LIMIT_PATH: WafParams(path="/wp-json/", limit_per_min=30),
    T.PROTECT_WP_LOGIN: WafParams(limit_per_min=10),
}


def rule(i: int, t: T, state: WafState) -> WafRule:
    pid = "w" + f"{i:024x}"
    rid = 9_290_000 + i
    text = R.render(t, PARAMS[t], rid, R.mode_for_state(state.value), pid, expires_at=NOW + timedelta(hours=24))
    return WafRule(proposal_id=pid, rule_id=rid, target="srv-web1", template=t, params=PARAMS[t],
                   state=state, created_at=NOW, expires_at=NOW + timedelta(hours=24),
                   approved_by="ana" if state is WafState.ENFORCE else None,
                   rule_text=text, rule_sha256=R.sha256(text))


@pytest.mark.parametrize("shadow", [False, True])
def test_toate_sabloanele_trec_prin_livrare(shadow):
    rules = [rule(i, t, WafState.ENFORCE if i % 2 else WafState.SHADOW) for i, t in enumerate(T, start=1)]
    b = P.build_bundle("srv-web1", rules, serial=1, now=NOW, shadow=shadow)
    C.validate_conf(b.conf_text)
    blocking = C.blocking_ids(b.conf_text)
    if shadow:
        assert not blocking
    else:
        assert set(blocking) == {r.rule_id for r in rules if r.state is WafState.ENFORCE}

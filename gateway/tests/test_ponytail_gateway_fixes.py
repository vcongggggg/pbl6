"""Regression tests for the PBL6 ponytail audit fixes (gateway area, main @ 409d42c).

Fix groups covered:
- #2  fail-closed rule_failed (api/proxy.py)
- #3  Mass Assignment JSON fallback at depth > 32 (rules/mass_assignment.py)
- #4  GraphQL non-string query (protocol_detector.py)
- #5  X-Forwarded-For stamping (services/proxy.py) + minor (a) x-request-id strip
- #14 WAF-mode cache read inline on the async hit (api/proxy.py)
- #15 per-pass scan memoization with identical outcomes (security/engine.py)
- #16 reset_demo_data flushes background logs first (api/dashboard.py)
- minor (b) shared upstream-health helper (services/upstream_health.py)
"""

import json
from unittest.mock import AsyncMock, patch

import httpx
import respx
from fastapi.testclient import TestClient
from httpx import Response

from app.api.proxy import (
    _get_cached_waf_mode,
    _resolve_active_waf_mode,
    get_rate_limiter,
    invalidate_waf_mode_cache,
)
from app.core.config import get_settings
from app.db.models import RequestLog, SecurityEvent, WafConfigModel
from app.db.session import SessionLocal, engine
from app.security.engine import RuleEngine
from app.security.models import AttackType, Severity
from app.security.protocol_detector import ApiProtocol, UniversalPayloadExtractor
from app.security.rules.base import RegexRule
from app.services.proxy import filter_request_headers
from app.services.upstream_health import UpstreamProbeResult, probe_upstream_health

ADMIN_HEADERS = {"X-API-Key": get_settings().admin_api_key}


def _set_waf_mode(mode: str) -> None:
    with SessionLocal() as db:
        cfg = db.query(WafConfigModel).filter(WafConfigModel.key == "waf_mode").first()
        if cfg is None:
            db.add(WafConfigModel(key="waf_mode", value=mode))
        else:
            cfg.value = mode
        db.commit()
    invalidate_waf_mode_cache()


# ---------------------------------------------------------------------------
# #2 — Fail-open rule_failed -> fail-closed BLOCK + SecurityEvent
# ---------------------------------------------------------------------------


@respx.mock
def test_rule_engine_failure_blocks_and_records_event(client: TestClient):
    """inspect_request raising must BLOCK (score forced to block threshold) and record a SecurityEvent."""
    get_rate_limiter().reset()
    _set_waf_mode("ACTIVE_BLOCKING")
    try:
        from app.api.proxy import _rule_engine

        with patch.object(
            _rule_engine, "inspect_request", side_effect=RuntimeError("boom")
        ):
            response = client.post("/api/proxy/api/test", json={"hello": "world"})

        assert response.status_code == 403
        assert response.json()["blocked"] is True
        req_id = response.headers["X-Request-ID"]
        with SessionLocal() as db:
            event = (
                db.query(SecurityEvent)
                .filter(SecurityEvent.request_id == req_id)
                .first()
            )
        assert event is not None
        assert event.attack_type == "RULE_ENGINE_FAILURE"
        assert event.action == "BLOCKED"
        assert (event.risk_score or 0) >= float(get_settings().risk_block_threshold)
        details = json.loads(event.details or "{}")
        assert details.get("rule_engine_failed") is True
    finally:
        _set_waf_mode("MONITOR_ONLY")
        get_rate_limiter().reset()


# ---------------------------------------------------------------------------
# #3 — Mass Assignment JSON fallback (depth > 32)
# ---------------------------------------------------------------------------


def _deep_json(payload: dict, depth: int = 35) -> bytes:
    nested: dict = payload
    for _ in range(depth):
        nested = {"layer": nested}
    return json.dumps(nested).encode("utf-8")


def test_mass_assignment_json_deep_is_admin_true():
    """Depth-35 JSON {"is_admin": true} must hit MASS-001 via the raw_body fallback."""
    engine = RuleEngine()
    result = engine.inspect_request(path="/api/users", body_bytes=_deep_json({"is_admin": True}))
    assert result.is_attack
    assert any(
        m.rule_id == "MASS-001" and m.location_key == "raw_body" for m in result.matches
    )


def test_mass_assignment_json_deep_role_admin():
    """Depth-35 JSON {"role": "admin"} must hit MASS-001 via the raw_body fallback."""
    engine = RuleEngine()
    result = engine.inspect_request(path="/api/users", body_bytes=_deep_json({"role": "admin"}))
    assert result.is_attack
    assert any(m.rule_id == "MASS-001" for m in result.matches)


def test_mass_assignment_json_deep_benign_values_no_match():
    """Benign deep JSON must NOT false-positive on MASS rules."""
    engine = RuleEngine()
    for payload in (
        {"is_admin": False},
        {"is_admin": 0},
        {"role": "user"},
        {"username": "admin"},
        {"permissions": []},
        {"permissions": {}},
        {"account_balance": ""},
        {"account_balance": None},
        {"account_balance": False},
    ):
        result = engine.inspect_request(path="/api/users", body_bytes=_deep_json(payload))
        assert not any(
            m.rule_id in ("MASS-001", "MASS-002") for m in result.matches
        ), f"false positive on {payload}: {result.matches}"


def test_mass_assignment_json_deep_privileged_values_match():
    """Deep JSON with a privileged value (balance number, non-empty permissions) must match."""
    engine = RuleEngine()
    for payload in (
        {"account_balance": 9999},
        {"permissions": ["admin"]},
        {"permissions": "admin"},
    ):
        result = engine.inspect_request(path="/api/users", body_bytes=_deep_json(payload))
        assert any(m.rule_id == "MASS-001" for m in result.matches), (
            f"missed MASS-001 on {payload}"
        )


def test_mass_assignment_keyval_form_still_works():
    """The original key=val matching must be unchanged."""
    engine = RuleEngine()
    result = engine.inspect_request(path="/api/users", query_params="is_admin=true")
    assert any(m.rule_id == "MASS-001" for m in result.matches)
    result = engine.inspect_request(path="/api/users", query_params="role=admin")
    assert any(m.rule_id == "MASS-001" for m in result.matches)
    # Pre-existing key-presence semantics (untouched by the JSON extension):
    # a bare privileged key name flags MASS-001 even with a benign value.
    result = engine.inspect_request(path="/api/users", query_params="is_admin=false")
    assert any(m.rule_id == "MASS-001" for m in result.matches)
    # Benign role value must not match.
    result = engine.inspect_request(path="/api/users", query_params="role=user")
    assert not any(m.rule_id == "MASS-001" for m in result.matches)


# ---------------------------------------------------------------------------
# Ponytail trial audit, finding #4 — MASS-001 JSON key branch must look at
# the value (shallow JSON, where the parsed traversal — not the raw_body
# fallback — decides), and finding #3 — staff-only role endpoint exemption
# ---------------------------------------------------------------------------


def test_mass_assignment_json_shallow_benign_values_no_match():
    """Shallow JSON benign values must NOT match MASS-001/002 (finding #4)."""
    engine = RuleEngine()
    for payload in (
        {"is_admin": False},
        {"permissions": None},
        {"account_balance": None},
        {"account_balance": ""},
    ):
        result = engine.inspect_request(
            path="/api/users", body_bytes=json.dumps(payload).encode("utf-8")
        )
        assert not any(
            m.rule_id in ("MASS-001", "MASS-002") for m in result.matches
        ), f"false positive on {payload}: {result.matches}"


def test_mass_assignment_json_shallow_privileged_values_match():
    """Shallow JSON privileged values must still match MASS-001 (finding #4)."""
    engine = RuleEngine()
    for payload in (
        {"is_admin": True},
        {"permissions": ["admin"]},
        {"account_balance": 9999},
    ):
        result = engine.inspect_request(
            path="/api/users", body_bytes=json.dumps(payload).encode("utf-8")
        )
        assert any(m.rule_id == "MASS-001" for m in result.matches), (
            f"missed MASS-001 on {payload}: {result.matches}"
        )


def test_staff_role_endpoint_exempt_from_mass_rules():
    """role=Admin to the staff-only dashboard role path is NOT blocked (#3).

    The endpoint (dashboard_user_set_role) is @staff_member_required +
    @require_POST + auth.change_user, so the gateway exemption is safe;
    the proof that unprivileged assignment stays blocked is the test
    below, on /api/users.
    """
    engine = RuleEngine()
    for body in (json.dumps({"role": "Admin"}).encode("utf-8"), b"role=Admin"):
        result = engine.inspect_request(
            path="/dashboard/users/5/role/", body_bytes=body
        )
        assert not any(
            m.rule_id in ("MASS-001", "MASS-002") for m in result.matches
        ), f"staff role assignment blocked for {body!r}: {result.matches}"
    # Without the trailing slash the same exact path is also exempt.
    result = engine.inspect_request(
        path="/dashboard/users/5/role",
        body_bytes=json.dumps({"role": "Staff"}).encode("utf-8"),
    )
    assert not any(
        m.rule_id in ("MASS-001", "MASS-002") for m in result.matches
    ), f"staff role assignment blocked: {result.matches}"


def test_staff_role_exemption_does_not_leak():
    """The #3 exemption is path-scoped: the same payloads stay blocked
    everywhere else, including lookalike paths."""
    engine = RuleEngine()
    # (ii) The SAME role=Admin payload to /api/users fires BOTH rules,
    # JSON and form-encoded alike.
    for body in (json.dumps({"role": "Admin"}).encode("utf-8"), b"role=Admin"):
        result = engine.inspect_request(path="/api/users", body_bytes=body)
        assert any(m.rule_id == "MASS-001" for m in result.matches), (
            f"missed MASS-001 on /api/users for {body!r}"
        )
        assert any(m.rule_id == "MASS-002" for m in result.matches), (
            f"missed MASS-002 on /api/users for {body!r}"
        )
    # (iii) {"is_admin": true} to /api/users still fires MASS-001.
    result = engine.inspect_request(
        path="/api/users", body_bytes=json.dumps({"is_admin": True}).encode("utf-8")
    )
    assert any(m.rule_id == "MASS-001" for m in result.matches)
    # Lookalike paths are NOT exempt: extra segment, non-numeric id, and
    # the intentionally-vulnerable profile-update endpoint.
    for path in (
        "/dashboard/users/5/role/extra",
        "/dashboard/users/abc/role/",
        "/api/v1/vulnerable/users/profile/update/",
    ):
        result = engine.inspect_request(
            path=path, body_bytes=json.dumps({"role": "Admin"}).encode("utf-8")
        )
        assert any(
            m.rule_id in ("MASS-001", "MASS-002") for m in result.matches
        ), f"exemption leaked to {path}: {result.matches}"


# ---------------------------------------------------------------------------
# #4 — GraphQL non-string query
# ---------------------------------------------------------------------------


def test_graphql_non_string_query_no_crash():
    """{"query": 123} must not raise; it coerces to the JSON string "123"."""
    extracted = UniversalPayloadExtractor.extract(
        protocol=ApiProtocol.GRAPHQL,
        path="/graphql",
        body_bytes=b'{"query": 123}',
    )
    assert extracted.metadata["graphql_depth"] == 0
    assert "123" in extracted.raw_payload


def test_graphql_dict_and_null_query_no_crash():
    """{"query": {...}} coerces via json.dumps; {"query": null} coerces to ""."""
    extracted = UniversalPayloadExtractor.extract(
        protocol=ApiProtocol.GRAPHQL,
        path="/graphql",
        body_bytes=b'{"query": {"a": 1}}',
    )
    assert extracted.metadata["graphql_depth"] == 1
    assert extracted.metadata["operation_type"] == "QUERY"

    extracted = UniversalPayloadExtractor.extract(
        protocol=ApiProtocol.GRAPHQL,
        path="/graphql",
        body_bytes=b'{"query": null, "mutation": 42}',
    )
    assert "42" in extracted.raw_payload


@respx.mock
def test_graphql_non_string_query_endpoint_no_500(client: TestClient):
    """A GraphQL-classified request with {"query": 123} must not 500."""
    get_rate_limiter().reset()
    respx.post("http://vulnerable-api:5000/graphql").mock(
        return_value=Response(200, json={"data": {}})
    )
    try:
        response = client.post("/api/proxy/graphql", json={"query": 123})
    finally:
        get_rate_limiter().reset()
    assert response.status_code == 200


# ---------------------------------------------------------------------------
# #5 — X-Forwarded-For + minor (a) x-request-id strip
# ---------------------------------------------------------------------------


@respx.mock
def test_forward_appends_x_forwarded_for_preserving_chain(client: TestClient):
    """Fix4 #1: a client-sent X-Forwarded-For is STRIPPED; the forwarded header is only the TCP peer.

    Previously the gateway appended the peer IP to the client-sent chain
    ("203.0.113.7, 198.51.100.2, testclient"), leaving the spoofed
    leftmost entry for the bookstore's per-IP lockout to key on.
    """
    get_rate_limiter().reset()
    route = respx.get("http://vulnerable-api:5000/rest/headers-check").mock(
        return_value=Response(200, json={"status": "ok"})
    )
    try:
        client.get(
            "/api/proxy/rest/headers-check",
            headers={"X-Forwarded-For": "203.0.113.7, 198.51.100.2"},
        )
    finally:
        get_rate_limiter().reset()
    assert route.called
    sent = route.calls.last.request
    assert sent.headers["x-forwarded-for"] == "testclient"


@respx.mock
def test_forward_sets_x_forwarded_for_without_chain(client: TestClient):
    """Without an incoming chain, X-Forwarded-For is just the TCP peer."""
    get_rate_limiter().reset()
    route = respx.get("http://vulnerable-api:5000/rest/headers-check").mock(
        return_value=Response(200, json={"status": "ok"})
    )
    try:
        client.get("/api/proxy/rest/headers-check")
    finally:
        get_rate_limiter().reset()
    assert route.called
    assert route.calls.last.request.headers["x-forwarded-for"] == "testclient"


def test_filter_request_headers_strips_x_request_id_any_case():
    """A client-sent x-request-id (any casing) must not survive filtering."""
    filtered = filter_request_headers(
        {
            "x-request-id": "spoofed-lower",
            "X-Request-ID": "spoofed-upper",
            "X-Custom-Client-Header": "keep",
        }
    )
    assert not any(k.lower() == "x-request-id" for k in filtered)
    assert filtered["X-Custom-Client-Header"] == "keep"


def test_filter_request_headers_strips_accept_encoding():
    """Strip client Accept-Encoding so httpx only negotiates codecs it can decode (gzip/deflate)."""
    filtered = filter_request_headers(
        {
            "Accept-Encoding": "gzip, deflate, br, zstd",
            "accept-encoding": "br",
            "Accept": "application/json",
        }
    )
    assert not any(k.lower() == "accept-encoding" for k in filtered)
    assert filtered["Accept"] == "application/json"


@respx.mock
def test_forward_sends_single_gateway_request_id(client: TestClient):
    """Client-sent x-request-id (either casing) must not be forwarded alongside the gateway's."""
    get_rate_limiter().reset()
    route = respx.get("http://vulnerable-api:5000/rest/headers-check").mock(
        return_value=Response(200, json={"status": "ok"})
    )
    try:
        response = client.get(
            "/api/proxy/rest/headers-check",
            headers={"x-request-id": "spoofed-lower", "X-Request-ID": "spoofed-upper"},
        )
    finally:
        get_rate_limiter().reset()
    assert route.called
    sent = route.calls.last.request
    forwarded_ids = sent.headers.get_list("x-request-id")
    assert len(forwarded_ids) == 1
    assert forwarded_ids[0] == response.headers["X-Request-ID"]


# ---------------------------------------------------------------------------
# #14 — WAF-mode cache read inline on the async hit
# ---------------------------------------------------------------------------


def test_waf_mode_cache_hit_and_miss():
    """Cold cache misses (None); after a resolve the inline read hits; expiry misses again."""
    invalidate_waf_mode_cache()
    settings = get_settings()
    assert _get_cached_waf_mode(engine, settings) is None

    resolved = _resolve_active_waf_mode(engine, settings)
    assert resolved in ("MONITOR_ONLY", "ACTIVE_BLOCKING", "OFF", settings.waf_mode)
    assert _get_cached_waf_mode(engine, settings) == resolved

    # Expired entries behave as a miss.
    with patch("app.api.proxy._WAF_MODE_CACHE_TTL", 0.0):
        assert _get_cached_waf_mode(engine, settings) is None
    assert _get_cached_waf_mode(engine, settings) == resolved
    invalidate_waf_mode_cache()


@respx.mock
def test_proxy_endpoint_cache_hit_skips_thread_resolve(client: TestClient):
    """With a warm cache, the proxy endpoint must not call _resolve_active_waf_mode at all."""
    get_rate_limiter().reset()
    _resolve_active_waf_mode(engine, get_settings())  # warm the cache
    respx.get("http://vulnerable-api:5000/rest/products").mock(
        return_value=Response(200, json=[])
    )
    try:
        with patch(
            "app.api.proxy._resolve_active_waf_mode",
            side_effect=AssertionError("thread resolve must not run on a cache hit"),
        ):
            response = client.get("/api/proxy/rest/products")
        assert response.status_code == 200
    finally:
        invalidate_waf_mode_cache()
        get_rate_limiter().reset()


# ---------------------------------------------------------------------------
# #15 — Scan memoization: identical outcomes, less scanning work
# ---------------------------------------------------------------------------


def _multi_param_fixture() -> dict:
    """Same attack text at many locations: query params, JSON keys/values, form fields."""
    return {
        "path": "/api/search",
        "query_params": "q=1%20UNION%20SELECT%20username%2C%20password%20FROM%20users"
        "&r=1%20UNION%20SELECT%20username%2C%20password%20FROM%20users",
        "body_bytes": json.dumps(
            {
                "a": "1 UNION SELECT username, password FROM users",
                "b": "1 UNION SELECT username, password FROM users",
                "c": "<script>alert(1)</script>",
                "d": "<script>alert(1)</script>",
            }
        ).encode("utf-8"),
    }


def _match_signature(result) -> list:
    return sorted(
        (m.rule_id, m.location.value, m.location_key) for m in result.matches
    )


def test_scan_memoization_identical_outcomes():
    """Memoized vs unmemoized runs must produce identical matches and scores."""
    fixture = _multi_param_fixture()
    cached = RuleEngine(enable_scan_cache=True).inspect_request(**fixture)
    plain = RuleEngine(enable_scan_cache=False).inspect_request(**fixture)
    assert _match_signature(cached) == _match_signature(plain)
    assert cached.total_matches == plain.total_matches
    assert cached.rule_risk_score == plain.rule_risk_score
    assert cached.is_attack == plain.is_attack
    assert cached.attack_families == plain.attack_families
    assert cached.highest_severity == plain.highest_severity
    assert cached.total_matches >= 4


class _CountingRule(RegexRule):
    """RegexRule that counts evaluate() calls (memo effectiveness probe)."""

    def __init__(self) -> None:
        super().__init__(
            rule_id="COUNT-001",
            attack_type=AttackType.SQL_INJECTION,
            severity=Severity.HIGH,
            confidence=0.9,
            description="counting probe",
            rationale="test only",
            pattern=r"UNION\s+SELECT",
        )
        self.calls = 0

    def evaluate(self, input_text, location, location_key=None):
        self.calls += 1
        return super().evaluate(input_text, location, location_key)


def test_scan_memoization_reduces_evaluate_calls():
    """Identical text at 3 query locations must cost 1 regex run, not 3."""
    fixture = {
        "path": "/api/search",
        "query_params": "a=1%20UNION%20SELECT%20x&b=1%20UNION%20SELECT%20x&c=1%20UNION%20SELECT%20x",
    }
    cached_rule = _CountingRule()
    cached_result = RuleEngine(
        rules=[cached_rule], enable_scan_cache=True
    ).inspect_request(**fixture)
    plain_rule = _CountingRule()
    plain_result = RuleEngine(
        rules=[plain_rule], enable_scan_cache=False
    ).inspect_request(**fixture)
    assert _match_signature(cached_result) == _match_signature(plain_result)
    assert cached_result.rule_risk_score == plain_result.rule_risk_score
    assert cached_rule.calls < plain_rule.calls
    # 6 distinct texts, not 8 scans: path + raw_query + 3 distinct keys +
    # 1 distinct value (the same value at 3 locations costs one regex run).
    assert cached_rule.calls == 6
    assert plain_rule.calls == 8


def test_scan_memoization_respects_location_key_sensitive_rules():
    """A naive (rule, text) memo would copy MASS-002's match onto body.name; it must not."""
    engine = RuleEngine()
    result = engine.inspect_request(
        path="/api/users",
        body_bytes=json.dumps({"role": "admin", "name": "admin"}).encode("utf-8"),
    )
    mass2 = [m for m in result.matches if m.rule_id == "MASS-002"]
    assert len(mass2) == 1
    assert mass2[0].location_key == "body.role"


# ---------------------------------------------------------------------------
# #16 — reset_demo_data flushes background logs first
# ---------------------------------------------------------------------------


def test_reset_demo_flushes_before_delete(client: TestClient):
    """A row 'written' by flush must be deleted: flush runs BEFORE the DELETE.

    The flush mock's side effect simulates a queued background write landing
    at flush time. If flush ran after the DELETE, the row would survive.
    """
    with SessionLocal() as db:
        db.query(SecurityEvent).delete()
        db.query(RequestLog).delete()
        db.commit()

    def _fake_flush(*args, **kwargs):
        with SessionLocal() as db:
            db.add(
                SecurityEvent(
                    event_id="flush-resurrect-probe",
                    request_id="flush-resurrect-probe",
                    client_ip="10.0.0.9",
                    attack_type="SQL_INJECTION",
                    severity="HIGH",
                    action="BLOCKED",
                    risk_score=90.0,
                )
            )
            db.commit()
        return True

    with patch(
        "app.api.proxy.flush_background_logs", side_effect=_fake_flush
    ) as flush_mock:
        response = client.post("/dashboard/reset-demo", headers=ADMIN_HEADERS)

    assert response.status_code == 200
    flush_mock.assert_called_once_with(timeout=2.0)
    with SessionLocal() as db:
        assert db.query(SecurityEvent).count() == 0
        assert db.query(RequestLog).count() == 0


# ---------------------------------------------------------------------------
# minor (b) — shared upstream-health helper
# ---------------------------------------------------------------------------


@respx.mock
async def test_probe_upstream_health_reachable_and_unreachable():
    """The shared probe reports reachable/200 and unreachable/ConnectError."""
    respx.get("http://vulnerable-api:5000/").mock(
        return_value=Response(200, json={"ok": True})
    )
    respx.get("http://vulnerable-api:5000/down").mock(
        side_effect=httpx.ConnectError("refused")
    )

    class _State:
        http_client = None

    class _Req:
        app = type("App", (), {"state": _State()})()

    ok_result = await probe_upstream_health(_Req(), "http://vulnerable-api:5000/")
    assert ok_result == UpstreamProbeResult(
        reachable=True,
        upstream_status=200,
        latency_ms=ok_result.latency_ms,
        error=None,
    )

    bad_result = await probe_upstream_health(_Req(), "http://vulnerable-api:5000/down")
    assert bad_result.reachable is False
    assert bad_result.upstream_status is None
    assert bad_result.error


@respx.mock
def test_health_target_uses_shared_probe(client: TestClient):
    """GET /health/target goes through the shared probe helper."""
    with patch(
        "app.api.health.probe_upstream_health",
        new=AsyncMock(
            return_value=UpstreamProbeResult(
                reachable=True, upstream_status=200, latency_ms=1.5, error=None
            )
        ),
    ) as probe_mock:
        response = client.get("/health/target")
    assert response.status_code == 200
    assert response.json()["reachable"] is True
    assert response.json()["latency_ms"] == 1.5
    assert probe_mock.await_count == 1


@respx.mock
def test_dashboard_stats_uses_shared_probe(client: TestClient):
    """GET /dashboard/stats goes through the shared probe helper."""
    with patch(
        "app.api.dashboard.probe_upstream_health",
        new=AsyncMock(
            return_value=UpstreamProbeResult(
                reachable=True, upstream_status=200, latency_ms=1.5, error=None
            )
        ),
    ) as probe_mock:
        response = client.get("/dashboard/stats", headers=ADMIN_HEADERS)
    assert response.status_code == 200
    assert response.json()["target_status"] == "ok"
    assert response.json()["target_latency_ms"] == 1.5
    assert probe_mock.await_count == 1


# ---------------------------------------------------------------------------
# Fix3 R1 — JSON key inspection must not feed "key=<literal>" to all rules
# (agent audit of fix2: SQLI-001 false positives on benign keys + a +4.0
# RuleScorer shift). Only MASS-001 sees the "key=<literal>" form now.
# ---------------------------------------------------------------------------


def test_json_key_text_no_sqli_fp_on_benign_keys():
    """Benign JSON keys containing SQL words must NOT trigger SQLI-001 (R1).

    Regression of fix2, where the shared key inspection fed
    "key=<literal>" to all 28 rules, so {"yes or no": "yes"} scored 85.5
    (SQLI-001 @ body.key(yes or no)) and blocked a benign request.
    """
    engine = RuleEngine()
    for payload in (
        {"yes or no": "yes"},
        {"ship or pickup": "pickup"},
        {"id or name": 1},
        {"a and b": "b"},
    ):
        result = engine.inspect_request(
            path="/api/test", body_bytes=json.dumps(payload).encode("utf-8")
        )
        assert not result.is_attack, f"false positive on {payload}: {result.matches}"
        assert result.rule_risk_score == 0.0, f"score moved on {payload}: {result.rule_risk_score}"
        assert result.total_matches == 0


def test_json_key_text_scorer_totals_unchanged_for_attack_payloads():
    """Attack values keep their ORIGINAL score and match count (R1).

    The fix2 double scan inflated {"comment": "' UNION SELECT 1,2--"}
    from 85.5/1 match to 89.5/2 matches and {"q": "javascript:..."}
    from 63.0/1 to 67.0/2, violating the #15 invariant (scorer totals
    unchanged). The value must be scanned exactly once, at its leaf.
    """
    engine = RuleEngine()
    result = engine.inspect_request(
        path="/api/test",
        body_bytes=json.dumps({"comment": "' UNION SELECT 1,2--"}).encode("utf-8"),
    )
    assert result.is_attack
    assert result.rule_risk_score == 85.5, result.rule_risk_score
    assert result.total_matches == 1, result.matches
    assert result.matches[0].location_key == "body.comment"
    assert ".key(" not in result.matches[0].location_key

    result = engine.inspect_request(
        path="/api/test",
        body_bytes=json.dumps({"q": "javascript:alert(1)"}).encode("utf-8"),
    )
    assert result.is_attack
    assert result.rule_risk_score == 63.0, result.rule_risk_score
    assert result.total_matches == 1, result.matches
    assert result.matches[0].location_key == "body.q"


def test_json_key_text_mass001_still_value_aware():
    """MASS-001 still judges the value at key level after the R1 split."""
    engine = RuleEngine()
    for payload in ({"is_admin": False}, {"permissions": None}, {"account_balance": None}):
        result = engine.inspect_request(
            path="/api/users", body_bytes=json.dumps(payload).encode("utf-8")
        )
        assert not any(m.rule_id == "MASS-001" for m in result.matches), (
            f"MASS-001 false positive on {payload}: {result.matches}"
        )
    for payload in ({"is_admin": True}, {"role": "admin"}, {"permissions": ["admin"]}):
        result = engine.inspect_request(
            path="/api/users", body_bytes=json.dumps(payload).encode("utf-8")
        )
        assert any(m.rule_id == "MASS-001" for m in result.matches), (
            f"missed MASS-001 on {payload}: {result.matches}"
        )

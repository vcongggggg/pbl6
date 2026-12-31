"""Regression tests for pbl6-ponytail-fix-001 Gateway items (#2, #3, #4, #9, #10, #11, #18, #20)."""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import patch

import httpx
import pytest
import respx
from fastapi.testclient import TestClient

from app.api.proxy import (
    get_bola_detector,
    get_ml_detector,
    get_rate_limiter,
    get_schema_validator,
    resolve_client_ip,
)
from app.core.config import Settings, get_settings
from app.db.models import RequestLog, SecurityEvent, WafConfigModel
from app.db.session import SessionLocal
from app.security.bola_detector import BOLADetector
from app.security.engine import RuleEngine
from app.security.ml_detector import _extract_http_params
from app.security.models import AttackType
from app.security.response_dlp import ResponseDLPGuard
from app.services.proxy import ProxyService
from app.services.security import sanitize_request_body_snippet
from app.services.targets import resolve_and_validate_target_url, validate_default_target_url


def _set_waf_mode(mode: str | None) -> str | None:
    from app.api.proxy import invalidate_waf_mode_cache

    with SessionLocal() as db:
        cfg = db.query(WafConfigModel).filter(WafConfigModel.key == "waf_mode").first()
        prev = cfg.value if cfg else None
        if mode is None and cfg is not None:
            db.delete(cfg)
        elif cfg:
            cfg.value = mode
        elif mode is not None:
            db.add(WafConfigModel(key="waf_mode", value=mode))
        db.commit()
    invalidate_waf_mode_cache()
    return prev


def test_ssrf_protocol_relative_multicast_and_cgnat_blocked():
    """#2: //127.0.0.1/..., 224.0.0.1, 239.255.255.250:1900, 100.64.0.1, and wrapped http(s) URLs must all be blocked."""
    engine = RuleEngine()
    for payload in (
        "//127.0.0.1/admin",
        "url=http://224.0.0.1/",
        "url=http://239.255.255.250:1900/",
        "url=http://100.64.0.1/internal",
    ):
        res = engine.inspect_request(path="/api/v1/fetch", query_params=payload)
        assert res.is_attack is True, f"SSRF missed payload: {payload}"
        assert AttackType.SSRF in res.attack_families, f"Wrong family for {payload}: {res.matches}"
        assert any(m.rule_id == "SSRF-005" for m in res.matches)

    for regression_payload in (
        "<url>http://127.0.0.1</url>",
        "see:http://127.1/admin",
    ):
        res = engine.inspect_request(path="/api/v1/fetch", query_params=regression_payload)
        assert res.is_attack is True, f"SSRF regression payload missed: {regression_payload}"
        assert res.rule_risk_score == 86.4, f"Unexpected score {res.rule_risk_score} for {regression_payload}"
        assert AttackType.SSRF in res.attack_families, f"Wrong family for {regression_payload}: {res.matches}"
        assert any(m.rule_id == "SSRF-005" for m in res.matches)

    benign_double_slash = engine.inspect_request(
        path="/api/v1/fetch",
        query_params="url=https://example.com//127.0.0.1/admin",
    )
    assert benign_double_slash.is_attack is False
    assert AttackType.SSRF not in benign_double_slash.attack_families

    for url in (
        "http://224.0.0.1/",
        "http://239.255.255.250:1900/",
        "http://100.64.0.1/",
    ):
        with pytest.raises(ValueError):
            resolve_and_validate_target_url(url, gateway_port=8000)


@pytest.mark.asyncio
async def test_proxy_strips_all_mixed_case_x_forwarded_for_headers():
    """#3: Sending both 'X-Forwarded-For' and 'x-forwarded-for' forwards exactly 1 XFF = peer IP."""
    captured_xff_values: list[str] = []

    def _transport_handler(req: httpx.Request) -> httpx.Response:
        captured_xff_values.extend(req.headers.get_list("x-forwarded-for"))
        return httpx.Response(200, json={"ok": True})

    async with httpx.AsyncClient(transport=httpx.MockTransport(_transport_handler)) as real_client:
        svc = ProxyService(settings=get_settings(), client=real_client)
        fake_req = SimpleNamespace(
            method="GET",
            url=SimpleNamespace(query=""),
            headers=[("X-Forwarded-For", "1.2.3.4"), ("x-forwarded-for", "5.6.7.8"), ("host", "example.com")],
            client=SimpleNamespace(host="198.51.100.42"),
        )
        resp, _, _ = await svc.forward(
            request=fake_req,
            path="api/ping",
            request_id="req-xff-test",
            body_bytes=b"",
            target_base_url="http://vulnerable-api:5000",
            skip_ssrf_recheck=True,
        )
    assert resp.status_code == 200
    assert captured_xff_values == ["198.51.100.42"]


def test_overlap_region_payload_not_double_counted():
    """#4: A single payload inside the 512-byte sliding-window overlap must count once without +4 bonus."""
    engine = RuleEngine()
    # Window is 16384, step is 15872 -> overlap is [15872, 16384). Place payload inside overlap.
    prefix = "a" * 16000
    suffix = "b" * 1000
    payload = "' OR '1'='1"

    base_res = engine.inspect_request(path="/api/search", query_params=f"q={payload}")
    overlap_res = engine.inspect_request(path="/api/search", query_params=f"q={prefix}{payload}{suffix}")

    sqli_matches_base = [m for m in base_res.matches if m.rule_id.startswith("SQLI-")]
    sqli_matches_overlap = [m for m in overlap_res.matches if m.rule_id.startswith("SQLI-")]
    assert len(sqli_matches_overlap) == len(sqli_matches_base)
    assert all("_offset_" not in (m.location_key or "") for m in overlap_res.matches)
    assert overlap_res.rule_risk_score == base_res.rule_risk_score


@respx.mock
def test_ml_and_schema_exception_do_not_500_and_still_log(client: TestClient):
    """#9: RuntimeError in ML returns non-500 & logs traffic; RuntimeError in schema fails closed 403 & logs."""
    get_rate_limiter().reset()
    bola = get_bola_detector()
    bola.reset()
    prev = _set_waf_mode("ACTIVE_BLOCKING")
    try:
        respx.get("http://vulnerable-api:5000/api/v1/items").mock(
            return_value=httpx.Response(200, json={"items": []})
        )
        ml_det = get_ml_detector()
        with patch.object(ml_det, "predict_http", side_effect=RuntimeError("ml boom")):
            r_ml = client.get("/api/proxy/api/v1/items")
        assert r_ml.status_code == 200
        rid_ml = r_ml.headers["X-Request-ID"]
        with SessionLocal() as db:
            req_row = db.query(RequestLog).filter(RequestLog.request_id == rid_ml).first()
            assert req_row is not None
            assert req_row.response_status == 200

        sv = get_schema_validator()
        with patch.object(sv, "validate_request", side_effect=RuntimeError("schema boom")):
            r_schema = client.get("/api/proxy/api/v1/items")
        assert r_schema.status_code == 403
        rid_schema = r_schema.headers["X-Request-ID"]
        with SessionLocal() as db:
            ev_row = db.query(SecurityEvent).filter(SecurityEvent.request_id == rid_schema).first()
            req_row = db.query(RequestLog).filter(RequestLog.request_id == rid_schema).first()
            assert ev_row is not None
            assert ev_row.action == "BLOCKED"
            assert req_row is not None
            assert req_row.response_status == 403
    finally:
        bola.reset()
        _set_waf_mode(prev)


def test_validate_default_target_url_blocks_loopback_metadata_and_private_unless_allowlisted():
    """#10: Startup TARGET_API_URL validator blocks loopback gateway port, metadata, and un-allowlisted private IPs."""
    base_kwargs = dict(admin_api_key="test-strong-key-not-retired-2026", app_env="development", app_port=8000)

    for bad_url in (
        "http://127.0.0.1:8000",
        "http://169.254.169.254",
        "http://10.0.0.5:80",
    ):
        s_bad = Settings(**base_kwargs, target_api_url=bad_url, allowed_internal_target_hosts=[])
        with pytest.raises(ValueError):
            validate_default_target_url(s_bad)

    s_ok = Settings(
        **base_kwargs,
        target_api_url="http://vulnerable-api:5000",
        allowed_internal_target_hosts=["vulnerable-api:5000"],
    )
    normalized, _ = validate_default_target_url(s_ok)
    assert normalized == "http://vulnerable-api:5000"


@respx.mock
def test_bola_allows_four_legit_orders_and_blocks_sentinel(client: TestClient):
    """#11: Clicking 4 distinct orders within 60s stays allowed; sentinel <= 0 still blocks 403."""
    bola = get_bola_detector()
    bola.reset()
    get_rate_limiter().reset()
    prev = _set_waf_mode("ACTIVE_BLOCKING")
    try:
        for oid in range(1, 5):
            respx.get(f"http://vulnerable-api:5000/api/v1/orders/{oid}").mock(
                return_value=httpx.Response(200, json={"order_id": oid})
            )
            r = client.get(f"/api/proxy/api/v1/orders/{oid}")
            assert r.status_code == 200

        r_sent = client.get("/api/proxy/api/v1/orders/0")
        assert r_sent.status_code == 403
        assert r_sent.json()["attack_type"] == "BOLA_IDOR"
    finally:
        bola.reset()
        _set_waf_mode(prev)


def test_bola_ip_tier_catches_session_rotation_and_anon_session():
    """#18: At enumeration_threshold=4 (IP tier = 2*threshold = 8; shipped default is threshold=10 -> IP tier blocks at 20), same IP + 8 distinct IDs with rotating session_ids hits IP tier at 8th; session_id=None works."""
    detector = BOLADetector(enumeration_threshold=4)
    for idx in range(1, 8):
        res = detector.inspect("192.0.2.55", f"/api/orders/{idx}", session_id=f"sess-{idx}")
        assert res.is_bola is False
    res8 = detector.inspect("192.0.2.55", "/api/orders/8", session_id="sess-8")
    assert res8.is_bola is True
    assert res8.distinct_ids_in_window == 8
    assert res8.rule_match is not None and res8.rule_match.rule_id == "BOLA-002"

    anon_res = detector.inspect("192.0.2.99", "/api/orders/42", session_id=None)
    assert anon_res.is_bola is False


@respx.mock
def test_static_passthrough_blocks_sqli_and_logs_traffic(client: TestClient):
    """#20: Static passthrough inspects path/query via RuleEngine and logs both block and clean traffic."""
    get_rate_limiter().reset()
    prev = _set_waf_mode("ACTIVE_BLOCKING")
    try:
        respx.get("http://vulnerable-api:5000/static/clean.js").mock(
            return_value=httpx.Response(200, text="console.log(1);")
        )

        r_bad = client.get("/static/app.js", params={"q": "' UNION SELECT 1,2,3--"})
        assert r_bad.status_code == 403
        rid_bad = r_bad.headers["X-Request-ID"]
        with SessionLocal() as db:
            ev = db.query(SecurityEvent).filter(SecurityEvent.request_id == rid_bad).first()
            req = db.query(RequestLog).filter(RequestLog.request_id == rid_bad).first()
            assert ev is not None and ev.action == "BLOCKED"
            assert req is not None and req.response_status == 403

        r_ok = client.get("/static/clean.js")
        assert r_ok.status_code == 200
        rid_ok = r_ok.headers["X-Request-ID"]
        with SessionLocal() as db:
            req_ok = db.query(RequestLog).filter(RequestLog.request_id == rid_ok).first()
            assert req_ok is not None and req_ok.response_status == 200
    finally:
        _set_waf_mode(prev)


def test_dashboard_events_include_request_method_and_url(client: TestClient):
    """Dashboard /events joins RequestLog method + path?query so Inspector always displays the Request URL."""
    get_rate_limiter().reset()
    prev = _set_waf_mode("ACTIVE_BLOCKING")
    try:
        res = client.get("/api/proxy/api/v1/books/search/", params={"q": "' OR '1'='1"})
        assert res.status_code == 403
        rid = res.headers["X-Request-ID"]

        ev_resp = client.get(
            "/api/dashboard/events",
            params={"q": rid, "limit": 10},
            headers={"X-API-Key": get_settings().admin_api_key},
        )
        assert ev_resp.status_code == 200
        items = ev_resp.json()["items"]
        matched = [it for it in items if it["request_id"] == rid]
        assert matched
        assert matched[0]["request_method"] == "GET"
        assert "books/search" in (matched[0]["request_url"] or "")
        assert "OR" in (matched[0]["request_url"] or "")

        # Fallback when RequestLog.path is empty and url already includes '?query' must not double '?'
        with SessionLocal() as db:
            db.add(
                RequestLog(
                    request_id="req-empty-path-q",
                    client_ip="127.0.0.1",
                    method="GET",
                    url="https://host/search?q=1",
                    path="",
                    query_params="q=1",
                )
            )
            db.add(
                SecurityEvent(
                    event_id="evt-empty-path-q",
                    request_id="req-empty-path-q",
                    client_ip="127.0.0.1",
                    attack_type="SQL_INJECTION",
                    severity="HIGH",
                    action="BLOCKED",
                    risk_score=90.0,
                )
            )
            db.commit()
        ev_fallback = client.get(
            "/api/dashboard/events",
            params={"q": "req-empty-path-q", "limit": 5},
            headers={"X-API-Key": get_settings().admin_api_key},
        )
        assert ev_fallback.status_code == 200
        assert ev_fallback.json()["items"][0]["request_url"] == "https://host/search?q=1"
    finally:
        _set_waf_mode(prev)


def test_resolve_client_ip_respects_trusted_proxies():
    """CF-Connecting-IP and X-Forwarded-For are honored only when peer matches TRUSTED_PROXY_IPS."""
    headers = {"cf-connecting-ip": "203.0.113.77", "x-forwarded-for": "198.51.100.5, 172.28.0.1"}

    untrusted_req = SimpleNamespace(client=SimpleNamespace(host="198.51.100.99"), headers=headers)
    assert resolve_client_ip(untrusted_req, []) == "198.51.100.99"
    assert resolve_client_ip(untrusted_req, ["172.28.0.1"]) == "198.51.100.99"

    trusted_req = SimpleNamespace(client=SimpleNamespace(host="172.28.0.1"), headers=headers)
    assert resolve_client_ip(trusted_req, ["172.28.0.1"]) == "203.0.113.77"

    xff_only_req = SimpleNamespace(
        client=SimpleNamespace(host="172.28.0.1"),
        headers={"x-forwarded-for": "spoofed, 203.0.113.88, 172.28.0.1"},
    )
    assert resolve_client_ip(xff_only_req, ["172.28.0.1"]) == "203.0.113.88"

    bad_hdr_req = SimpleNamespace(
        client=SimpleNamespace(host="172.28.0.1"),
        headers={"cf-connecting-ip": "not-an-ip", "x-forwarded-for": "garbage"},
    )
    assert resolve_client_ip(bad_hdr_req, ["172.28.0.1"]) == "172.28.0.1"

    from starlette.datastructures import Headers

    dup_xff_req = SimpleNamespace(
        client=SimpleNamespace(host="172.28.0.1"),
        headers=Headers(raw=[(b"x-forwarded-for", b"9.9.9.9"), (b"x-forwarded-for", b"198.51.100.7")]),
    )
    assert resolve_client_ip(dup_xff_req, ["172.28.0.1"]) == "198.51.100.7"


def test_dashboard_events_fallback_rule_ids_and_zero_filled_timeline(client: TestClient):
    """Non-rule events map meaningful fallback rule_id/location and timeline zero-fills empty minutes."""
    import datetime

    now = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
    with SessionLocal() as db:
        db.add_all(
            [
                RequestLog(
                    request_id="req-dlp-fallback",
                    timestamp=now - datetime.timedelta(minutes=3),
                    client_ip="203.0.113.10",
                    method="GET",
                    url="https://host/api/vocab",
                    path="/api/vocab",
                    response_status=200,
                    response_time_ms=12.0,
                ),
                RequestLog(
                    request_id="req-ml-fallback",
                    timestamp=now - datetime.timedelta(minutes=1),
                    client_ip="203.0.113.11",
                    method="POST",
                    url="https://host/api/search",
                    path="/api/search",
                    response_status=403,
                    response_time_ms=4.0,
                ),
                SecurityEvent(
                    event_id="evt-dlp-fallback",
                    request_id="req-dlp-fallback",
                    timestamp=now - datetime.timedelta(minutes=3),
                    client_ip="203.0.113.10",
                    attack_type="EXCESSIVE_DATA_EXPOSURE",
                    severity="CRITICAL",
                    action="MONITOR",
                    risk_score=88.0,
                ),
                SecurityEvent(
                    event_id="evt-ml-fallback",
                    request_id="req-ml-fallback",
                    timestamp=now - datetime.timedelta(minutes=1),
                    client_ip="203.0.113.11",
                    attack_type="ML_PREDICTED_ATTACK",
                    severity="LOW",
                    action="MONITOR",
                    risk_score=36.3,
                ),
            ]
        )
        db.commit()

    try:
        headers = {"X-API-Key": get_settings().admin_api_key}
        res_dlp = client.get("/api/dashboard/events", params={"q": "req-dlp-fallback"}, headers=headers)
        assert res_dlp.status_code == 200
        dlp_item = res_dlp.json()["items"][0]
        assert dlp_item["rule_id"] == "DLP-RESP"
        assert dlp_item["location"] == "response"

        res_ml = client.get("/api/dashboard/events", params={"q": "req-ml-fallback"}, headers=headers)
        assert res_ml.status_code == 200
        ml_item = res_ml.json()["items"][0]
        assert ml_item["rule_id"] == "ML-XGB"
        assert ml_item["location"] == "request"

        tl_resp = client.get("/api/dashboard/timeline", params={"minutes": 60}, headers=headers)
        assert tl_resp.status_code == 200
        pts = tl_resp.json()
        assert len(pts) >= 4
        assert any(p["total_traffic"] == 0 for p in pts)
    finally:
        with SessionLocal() as db:
            db.query(SecurityEvent).filter(
                SecurityEvent.event_id.in_(["evt-dlp-fallback", "evt-ml-fallback"])
            ).delete(synchronize_session=False)
            db.query(RequestLog).filter(
                RequestLog.request_id.in_(["req-dlp-fallback", "req-ml-fallback"])
            ).delete(synchronize_session=False)
            db.commit()


def test_sanitize_request_body_snippet_masks_secrets_and_bounds_size():
    """Sensitive fields, JWTs, cards, and form values are masked before DB storage while payloads stay inspectable."""
    assert sanitize_request_body_snippet(b"") is None
    assert sanitize_request_body_snippet(b"abc\x00def", "application/json") is None
    assert sanitize_request_body_snippet(b"raw-image", "image/png") is None

    json_body = (
        '{"user": {"name": "vcong", "password": "PlainPassword!99"}, '
        '"api_key": "sk-secret-123", '
        '"auth": "Bearer supersecrettoken123", '
        '"comment": "<script>alert(\'XSS\')</script>", '
        '"card": "4111-2222-3333-4444"}'
    ).encode("utf-8")
    res_json = sanitize_request_body_snippet(json_body, "application/json; charset=utf-8")
    assert res_json is not None
    assert "PlainPassword!99" not in res_json["sanitized_body"]
    assert "sk-secret-123" not in res_json["sanitized_body"]
    assert "supersecrettoken123" not in res_json["sanitized_body"]
    assert "4111-2222-3333-4444" not in res_json["sanitized_body"]
    assert "[REDACTED]" in res_json["sanitized_body"]
    assert "[REDACTED_CARD]" in res_json["sanitized_body"]
    assert "<script>alert(\\'XSS\\')</script>" in res_json["sanitized_body"] or "<script>alert('XSS')</script>" in res_json["sanitized_body"]
    assert res_json["redacted_fields"] == ["user.password", "api_key"]
    assert res_json["body_truncated"] is False

    form_body = b"username=alice&password=FormSecret88&q=' OR 1=1--"
    res_form = sanitize_request_body_snippet(form_body, "application/x-www-form-urlencoded")
    assert res_form is not None
    assert "FormSecret88" not in res_form["sanitized_body"]
    assert "password=%5BREDACTED%5D" in res_form["sanitized_body"]
    assert res_form["redacted_fields"] == ["password"]

    big_body = ('{"note": "' + ("A" * 2000) + '"}').encode("utf-8")
    res_trunc = sanitize_request_body_snippet(big_body, "application/json", max_bytes=120)
    assert res_trunc is not None
    assert res_trunc["body_truncated"] is True
    assert res_trunc["sanitized_body"].endswith("…")


def test_dashboard_events_persist_sanitized_request_body_snippet(client: TestClient):
    """Flagged POST attacks persist masked sanitized_body in SecurityEvent.details while keeping RequestLog hash-only."""
    get_rate_limiter().reset()
    prev = _set_waf_mode("ACTIVE_BLOCKING")
    rid = None
    try:
        resp = client.post(
            "/api/proxy/api/v1/vulnerable/reviews/",
            json={
                "book_id": 1,
                "author": "DemoUser",
                "password": "MySecretPassword123!",
                "comment": "<script>alert('PBL6-XSS')</script>",
            },
        )
        assert resp.status_code == 403
        rid = resp.headers["X-Request-ID"]

        ev_resp = client.get(
            "/api/dashboard/events",
            params={"q": rid, "limit": 5},
            headers={"X-API-Key": get_settings().admin_api_key},
        )
        assert ev_resp.status_code == 200
        item = [x for x in ev_resp.json()["items"] if x["request_id"] == rid][0]
        details = item["details"]
        assert "MySecretPassword123!" not in details["sanitized_body"]
        assert "<script>alert('PBL6-XSS')</script>" in details["sanitized_body"]
        assert "[REDACTED]" in details["sanitized_body"]
        assert details["redacted_fields"] == ["password"]
        assert details["body_truncated"] is False

        with SessionLocal() as db:
            req_row = db.query(RequestLog).filter(RequestLog.request_id == rid).first()
            assert req_row is not None and req_row.body_hash and len(req_row.body_hash) == 64
    finally:
        if rid:
            with SessionLocal() as db:
                db.query(SecurityEvent).filter(SecurityEvent.request_id == rid).delete(
                    synchronize_session=False
                )
                db.query(RequestLog).filter(RequestLog.request_id == rid).delete(
                    synchronize_session=False
                )
                db.commit()
        _set_waf_mode(prev)


def test_audit_fixes_redos_bom_param_cap_and_non_json_dlp():
    """Regression checks for #1 ReDoS, #2 UTF-8 BOM JSON bypass, #3 &-split cap, and #13 non-JSON >512KB DLP."""
    import time

    # #1 ReDoS-safe sanitization over adversarial text & unclosed PEM blocks
    t0 = time.perf_counter()
    res_plain = sanitize_request_body_snippet(
        (b"a" * 4000) + b"password" + (b"a" * 4000),
        "text/plain",
    )
    res_pem = sanitize_request_body_snippet(
        b"-----BEGIN A PRIVATE KEY-----" * 1100,
        "text/plain",
    )
    elapsed = time.perf_counter() - t0
    assert elapsed < 0.25, f"Sanitizer took too long: {elapsed:.3f}s"
    assert res_plain is not None and res_plain["body_truncated"] is True
    assert res_pem is not None and res_pem["body_truncated"] is True

    # #2 UTF-8 BOM prefix must not bypass RuleEngine JSON parsing or short escapes
    bom_result = RuleEngine().inspect_request(
        path="/api/search",
        headers={"content-type": "application/json"},
        body_bytes=b'\xef\xbb\xbf{"q": "1 UNION\\tSELECT 1,2"}',
    )
    assert bom_result.is_attack is True
    assert any(m.rule_id == "SQLI-002" for m in bom_result.matches)

    # #3 Uncapped '&' parameter extraction must stay bounded
    many_params = _extract_http_params(None, "a='&" * 5000)
    assert len(many_params) <= 256

    # #13 Oversize non-JSON 200 responses must not raise false-positive DLP alerts
    png_res = ResponseDLPGuard().inspect_and_redact(
        b"\x89PNG\r\n" + (b"x" * 600_000),
        "image/png",
        200,
    )
    assert png_res.has_leak is False
    assert png_res.uninspectable is False


def test_audit_fixes_ssrf_dns_budget_waf_lock_and_queue_body_hash():
    """Regression checks for #4 SSRF DNS cap + negative cache, #5 WAF lock off SQLite I/O, and #6 pre-hashed body queue."""
    import hashlib
    import json
    import socket
    import threading
    import time

    from app.api import proxy as proxy_mod
    from app.db.session import engine
    from app.security.models import InspectionLocation
    from app.security.rules.ssrf import NormalizedHostIPRule
    from app.services.traffic import TrafficService

    # #4a: Negative DNS cache (OSError) avoids repeat getaddrinfo calls on offline/nonexistent domains
    rule = NormalizedHostIPRule()
    neg_calls: list[str] = []

    def failing_getaddrinfo(host, port=None, *args, **kwargs):
        neg_calls.append(host)
        raise socket.gaierror("offline")

    with patch("app.security.rules.ssrf.socket.getaddrinfo", side_effect=failing_getaddrinfo):
        assert rule.evaluate("https://neg-cache.audit.example/a", InspectionLocation.QUERY, "url") is None
        assert rule.evaluate("https://neg-cache.audit.example/b", InspectionLocation.QUERY, "url") is None
        assert len(neg_calls) == 1

    # #4b: Multi-field JSON request shares one 3-lookup live DNS budget across the entire inspect_request pass
    req_dns_calls: list[str] = []

    def public_getaddrinfo(host, port=None, *args, **kwargs):
        req_dns_calls.append(host)
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 80))]

    body_6_domains = json.dumps(
        {f"f{i}": f"https://u{i}.budget.audit.example/path" for i in range(6)}
    ).encode("utf-8")
    with patch("app.security.rules.ssrf.socket.getaddrinfo", side_effect=public_getaddrinfo):
        res = RuleEngine().inspect_request(
            path="/api/submit",
            headers={"content-type": "application/json"},
            body_bytes=body_6_domains,
        )
        assert res.is_attack is False
        assert len(req_dns_calls) == 3

    # #5: _WAF_MODE_LOCK is released during SQLite I/O; invalidation during slow read prevents stale repopulation
    proxy_mod.invalidate_waf_mode_cache()
    entered_db = threading.Event()
    release_db = threading.Event()

    class _SlowSession:
        def __enter__(self):
            entered_db.set()
            assert release_db.wait(timeout=3.0)
            return self

        def __exit__(self, *args):
            return False

        def query(self, *args, **kwargs):
            return self

        def filter(self, *args, **kwargs):
            return self

        def first(self):
            return SimpleNamespace(value="MONITOR_ONLY")

    resolver_done = threading.Event()

    def _run_slow_resolve():
        try:
            proxy_mod._resolve_active_waf_mode(engine, get_settings())
        finally:
            resolver_done.set()

    try:
        with patch.object(proxy_mod, "SessionLocal", return_value=_SlowSession()):
            t = threading.Thread(target=_run_slow_resolve, daemon=True)
            t.start()
            assert entered_db.wait(timeout=2.0)

            t0 = time.perf_counter()
            cached = proxy_mod._get_cached_waf_mode(engine, get_settings())
            lock_elapsed = time.perf_counter() - t0
            assert cached is None
            assert lock_elapsed < 0.1, f"_get_cached_waf_mode blocked on SQLite I/O: {lock_elapsed:.3f}s"

            proxy_mod.invalidate_waf_mode_cache()
            release_db.set()
            assert resolver_done.wait(timeout=2.0)
            assert id(engine) not in proxy_mod._WAF_MODE_CACHE
    finally:
        release_db.set()
        proxy_mod.invalidate_waf_mode_cache()

    # #6: _persist_background_logs pre-hashes body_bytes and strips raw bytes before queueing
    raw_payload = b'{"big": "' + (b"z" * 4096) + b'"}'
    expected_hash = hashlib.sha256(raw_payload).hexdigest()
    fake_bind = object()
    bind_key = id(fake_bind)
    try:
        with (
            patch.object(proxy_mod, "_ensure_writer_started"),
            patch.object(proxy_mod._WRITE_QUEUE, "put_nowait"),
            patch.object(proxy_mod, "get_settings", return_value=SimpleNamespace(app_env="production")),
        ):
            proxy_mod._persist_background_logs(
                fake_bind,
                traffic_kwargs={
                    "request_id": "req-prehash-check",
                    "client_ip": "127.0.0.1",
                    "method": "POST",
                    "url": "http://test/api",
                    "path": "/api",
                    "headers": {},
                    "query_params": None,
                    "body_bytes": raw_payload,
                    "response_status": 200,
                    "response_time_ms": 1.0,
                    "response_size": 2,
                },
            )
        with proxy_mod._QUEUE_LOCK:
            queued = proxy_mod._PENDING_WRITES.get(bind_key, [])
            assert len(queued) == 1
            queued_traffic = queued[0][3]
            assert queued_traffic["body_bytes"] == b""
            assert queued_traffic["body_hash"] == expected_hash
    finally:
        with proxy_mod._QUEUE_LOCK:
            proxy_mod._PENDING_WRITES.pop(bind_key, None)
            proxy_mod._BIND_CACHE.pop(bind_key, None)
            proxy_mod._SCHEDULED_BINDS.discard(bind_key)

    with SessionLocal() as db:
        try:
            row = TrafficService.record_traffic(
                db=db,
                request_id="req-prehash-db-check",
                client_ip="127.0.0.1",
                method="POST",
                url="http://test/api",
                path="/api",
                headers={},
                query_params=None,
                body_bytes=b"",
                body_hash=expected_hash,
                response_status=200,
                response_time_ms=1.0,
                response_size=2,
            )
            assert row.body_hash == expected_hash
        finally:
            db.query(RequestLog).filter(RequestLog.request_id == "req-prehash-db-check").delete(
                synchronize_session=False
            )
            db.commit()


@respx.mock
def test_nextjs_and_spa_static_assets_bypass_global_rate_limit(client: TestClient):
    """Next.js /_next/static/ and SPA /assets/ must map to static scope and hit static passthrough."""
    from app.api.proxy import invalidate_waf_mode_cache
    from app.security.rate_limiter import SlidingWindowRateLimiter

    rl = SlidingWindowRateLimiter(window_seconds=60.0, default_limit=5)
    for i in range(15):
        s_res = rl.check_rate_limit("10.8.8.1", f"/_next/static/chunks/chunk_{i}.js", custom_limit=50, now=2000.0 + i)
        assert s_res.scope == "static"
        assert s_res.is_limited is False
        a_res = rl.check_rate_limit("10.8.8.1", f"/assets/app_{i}.css", custom_limit=50, now=2000.0 + i)
        assert a_res.scope == "static"
        assert a_res.is_limited is False

    api_res = rl.check_rate_limit("10.8.8.1", "/api/vocabulary/groups", now=2020.0)
    assert api_res.scope == "global"
    assert api_res.is_limited is False

    get_rate_limiter().reset()
    invalidate_waf_mode_cache()
    next_mock = respx.get("http://vulnerable-api:5000/_next/static/media/font.woff2").mock(
        return_value=httpx.Response(200, content=b"woff2-ok")
    )
    assets_mock = respx.get("http://vulnerable-api:5000/assets/index.js").mock(
        return_value=httpx.Response(200, content=b"console.log(1)")
    )
    try:
        r1 = client.get("/_next/static/media/font.woff2")
        r2 = client.get("/assets/index.js")
        assert r1.status_code == 200
        assert r2.status_code == 200
        assert next_mock.called
        assert assets_mock.called
    finally:
        get_rate_limiter().reset()
        invalidate_waf_mode_cache()

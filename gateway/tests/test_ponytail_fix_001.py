"""Regression tests for pbl6-ponytail-fix-001 Gateway items (#2, #3, #4, #9, #10, #11, #18, #20)."""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import patch

import httpx
import pytest
import respx
from fastapi.testclient import TestClient

from app.api.proxy import get_bola_detector, get_ml_detector, get_rate_limiter, get_schema_validator
from app.core.config import Settings, get_settings
from app.db.models import RequestLog, SecurityEvent, WafConfigModel
from app.db.session import SessionLocal
from app.security.bola_detector import BOLADetector
from app.security.engine import RuleEngine
from app.security.models import AttackType
from app.services.proxy import ProxyService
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

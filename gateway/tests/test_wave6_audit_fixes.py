"""Regression tests for Wave 6 gateway performance, WAF_MODE, and dead-code fixes."""

from unittest.mock import patch

import respx
from fastapi.testclient import TestClient
from httpx import Response as HttpxResponse
from starlette.requests import Request as StarletteRequest

from app.api.proxy import _prune_old_sqlite_rows, get_rate_limiter, invalidate_waf_mode_cache
from app.core import config as core_config
from app.core import errors as core_errors
from app.core.config import Settings, get_settings
from app.db.models import RequestLog, SecurityEvent, WafConfigModel
from app.db.session import SessionLocal
from app.security.decision import DecisionResult, PolicyAction
from app.security.ml_detector import MLDetector
from app.security.risk_engine import RiskScoreBreakdown
from app.security.schema_validator import SchemaValidator
from app.services.proxy import ProxyService
from app.services.traffic import TrafficService


def _set_waf_mode(mode: str) -> str | None:
    with SessionLocal() as db:
        cfg = db.query(WafConfigModel).filter(WafConfigModel.key == "waf_mode").first()
        prev = cfg.value if cfg else None
        if cfg is None:
            db.add(WafConfigModel(key="waf_mode", value=mode))
        else:
            cfg.value = mode
        db.commit()
    invalidate_waf_mode_cache()
    return prev


def _restore_waf_mode(prev: str | None) -> None:
    with SessionLocal() as db:
        cfg = db.query(WafConfigModel).filter(WafConfigModel.key == "waf_mode").first()
        if prev is None:
            if cfg is not None:
                db.delete(cfg)
        else:
            if cfg is None:
                db.add(WafConfigModel(key="waf_mode", value=prev))
            else:
                cfg.value = prev
        db.commit()
    invalidate_waf_mode_cache()


def test_dead_symbols_and_config_removed() -> None:
    s = get_settings()
    assert not hasattr(s, "allowed_hosts")
    assert not hasattr(s, "max_body_log_bytes")
    assert not hasattr(core_errors, "AppException")
    assert not hasattr(SchemaValidator, "refresh_spec_from_target")
    assert not hasattr(core_config, "unused_legacy")


def test_resolve_scope_matches_segments_not_substrings() -> None:
    limiter = get_rate_limiter()
    assert limiter.resolve_scope("/api/v1/authors/") == "global"
    assert limiter.resolve_scope("/api/v1/books/shipping") == "global"
    assert limiter.resolve_scope("/api/v1/profiles/") == "global"
    assert limiter.resolve_scope("/api/v1/vulnerable/auth/login/") == "auth"
    assert limiter.resolve_scope("/api/v1/vulnerable/admin/ping/") == "admin"
    assert limiter.resolve_scope("/api/v1/vulnerable/files/download/") == "files"


def test_record_traffic_hashes_body_sha256() -> None:
    import hashlib

    raw_body = b'{"password":"secret"}'
    with SessionLocal() as db:
        db.query(RequestLog).delete()
        db.commit()
        entry = TrafficService.record_traffic(
            db=db,
            request_id="req-direct-sha",
            client_ip="127.0.0.1",
            method="POST",
            url="http://localhost:8000/api/test",
            path="/api/test",
            headers={"content-type": "application/json"},
            query_params=None,
            body_bytes=raw_body,
            response_status=200,
            response_time_ms=1.0,
            response_size=2,
        )
        assert entry.body_hash == hashlib.sha256(raw_body).hexdigest()


@respx.mock
def test_waf_mode_off_skips_inspection_and_security_events(client: TestClient) -> None:
    prev = _set_waf_mode("OFF")
    try:
        with SessionLocal() as db:
            db.query(SecurityEvent).delete()
            db.query(RequestLog).delete()
            db.commit()

        respx.get("http://vulnerable-api:5000/api/v1/books/search/").mock(
            return_value=HttpxResponse(200, json={"ok": True})
        )
        res = client.get("/api/proxy/api/v1/books/search/?q=admin' OR 1=1--")
        assert res.status_code == 200

        with SessionLocal() as db:
            assert db.query(SecurityEvent).count() == 0
            assert db.query(RequestLog).count() >= 1
    finally:
        _restore_waf_mode(prev)


@respx.mock
def test_risk_rate_limit_does_not_double_count(client: TestClient) -> None:
    limiter = get_rate_limiter()
    limiter.reset()
    prev = _set_waf_mode("ACTIVE_BLOCKING")
    try:
        forced_rl = DecisionResult(
            action=PolicyAction.RATE_LIMIT,
            risk_score=70.0,
            waf_mode="ACTIVE_BLOCKING",
            is_blocked=False,
            is_rate_limited=True,
            reason="Medium-high risk score",
            breakdown=RiskScoreBreakdown(weighted_score=70.0, rule_score=50.0, ml_score=75.0, anomaly_score=60.0),
        )
        with patch("app.security.decision.DecisionEngine.evaluate", return_value=forced_rl):
            res = client.get("/api/proxy/api/v1/books/list/")
        assert res.status_code == 429
        # Only 1 count per tracking key from initial check_rate_limit, never a second risk_penalty call
        counts = [len(deq) for deq in limiter._records.values()]
        assert counts and max(counts) == 1
    finally:
        limiter.reset()
        _restore_waf_mode(prev)


@respx.mock
def test_static_passthrough_respects_monitor_only(client: TestClient) -> None:
    limiter = get_rate_limiter()
    limiter.reset()
    prev = _set_waf_mode("MONITOR_ONLY")
    try:
        respx.get("http://vulnerable-api:5000/static/app.js").mock(return_value=HttpxResponse(200, text="ok"))
        with patch.object(limiter, "check_rate_limit") as mock_rl:
            mock_rl.return_value = type(
                "_RL", (), {"is_limited": True, "retry_after": 30, "limit": 10, "remaining": 0, "scope": "global"}
            )()
            res = client.get("/static/app.js")
        assert res.status_code == 200
    finally:
        limiter.reset()
        _restore_waf_mode(prev)


@respx.mock
async def test_proxy_service_caps_large_upstream_response() -> None:
    s = Settings(admin_api_key="test-key-strong-123", max_response_body_bytes=64)
    svc = ProxyService(settings=s)
    respx.get("http://vulnerable-api:5000/big").mock(return_value=HttpxResponse(200, content=b"x" * 200))
    req = StarletteRequest({"type": "http", "method": "GET", "path": "/api/proxy/big", "query_string": b"", "headers": []})
    resp, _, _ = await svc.forward(req, "big", "req-big-1", b"")
    assert resp.status_code == 502
    assert b"RESPONSE_TOO_LARGE" in resp.body


def test_prune_old_sqlite_rows_keeps_latest() -> None:
    with SessionLocal() as db:
        db.query(RequestLog).delete()
        for idx in range(6):
            TrafficService.record_traffic(
                db=db,
                request_id=f"prune-{idx}",
                client_ip="127.0.0.1",
                method="GET",
                url="http://localhost/p",
                path="/p",
                headers={},
                query_params=None,
                body_bytes=b"",
                response_status=200,
                response_time_ms=1.0,
                response_size=0,
                commit=False,
            )
        db.commit()
        _prune_old_sqlite_rows(db, max_rows=3)
        db.commit()
        remaining = [r.request_id for r in db.query(RequestLog).order_by(RequestLog.id.asc()).all()]
        assert remaining == ["prune-3", "prune-4", "prune-5"]


def test_ml_detector_np_none_branch_safe() -> None:
    det = MLDetector()
    det._is_loaded = True
    det._is_ubj = True
    det._classes = ["BENIGN", "SQL_INJECTION"]
    det._compiled_lut = None

    class _FakeBooster:
        def inplace_predict(self, inp):
            assert isinstance(inp, list)
            return [[0.9, 0.1]]

    det._model = _FakeBooster()
    with (
        patch("app.security.ml_detector.np", None),
        patch("app.security.ml_detector.xgb", object()),
    ):
        res = det.predict("/books", feature_vector=[0.0] * 26)
    assert res.model_loaded is True
    assert res.attack_type == "BENIGN"


def test_rule_engine_large_json_int_array_bounded_and_detects_tail_attack() -> None:
    import json
    import time

    from app.security.engine import RuleEngine

    eng = RuleEngine()
    body = json.dumps({"nums": list(range(10000)), "note": "<script>alert(1)</script>", "is_admin": True}).encode()
    t0 = time.perf_counter()
    result = eng.inspect_request("POST", "/api/test", body_bytes=body)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    assert elapsed_ms < 500.0
    assert result.is_attack is True
    rule_ids = {m.rule_id for m in result.matches}
    assert any(m.attack_type.value == "XSS" for m in result.matches)
    assert "MASS-001" in rule_ids


def test_sqli_006_skips_space_or_dash_non_numeric_operands() -> None:
    from app.security.models import InspectionLocation
    from app.security.rules.sqli import UnquotedArithmeticTautologyRule

    rule = UnquotedArithmeticTautologyRule()
    assert rule.evaluate("q=foo and   =   bar", InspectionLocation.QUERY) is None
    assert rule.evaluate("q=a and - = -", InspectionLocation.QUERY) is None
    assert rule.evaluate("id=105 OR 17-7=10", InspectionLocation.QUERY) is not None


def test_schema_validator_collapses_double_slashes() -> None:
    v = SchemaValidator(enforcement_policy="route_tiered")
    violations = v.validate_request(
        method="POST",
        path="/api/v1/vulnerable//users/profile/update/",
        body_bytes=b'{"role":"user","is_admin":true}',
        content_type="application/json",
    )
    types = {item.violation_type for item in violations}
    assert "UNDOCUMENTED_ROUTE" not in types
    assert "ADDITIONAL_PROPERTY_NOT_ALLOWED" in types


@respx.mock
def test_protocol_anomaly_blocks_with_specific_attack_type(client: TestClient) -> None:
    prev = _set_waf_mode("ACTIVE_BLOCKING")
    try:
        with SessionLocal() as db:
            db.query(SecurityEvent).delete()
            db.commit()

        deep_query = '{"query":"{a{b{c{d{e{f{g{h{i{id}}}}}}}}}"}'
        res = client.post(
            "/api/proxy/graphql",
            headers={"Content-Type": "application/json"},
            content=deep_query,
        )
        assert res.status_code == 403
        assert res.json().get("attack_type") == "GRAPHQL_DOS"

        with SessionLocal() as db:
            ev = db.query(SecurityEvent).order_by(SecurityEvent.id.desc()).first()
            assert ev is not None
            assert ev.attack_type == "GRAPHQL_DOS"
    finally:
        _restore_waf_mode(prev)


def test_dashboard_sessions_caps_events_per_session(client: TestClient) -> None:
    import datetime

    now = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
    with SessionLocal() as db:
        db.query(SecurityEvent).delete()
        for idx in range(65):
            db.add(
                SecurityEvent(
                    event_id=f"ev-cap-{idx}",
                    request_id=f"req-cap-{idx}",
                    session_id="sess_cap_test",
                    timestamp=now + datetime.timedelta(seconds=idx),
                    client_ip="10.0.0.99",
                    attack_type="XSS",
                    severity="HIGH",
                    action="BLOCKED",
                    rule_score=90.0,
                    risk_score=90.0,
                    details='{"huge":"' + ("x" * 200) + '"}',
                    kill_chain_stage="EXPLOITATION",
                )
            )
        db.commit()

    api_key = get_settings().admin_api_key
    res = client.get("/api/dashboard/sessions", headers={"X-API-Key": api_key})
    assert res.status_code == 200
    items = res.json()["items"]
    assert len(items) == 1
    assert items[0]["total_events"] == 65
    assert len(items[0]["events"]) == 50
    assert items[0]["events"][-1]["event_id"] == "ev-cap-64"


@respx.mock
def test_response_dlp_monitor_only_records_monitor_event(client: TestClient) -> None:
    prev = _set_waf_mode("MONITOR_ONLY")
    try:
        with SessionLocal() as db:
            db.query(SecurityEvent).delete()
            db.commit()

        respx.get("http://vulnerable-api:5000/api/v1/books/1").mock(
            return_value=HttpxResponse(
                200,
                json={"id": 1, "secret_key": "AKIA1234567890EXAMPLEKEY1234"},
            )
        )
        res = client.get("/api/proxy/api/v1/books/1")
        assert res.status_code == 200
        with SessionLocal() as db:
            ev = db.query(SecurityEvent).order_by(SecurityEvent.id.desc()).first()
            assert ev is not None
            assert ev.action == "MONITOR"
    finally:
        _restore_waf_mode(prev)


def test_response_dlp_skips_body_over_512kb_cap() -> None:
    from app.security.response_dlp import ResponseDLPGuard

    guard = ResponseDLPGuard()
    small = b'{"secret_key":"AKIA1234567890EXAMPLEKEY1234"}'
    assert guard.inspect_and_redact(small, "application/json", 200).redacted is True

    oversized = b'{"secret_key":"AKIA1234567890EXAMPLEKEY1234","pad":"' + (b"x" * guard.MAX_INSPECT_BYTES) + b'"}'
    assert len(oversized) > guard.MAX_INSPECT_BYTES
    res = guard.inspect_and_redact(oversized, "application/json", 200)
    # Fix4 #19: an uninspectable response is flagged, never reported clean.
    assert res.has_leak is True
    assert res.redacted is False
    assert res.uninspectable is True
    assert res.uninspectable_reason


def test_persist_background_logs_drops_oldest_and_signals_when_pending_hits_2048() -> None:
    import threading
    from types import SimpleNamespace

    from app.api import proxy as proxy_mod

    fake_bind = object()
    bind_key = id(fake_bind)
    oldest_event = threading.Event()
    with proxy_mod._QUEUE_LOCK:
        proxy_mod._PENDING_WRITES[bind_key] = [
            (fake_bind, None, None, None, oldest_event if i == 0 else threading.Event())
            for i in range(2048)
        ]

    try:
        with (
            patch.object(proxy_mod, "_ensure_writer_started"),
            patch.object(proxy_mod, "get_settings", return_value=SimpleNamespace(app_env="production")),
        ):
            proxy_mod._persist_background_logs(fake_bind, traffic_kwargs={"request_id": "new-item"})

        assert oldest_event.is_set() is True
        with proxy_mod._QUEUE_LOCK:
            queued = proxy_mod._PENDING_WRITES.get(bind_key, [])
            assert len(queued) == 2048
            assert queued[-1][3] == {"request_id": "new-item"}
    finally:
        with proxy_mod._QUEUE_LOCK:
            proxy_mod._PENDING_WRITES.pop(bind_key, None)
            proxy_mod._BIND_CACHE.pop(bind_key, None)
            proxy_mod._SCHEDULED_BINDS.discard(bind_key)

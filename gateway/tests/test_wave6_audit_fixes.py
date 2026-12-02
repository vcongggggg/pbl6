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


def test_record_traffic_hashes_without_sanitize_body() -> None:
    with SessionLocal() as db:
        db.query(RequestLog).delete()
        db.commit()
        with patch("app.services.traffic.sanitize_body", side_effect=AssertionError("must not call sanitize_body")):
            entry = TrafficService.record_traffic(
                db=db,
                request_id="req-direct-sha",
                client_ip="127.0.0.1",
                method="POST",
                url="http://localhost:8000/api/test",
                path="/api/test",
                headers={"content-type": "application/json"},
                query_params=None,
                body_bytes=b'{"password":"secret"}',
                response_status=200,
                response_time_ms=1.0,
                response_size=2,
            )
            assert entry.body_hash is not None
            assert len(entry.body_hash) == 64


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

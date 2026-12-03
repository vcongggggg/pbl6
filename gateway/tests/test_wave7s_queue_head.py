"""Regression tests for Wave 7 Should-fix S-01 (SQLite queue) and S-02 (cookie hash + HEAD 502)."""

import hashlib
import time

import respx
from fastapi.testclient import TestClient
from httpx import Response as HttpxResponse
from starlette.requests import Request as StarletteRequest

from app.api.proxy import _persist_background_logs, flush_background_logs
from app.core.config import Settings, get_settings
from app.db.models import SecurityEvent
from app.db.session import SessionLocal, engine
from app.security.rate_limiter import SlidingWindowRateLimiter
from app.services.proxy import ProxyService


def test_persist_nonblocking_in_production_and_flush_drains(monkeypatch) -> None:
    """S-01: in production _persist_background_logs must return without
    waiting for the writer; flush_background_logs() drains the batch."""
    req_id = "req-wave7s-flush-1"
    with SessionLocal() as db:
        db.query(SecurityEvent).filter(SecurityEvent.request_id == req_id).delete()
        db.commit()

    monkeypatch.setattr(get_settings(), "app_env", "production")
    started = time.monotonic()
    _persist_background_logs(
        engine,
        rate_limit_kwargs={
            "request_id": req_id,
            "client_ip": "10.0.0.1",
            "scope": "global",
            "current_count": 61,
            "limit": 60,
            "retry_after": 30,
        },
    )
    assert time.monotonic() - started < 1.0, "persist blocked waiting for the writer in production"

    assert flush_background_logs(timeout=5.0) is True
    with SessionLocal() as db:
        saved = db.query(SecurityEvent).filter(SecurityEvent.request_id == req_id).first()
        assert saved is not None


def test_cookie_session_id_is_hashed_not_stored_raw(client: TestClient, monkeypatch) -> None:
    """S-02: a raw (rotating, multi-KB) cookie session_id must reach the
    rate limiter as SHA-256[:16], never as the raw cookie value."""
    captured: dict = {}
    orig = SlidingWindowRateLimiter.check_rate_limit

    def _spy(self, *args, **kwargs):  # type: ignore[no-untyped-def]
        captured.update(kwargs)
        return orig(self, *args, **kwargs)

    monkeypatch.setattr(SlidingWindowRateLimiter, "check_rate_limit", _spy)
    raw_cookie = "s3ssion-" + "x" * 8000
    with respx.mock:
        respx.get("http://vulnerable-api:5000/rest/products").mock(
            return_value=HttpxResponse(200, json=[{"id": 1}])
        )
        resp = client.get("/api/proxy/rest/products", cookies={"session_id": raw_cookie})
    assert resp.status_code == 200
    expected = hashlib.sha256(raw_cookie.encode("utf-8")).hexdigest()[:16]
    assert captured.get("session_id") == expected
    assert captured.get("session_id") != raw_cookie


@respx.mock
async def test_head_large_content_length_not_502() -> None:
    """S-02: a HEAD response with a huge Content-Length (but no body) must
    not be rejected with a false 502 RESPONSE_TOO_LARGE."""
    s = Settings(admin_api_key="t", max_response_body_bytes=64)
    svc = ProxyService(settings=s)
    respx.head("http://vulnerable-api:5000/big").mock(
        return_value=HttpxResponse(200, headers={"content-length": "1000000"}, content=b"")
    )
    req = StarletteRequest(
        {"type": "http", "method": "HEAD", "path": "/api/proxy/big", "query_string": b"", "headers": []}
    )
    resp, _, _ = await svc.forward(req, "big", "req-head-1", b"")
    assert resp.status_code == 200
    assert b"RESPONSE_TOO_LARGE" not in resp.body

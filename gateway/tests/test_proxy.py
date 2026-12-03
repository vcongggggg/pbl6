import json

import httpx
import respx
from fastapi import status
from fastapi.testclient import TestClient
from httpx import Response

from app.db.models import RequestLog
from app.db.session import SessionLocal


@respx.mock
def test_request_id_generated_and_propagated(client: TestClient):
    """Verifies that an incoming request without X-Request-ID gets one generated and returned."""
    respx.get("http://vulnerable-api:5000/rest/products").mock(
        return_value=Response(200, json=[{"id": 1, "name": "Apple Juice"}])
    )

    response = client.get("/api/proxy/rest/products")
    assert response.status_code == status.HTTP_200_OK
    assert "X-Request-ID" in response.headers
    request_id = response.headers["X-Request-ID"]
    assert len(request_id) > 0


@respx.mock
def test_custom_request_id_preserved(client: TestClient):
    """Verifies that a valid client-supplied X-Request-ID is preserved and echoed."""
    respx.get("http://vulnerable-api:5000/rest/products").mock(
        return_value=Response(200, json=[{"id": 1, "name": "Apple Juice"}])
    )

    custom_id = "custom-client-req-9999"
    response = client.get(
        "/api/proxy/rest/products",
        headers={"X-Request-ID": custom_id},
    )
    assert response.status_code == status.HTTP_200_OK
    assert response.headers.get("X-Request-ID") == custom_id


@respx.mock
def test_get_proxy_forwarding_and_query_params(client: TestClient):
    """Verifies GET forwarding preserves path and query parameters."""
    route = respx.get("http://vulnerable-api:5000/rest/products/search?q=orange").mock(
        return_value=Response(200, json={"data": [{"id": 2, "name": "Orange Juice"}]})
    )

    response = client.get("/api/proxy/rest/products/search?q=orange")
    assert response.status_code == status.HTTP_200_OK
    assert route.called

    data = response.json()
    assert data["data"][0]["name"] == "Orange Juice"

    # Verify DB logging
    req_id = response.headers["X-Request-ID"]
    with SessionLocal() as db:
        log = db.query(RequestLog).filter(RequestLog.request_id == req_id).first()
        assert log is not None
        assert log.method == "GET"
        assert log.path == "/rest/products/search"
        assert log.query_params == "q=orange"
        assert log.response_status == 200
        assert log.response_time_ms is not None
        assert log.response_size is not None


@respx.mock
def test_post_json_proxy_forwarding(client: TestClient):
    """Verifies POST forwarding preserves JSON body and content headers."""
    route = respx.post("http://vulnerable-api:5000/api/Users").mock(
        return_value=Response(201, json={"status": "success", "data": {"id": 10}})
    )

    payload = {"email": "student@example.com", "password": "SuperSecretPassword123"}
    response = client.post(
        "/api/proxy/api/Users",
        json=payload,
        headers={"Authorization": "Bearer fake-token-12345"},
    )
    assert response.status_code == status.HTTP_201_CREATED
    assert route.called

    req_id = response.headers["X-Request-ID"]
    with SessionLocal() as db:
        log = db.query(RequestLog).filter(RequestLog.request_id == req_id).first()
        assert log is not None
        assert log.method == "POST"
        assert log.path == "/api/Users"
        assert log.response_status == 201

        # Verify sensitive data redaction
        assert log.headers is not None
        headers_dict = json.loads(log.headers)
        assert headers_dict.get("authorization") == "[REDACTED]"
        assert "fake-token-12345" not in log.headers


@respx.mock
def test_response_status_preservation(client: TestClient):
    """Verifies upstream status codes (e.g., 404, 400) are accurately preserved."""
    respx.get("http://vulnerable-api:5000/rest/unknown-path").mock(
        return_value=Response(404, json={"error": "Not Found"})
    )

    response = client.get("/api/proxy/rest/unknown-path")
    assert response.status_code == status.HTTP_404_NOT_FOUND
    assert response.json()["error"] == "Not Found"


@respx.mock
def test_target_unavailable_returns_controlled_502(client: TestClient):
    """Verifies that upstream connection failure returns a controlled 502 Bad Gateway."""
    respx.get("http://vulnerable-api:5000/rest/down").mock(
        side_effect=httpx.ConnectError("Connection refused by target")
    )

    response = client.get("/api/proxy/rest/down")
    assert response.status_code == status.HTTP_502_BAD_GATEWAY

    data = response.json()
    assert data["status"] == "error"
    assert data["error"]["code"] == "TARGET_UNAVAILABLE"
    # Ensure no internal stack trace leaked
    assert "Traceback" not in response.text

    # Verify DB logging of failed connection
    req_id = response.headers.get("X-Request-ID")
    with SessionLocal() as db:
        log = db.query(RequestLog).filter(RequestLog.request_id == req_id).first()
        assert log is not None
        assert log.response_status == 502


@respx.mock
def test_target_timeout_returns_controlled_504(client: TestClient):
    """Verifies that upstream read/connect timeout returns a controlled 504 Gateway Timeout."""
    respx.get("http://vulnerable-api:5000/rest/slow").mock(
        side_effect=httpx.ReadTimeout("Target took too long to respond")
    )

    response = client.get("/api/proxy/rest/slow")
    assert response.status_code == status.HTTP_504_GATEWAY_TIMEOUT

    data = response.json()
    assert data["status"] == "error"
    assert data["error"]["code"] == "GATEWAY_TIMEOUT"
    assert "Traceback" not in response.text

    req_id = response.headers.get("X-Request-ID")
    with SessionLocal() as db:
        log = db.query(RequestLog).filter(RequestLog.request_id == req_id).first()
        assert log is not None
        assert log.response_status == 504


@respx.mock
def test_hop_by_hop_headers_are_filtered(client: TestClient):
    """Verifies hop-by-hop headers like Upgrade and custom proxy headers are filtered."""
    route = respx.get("http://vulnerable-api:5000/rest/headers-check").mock(
        return_value=Response(200, json={"status": "ok"})
    )

    client.get(
        "/api/proxy/rest/headers-check",
        headers={
            "Upgrade": "websocket",
            "X-Custom-Client-Header": "TestValue",
        },
    )
    assert route.called
    sent_request = route.calls.last.request
    assert "upgrade" not in sent_request.headers
    assert sent_request.headers.get("x-custom-client-header") == "TestValue"


@respx.mock
def test_open_proxy_protection(client: TestClient):
    """Verifies gateway only proxies to configured vulnerable-api despite client headers."""
    route = respx.get("http://vulnerable-api:5000/api/target").mock(
        return_value=Response(200, json={"status": "safe"})
    )

    response = client.get(
        "/api/proxy/api/target",
        headers={"Host": "evil-external-site.com", "X-Forwarded-Host": "evil.com"},
    )
    assert response.status_code == status.HTTP_200_OK
    assert route.called
    assert route.calls.last.request.url.host == "vulnerable-api"


@respx.mock
def test_root_content_negotiation_for_browser_vs_api(client: TestClient):
    """Verifies GET / keeps JSON health for API clients and proxies Bookie HTML for browsers."""
    api_resp = client.get("/")
    assert api_resp.status_code == status.HTTP_200_OK
    assert api_resp.json()["status"] == "ok"

    route = respx.get("http://vulnerable-api:5000/").mock(
        return_value=Response(
            200,
            text="<html><title>Bookie</title></html>",
            headers={"content-type": "text/html; charset=utf-8"},
        )
    )
    browser_resp = client.get("/", headers={"Accept": "text/html,application/xhtml+xml"})
    assert browser_resp.status_code == status.HTTP_200_OK
    assert route.called
    assert "Bookie" in browser_resp.text


@respx.mock
def test_transparent_browser_block_returns_escaped_html(client: TestClient):
    """Verifies transparent /books/ attack from browser returns styled 403 HTML with escaped XSS."""
    respx.get("http://vulnerable-api:5000/books/").mock(
        return_value=Response(200, text="<html>OK</html>")
    )

    sqli_resp = client.get(
        "/books/?q=' OR 1=1--",
        headers={"Accept": "text/html"},
    )
    assert sqli_resp.status_code == status.HTTP_403_FORBIDDEN
    assert "text/html" in sqli_resp.headers.get("content-type", "")
    assert "[SHIELD]" in sqli_resp.text
    assert "SQL_INJECTION" in sqli_resp.text

    xss_resp = client.get(
        "/books/?q=<script>alert(1)</script>",
        headers={"Accept": "text/html"},
    )
    assert xss_resp.status_code == status.HTTP_403_FORBIDDEN
    assert "text/html" in xss_resp.headers.get("content-type", "")
    assert "<script>alert(1)</script>" not in xss_resp.text


def test_transparent_api_search_always_returns_json_on_block(client: TestClient):
    """Verifies /api/search/ stays JSON even when browser sends Accept: text/html."""
    resp_api = client.get("/api/search/?q=' OR 1=1--", headers={"Accept": "*/*"})
    assert resp_api.status_code == status.HTTP_403_FORBIDDEN
    assert "application/json" in resp_api.headers.get("content-type", "")
    assert resp_api.json()["blocked"] is True

    resp_html_accept = client.get("/api/search/?q=' OR 1=1--", headers={"Accept": "text/html"})
    assert resp_html_accept.status_code == status.HTTP_403_FORBIDDEN
    assert "application/json" in resp_html_accept.headers.get("content-type", "")
    assert resp_html_accept.json()["blocked"] is True


@respx.mock
def test_static_passthrough_strips_content_encoding(client: TestClient):
    """Verifies /static/* forwards asset cleanly and strips upstream content-encoding header."""
    import gzip

    css_body = b"body { color: #fff; }"
    route = respx.get("http://vulnerable-api:5000/static/css/home_3d.css").mock(
        return_value=Response(
            200,
            content=gzip.compress(css_body),
            headers={
                "content-type": "text/css; charset=utf-8",
                "content-encoding": "gzip",
            },
        )
    )
    resp = client.get("/static/css/home_3d.css")
    assert resp.status_code == status.HTTP_200_OK
    assert route.called
    assert "content-encoding" not in resp.headers
    assert resp.content == css_body


@respx.mock
def test_production_mode_hides_waf_debug_headers_and_scores(client: TestClient, monkeypatch):
    """When expose_debug_headers=False, internal X-WAF-* headers and 403 breakdown details stay hidden."""
    from app.core.config import get_settings

    monkeypatch.setattr(get_settings(), "expose_debug_headers", False)
    respx.get("http://vulnerable-api:5000/api/books").mock(
        return_value=Response(200, json={"items": []})
    )

    ok_resp = client.get("/api/proxy/api/books")
    assert ok_resp.status_code == status.HTTP_200_OK
    assert "x-request-id" in ok_resp.headers
    assert not any(k.lower().startswith("x-waf-") for k in ok_resp.headers)

    blk_resp = client.get("/api/proxy/api/books?q=' UNION SELECT 1,2,3--")
    assert blk_resp.status_code == status.HTTP_403_FORBIDDEN
    assert "x-request-id" in blk_resp.headers
    assert not any(k.lower().startswith("x-waf-") for k in blk_resp.headers)
    body = blk_resp.json()
    assert body["blocked"] is True
    assert "matched_rules" not in body
    assert "breakdown" not in body
    assert "risk_score" not in body


def test_static_passthrough_rejects_traversal_and_enforces_rate_limit(client: TestClient):
    """/static/* rejects path traversal with 400 and enforces rate limiting with 429."""
    from app.api.proxy import get_rate_limiter, invalidate_waf_mode_cache
    from app.core.config import get_settings
    from app.db.models import WafConfigModel
    from app.db.session import SessionLocal

    limiter = get_rate_limiter()
    limiter.reset()
    with SessionLocal() as db:
        cfg = db.query(WafConfigModel).filter(WafConfigModel.key == "waf_mode").first()
        if not cfg:
            db.add(WafConfigModel(key="waf_mode", value="ACTIVE_BLOCKING"))
        else:
            cfg.value = "ACTIVE_BLOCKING"
        db.commit()
    invalidate_waf_mode_cache()

    trav = client.get("/static/%2e%2e/.env")
    assert trav.status_code == status.HTTP_400_BAD_REQUEST

    static_limit = max(120, get_settings().rate_limit_per_minute * 3)
    with respx.mock(assert_all_called=False) as mock:
        mock.get("http://vulnerable-api:5000/static/app.js").mock(
            return_value=Response(200, content=b"console.log(1);", headers={"content-type": "application/javascript"})
        )
        hit_429 = False
        for _ in range(static_limit + 5):
            r = client.get("/static/app.js")
            if r.status_code == status.HTTP_429_TOO_MANY_REQUESTS:
                hit_429 = True
                break
        assert hit_429 is True
    limiter.reset()


def test_persist_background_logs_isolates_failing_record():
    """If batch commit raises, _persist_background_logs falls back to per-item commits."""
    import threading

    from app.api.proxy import _PENDING_WRITES, _QUEUE_LOCK, _persist_background_logs
    from app.db.models import RequestLog, SecurityEvent
    from app.db.session import SessionLocal, engine

    with SessionLocal() as db:
        db.query(SecurityEvent).delete()
        db.query(RequestLog).delete()
        db.commit()

    bad_traffic_kwargs = {
        "request_id": None,
        "client_ip": "10.0.0.1",
        "method": "GET",
        "url": "http://test/bad",
        "path": "/bad",
        "headers": {},
        "query_params": None,
        "body_bytes": b"",
        "response_status": 200,
        "response_time_ms": 1.0,
        "response_size": 0,
    }
    with _QUEUE_LOCK:
        _PENDING_WRITES.setdefault(id(engine), []).append(
            (engine, None, None, bad_traffic_kwargs, threading.Event())
        )

    _persist_background_logs(
        engine,
        rate_limit_kwargs={
            "request_id": "req-isolated-ok-1",
            "client_ip": "10.0.0.1",
            "scope": "global",
            "current_count": 61,
            "limit": 60,
            "retry_after": 30,
        },
    )

    with SessionLocal() as db:
        saved = db.query(SecurityEvent).filter(SecurityEvent.request_id == "req-isolated-ok-1").first()
        assert saved is not None


@respx.mock
def test_root_proxies_transparently_and_hides_target_when_debug_disabled(client: TestClient, monkeypatch):
    """When expose_debug_headers=False, GET / forwards to upstream even for API clients."""
    from app.core.config import get_settings

    monkeypatch.setattr(get_settings(), "expose_debug_headers", False)
    route = respx.get("http://vulnerable-api:5000/").mock(
        return_value=Response(200, json={"service": "Bookie API"})
    )

    resp = client.get("/")
    assert resp.status_code == status.HTTP_200_OK
    assert route.called
    assert "proxy_target" not in resp.text
    assert resp.json() == {"service": "Bookie API"}

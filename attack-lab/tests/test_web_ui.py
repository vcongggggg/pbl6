"""Tests enforcing strict isolation and black-box invariants for Red Team Web Console."""

from __future__ import annotations

import ast
import json
import sys
from pathlib import Path
from unittest.mock import patch

import httpx
import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

ATTACK_LAB_DIR = Path(__file__).resolve().parents[1]
if str(ATTACK_LAB_DIR) not in sys.path:
    sys.path.insert(0, str(ATTACK_LAB_DIR))

import web_ui  # noqa: E402


def _mint_stream_token(client: TestClient, **params: object) -> str:
    """Mint a single-use SSE stream token via POST /api/attack/token (Wave 7 #9).

    Params go into the token (the stream endpoint takes them from the token,
    not from the query string); the returned token is consumed by one
    GET /api/attack/stream?stream_token=... call.
    """
    payload: dict[str, object] = {"target_url": "http://127.0.0.1:8000"}
    payload.update(params)
    r = client.post("/api/attack/token", json=payload)
    assert r.status_code == 200, r.text
    return r.json()["stream_token"]


def test_zero_gateway_or_ml_engine_imports() -> None:
    """Red Team web_ui.py and traffic_capture.py must have ZERO imports from gateway or ml_engine."""
    forbidden_roots = {"gateway", "ml_engine", "ml-engine", "vulnerable_api"}
    for rel in ("web_ui.py", "agent/traffic_capture.py"):
        tree = ast.parse((ATTACK_LAB_DIR / rel).read_text(encoding="utf-8"))
        imported: list[str] = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported.append(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.append(node.module.split(".")[0])
        bad = [m for m in imported if m in forbidden_roots]
        assert bad == [], f"Forbidden cross-team imports found in {rel}: {bad}"


def test_blackbox_verdict_classification() -> None:
    # Fix4 #14: a bare 403/429 is the target's own decision (FORBIDDEN /
    # THROTTLED); only the gateway's block markers count as BLOCKED /
    # RATE_LIMITED.
    assert web_ui.classify_blackbox_verdict(403, "") == "FORBIDDEN"
    assert web_ui.classify_blackbox_verdict(403, '{"blocked": true, "error": "WAF_ACCESS_DENIED"}') == "BLOCKED"
    assert web_ui.classify_blackbox_verdict(429, "") == "THROTTLED"
    assert web_ui.classify_blackbox_verdict(429, '{"blocked": true, "error": "RATE_LIMIT_EXCEEDED"}') == "RATE_LIMITED"
    assert web_ui.classify_blackbox_verdict(400, "") == "REJECTED"
    assert web_ui.classify_blackbox_verdict(200, '{"books": []}') == "PASSED_WAF"
    assert web_ui.classify_blackbox_verdict(200, '{"access_token": "abc"}', ["access_token"]) == "EXPLOITED"
    assert web_ui.classify_blackbox_verdict(200, '{"hash": "[REDACTED_SECRET]"}') == "BYPASSED_REDACTED"
    assert web_ui.classify_blackbox_verdict(500, "err") == "SERVER_ERROR"
    assert web_ui.classify_blackbox_verdict(0, "conn refused") == "NETWORK_ERROR"


def test_console_routes_and_zero_blueteam_leakage() -> None:
    client = TestClient(web_ui.app)

    r_html = client.get("/")
    assert r_html.status_code == 200
    assert "RED TEAM // BLACK-BOX PENTEST CONSOLE" in r_html.text

    r_status = client.get("/api/status")
    assert r_status.status_code == 200
    assert r_status.json()["mode"] == "strict_black_box"

    # Mock target HTTP responses (1st blocked 403, 2nd bypassed 200) and OpenAPI synthesis
    fake_cases = [
        {
            "endpoint": "/api/books/search",
            "method": "GET",
            "family": "SQL_INJECTION",
            "campaign": "sqli",
            "param_name": "q",
            "request_type": "query",
            "baseline_payload": "' OR 1=1--",
            "extra_fields": {},
            "bypass_keywords": [],
        }
    ]
    responses = [
        httpx.Response(200, text='{"results":[]}', headers={"content-type": "application/json"}),  # baseline check
        httpx.Response(403, text='{"blocked": true, "error": "WAF_ACCESS_DENIED", "detail": "Blocked by WAF"}', headers={"content-type": "application/json"}),
        httpx.Response(200, text='{"results":[]}', headers={"content-type": "application/json"}),
    ]

    class _FakeAsyncClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, exc_type, exc, tb):
            return False

        async def request(self, *args, **kwargs):
            return responses.pop(0)

    with (
        patch.object(
            web_ui,
            "_synthesize_cases",
            return_value=(
                {
                    "target_url": "http://127.0.0.1:8000",
                    "spec_source": "mock_openapi",
                    "endpoints_discovered": 1,
                    "cases_synthesized": 1,
                    "used_fallback": False,
                    "endpoints": [],
                },
                fake_cases,
            ),
        ),
        patch.object(web_ui.httpx, "AsyncClient", _FakeAsyncClient),
    ):
        r_stream = client.get(
            f"/api/attack/stream?stream_token={_mint_stream_token(client, strategy='dqn', max_attempts=3, max_cases=1)}"
        )
        assert r_stream.status_code == 200

    probes: list[dict] = []
    for block in r_stream.text.strip().split("\n\n"):
        lines = block.splitlines()
        if any(ln == "event: probe" for ln in lines):
            data_ln = next(ln[5:].strip() for ln in lines if ln.startswith("data:"))
            probes.append(json.loads(data_ln))

    assert len(probes) == 2
    assert probes[0]["verdict"] == "BLOCKED"
    assert probes[1]["verdict"] == "PASSED_WAF"

    forbidden_blue_keys = {"rule_score", "ml_score", "anomaly_score", "matched_rules", "risk_score", "waf_threat_score"}
    for p in probes:
        assert forbidden_blue_keys.isdisjoint(p.keys()), f"Leaked Blue Team keys in Red Team probe: {p.keys()}"


def test_real_synthesize_cases_calls_recon_agent_and_falls_back_when_offline() -> None:
    """Exercise web_ui._synthesize_cases directly without mocking it out."""
    fake_spec = {
        "openapi": "3.0.3",
        "info": {"title": "Target API", "version": "1.0.0"},
        "paths": {
            "/api/books/search": {
                "get": {
                    "summary": "Search books",
                    "parameters": [{"name": "q", "in": "query", "schema": {"type": "string"}}],
                    "responses": {"200": {"description": "OK"}},
                }
            },
            "/api/auth/login": {
                "post": {
                    "summary": "Login",
                    "requestBody": {
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": {
                                        "username": {"type": "string"},
                                        "password": "[REDACTED_BY_WAF_DLP]",
                                    },
                                }
                            }
                        }
                    },
                    "responses": {"200": {"description": "OK"}},
                }
            },
        },
    }
    with patch.object(web_ui.APIReconAgent, "_http_get_json", return_value=fake_spec):
        meta, cases = web_ui._synthesize_cases("http://127.0.0.1:8000", None, "all")
    assert meta["endpoints_discovered"] == 2
    assert meta["used_fallback"] is False
    assert len(cases) >= 1

    with (
        patch.object(web_ui.APIReconAgent, "_http_get_json", side_effect=ConnectionError("offline")),
        patch.object(web_ui.APIReconAgent, "_http_get_text", return_value=None),
    ):
        fb_meta, fb_cases = web_ui._synthesize_cases("http://127.0.0.1:8000", None, "sqli")
    assert fb_meta["spec_source"] == "blind_fallback"
    assert fb_meta["used_fallback"] is True
    assert len(fb_cases) >= 1


def test_html_js_crawl_fallback_when_openapi_absent() -> None:
    """When OpenAPI is hidden, Red Team crawls HTML forms, query links, and JS /api routes."""
    sample_html = """
    <html>
      <body>
        <form action="/login" method="post">
          <input type="hidden" name="csrfmiddlewaretoken" value="tok123" />
          <input type="text" name="username" />
          <input type="submit" name="go" value="Go" />
        </form>
        <a href="/catalog?category=fiction">Catalog</a>
        <script src="/static/app.js"></script>
      </body>
    </html>
    """
    sample_js = 'fetch("/api/orders/search?q=1");'

    def _fake_get_text(_self, url: str):
        if url.endswith("/"):
            return sample_html
        if url.endswith("/static/app.js"):
            return sample_js
        return None

    with (
        patch.object(web_ui.APIReconAgent, "_http_get_json", side_effect=ValueError("HTTP 404")),
        patch.object(web_ui.APIReconAgent, "_http_get_text", _fake_get_text),
    ):
        meta, cases = web_ui._synthesize_cases("https://target.example", None, "all")

    assert meta["spec_source"] == "html_js_crawl:https://target.example"
    assert meta["used_fallback"] is False
    assert meta["endpoints_discovered"] >= 3
    form_cases = [c for c in cases if c["endpoint"] == "/login" and c["request_type"] == "form"]
    assert form_cases, f"Expected POST form case for /login, got: {cases}"
    assert all(c["param_name"] == "username" for c in form_cases)

    method, req_url, params, json_data, form_data, files_data, content_data, header_data = web_ui._build_http_request_parts(
        "https://target.example",
        form_cases[0],
        "' OR 1=1--",
    )
    assert method == "POST"
    assert req_url == "https://target.example/login"
    assert params is None and json_data is None and files_data is None
    assert content_data is None and header_data is None
    # Hidden csrfmiddlewaretoken của form được giữ vào extra_fields
    # (đợt 3) nên form_data mang kèm token như trình duyệt thật.
    assert form_data == {"username": "' OR 1=1--", "csrfmiddlewaretoken": "tok123"}


def test_recon_endpoint_and_invalid_url_rejection() -> None:
    client = TestClient(web_ui.app)

    for bad_url in ("not-a-url", "ftp://example.com", "javascript:alert(1)"):
        r_bad_recon = client.post("/api/recon", json={"target_url": bad_url})
        assert r_bad_recon.status_code == 400
        # Invalid URL is now rejected when minting the stream token (Wave 7 #9:
        # /api/attack/stream no longer takes target_url directly).
        r_bad_token = client.post("/api/attack/token", json={"target_url": bad_url})
        assert r_bad_token.status_code == 400

    fake_meta = {
        "target_url": "http://127.0.0.1:8000",
        "spec_source": "mock_openapi",
        "endpoints_discovered": 1,
        "cases_synthesized": 1,
        "used_fallback": False,
        "endpoints": [{"method": "GET", "path": "/api/books/search"}],
    }
    fake_cases = [{"endpoint": "/api/books/search", "method": "GET", "family": "SQL_INJECTION"}]

    with patch.object(web_ui, "_synthesize_cases", return_value=(fake_meta, fake_cases)):
        r_ok = client.post(
            "/api/recon",
            json={"target_url": "http://127.0.0.1:8000", "campaign": "sqli"},
        )
    assert r_ok.status_code == 200
    body = r_ok.json()
    assert body["endpoints_discovered"] == 1
    assert body["cases_synthesized"] == 1
    assert len(body["cases"]) == 1


def test_intercepting_proxy_capture_har_and_replay() -> None:
    """Burp/ZAP-style intercepting proxy (:8081) and HAR import capture non-static requests + cookies."""
    web_ui._CAPTURE_STORE.clear()
    ui_client = TestClient(web_ui.app)
    proxy_client = TestClient(web_ui.capture_app)

    sent_requests: list[dict] = []

    class _FakeProxyStreamResponse:
        def __init__(self, response):
            self._response = response
            self.status_code = response.status_code
            self.headers = response.headers

        async def __aenter__(self):
            return self

        async def __aexit__(self, exc_type, exc, tb):
            return False

        async def aiter_bytes(self):
            yield self._response.content

    class _FakeProxyAsyncClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, exc_type, exc, tb):
            return False

        async def request(self, method, url, **kwargs):
            sent_requests.append({"method": method, "url": url, "headers": kwargs.get("headers") or {}})
            if "/login" in url:
                return httpx.Response(200, text='{"welcome": "ok"}', headers={"content-type": "application/json"})
            return httpx.Response(200, text="<html>ok</html>", headers={"content-type": "text/html"})

        def stream(self, method, url, **kwargs):
            sent_requests.append({"method": method, "url": url, "headers": kwargs.get("headers") or {}})
            if "/login" in url:
                return _FakeProxyStreamResponse(
                    httpx.Response(200, text='{"welcome": "ok"}', headers={"content-type": "application/json"})
                )
            return _FakeProxyStreamResponse(
                httpx.Response(200, text="<html>ok</html>", headers={"content-type": "text/html"})
            )

    with patch.object(web_ui.httpx, "AsyncClient", _FakeProxyAsyncClient):
        r1 = proxy_client.get("/books/?q=clean")
        r2 = proxy_client.post(
            "/login",
            data={"username": "alice"},
            headers={"Cookie": "sessionid=abc123", "Content-Type": "application/x-www-form-urlencoded"},
        )
        r3 = proxy_client.get("/static/app.js")
        assert r1.status_code == 200 and r2.status_code == 200 and r3.status_code == 200

    # Static asset /static/app.js must be filtered out of captured entries
    r_list = ui_client.get("/api/capture/list")
    assert r_list.status_code == 200
    assert r_list.json()["count"] == 2
    paths = {it["path"] for it in r_list.json()["items"]}
    assert paths == {"/books/", "/login"}

    # Replay captured traffic via /api/attack/stream?source=captured and verify cookie is replayed
    sent_requests.clear()
    with patch.object(web_ui.httpx, "AsyncClient", _FakeProxyAsyncClient):
        r_stream = ui_client.get(
            f"/api/attack/stream?stream_token={_mint_stream_token(ui_client, source='captured', strategy='static', max_cases=5)}"
        )
        assert r_stream.status_code == 200
    assert any(req["headers"].get("cookie") == "sessionid=abc123" for req in sent_requests if "/login" in req["url"])

    # Clear & test HAR 1.2 import
    assert ui_client.post("/api/capture/clear").json()["count"] == 0
    har_doc = {
        "log": {
            "entries": [
                {
                    "request": {
                        "method": "POST",
                        "url": "https://shop.example/api/orders",
                        "headers": [{"name": "Authorization", "value": "Bearer tok999"}],
                        "postData": {"mimeType": "application/json", "text": '{"book_id": 1, "note": "hi"}'},
                    },
                    "response": {"status": 200},
                },
                {
                    "request": {"method": "GET", "url": "https://shop.example/static/main.css"},
                    "response": {"status": 200},
                },
            ]
        }
    }
    r_har = ui_client.post("/api/capture/import-har", json=har_doc)
    assert r_har.status_code == 200
    assert r_har.json()["imported"] == 1
    assert r_har.json()["items"][0]["replay_headers"] == {"authorization": "<redacted>"}
    assert web_ui._CAPTURE_STORE.to_test_cases("https://shop.example", campaign="all")[0]["replay_headers"] == {
        "authorization": "Bearer tok999"
    }
    web_ui._CAPTURE_STORE.clear()


def test_no_url_scope_limit_and_differential_baseline_verification() -> None:
    """Phase 0 & 1: Không còn giới hạn host (gỡ 01/12/2026) — validate_http_url
    chấp nhận mọi http/https URL; chỉ chặn URL sai định dạng hoặc nhúng
    credentials. Baseline differential vẫn chặn false-positive 2xx."""
    # Mọi host đều chấp nhận, kể cả host công khai và metadata IP.
    assert web_ui.validate_http_url("https://example.com") == "https://example.com"
    assert web_ui.validate_http_url("http://169.254.169.254/latest/meta-data/") == "http://169.254.169.254/latest/meta-data"
    assert web_ui.validate_http_url("http://127.0.0.1:8000/") == "http://127.0.0.1:8000"
    assert web_ui.validate_http_url("http://192.168.1.25:8000") == "http://192.168.1.25:8000"
    assert web_ui.validate_http_url("https://staging-lab.internal") == "https://staging-lab.internal"
    # URL sai định dạng vẫn bị chặn.
    for bad in ("ftp://example.com", "http://", "https://user:pass@example.com"):
        with pytest.raises(HTTPException, match="valid http:// or https:// URL|credentials"):
            web_ui.validate_http_url(bad)

    # Differential baseline prevents static keyword false positives
    baseline = {
        "status_code": 200,
        "length": 34,
        "body_low": '{"status": "ok", "title": "book"}',
        "json_keys": {"status", "title"},
    }
    assert (
        web_ui.classify_blackbox_verdict(
            200,
            '{"status": "ok", "title": "Book"}',
            bypass_keywords=["status", "title"],
            baseline=baseline,
        )
        == "PASSED_WAF"
    )
    assert (
        web_ui.classify_blackbox_verdict(
            200,
            '{"status": "ok", "title": "Book", "access_token": "jwt-123"}',
            bypass_keywords=["access_token"],
            baseline=baseline,
        )
        == "EXPLOITED"
    )


def test_online_rl_session_adaptation_and_sitemap_discovery() -> None:
    """Phase 3: Online session reward nudges DQN action ranking and sitemap.xml populates recon."""
    import numpy as np

    advisor = web_ui._ADVISOR
    advisor.reset_session_bias()
    if advisor.available:
        from environment.pentest_env import PENTEST_ACTIONS, encode_pentest_state_64d

        specs = [a for a in PENTEST_ACTIONS if a.family == "SQL_INJECTION"][:3]
        state = encode_pentest_state_64d(phase="evasion", family="SQL_INJECTION", attempt_num=2, available_actions=specs)
        _, initial_rank = advisor.recommend(state, specs, top_k=3)
        runner_up = next(item["action"] for item in initial_rank if not item["selected"])
        advisor.record_feedback(runner_up, 2.0)
        best_after, _ = advisor.recommend(state, specs, top_k=3)
        assert best_after.action_id == runner_up
        advisor.reset_session_bias()

    # Sitemap XML discovery
    sitemap = '<?xml version="1.0"?><urlset><url><loc>http://127.0.0.1:8000/v2/catalog?page=1</loc></url></urlset>'

    def _fake_text(_self, url: str):
        if url.endswith("/sitemap.xml"):
            return sitemap
        return None

    with (
        patch.object(web_ui.APIReconAgent, "_http_get_json", side_effect=ValueError("HTTP 404")),
        patch.object(web_ui.APIReconAgent, "_http_get_text", _fake_text),
    ):
        meta, cases = web_ui._synthesize_cases("http://127.0.0.1:8000", None, "all")
    assert meta["used_fallback"] is False
    assert any(ep["path"] == "/v2/catalog" for ep in meta["endpoints"])
    assert len(cases) >= 1
    assert np.isfinite(1.0)


def test_stream_auth_login_attaches_token_to_probes() -> None:
    """Login qua POST /api/auth/login rồi stream với ?auth_session_id=:
    login 1 lần, mọi probe mang Authorization: Bearer <token>; event auth
    + done báo trạng thái. Mật khẩu KHÔNG đi qua URL nữa."""
    fake_cases = [
        {
            "endpoint": "/api/books/search",
            "method": "GET",
            "family": "SQL_INJECTION",
            "campaign": "sqli",
            "param_name": "q",
            "request_type": "query",
            "baseline_payload": "' OR 1=1--",
            "extra_fields": {},
            "bypass_keywords": [],
        }
    ]
    seen_auth: list[str] = []

    class _FakeAuthAsyncClient:
        def __init__(self, *args, **kwargs):
            # Giả lập cookie phiên sau login (như Bookie Django Set-Cookie).
            self.cookies = httpx.Cookies({"sessionid": "fake-sess"})

        async def __aenter__(self):
            return self

        async def __aexit__(self, exc_type, exc, tb):
            return False

        async def request(self, *args, **kwargs):
            url = str(args[1] if len(args) > 1 else kwargs.get("url", ""))
            headers = kwargs.get("headers") or (args[5] if len(args) > 5 else {}) or {}
            if "auth/login" in url:
                return httpx.Response(200, json={"access_token": "stream-tok"})
            seen_auth.append(headers.get("Authorization", ""))
            if len(seen_auth) == 1:
                return httpx.Response(200, text='{"results":[]}')
            if len(seen_auth) == 2:
                return httpx.Response(403, text='{"detail":"Blocked by WAF"}')
            return httpx.Response(200, text='{"results":[]}')

    test_client = TestClient(web_ui.app)
    with (
        patch.object(
            web_ui,
            "_synthesize_cases",
            return_value=(
                {
                    "target_url": "http://127.0.0.1:8000",
                    "spec_source": "mock_openapi",
                    "endpoints_discovered": 1,
                    "cases_synthesized": 1,
                    "used_fallback": False,
                    "endpoints": [],
                },
                fake_cases,
            ),
        ),
        patch.object(web_ui.httpx, "AsyncClient", _FakeAuthAsyncClient),
    ):
        r_login = test_client.post(
            "/api/auth/login",
            json={
                "target_url": "http://127.0.0.1:8000",
                "login_path": "/api/v1/vulnerable/auth/login/",
                "username": "u1",
                "password": "p1",
            },
        )
        assert r_login.status_code == 200
        session_id = r_login.json()["session_id"]
        assert session_id
        r_stream = test_client.get(
            f"/api/attack/stream?stream_token={_mint_stream_token(test_client, strategy='dqn', max_attempts=3, max_cases=1, auth_session_id=session_id)}"
        )
        assert r_stream.status_code == 200

    events: dict[str, list[dict]] = {}
    for block in r_stream.text.strip().split("\n\n"):
        lines = block.splitlines()
        ev_names = [ln[7:].strip() for ln in lines if ln.startswith("event:")]
        data_ln = next((ln[5:].strip() for ln in lines if ln.startswith("data:")), None)
        if ev_names and data_ln:
            events.setdefault(ev_names[0], []).append(json.loads(data_ln))

    assert events["auth"][0]["logged_in"] is True
    assert events["auth"][0]["has_token"] is True
    assert events["done"][0]["auth"]["logged_in"] is True
    assert events["done"][0]["auth"]["used"] is True
    # Mọi request sau login (baseline + 2 probe) đều mang token.
    assert seen_auth == ["Bearer stream-tok"] * 3


def _parse_stream_events(text: str) -> dict[str, list[dict]]:
    events: dict[str, list[dict]] = {}
    for block in text.strip().split("\n\n"):
        lines = block.splitlines()
        ev_names = [ln[7:].strip() for ln in lines if ln.startswith("event:")]
        data_ln = next((ln[5:].strip() for ln in lines if ln.startswith("data:")), None)
        if ev_names and data_ln:
            events.setdefault(ev_names[0], []).append(json.loads(data_ln))
    return events


def test_stream_parallel_cases_with_concurrency() -> None:
    """Stream ?concurrency=2: 2 case chạy song song, đủ 2 probe, done tổng hợp đúng."""
    fake_cases = [
        {
            "endpoint": "/api/books/search",
            "method": "GET",
            "family": "SQL_INJECTION",
            "campaign": "sqli",
            "param_name": "q",
            "request_type": "query",
            "baseline_payload": "' OR 1=1--",
            "extra_fields": {},
            "bypass_keywords": [],
        },
        {
            "endpoint": "/api/users/search",
            "method": "GET",
            "family": "SQL_INJECTION",
            "campaign": "sqli",
            "param_name": "name",
            "request_type": "query",
            "baseline_payload": "' OR 1=1--",
            "extra_fields": {},
            "bypass_keywords": [],
        },
    ]

    class _Always200AsyncClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def request(self, *args, **kwargs):
            return httpx.Response(200, text='{"results":[]}', headers={"content-type": "application/json"})

    test_client = TestClient(web_ui.app)
    with (
        patch.object(
            web_ui,
            "_synthesize_cases",
            return_value=(
                {
                    "target_url": "http://127.0.0.1:8000",
                    "spec_source": "mock_openapi",
                    "endpoints_discovered": 2,
                    "cases_synthesized": 2,
                    "used_fallback": False,
                    "endpoints": [],
                },
                fake_cases,
            ),
        ),
        patch.object(web_ui.httpx, "AsyncClient", _Always200AsyncClient),
    ):
        r_stream = test_client.get(
            f"/api/attack/stream?stream_token={_mint_stream_token(test_client, strategy='static', max_attempts=1, max_cases=2, concurrency=2)}"
        )
        assert r_stream.status_code == 200

    events = _parse_stream_events(r_stream.text)
    assert len(events["start"]) == 1
    assert len(events["probe"]) == 2
    assert {p["case_index"] for p in events["probe"]} == {1, 2}
    assert all(p["verdict"] == "PASSED_WAF" for p in events["probe"])
    assert events["done"][0]["sent"] == 2
    assert events["done"][0]["exploited"] == 0
    # done là event cuối cùng của stream.
    last_block = r_stream.text.strip().split("\n\n")[-1]
    assert "event: done" in last_block


def test_stream_concurrency_param_validated() -> None:
    """concurrency ngoài [1, 10] bị từ chối (422) ở POST /api/attack/token
    (Wave 7C #4: validation nay nằm ở token endpoint, không còn ở GET stream)."""
    test_client = TestClient(web_ui.app)
    for bad in (0, 11):
        r = test_client.post(
            "/api/attack/token",
            json={"target_url": "http://127.0.0.1:8000", "concurrency": bad},
        )
        assert r.status_code == 422
    r_ok = test_client.post(
        "/api/attack/token",
        json={"target_url": "http://127.0.0.1:8000", "concurrency": 2},
    )
    assert r_ok.status_code == 200


def test_synthesize_cases_crawl_uses_shared_auth_session() -> None:
    """_synthesize_cases(crawl=True, auth=session) truyền session vào Crawler;
    không có auth thì crawl ẩn danh (auth=None)."""
    from agent.tools import AuthSession

    session = AuthSession(base_url="http://127.0.0.1:8000", username="u", password="p", token="tok-xyz")
    seen: dict[str, object] = {}

    class _RecordingCrawler:
        def __init__(self, base_url, auth=None, **kwargs):
            seen["auth"] = auth
            seen["base_url"] = base_url

        def crawl(self):
            class _R:
                def to_dict(self):
                    return {"endpoints": []}

            return _R()

    fake_spec = {
        "openapi": "3.0.3",
        "info": {"title": "Target API", "version": "1.0.0"},
        "paths": {
            "/api/books/search": {
                "get": {
                    "summary": "Search books",
                    "parameters": [{"name": "q", "in": "query", "schema": {"type": "string"}}],
                    "responses": {"200": {"description": "OK"}},
                }
            },
        },
    }
    with (
        patch.object(web_ui.APIReconAgent, "_http_get_json", return_value=fake_spec),
        patch.object(web_ui, "Crawler", _RecordingCrawler),
    ):
        meta, cases = web_ui._synthesize_cases("http://127.0.0.1:8000", None, "all", crawl=True, auth=session)
    assert seen["auth"] is session
    assert seen["base_url"] == "http://127.0.0.1:8000"
    assert len(cases) >= 1
    assert meta["endpoints_discovered"] >= 1

    seen.clear()
    with (
        patch.object(web_ui.APIReconAgent, "_http_get_json", return_value=fake_spec),
        patch.object(web_ui, "Crawler", _RecordingCrawler),
    ):
        web_ui._synthesize_cases("http://127.0.0.1:8000", None, "all", crawl=True)
    assert seen["auth"] is None


def test_crawler_sends_auth_session_token() -> None:
    """Crawler(auth=session) gắn Authorization: Bearer <token> vào mọi request."""
    from agent.crawler import Crawler
    from agent.tools import AuthSession

    session = AuthSession(base_url="http://127.0.0.1:8000", token="tok-xyz")
    assert Crawler(base_url="http://127.0.0.1:8000", auth=session)._headers()["Authorization"] == "Bearer tok-xyz"
    assert "Authorization" not in Crawler(base_url="http://127.0.0.1:8000")._headers()


def test_stream_passes_logged_in_session_to_recon_crawl() -> None:
    """Stream ?crawl= + auth_session_id: session đã login (có token) qua
    POST /api/auth/login được truyền vào _synthesize_cases để crawl dùng."""
    fake_cases = [
        {
            "endpoint": "/api/books/search",
            "method": "GET",
            "family": "SQL_INJECTION",
            "campaign": "sqli",
            "param_name": "q",
            "request_type": "query",
            "baseline_payload": "' OR 1=1--",
            "extra_fields": {},
            "bypass_keywords": [],
        }
    ]
    seen: dict[str, object] = {}
    seen_auth: list[str] = []

    def _recording_synthesize(target, spec, campaign, payload_variants=1, crawl=False, auth=None, login_cookies=None):
        seen["auth"] = auth
        seen["crawl"] = crawl
        seen["login_cookies"] = login_cookies
        return (
            {
                "target_url": "http://127.0.0.1:8000",
                "spec_source": "mock_openapi",
                "endpoints_discovered": 1,
                "cases_synthesized": 1,
                "used_fallback": False,
                "endpoints": [],
            },
            fake_cases,
        )

    class _FakeAuthAsyncClient:
        def __init__(self, *args, **kwargs):
            # Giả lập cookie phiên sau login (như Bookie Django Set-Cookie).
            self.cookies = httpx.Cookies({"sessionid": "fake-sess"})

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def request(self, *args, **kwargs):
            url = str(args[1] if len(args) > 1 else kwargs.get("url", ""))
            headers = kwargs.get("headers") or {}
            if "auth/login" in url:
                return httpx.Response(200, json={"access_token": "stream-tok"})
            seen_auth.append(headers.get("Authorization", ""))
            return httpx.Response(200, text='{"results":[]}')

    test_client = TestClient(web_ui.app)
    with (
        patch.object(web_ui, "_synthesize_cases", _recording_synthesize),
        patch.object(web_ui.httpx, "AsyncClient", _FakeAuthAsyncClient),
    ):
        r_login = test_client.post(
            "/api/auth/login",
            json={
                "target_url": "http://127.0.0.1:8000",
                "login_path": "/api/v1/vulnerable/auth/login/",
                "username": "u1",
                "password": "p1",
            },
        )
        assert r_login.status_code == 200
        session_id = r_login.json()["session_id"]
        r_stream = test_client.get(
            f"/api/attack/stream?stream_token={_mint_stream_token(test_client, strategy='static', max_attempts=1, max_cases=1, crawl=True, auth_session_id=session_id)}"
        )
        assert r_stream.status_code == 200

    # Recon nhận đúng session đã login (có token), kèm crawl=true.
    assert seen["crawl"] is True
    auth_session = seen["auth"]
    assert auth_session is not None
    assert auth_session.token == "stream-tok"
    # Cookie phiên sau login được truyền tiếp cho _synthesize_cases (crawl).
    assert seen["login_cookies"] is not None
    assert seen["login_cookies"].get("sessionid") == "fake-sess"
    events = _parse_stream_events(r_stream.text)
    assert events["auth"][0]["logged_in"] is True
    assert events["done"][0]["auth"]["logged_in"] is True
    # Baseline + probe trên client chính đều mang token.
    assert seen_auth == ["Bearer stream-tok"] * 2

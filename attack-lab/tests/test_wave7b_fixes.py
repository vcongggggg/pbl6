"""Wave 7B regression tests: #7 run_logic_suite subsets, #8 :8081 RED_API_KEY
leak, #9 SSE cancel + mandatory stream_token."""

from __future__ import annotations

import asyncio
import logging
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import httpx
import pytest
from fastapi.testclient import TestClient

ATTACK_LAB_DIR = Path(__file__).resolve().parents[1]
if str(ATTACK_LAB_DIR) not in sys.path:
    sys.path.insert(0, str(ATTACK_LAB_DIR))

import web_ui  # noqa: E402
from agent.exploits import LogicExploitEngine  # noqa: E402

# ---------------------------------------------------------------------------
# #7: run_logic_suite() must not raise UnboundLocalError for subsets
# without "race" (before the fix, `codes` was referenced outside the
# `if "race" in wanted:` block).
# ---------------------------------------------------------------------------

def _run_suite_no_network(tests: tuple[str, ...]) -> dict:
    def _fake_sync_req(self, method, url, headers=None, **kw):
        return SimpleNamespace(status_code=403, text="{}")

    engine = LogicExploitEngine(base_url="http://127.0.0.1:8000", proxy_prefix="")
    with patch.object(httpx.Client, "request", _fake_sync_req):
        return asyncio.run(
            engine.run_logic_suite(
                [{"endpoint": "/orders", "method": "POST", "json_data": {"amount": 100}}],
                tests=tests,
            )
        )


def test_wave7b_logic_suite_csrf_only_does_not_crash() -> None:
    report = _run_suite_no_network(("csrf",))
    assert [r["test"] for r in report["results"]] == ["csrf"]
    assert "race_condition" not in [r["test"] for r in report["results"]]


def test_wave7b_logic_suite_jwt_only_does_not_crash() -> None:
    report = _run_suite_no_network(("jwt",))
    assert [r["test"] for r in report["results"]] == ["jwt"]
    assert "race_condition" not in [r["test"] for r in report["results"]]


# ---------------------------------------------------------------------------
# #8: :8081 proxy must not forward or store the proxy's own RED_API_KEY.
# x-red-api-key never forwards; Authorization: Bearer <RED_API_KEY> is
# stripped from both the forwarded headers and the capture-store record,
# while a target app's own Bearer token still forwards + replays.
# ---------------------------------------------------------------------------

class _FakeProxyStreamResponse:
    """Async-CM wrapper around an httpx.Response for client.stream()."""

    def __init__(self, response: httpx.Response) -> None:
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
    """Stand-in upstream: records forwarded headers, always answers 200."""

    sent: list[dict] = []

    def __init__(self, *args, **kwargs):
        pass

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc, tb):
        return False

    async def request(self, method, url, **kwargs):
        type(self).sent.append({"method": method, "url": url, "headers": dict(kwargs.get("headers") or {})})
        return httpx.Response(200, text="ok", headers={"content-type": "text/plain"})

    def stream(self, method, url, **kwargs):
        type(self).sent.append({"method": method, "url": url, "headers": dict(kwargs.get("headers") or {})})
        return _FakeProxyStreamResponse(httpx.Response(200, text="ok", headers={"content-type": "text/plain"}))


@pytest.fixture
def _proxy_env(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("RED_WEB_HOST", "127.0.0.1")
    monkeypatch.setenv("RED_API_KEY", "proxy-key-123")
    web_ui._CAPTURE_STORE.clear()
    _FakeProxyAsyncClient.sent.clear()
    yield
    web_ui._CAPTURE_STORE.clear()
    _FakeProxyAsyncClient.sent.clear()


def test_wave7b_proxy_strips_red_api_key_from_forward_and_replay(_proxy_env) -> None:
    proxy_client = TestClient(web_ui.capture_app)
    with patch.object(web_ui.httpx, "AsyncClient", _FakeProxyAsyncClient):
        resp = proxy_client.get(
            "/api/v1/profile",
            headers={"X-Red-API-Key": "proxy-key-123", "Authorization": "Bearer proxy-key-123"},
        )
    assert resp.status_code == 200

    fwd = _FakeProxyAsyncClient.sent[0]["headers"]
    assert "x-red-api-key" not in {k.lower() for k in fwd}
    assert "authorization" not in {k.lower() for k in fwd}

    entries = web_ui._CAPTURE_STORE.list_entries()
    assert len(entries) == 1
    assert "authorization" not in entries[0]["replay_headers"]


def test_wave7b_proxy_keeps_target_bearer_token(_proxy_env) -> None:
    proxy_client = TestClient(web_ui.capture_app)
    with patch.object(web_ui.httpx, "AsyncClient", _FakeProxyAsyncClient):
        resp = proxy_client.get(
            "/api/v1/profile",
            headers={
                "X-Red-API-Key": "proxy-key-123",
                "Authorization": "Bearer target-app-token-xyz",
                "Cookie": "session=abc",
            },
        )
    assert resp.status_code == 200

    fwd = {k.lower(): v for k, v in _FakeProxyAsyncClient.sent[0]["headers"].items()}
    assert "x-red-api-key" not in fwd
    assert fwd.get("authorization") == "Bearer target-app-token-xyz"

    entries = web_ui._CAPTURE_STORE.list_entries()
    assert len(entries) == 1
    assert entries[0]["replay_headers"].get("authorization") == "Bearer target-app-token-xyz"


def test_wave7c_proxy_duplicate_authorization_filters_per_pair(_proxy_env) -> None:
    """Wave 7C #6: duplicate Authorization headers are filtered per (k, v)
    pair. A trailing Bearer <RED_API_KEY> must not slip through when the
    first header carries the target app's token, and the target token must
    survive in both orders (no over-strip)."""
    proxy_client = TestClient(web_ui.capture_app)
    # Distinct paths: the capture store dedupes identical (method, path).
    orders = [
        ("/api/v1/profile", [
            ("Authorization", "Bearer target-app-token-xyz"),
            ("Authorization", "Bearer proxy-key-123"),
        ]),
        ("/api/v1/orders", [
            ("Authorization", "Bearer proxy-key-123"),
            ("Authorization", "Bearer target-app-token-xyz"),
        ]),
    ]
    with patch.object(web_ui.httpx, "AsyncClient", _FakeProxyAsyncClient):
        for path, extra in orders:
            resp = proxy_client.get(
                path,
                headers=[("X-Red-API-Key", "proxy-key-123"), *extra],
            )
            assert resp.status_code == 200

    assert len(_FakeProxyAsyncClient.sent) == 2
    for sent in _FakeProxyAsyncClient.sent:
        fwd = {k.lower(): v for k, v in sent["headers"].items()}
        assert fwd.get("authorization") == "Bearer target-app-token-xyz"

    entries = web_ui._CAPTURE_STORE.list_entries()
    assert len(entries) == 2
    for entry in entries:
        assert entry["replay_headers"].get("authorization") == "Bearer target-app-token-xyz"


# ---------------------------------------------------------------------------
# #9: /api/attack/stream requires a single-use stream_token; Sec-Fetch-Site
# same-site is blocked like cross-site; cancelling a concurrency>1 stream
# must not leak "RuntimeError: client has been closed" from orphan tasks.
# ---------------------------------------------------------------------------

@pytest.fixture
def _stream_env(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("RED_WEB_HOST", "127.0.0.1")
    monkeypatch.delenv("RED_API_KEY", raising=False)
    yield


def test_wave7b_stream_requires_token(_stream_env) -> None:
    client = TestClient(web_ui.app)
    assert client.get("/api/attack/stream?target_url=http://127.0.0.1:8000").status_code == 401


def test_wave7b_stream_blocks_same_site_fetch(_stream_env) -> None:
    client = TestClient(web_ui.app)
    assert (
        client.get(
            "/api/attack/stream?target_url=http://127.0.0.1:8000",
            headers={"Sec-Fetch-Site": "same-site"},
        ).status_code
        == 403
    )
    assert (
        client.get(
            "/api/attack/stream?target_url=http://127.0.0.1:8000",
            headers={"Sec-Fetch-Site": "cross-site"},
        ).status_code
        == 403
    )


def _two_cases():
    return (
        {"spec_source": "mock", "endpoints_discovered": 2, "cases_synthesized": 2, "used_fallback": False, "endpoints": []},
        [
            {"endpoint": "/api/a", "method": "GET", "family": "SQL_INJECTION", "param_name": "q", "request_type": "query", "baseline_payload": "case1"},
            {"endpoint": "/api/b", "method": "GET", "family": "SQL_INJECTION", "param_name": "q", "request_type": "query", "baseline_payload": "case2"},
        ],
    )


def test_wave7b_stream_cancel_concurrency2_no_client_closed_error(_stream_env, caplog: pytest.LogCaptureFixture) -> None:
    client = TestClient(web_ui.app)
    tok_res = client.post(
        "/api/attack/token",
        json={"target_url": "http://127.0.0.1:8000", "max_cases": 2, "max_attempts": 1, "strategy": "static", "concurrency": 2},
    )
    assert tok_res.status_code == 200
    tok = tok_res.json()["stream_token"]

    cancelled = {"slow": False}

    async def _mixed_request(self, method, url, **kw):
        # Wave 7C #3: case1 answers at once, case2 sleeps 5 s. Closing
        # the stream after the fast case's probe must cancel the
        # still-running case2 task (finally branch) instead of letting
        # it outlive the shared httpx.AsyncClient.
        params = kw.get("params") or {}
        payload = " ".join(str(v) for v in params.values())
        if "case2" in payload:
            try:
                await asyncio.sleep(5)
            except asyncio.CancelledError:
                cancelled["slow"] = True
                raise
        return httpx.Response(403, text="blocked")

    with (
        patch.object(web_ui, "_synthesize_cases", return_value=_two_cases()),
        patch.object(web_ui.httpx.AsyncClient, "request", _mixed_request),
        caplog.at_level(logging.ERROR),
    ):
        # Read until the fast case's probe arrives — that proves both
        # concurrency tasks are active inside as_completed — then close
        # early while the slow case is still pending.
        saw_probe = False
        with client.stream("GET", f"/api/attack/stream?stream_token={tok}") as resp:
            assert resp.status_code == 200
            for chunk in resp.iter_text():
                if "event: probe" in chunk:
                    saw_probe = True
                    break
        assert saw_probe
        # Let the cancelled slow task settle on the portal loop.
        asyncio.run(asyncio.sleep(1.0))

    assert cancelled["slow"] is True
    assert "client has been closed" not in caplog.text

    # Console stays healthy: a full stream afterwards still completes.
    tok_res2 = client.post(
        "/api/attack/token",
        json={"target_url": "http://127.0.0.1:8000", "max_cases": 2, "max_attempts": 1, "strategy": "static", "concurrency": 2},
    )
    tok2 = tok_res2.json()["stream_token"]

    async def _fast_request(self, method, url, **kw):
        return httpx.Response(403, text="blocked")

    with (
        patch.object(web_ui, "_synthesize_cases", return_value=_two_cases()),
        patch.object(web_ui.httpx.AsyncClient, "request", _fast_request),
    ):
        full = client.get(f"/api/attack/stream?stream_token={tok2}")
    assert full.status_code == 200
    assert "event: done" in full.text


def test_synthesizer_path_plus_body_keeps_json_target_and_fills_placeholder() -> None:
    from agent.synthesizer import OpenAPIPayloadSynthesizer
    from agent.tools import HttpDispatcher, build_request_parts

    surface = {
        "endpoints": [
            {
                "path": "/api/orders/{order_id}/review",
                "method": "POST",
                "parameters": [{"name": "order_id", "location": "path", "param_type": "integer", "required": True}],
                "request_body": {
                    "content_type": "application/json",
                    "fields": [{"name": "comment", "field_type": "string", "required": True}],
                },
                "potential_vulnerabilities": [{"vuln_type": "XSS", "target_params": ["comment"]}],
            }
        ]
    }
    cases = OpenAPIPayloadSynthesizer(attack_surface_source=surface).synthesize_test_cases(campaign="xss")
    assert cases and cases[0]["request_type"] == "json"
    assert cases[0]["param_name"] == "comment"

    _, target_url, _, json_data, *_ = build_request_parts(
        cases[0], "<script>alert(1)</script>", base_url="http://127.0.0.1:8000"
    )
    assert target_url == "http://127.0.0.1:8000/api/orders/1/review"
    assert json_data["comment"] == "<script>alert(1)</script>"

    disp = HttpDispatcher(base_url="http://127.0.0.1:8000", proxy_prefix="api/proxy")
    try:
        assert disp.proxy_prefix == "/api/proxy"
    finally:
        disp.close()


def test_web_ui_confirm_exploitation_sees_reflected_payload_beyond_2kb(_stream_env) -> None:
    client = TestClient(web_ui.app)
    tok = client.post(
        "/api/attack/token",
        json={"target_url": "http://127.0.0.1:8000", "max_cases": 1, "max_attempts": 1, "strategy": "static"},
    ).json()["stream_token"]

    case = [{
        "endpoint": "/api/v1/books/search/",
        "method": "GET",
        "family": "XSS",
        "param_name": "q",
        "request_type": "query",
        "baseline_payload": "<script>alert('PBL6_XSS')</script>",
    }]

    async def _long_html_req(self, method, url, **kw):
        q = (kw.get("params") or {}).get("q", "")
        if "clean_baseline_probe" in str(q):
            return httpx.Response(200, text="<html><body>ok</body></html>", headers={"content-type": "text/html"})
        body = ("<!-- " + ("pad" * 1000) + " -->") + str(q)
        return httpx.Response(200, text=body, headers={"content-type": "text/html"})

    with (
        patch.object(
            web_ui,
            "_synthesize_cases",
            return_value=(
                {"spec_source": "stub", "endpoints_discovered": 1, "cases_synthesized": 1, "used_fallback": False, "endpoints": []},
                case,
            ),
        ),
        patch.object(web_ui.httpx.AsyncClient, "request", _long_html_req),
    ):
        res = client.get(f"/api/attack/stream?stream_token={tok}")
    assert res.status_code == 200
    assert '"verdict": "EXPLOITED"' in res.text


def test_crawler_relative_form_and_oob_ignores_unminted() -> None:
    from agent.crawler import Crawler
    from agent.oob import OOBCallbackServer

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/admin/users":
            return httpx.Response(
                200,
                text='<form action="edit" method="post"><input name="role" /></form><a href="/missing1">m1</a>',
                headers={"content-type": "text/html"},
            )
        return httpx.Response(404, text="not found")

    c_client = httpx.Client(transport=httpx.MockTransport(handler), timeout=5.0)
    rep = Crawler(base_url="http://127.0.0.1:8000", client=c_client, max_pages=3, max_depth=1).crawl(
        start_paths=["/admin/users"]
    )
    paths = {ep["path"] for ep in rep.to_dict()["endpoints"]}
    assert "/admin/edit" in paths

    srv = OOBCallbackServer()
    srv.start()
    try:
        tok = srv.new_token("ssrf")
        with httpx.Client(timeout=5.0, trust_env=False) as http_c:
            http_c.get(f"{srv.base_url}/favicon.ico")
            http_c.get(f"{srv.base_url}/unminted_random_token")
            for _ in range(srv.MAX_HITS_PER_TOKEN + 5):
                http_c.get(srv.callback_url(tok))
        assert set(srv._hits.keys()) == {tok}
        assert len(srv.hits(tok)) == srv.MAX_HITS_PER_TOKEN
    finally:
        srv.stop()


def test_runner_closes_oob_server_when_resume_raises(tmp_path: Path) -> None:
    import runner

    closed: list[bool] = []
    orig_stop = runner.OOBCallbackServer.stop

    def _spy_stop(self):
        closed.append(True)
        return orig_stop(self)

    with patch.object(runner.OOBCallbackServer, "stop", _spy_stop):
        with pytest.raises(ValueError):
            runner.run_campaign(oob=True, dry_run=False, resume="missing-run-id", output=tmp_path / "r.json")
    assert closed, "OOBCallbackServer must stop on early resume ValueError"

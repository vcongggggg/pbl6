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

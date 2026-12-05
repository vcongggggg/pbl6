"""Fix4 console regression tests — ponytail audit findings #10, #13, #14,
#20, #21 and #31 (attack-lab console only).

Run: unset ALL proxy vars (incl. no_proxy/NO_PROXY), then
    <venv>/bin/python -m pytest attack-lab/tests/test_fix4_console.py -q
"""

from __future__ import annotations

import asyncio
import json
import re
import sys
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest
from fastapi import HTTPException, Request
from fastapi.testclient import TestClient

ATTACK_LAB_DIR = Path(__file__).resolve().parents[1]
if str(ATTACK_LAB_DIR) not in sys.path:
    sys.path.insert(0, str(ATTACK_LAB_DIR))

import web_ui  # noqa: E402
from agent.oob import DELAY_PAYLOADS  # noqa: E402
from agent.tools import HttpDispatcher, is_gateway_block_response  # noqa: E402

TARGET = "http://127.0.0.1:8000"
GATEWAY_403_JSON = json.dumps(
    {
        "type": "https://api.bookie.local/errors/waf-forbidden",
        "title": "Forbidden by Web Application Firewall",
        "blocked": True,
        "status": 403,
        "error": "WAF_ACCESS_DENIED",
        "message": "Access blocked by [SHIELD] Web API Security Platform (WAF).",
        "request_id": "req-1",
    }
)
GATEWAY_403_HTML = (
    "<!DOCTYPE html><html><head><title>HTTP 403 FORBIDDEN - [SHIELD] WAF</title></head>"
    "<body><h1>Forbidden by Web Application Firewall</h1></body></html>"
)
DJANGO_403_HTML = (
    "<!DOCTYPE html><html><head><title>Forbidden (403)</title></head>"
    "<body><h1>Forbidden (403)</h1><p>CSRF verification failed. Request aborted.</p></body></html>"
)
DRF_403_JSON = json.dumps({"detail": "You do not have permission to perform this action."})
GATEWAY_429_JSON = json.dumps({"blocked": True, "error": "RATE_LIMIT_EXCEEDED", "retry_after": 60})
GATEWAY_429_RISK_JSON = json.dumps({"blocked": True, "error": "RISK_RATE_LIMIT_EXCEEDED", "retry_after": 60})
DRF_429_JSON = json.dumps({"detail": "Request was throttled. Expected available in 5 seconds."})


# ---------------------------------------------------------------- #10 HAR import


def _har_scope() -> dict:
    return {
        "type": "http",
        "http_version": "1.1",
        "method": "POST",
        "scheme": "http",
        "path": "/api/capture/import-har",
        "query_string": b"",
        "headers": [(b"host", b"testserver"), (b"content-type", b"application/json")],
        "client": ("testclient", 50000),
        "server": ("testserver", 80),
    }


def test_har_import_rejects_oversize_early_without_consuming_all_chunks() -> None:
    """#10: a chunked upload past 5 MB must 413 as soon as the running total
    passes the cap — the server must stop reading, not buffer the whole body."""
    chunks = [b"x" * (1024 * 1024)] * 12  # 12 MB total, no Content-Length
    consumed: list[bytes] = []
    state = {"i": 0}

    async def receive() -> dict:
        if state["i"] < len(chunks):
            chunk = chunks[state["i"]]
            state["i"] += 1
            consumed.append(chunk)
            return {"type": "http.request", "body": chunk, "more_body": state["i"] < len(chunks)}
        return {"type": "http.request", "body": b"", "more_body": False}

    async def _run() -> HTTPException:
        req = Request(_har_scope(), receive)
        with pytest.raises(HTTPException) as excinfo:
            await web_ui.capture_import_har(req)
        return excinfo.value

    exc = asyncio.run(_run())
    assert exc.status_code == 413
    # 5 MB exactly is not over the cap; the 6th 1 MB chunk crosses it.
    assert len(consumed) == 6
    assert len(consumed) < len(chunks)


def test_har_import_chunked_over_5mb_returns_413_via_testclient() -> None:
    """#10 (integration): chunked >5 MB HAR over the real TestClient → 413."""
    client = TestClient(web_ui.app)

    def _gen(n: int):
        for _ in range(n):
            yield b"x" * (1024 * 1024)

    r = client.post(
        "/api/capture/import-har",
        content=_gen(7),
        headers={"Content-Type": "application/json"},
    )
    assert r.status_code == 413


def test_har_import_small_chunked_payload_still_works() -> None:
    """#10 (no regression): a small chunked HAR is still accepted."""
    web_ui._CAPTURE_STORE.clear()
    client = TestClient(web_ui.app)
    har_doc = {
        "log": {
            "entries": [
                {
                    "request": {
                        "method": "GET",
                        "url": "https://shop.example/api/books",
                        "headers": [],
                    },
                    "response": {"status": 200},
                }
            ]
        }
    }
    body = json.dumps(har_doc).encode()
    r = client.post(
        "/api/capture/import-har",
        content=iter([body]),
        headers={"Content-Type": "application/json"},
    )
    assert r.status_code == 200, r.text
    assert r.json()["imported"] == 1


# ---------------------------------------------------------------- #13 retries


def test_should_retry_request_only_idempotent_methods() -> None:
    """#13 (unit): retries are for GET/HEAD/OPTIONS only, never POST/PUT/DELETE."""
    assert web_ui._should_retry_request("GET", 500, 0, 1) is True
    assert web_ui._should_retry_request("HEAD", 502, 0, 3) is True
    assert web_ui._should_retry_request("OPTIONS", 429, 0, 1) is True
    assert web_ui._should_retry_request("POST", 500, 0, 1) is False
    assert web_ui._should_retry_request("PUT", 503, 0, 1) is False
    assert web_ui._should_retry_request("DELETE", 429, 0, 1) is False
    assert web_ui._should_retry_request("PATCH", 504, 0, 1) is False
    # Non-retryable status, exhausted attempts, and the blind opt-out.
    assert web_ui._should_retry_request("GET", 404, 0, 1) is False
    assert web_ui._should_retry_request("GET", 200, 0, 1) is False
    assert web_ui._should_retry_request("GET", 500, 1, 1) is False
    assert web_ui._should_retry_request("GET", 500, 0, 1, allow_retry=False) is False
    # Transport error (no response): retryable only for idempotent methods.
    assert web_ui._should_retry_request("GET", None, 0, 1) is True
    assert web_ui._should_retry_request("POST", None, 0, 1) is False


class _FakeStreamClient:
    """httpx.AsyncClient stand-in for /api/attack/stream tests.

    ``mode="always_500"`` returns 500 for everything; ``mode="blind_median"``
    returns 200 for the benign probe (with a sleep that differs per benign
    call: 0.05s, 0.10s, 0.50s) and a gateway 403 block for attack payloads.
    Every instance is registered so tests can count requests afterwards.
    """

    instances: list["_FakeStreamClient"] = []

    def __init__(self, *args, **kwargs) -> None:
        self.calls: list[dict] = []
        self.benign_calls = 0
        self.mode = _FakeStreamClient.mode
        _FakeStreamClient.instances.append(self)

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc, tb):
        return False

    async def request(self, method, url, **kwargs):
        params = kwargs.get("params") or {}
        payload = next(iter(params.values()), "") if isinstance(params, dict) else ""
        is_benign = payload == "clean_baseline_probe"
        self.calls.append({"method": method, "url": url, "benign": is_benign})
        if self.mode == "always_500":
            return httpx.Response(500, text="boom")
        if is_benign:
            self.benign_calls += 1
            await asyncio.sleep((0.05, 0.10, 0.50)[min(self.benign_calls, 3) - 1])
            return httpx.Response(200, text='{"books": []}', headers={"content-type": "application/json"})
        return httpx.Response(403, text=GATEWAY_403_JSON, headers={"content-type": "application/json"})

    mode = "always_500"


def _run_stream(client: TestClient, case: dict, **token_params) -> str:
    """Mint a stream token and consume the SSE stream; return the raw text."""
    fake_meta = {
        "target_url": TARGET,
        "spec_source": "mock_openapi",
        "endpoints_discovered": 1,
        "cases_synthesized": 1,
        "used_fallback": False,
        "endpoints": [{"method": case["method"], "path": case["endpoint"]}],
    }
    params: dict = {"strategy": "static", "max_cases": 1, "retries": 1}
    params.update(token_params)
    payload: dict = {"target_url": TARGET}
    payload.update(params)
    r = client.post("/api/attack/token", json=payload)
    assert r.status_code == 200, r.text
    token = r.json()["stream_token"]
    with patch.object(web_ui, "_synthesize_cases", return_value=(fake_meta, [case])):
        with patch.object(web_ui.httpx, "AsyncClient", _FakeStreamClient):
            r_stream = client.get(f"/api/attack/stream?stream_token={token}")
    assert r_stream.status_code == 200, r_stream.text
    return r_stream.text


def _sqli_case(method: str) -> dict:
    return {
        "endpoint": "/api/books/search",
        "method": method,
        "family": "SQL_INJECTION",
        "request_type": "query",
        "param_name": "q",
        "baseline_payload": "1",
    }


def test_post_500_is_not_retried() -> None:
    """#13: a POST returning 500 is sent once — no duplicate state-changing probe."""
    _FakeStreamClient.instances.clear()
    _FakeStreamClient.mode = "always_500"
    client = TestClient(web_ui.app)
    _run_stream(client, _sqli_case("POST"))
    calls = _FakeStreamClient.instances[-1].calls
    assert len(calls) == 2  # 1 benign baseline + 1 attempt, neither retried
    assert all(c["method"] == "POST" for c in calls)


def test_get_500_is_retried_once() -> None:
    """#13: a GET returning 500 is retried exactly once (idempotent)."""
    _FakeStreamClient.instances.clear()
    _FakeStreamClient.mode = "always_500"
    client = TestClient(web_ui.app)
    _run_stream(client, _sqli_case("GET"))
    calls = _FakeStreamClient.instances[-1].calls
    assert len(calls) == 4  # (1 benign + 1 attempt) x (1 + 1 retry)
    assert all(c["method"] == "GET" for c in calls)


def test_blind_probes_do_not_retry() -> None:
    """#13: blind baseline/delay probes never retry — with 500s everywhere the
    stream must make exactly 2+2+2+4 calls, not 2+2+4+8."""
    _FakeStreamClient.instances.clear()
    _FakeStreamClient.mode = "always_500"
    client = TestClient(web_ui.app)
    _run_stream(client, _sqli_case("GET"), blind=True)
    calls = _FakeStreamClient.instances[-1].calls
    n_delay = len(DELAY_PAYLOADS["SQL_INJECTION"])
    # 2 benign baseline (retried, idempotent GET) + 2 attempt (retried)
    # + 2 blind baseline (no retry) + N delay probes (no retry).
    assert len(calls) == 6 + n_delay, calls
    # Benign calls: differential baseline sent twice (idempotent GET retry)
    # + 2 blind samples sent once each (no retry).
    assert sum(1 for c in calls if c["benign"]) == 4


# ---------------------------------------------------------------- #14 WAF-blocked


def test_is_gateway_block_response_markers() -> None:
    """#14 (unit): only the gateway's own markers count as a WAF block."""
    assert is_gateway_block_response(403, GATEWAY_403_JSON) is True
    assert is_gateway_block_response(403, GATEWAY_403_HTML) is True
    assert is_gateway_block_response(429, GATEWAY_429_JSON) is True
    assert is_gateway_block_response(429, GATEWAY_429_RISK_JSON) is True
    assert is_gateway_block_response(429, '{"error": "RATE_LIMIT_EXCEEDED", "retry_after": 5}') is True
    assert is_gateway_block_response(403, DJANGO_403_HTML) is False
    assert is_gateway_block_response(403, DRF_403_JSON) is False
    assert is_gateway_block_response(403, "") is False
    assert is_gateway_block_response(429, DRF_429_JSON) is False
    assert is_gateway_block_response(429, "") is False
    assert is_gateway_block_response(200, GATEWAY_403_JSON) is False


def test_classify_blackbox_verdict_gateway_vs_target_403_429() -> None:
    """#14: gateway block body → BLOCKED/RATE_LIMITED; target's own 403/429 →
    FORBIDDEN/THROTTLED, never BLOCKED."""
    assert web_ui.classify_blackbox_verdict(403, GATEWAY_403_JSON) == "BLOCKED"
    assert web_ui.classify_blackbox_verdict(403, GATEWAY_403_HTML) == "BLOCKED"
    assert web_ui.classify_blackbox_verdict(403, DJANGO_403_HTML) == "FORBIDDEN"
    assert web_ui.classify_blackbox_verdict(403, DRF_403_JSON) == "FORBIDDEN"
    assert web_ui.classify_blackbox_verdict(403, "") == "FORBIDDEN"
    assert web_ui.classify_blackbox_verdict(429, GATEWAY_429_JSON) == "RATE_LIMITED"
    assert web_ui.classify_blackbox_verdict(429, GATEWAY_429_RISK_JSON) == "RATE_LIMITED"
    assert web_ui.classify_blackbox_verdict(429, DRF_429_JSON) == "THROTTLED"
    assert web_ui.classify_blackbox_verdict(429, "") == "THROTTLED"
    # Unrelated verdicts unchanged.
    assert web_ui.classify_blackbox_verdict(200, '{"books": []}') == "PASSED_WAF"
    assert web_ui.classify_blackbox_verdict(500, "err") == "SERVER_ERROR"
    assert web_ui.classify_blackbox_verdict(0, "conn refused") == "NETWORK_ERROR"


def test_parse_response_blocked_only_for_gateway_body() -> None:
    """#14: HttpDispatcher._parse_response sets is_blocked only when the body
    carries the gateway block markers."""
    disp = HttpDispatcher()
    try:
        assert disp._parse_response(resp=httpx.Response(403, text=GATEWAY_403_JSON), latency_ms=1.0).is_blocked is True
        assert disp._parse_response(resp=httpx.Response(403, text=GATEWAY_403_HTML), latency_ms=1.0).is_blocked is True
        assert disp._parse_response(resp=httpx.Response(403, text=DJANGO_403_HTML), latency_ms=1.0).is_blocked is False
        assert disp._parse_response(resp=httpx.Response(403, text=DRF_403_JSON), latency_ms=1.0).is_blocked is False
        assert disp._parse_response(resp=httpx.Response(429, text=GATEWAY_429_JSON), latency_ms=1.0).is_blocked is True
        assert disp._parse_response(resp=httpx.Response(429, text=DRF_429_JSON), latency_ms=1.0).is_blocked is False
        assert disp._parse_response(resp=httpx.Response(200, text='{"books": []}'), latency_ms=1.0).is_blocked is False
    finally:
        disp.close()


# ---------------------------------------------------------------- #20 CSRF token


def test_logic_run_request_has_csrf_token_field() -> None:
    """#20: LogicRunRequest accepts csrf_token and defaults it to None."""
    req = web_ui.LogicRunRequest.model_validate({"target_url": TARGET})
    assert req.csrf_token is None
    req2 = web_ui.LogicRunRequest.model_validate({"target_url": TARGET, "csrf_token": "csrf-abc"})
    assert req2.csrf_token == "csrf-abc"


def test_logic_run_passes_csrf_token_to_suite() -> None:
    """#20: POST /api/logic/run forwards csrf_token to run_logic_suite."""
    client = TestClient(web_ui.app)
    fake_engine = MagicMock()
    fake_engine.run_logic_suite = AsyncMock(return_value={"results": [], "findings": []})
    with patch.object(web_ui, "LogicExploitEngine", return_value=fake_engine):
        r = client.post(
            "/api/logic/run",
            json={"target_url": TARGET, "csrf_token": "csrf-abc"},
        )
    assert r.status_code == 200, r.text
    kwargs = fake_engine.run_logic_suite.await_args.kwargs
    assert kwargs["csrf_token"] == "csrf-abc"


def test_logic_run_without_csrf_token_passes_none() -> None:
    """#20: omitting csrf_token keeps the old behaviour (None)."""
    client = TestClient(web_ui.app)
    fake_engine = MagicMock()
    fake_engine.run_logic_suite = AsyncMock(return_value={"results": [], "findings": []})
    with patch.object(web_ui, "LogicExploitEngine", return_value=fake_engine):
        r = client.post("/api/logic/run", json={"target_url": TARGET})
    assert r.status_code == 200, r.text
    assert fake_engine.run_logic_suite.await_args.kwargs["csrf_token"] is None


# ---------------------------------------------------------------- #21 median


def test_blind_baseline_is_median_not_max() -> None:
    """#21: 2 baseline samples [~100ms, ~500ms] → baseline_ms ~300ms, not ~500ms."""
    _FakeStreamClient.instances.clear()
    _FakeStreamClient.mode = "blind_median"
    client = TestClient(web_ui.app)
    text = _run_stream(client, _sqli_case("GET"), blind=True)
    m = re.search(r'"baseline_ms":\s*([0-9.]+)', text)
    assert m is not None, text[:2000]
    baseline_ms = float(m.group(1))
    assert 250.0 <= baseline_ms <= 360.0, baseline_ms


# ---------------------------------------------------------------- #31 rename


def test_order_cases_deterministic_and_planner_name_gone() -> None:
    """#31: the misleading _order_cases_with_planner name is gone; the honest
    deterministic ordering (GET first, authed/mutating later) is kept."""
    assert not hasattr(web_ui, "_order_cases_with_planner")
    cases = [
        {"endpoint": "/b", "method": "POST", "replay_headers": {"Authorization": "x"}},
        {"endpoint": "/a", "method": "GET"},
        {"endpoint": "/c", "method": "POST"},
    ]
    ordered = web_ui._order_cases_deterministically(cases)
    assert [c["endpoint"] for c in ordered] == ["/a", "/c", "/b"]


# ---------------------------------------------------------------- #20 UI surfacing


def test_console_html_has_csrf_token_input_and_payload() -> None:
    """#20 (UI half): the console exposes a CSRF-token input next to the
    proxy-prefix input and sends it in the Run Logic payload."""
    html = web_ui._CONSOLES_HTML
    assert '<input id="logic_csrf_token"' in html
    assert '<input id="logic_proxy_prefix"' in html
    idx = html.find('document.getElementById("btn-logic")')
    assert idx != -1
    segment = html[idx:idx + 3000]
    assert "logic_csrf_token" in segment
    assert "csrf_token" in segment

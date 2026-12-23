"""Regression tests for Wave 4 (A-21..A-30) attack-lab security and correctness fixes."""

from __future__ import annotations

import asyncio
import json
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

import runner  # noqa: E402
import web_ui  # noqa: E402
import web_ui_html  # noqa: E402
from agent.evasion import EvasionEngine  # noqa: E402
from agent.exploits import LogicExploitEngine  # noqa: E402
from agent.oob import DNSCallbackServer  # noqa: E402
from agent.pentest_advisor import PentestDQNAdvisor  # noqa: E402
from agent.synthesizer import OpenAPIPayloadSynthesizer, get_payload_variants  # noqa: E402
from agent.tools import DispatchResult, build_request_parts  # noqa: E402
from environment.pentest_env import PENTEST_ACTIONS  # noqa: E402


# ---------------------------------------------------------------------------
# A-21 & A-22 & A-25: CLI parser defaults
# ---------------------------------------------------------------------------
def test_cli_defaults_enable_dqn_v2_live_recon_and_loopback_dns() -> None:
    args = runner.build_arg_parser().parse_args([])
    assert args.model is None
    assert args.surface is None
    assert args.oob_dns_host == "127.0.0.1"


# ---------------------------------------------------------------------------
# A-23: XSS escaping in :8081 proxy 502 & :8080 HTML UI
# ---------------------------------------------------------------------------
def test_proxy_502_escapes_html_and_console_showdetail_escapes_fields(monkeypatch: pytest.MonkeyPatch) -> None:
    class _ExplodingClient:
        def __init__(self, *a, **kw) -> None:
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *a) -> None:
            return None

        async def request(self, **kw):
            raise RuntimeError("<script>alert(1)</script>")

        # Ponytail #10: the proxy now reads upstream via client.stream(),
        # so an exploding upstream must fail there too.
        def stream(self, *a, **kw):
            raise RuntimeError("<script>alert(1)</script>")

    monkeypatch.delenv("RED_API_KEY", raising=False)
    monkeypatch.setenv("RED_WEB_HOST", "127.0.0.1")

    with patch.object(web_ui.httpx, "AsyncClient", _ExplodingClient):
        client = TestClient(web_ui.capture_app)
        resp = client.get("/%3Cimg%20src=x%20onerror=alert(1)%3E")

    assert resp.status_code == 502
    assert "<script>alert(1)</script>" not in resp.text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in resp.text

    html_src = web_ui_html.CONSOLES_HTML
    assert "&quot;" in html_src and "&#39;" in html_src
    for expr in ("${esc(p.method)}", "${esc(p.endpoint)}", "${esc(p.status_code)}", "${esc(p.verdict)}", "${esc(p.latency_ms)}", "${esc(p.action_id || p.action)}", "${esc(p.payload_sent || \"\")}", "${esc(p.body_preview || \"(rỗng)\")}"):
        assert expr in html_src


# ---------------------------------------------------------------------------
# A-24: RED_API_KEY, non-loopback fail-closed, CSRF, stream_token, redaction
# ---------------------------------------------------------------------------
def test_console_auth_fail_closed_and_red_api_key(monkeypatch: pytest.MonkeyPatch) -> None:
    client = TestClient(web_ui.app)
    proxy_client = TestClient(web_ui.capture_app)

    monkeypatch.setenv("RED_WEB_HOST", "0.0.0.0")
    monkeypatch.delenv("RED_API_KEY", raising=False)
    assert client.get("/api/status").status_code == 500
    assert proxy_client.get("/health").status_code == 500

    monkeypatch.setenv("RED_WEB_HOST", "127.0.0.1")
    monkeypatch.setenv("RED_API_KEY", "secret-red-key")
    assert client.get("/api/status").status_code == 401
    assert client.get("/api/capture/list", headers={"X-Red-API-Key": "wrong"}).status_code == 401
    assert proxy_client.get("/health").status_code == 401
    assert client.get("/api/status", headers={"X-Red-API-Key": "secret-red-key"}).status_code == 200
    assert client.get("/api/status", headers={"Authorization": "Bearer secret-red-key"}).status_code == 200


def test_stream_csrf_and_single_use_stream_token(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("RED_WEB_HOST", "127.0.0.1")
    monkeypatch.setenv("RED_API_KEY", "stream-key-123")
    client = TestClient(web_ui.app)

    assert client.post(
        "/api/attack/token",
        json={"target_url": "http://127.0.0.1:8000"},
        headers={"X-Red-API-Key": "stream-key-123", "Origin": "https://evil.example"},
    ).status_code == 403
    assert client.get(
        "/api/attack/stream?target_url=http://127.0.0.1:8000",
        headers={"X-Red-API-Key": "stream-key-123", "Sec-Fetch-Site": "cross-site"},
    ).status_code == 403

    tok_res = client.post(
        "/api/attack/token",
        json={"target_url": "http://127.0.0.1:8000", "max_cases": 1, "max_attempts": 1, "strategy": "static"},
        headers={"X-Red-API-Key": "stream-key-123"},
    )
    assert tok_res.status_code == 200
    tok = tok_res.json()["stream_token"]

    async def _fake_request(self, method, url, **kw):
        return httpx.Response(200, text="ok")

    with (
        patch.object(web_ui, "_synthesize_cases", return_value=({"spec_source": "mock", "endpoints_discovered": 1, "cases_synthesized": 1, "used_fallback": False, "endpoints": []}, [
            {"endpoint": "/api/test", "method": "GET", "family": "SQL_INJECTION", "param_name": "q", "request_type": "query", "baseline_payload": "1'"}
        ])),
        patch.object(web_ui.httpx.AsyncClient, "request", _fake_request),
    ):
        res1 = client.get(f"/api/attack/stream?stream_token={tok}")
        assert res1.status_code == 200
        assert "event: done" in res1.text

    # Single-use token cannot be replayed
    assert client.get(f"/api/attack/stream?stream_token={tok}").status_code == 401


def test_capture_list_redacts_secrets_while_replay_retains_them(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("RED_WEB_HOST", "127.0.0.1")
    monkeypatch.delenv("RED_API_KEY", raising=False)
    web_ui._CAPTURE_STORE.clear()
    try:
        web_ui._CAPTURE_STORE.record(
            method="GET",
            path="/api/v1/profile",
            query_params={"id": "1"},
            request_type="query",
            body_fields={},
            headers={"Authorization": "Bearer super-secret-jwt", "Cookie": "session=abc", "X-Custom": "safe"},
            status_code=200,
        )
        client = TestClient(web_ui.app)
        listed = client.get("/api/capture/list").json()
        assert listed["count"] == 1
        replay_hdrs = listed["items"][0]["replay_headers"]
        assert replay_hdrs["authorization"] == "<redacted>"
        assert replay_hdrs["cookie"] == "<redacted>"

        cases = web_ui._CAPTURE_STORE.to_test_cases("http://127.0.0.1:8000", campaign="all")
        assert cases[0]["replay_headers"]["authorization"] == "Bearer super-secret-jwt"
        assert cases[0]["replay_headers"]["cookie"] == "session=abc"
    finally:
        web_ui._CAPTURE_STORE.clear()


# ---------------------------------------------------------------------------
# A-25: _AUTH_SESSIONS cap, DNS OOB loopback + refcount release, DNS silence
# ---------------------------------------------------------------------------
def test_auth_sessions_bounded_at_64(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("RED_WEB_HOST", "127.0.0.1")
    monkeypatch.delenv("RED_API_KEY", raising=False)
    web_ui._AUTH_SESSIONS.clear()
    try:
        async def _fake_login_async(self, client):
            self.token = "tok"
            return True

        client = TestClient(web_ui.app)
        with patch.object(web_ui.AuthSession, "login_async", _fake_login_async):
            sids = []
            for idx in range(70):
                res = client.post(
                    "/api/auth/login",
                    json={"target_url": "http://127.0.0.1:8000", "username": f"u{idx}", "password": "pw"},
                )
                assert res.status_code == 200
                sids.append(res.json()["session_id"])

        assert len(web_ui._AUTH_SESSIONS) <= 64
        assert sids[0] not in web_ui._AUTH_SESSIONS
        assert sids[-1] in web_ui._AUTH_SESSIONS
    finally:
        web_ui._AUTH_SESSIONS.clear()


def test_dns_oob_acquire_release_and_unknown_domain_silence(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("RED_DNS_OOB_HOST", raising=False)
    web_ui._stop_oob_server()
    try:
        key, srv = web_ui._acquire_dns_oob_server("oob.lab", 0, acquire_ref=True)
        assert key[0] == "127.0.0.1"
        assert srv.is_running
        web_ui._release_dns_oob_server(key)
        assert not web_ui._DNS_OOB_SERVERS
        assert not srv.is_running
    finally:
        web_ui._stop_oob_server()

    # Unknown domain produces zero UDP replies (anti-amplification)
    class _FakeSock:
        def __init__(self) -> None:
            self.sent: list[bytes] = []

        def sendto(self, data: bytes, addr) -> None:
            self.sent.append(data)

    srv2 = DNSCallbackServer(domain="allowed.lab")
    fake = _FakeSock()
    query = b"\xab\xcd\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x04evil\x03com\x00\x00\x01\x00\x01"
    srv2._handle(query, ("127.0.0.1", 55555), fake)  # type: ignore[arg-type]
    assert fake.sent == []


# ---------------------------------------------------------------------------
# A-26: Per-stream session_bias, monotonic concurrency>1 summary, runner feedback
# ---------------------------------------------------------------------------
def test_session_bias_isolation_and_monotonic_sse_summary(monkeypatch: pytest.MonkeyPatch) -> None:
    advisor = PentestDQNAdvisor()
    bias_a: dict[str, float] = {}
    bias_b: dict[str, float] = {}
    advisor.record_feedback("act_a", -0.5, session_bias=bias_a)
    assert bias_a["act_a"] == pytest.approx(-0.5)
    assert "act_a" not in bias_b

    monkeypatch.setenv("RED_WEB_HOST", "127.0.0.1")
    monkeypatch.delenv("RED_API_KEY", raising=False)

    async def _slow_fast_request(self, method, url, params=None, **kw):
        # Baseline probes don't sleep; attack probes complete out-of-order.
        if params and "case2" in str(params):
            await asyncio.sleep(0.01)
        elif params and "case1" in str(params):
            await asyncio.sleep(0.04)
        return httpx.Response(403, text="blocked")

    cases = [
        {"endpoint": "/api/a", "method": "GET", "family": "SQL_INJECTION", "param_name": "q", "request_type": "query", "baseline_payload": "case1"},
        {"endpoint": "/api/b", "method": "GET", "family": "SQL_INJECTION", "param_name": "q", "request_type": "query", "baseline_payload": "case2"},
    ]
    client = TestClient(web_ui.app)
    # Wave 7 #9: stream requires a single-use token minted via POST /api/attack/token.
    tok_res = client.post(
        "/api/attack/token",
        json={"target_url": "http://127.0.0.1:8000", "concurrency": 2, "max_attempts": 1, "strategy": "static"},
    )
    assert tok_res.status_code == 200
    tok = tok_res.json()["stream_token"]
    with (
        patch.object(web_ui, "_synthesize_cases", return_value=({"spec_source": "mock", "endpoints_discovered": 2, "cases_synthesized": 2, "used_fallback": False, "endpoints": []}, cases)),
        patch.object(web_ui.httpx.AsyncClient, "request", _slow_fast_request),
    ):
        resp = client.get(f"/api/attack/stream?stream_token={tok}")

    assert resp.status_code == 200
    probe_sent = []
    done_sent = None
    for block in resp.text.split("\n\n"):
        if "event: probe\n" in block:
            data_line = [ln for ln in block.splitlines() if ln.startswith("data: ")][0]
            probe_sent.append(json.loads(data_line[6:])["summary"]["sent"])
        elif "event: done\n" in block:
            data_line = [ln for ln in block.splitlines() if ln.startswith("data: ")][0]
            done_sent = json.loads(data_line[6:])["sent"]

    assert probe_sent == [1, 2]
    assert done_sent == 2


def test_runner_ai_agent_passes_session_bias_and_records_feedback() -> None:
    calls: list[dict] = []

    class _FakeAdvisor(PentestDQNAdvisor):
        def __init__(self) -> None:
            self.backend = "fake"

        @property
        def available(self) -> bool:
            return True

        def recommend(self, state_64d, available_actions, top_k=5, session_bias=None):
            calls.append({"kind": "recommend", "tried": len(available_actions), "bias": dict(session_bias or {})})
            return available_actions[0], []

        def record_feedback(self, action_id, reward, session_bias=None):
            super().record_feedback(action_id, reward, session_bias=session_bias)
            calls.append({"kind": "feedback", "action_id": action_id, "reward": reward})

    class _BlockThenPassDispatcher:
        def __init__(self) -> None:
            self.n = 0

        def dispatch(self, **kw):
            self.n += 1
            if self.n == 1:
                return DispatchResult(status_code=403, response_body="blocked", latency_ms=2.0, is_blocked=True, waf_action="BLOCK", waf_threat_score=80.0)
            return DispatchResult(status_code=200, response_body="ok", latency_ms=2.0, is_blocked=False, waf_action="ALLOW", waf_threat_score=5.0)

    local_bias: dict[str, float] = {}
    out = runner.execute_endpoint_test(
        case={
            "endpoint": "/api/search",
            "method": "GET",
            "family": "SQL_INJECTION",
            "param_name": "q",
            "request_type": "query",
            "baseline_payload": "1' OR 1=1--",
        },
        dispatcher=_BlockThenPassDispatcher(),
        engine=EvasionEngine(),
        advisor=_FakeAdvisor(),  # type: ignore[arg-type]
        mode="ai_agent",
        max_rounds=2,
        session_bias=local_bias,
    )
    assert out["success"] is True
    assert any(c["kind"] == "recommend" for c in calls)
    assert any(c["kind"] == "feedback" and c["reward"] == pytest.approx(0.5) for c in calls)
    assert local_bias  # feedback recorded into caller's session_bias
    assert next(iter(local_bias)) in {a.action_id for a in PENTEST_ACTIONS}


# ---------------------------------------------------------------------------
# A-27 & A-28 & A-29: Synthesizer filter/form variants, build_request_parts, exploits token, RunStore close
# ---------------------------------------------------------------------------
def test_synthesizer_filter_empty_and_form_variants_and_no_percent_e() -> None:
    xss_only = [{"family": "XSS", "endpoint": "/x", "method": "GET", "param_name": "q"}]
    assert OpenAPIPayloadSynthesizer._filter_campaign(xss_only, "sqli") == []

    assert len(get_payload_variants("SQL_INJECTION", "form")) >= 2
    assert len(get_payload_variants("XSS", "multipart-form")) >= 2

    spec = {
        "spec_source": "test",
        "endpoints": [
            {
                "path": "/submit",
                "method": "POST",
                "primary_category": "SQL_INJECTION",
                "potential_vulnerabilities": [
                    {"vuln_type": "SQL_INJECTION", "severity": "HIGH", "reason": "form input", "target_params": ["username"]}
                ],
                "request_body": {
                    "content_type": "application/x-www-form-urlencoded",
                    "fields": [{"name": "username", "field_type": "string"}],
                },
            },
            {
                "path": "/upload-form",
                "method": "POST",
                "primary_category": "XSS",
                "potential_vulnerabilities": [
                    {"vuln_type": "XSS", "severity": "HIGH", "reason": "multipart input", "target_params": ["bio"]}
                ],
                "request_body": {
                    "content_type": "multipart/form-data",
                    "fields": [{"name": "bio", "field_type": "string"}],
                },
            },
        ],
    }
    cases = OpenAPIPayloadSynthesizer(spec).synthesize_test_cases(campaign="all", payload_variants=2)
    form_cases = [c for c in cases if c["endpoint"] == "/submit"]
    mp_cases = [c for c in cases if c["endpoint"] == "/upload-form"]
    assert len(form_cases) >= 2 and all(c["request_type"] == "form" for c in form_cases)
    assert len(mp_cases) >= 2 and all(c["request_type"] == "multipart-form" for c in mp_cases)

    synth_src = (ATTACK_LAB_DIR / "agent" / "synthesizer.py").read_text(encoding="utf-8")
    assert '"%e"' not in synth_src and "'%e'" not in synth_src


def test_build_request_parts_parity_between_runner_and_web_ui() -> None:
    case = {
        "endpoint": "/items/{id}",
        "method": "POST",
        "param_name": "id",
        "request_type": "path",
        "extra_fields": {"note": "x"},
    }
    r_parts = runner._request_parts_for_payload(case, "1 2/3")
    w_parts = web_ui._build_http_request_parts("http://127.0.0.1:8000", case, "1 2/3")
    assert r_parts[0] == "/items/1%202%2F3"
    assert w_parts[1] == "http://127.0.0.1:8000/items/1%202%2F3"
    assert r_parts[2] == w_parts[3] == {"note": "x"}

    # Canonical helper supports GET query extra_fields consistently
    q_case = {"endpoint": "/search", "method": "GET", "param_name": "q", "request_type": "json", "extra_fields": {"page": 2}}
    _, u, params, j, *_ = build_request_parts(q_case, "test", base_url="http://localhost:8000")
    assert u == "http://localhost:8000/search"
    assert j is None
    assert params == {"page": 2, "q": "test"}


def test_logic_suite_sends_token_across_all_tests_and_reuses_client(monkeypatch: pytest.MonkeyPatch) -> None:
    seen_headers: list[tuple[str, str | None]] = []

    def _fake_sync_req(self, method, url, headers=None, **kw):
        seen_headers.append(("sync", (headers or {}).get("Authorization")))
        return SimpleNamespace(status_code=403, text="{}")

    async def _fake_async_req(self, method, url, headers=None, **kw):
        seen_headers.append(("async", (headers or {}).get("Authorization")))
        return httpx.Response(403, text="{}")

    eng = LogicExploitEngine(base_url="http://127.0.0.1:8000", proxy_prefix="")
    with (
        patch.object(httpx.Client, "request", _fake_sync_req),
        patch.object(httpx.AsyncClient, "request", _fake_async_req),
    ):
        report = asyncio.run(
            eng.run_logic_suite(
                [{"endpoint": "/orders", "method": "POST", "json_data": {"amount": 100}}],
                tests=("csrf", "price", "mass_assignment", "race"),
                token="logic-bearer-xyz",
                concurrency=2,
            )
        )

    assert len(report["results"]) == 4
    assert seen_headers
    assert all(auth == "Bearer logic-bearer-xyz" for _, auth in seen_headers)
    # Client is closed when run_logic_suite completes
    assert eng._sync_client is None


def test_list_runs_closes_store_on_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("RED_WEB_HOST", "127.0.0.1")
    monkeypatch.delenv("RED_API_KEY", raising=False)
    closed = {"flag": False}

    class _FakeStore:
        def list_runs(self, limit=20):
            raise RuntimeError("db error")

        def close(self) -> None:
            closed["flag"] = True

    with patch.object(web_ui, "RunStore", _FakeStore):
        res = TestClient(web_ui.app).get("/api/runs")

    assert res.status_code == 500
    assert closed["flag"] is True

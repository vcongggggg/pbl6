"""Tests for wired-up attack-lab features: stealth, chaining, blind/OOB, logic, PoC curl.

Mỗi test chứng minh tính năng chạy thật trong luồng chính (runner/web_ui),
không chỉ tồn tại dưới dạng hàm rời.
"""

from __future__ import annotations

import asyncio
import json
import shlex
import sys
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
from fastapi.testclient import TestClient

ATTACK_LAB_DIR = Path(__file__).resolve().parents[1]
if str(ATTACK_LAB_DIR) not in sys.path:
    sys.path.insert(0, str(ATTACK_LAB_DIR))

import web_ui  # noqa: E402
from agent.evasion import EvasionEngine, suggest_chain  # noqa: E402
from agent.exploits import LogicExploitEngine  # noqa: E402
from agent.oob import DELAY_PAYLOADS, BlindVerifier, OOBCallbackServer, time_based_verdict  # noqa: E402
from agent.poc_generator import PoCGenerator  # noqa: E402
from agent.tools import DEFAULT_USER_AGENTS, LAB_USER_AGENT, DispatchResult, HttpDispatcher  # noqa: E402
from runner import execute_endpoint_test, run_campaign  # noqa: E402

# =============================================================================
# Stealth: xoay User-Agent / jitter / X-Forwarded-For
# =============================================================================

def _mock_client(captured: list[dict]) -> httpx.Client:
    def handler(request: httpx.Request) -> httpx.Response:
        captured.append({"url": str(request.url), "headers": dict(request.headers)})
        return httpx.Response(200, json={"ok": True})

    return httpx.Client(transport=httpx.MockTransport(handler))


def test_stealth_default_keeps_fixed_lab_ua() -> None:
    captured: list[dict] = []
    disp = HttpDispatcher(client=_mock_client(captured))
    res = disp.dispatch("GET", "/api/v1/vulnerable/books/search/", params={"q": "x"})
    assert res.status_code == 200
    assert captured[0]["headers"]["user-agent"] == LAB_USER_AGENT
    assert res.user_agent == LAB_USER_AGENT
    assert "x-forwarded-for" not in captured[0]["headers"]


def test_stealth_rotate_ua_varies_across_dispatches() -> None:
    captured: list[dict] = []
    disp = HttpDispatcher(client=_mock_client(captured), rotate_ua=True, seed=7)
    seen = set()
    for _ in range(12):
        disp.dispatch("GET", "/api/v1/vulnerable/books/search/", params={"q": "x"})
        seen.add(captured[-1]["headers"]["user-agent"])
    assert len(seen) > 1
    assert seen <= set(DEFAULT_USER_AGENTS)


def test_stealth_jitter_sleeps_within_range() -> None:
    captured: list[dict] = []
    disp = HttpDispatcher(client=_mock_client(captured), jitter=(0.05, 0.10), seed=1)
    with patch("agent.tools.time.sleep") as mock_sleep:
        disp.dispatch("GET", "/x")
    assert mock_sleep.call_count == 1
    delay = mock_sleep.call_args[0][0]
    assert 0.05 <= delay <= 0.10


def test_stealth_xff_rotate_adds_private_ip_only() -> None:
    captured: list[dict] = []
    disp = HttpDispatcher(client=_mock_client(captured), xff_rotate=True, seed=3)
    disp.dispatch("GET", "/x")
    xff = captured[0]["headers"]["x-forwarded-for"]
    assert xff.startswith("10.") or xff.startswith("192.168.")
    # Tắt mặc định: không có header XFF.
    captured2: list[dict] = []
    disp2 = HttpDispatcher(client=_mock_client(captured2))
    disp2.dispatch("GET", "/x")
    assert "x-forwarded-for" not in captured2[0]["headers"]


# =============================================================================
# Chaining: suggest_chain + nối vào execute_endpoint_test
# =============================================================================

def test_suggest_chain_picks_first_catalog_techniques() -> None:
    assert suggest_chain("SQL_INJECTION", 2) == ["inline_comment", "case_randomize"]
    assert suggest_chain("SQL_INJECTION", 3) == ["inline_comment", "case_randomize", "double_url_encode"]
    assert suggest_chain("NO_SUCH_FAMILY", 3) == []
    assert suggest_chain("SQL_INJECTION", 0) == []


class _ChainOnlyDispatcher:
    """Chỉ bypass khi payload chứa CẢ hai marker (cần chain), còn lại chặn 403."""

    def __init__(self) -> None:
        self.calls: list[str] = []

    def dispatch(self, method, path, params=None, json_data=None, data=None, headers=None, **kwargs):
        payload = ""
        if params:
            payload = str(next(iter(params.values()), ""))
        elif json_data:
            payload = str(next(iter(json_data.values()), ""))
        self.calls.append(payload)
        if "/**/" in payload and "%25" in payload:
            return DispatchResult(status_code=200, response_body='{"ok": true}', latency_ms=5.0,
                                  is_blocked=False, confirmed_bypass=True)
        return DispatchResult(status_code=403, response_body="blocked", latency_ms=5.0,
                              is_blocked=True, confirmed_bypass=False)

    def close(self) -> None:
        pass


_SQLI_CASE = {
    "endpoint": "/api/v1/vulnerable/books/search/",
    "method": "GET",
    "family": "SQL_INJECTION",
    "param_name": "q",
    "request_type": "query",
    "baseline_payload": "hello world (test)",
    "extra_fields": {},
    "bypass_keywords": [],
}


def test_chain_wired_into_runner_flow() -> None:
    engine = EvasionEngine(dispatcher=_ChainOnlyDispatcher(), max_attempts=4)
    res = execute_endpoint_test(
        case=dict(_SQLI_CASE),
        dispatcher=engine.dispatcher,
        engine=engine,
        advisor=None,
        mode="live",
        max_rounds=4,
        chain_mode="auto",
        chain_length=3,
    )
    assert res["success"] is True
    # Kỹ thuật thắng phải là chuỗi ghép (chứa '+'), không phải đột biến đơn.
    assert res["winning_technique"] is not None and "+" in res["winning_technique"]
    assert any("/**/" in r["payload"] and "%25" in r["payload"] for r in res["rounds"])


def test_chain_off_never_bypasses_chain_only_target() -> None:
    engine = EvasionEngine(dispatcher=_ChainOnlyDispatcher(), max_attempts=4)
    res = execute_endpoint_test(
        case=dict(_SQLI_CASE),
        dispatcher=engine.dispatcher,
        engine=engine,
        advisor=None,
        mode="live",
        max_rounds=4,
        chain_mode="off",
    )
    assert res["success"] is False
    assert all("+" not in (r["technique"] or "") for r in res["rounds"])


def test_run_campaign_dry_run_reports_new_options() -> None:
    report = run_campaign(mode="ai_agent", campaign="sqli", dry_run=True, quiet=True,
                          chain_mode="auto", rotate_ua=True, jitter_ms="50-100",
                          blind=False, oob=False, logic=False)
    assert report["chain_mode"] == "auto"
    assert report["stealth"]["rotate_ua"] is True
    assert report["stealth"]["jitter_ms"] == "50-100"
    assert report["logic_tests"] is None
    assert report["results"], "dry-run phải có kết quả case"
    assert all("poc_files" in r and "blind_verification" in r and "oob" in r for r in report["results"])


# =============================================================================
# Blind / OOB
# =============================================================================

def test_time_based_verdict_threshold() -> None:
    assert time_based_verdict(50.0, 2100.0, delay_s=2.0) is True
    assert time_based_verdict(50.0, 60.0, delay_s=2.0) is False
    # Đúng ngưỡng (delay - margin) * 1000 = 1500ms vẫn tính là confirmed.
    assert time_based_verdict(100.0, 1600.0, delay_s=2.0, margin_s=0.5) is True
    assert time_based_verdict(100.0, 1599.0, delay_s=2.0, margin_s=0.5) is False


def test_blind_verifier_confirms_delaying_backend() -> None:
    def measure(payload):
        return 50.0 if payload is None else 2100.0

    result = BlindVerifier(delay_s=2.0).verify("SQL_INJECTION", measure)
    assert result["confirmed"] is True
    assert result["baseline_ms"] == 50.0
    assert result["attempts"][0]["confirmed"] is True


def test_blind_verifier_rejects_fast_backend() -> None:
    def measure(payload):
        return 50.0 if payload is None else 60.0

    result = BlindVerifier(delay_s=2.0).verify("SQL_INJECTION", measure)
    assert result["confirmed"] is False
    assert len(result["attempts"]) == len(DELAY_PAYLOADS["SQL_INJECTION"])


def test_oob_callback_server_records_hit() -> None:
    server = OOBCallbackServer()
    try:
        server.start()
        assert server.is_running
        token = server.new_token("ssrf")
        assert server.hits(token) == []
        with httpx.Client(timeout=5.0, trust_env=False) as client:
            resp = client.get(server.callback_url(token), headers={"User-Agent": "fetch-test"})
        assert resp.status_code == 200
        hits = server.wait_for_hit(token, timeout=2.0)
        assert len(hits) == 1
        assert hits[0]["token"] == token
        assert hits[0]["method"] == "GET"
        assert server.hits("no-such-token") == []
    finally:
        server.stop()
        assert not server.is_running


def test_oob_probe_wired_into_runner_flow() -> None:
    """Probe SSRF bằng callback URL thật: server fetch giả lập chạm callback."""
    server = OOBCallbackServer()
    server.start()
    try:
        captured: list[str] = []

        class _SSRFDispatcher:
            def dispatch(self, method, path, params=None, json_data=None, data=None, headers=None, **kwargs):
                url = str((params or {}).get("url", ""))
                captured.append(url)
                if url.startswith(server.base_url):
                    # Giả lập server mục tiêu fetch URL callback (SSRF thật).
                    with httpx.Client(timeout=5.0, trust_env=False) as client:
                        client.get(url)
                    return DispatchResult(status_code=200, response_body="fetched", latency_ms=5.0,
                                          is_blocked=False, confirmed_bypass=False)
                return DispatchResult(status_code=403, response_body="blocked", latency_ms=5.0,
                                      is_blocked=True, confirmed_bypass=False)

            def close(self) -> None:
                pass

        case = {
            "endpoint": "/api/v1/vulnerable/books/fetch-cover/",
            "method": "GET",
            "family": "SSRF",
            "param_name": "url",
            "request_type": "query",
            "baseline_payload": "http://169.254.169.254/latest/meta-data/",
            "extra_fields": {},
            "bypass_keywords": [],
        }
        engine = EvasionEngine(dispatcher=_SSRFDispatcher(), max_attempts=2)
        res = execute_endpoint_test(
            case=case, dispatcher=engine.dispatcher, engine=engine, advisor=None,
            mode="live", max_rounds=2, oob_server=server, oob_timeout=5.0,
        )
        assert res["oob"] is not None
        assert res["oob"]["hit"] is True
        assert len(res["oob"]["hits"]) == 1
        assert res["success"] is True
        assert res["winning_technique"] == "oob_callback_hit"
        # final_payload phải là URL callback thắng, không phải payload bị chặn.
        assert res["final_payload"] == res["oob"]["callback_url"]
    finally:
        server.stop()


# =============================================================================
# Logic: JWT / CSRF / Price / Mass-assignment
# =============================================================================

def _mock_sync_client(responses):
    """responses: hàm (method, url, headers, json_body) -> (status, body_dict_or_text)."""
    mock_client = MagicMock()
    mock_client.__enter__.return_value = mock_client
    mock_client.__exit__.return_value = False

    def request(method, url, headers=None, **kwargs):
        status, body = responses(method, url, headers or {}, kwargs.get("json"))
        text = body if isinstance(body, str) else json.dumps(body)
        return httpx.Response(status, text=text)

    mock_client.request.side_effect = request
    return mock_client


def test_jwt_protected_and_bypass_variants() -> None:
    # Ponytail #17(a): server chặn mọi request bằng 401 đồng nhất, KHÔNG có
    # valid_token để đối chiếu -> không thể kết luận "protected" (401 chỉ
    # chứng tỏ *cái gì đó* chặn request, chưa chứng tỏ JWT validation chạy
    # đúng) -> "inconclusive".
    def uniform_401_resp(method, url, headers, payload):
        return (401, {"detail": "unauthorized"})

    engine = LogicExploitEngine(base_url="http://127.0.0.1:8000")
    with patch("agent.exploits.httpx.Client", return_value=_mock_sync_client(uniform_401_resp)):
        result = engine.test_jwt("/api/v1/vulnerable/users/list/")
    assert result["finding"] == "inconclusive"
    assert result["exploited"] is False
    assert {v["variant"] for v in result["variants"]} >= {"no_token", "wrong_secret", "alg_none", "expired"}

    # Server chấp nhận token giả mạo chữ ký trong khi chặn no-token -> bypass.
    def vuln_resp(method, url, headers, payload):
        auth = headers.get("Authorization", "")
        if auth == "":
            return 401, {"detail": "unauthorized"}
        return 200, {"users": []}

    with patch("agent.exploits.httpx.Client", return_value=_mock_sync_client(vuln_resp)):
        result = engine.test_jwt("/api/v1/vulnerable/users/list/")
    assert result["finding"] == "jwt_bypass_confirmed"
    assert result["exploited"] is True

    # Endpoint không bắt auth -> no_auth_enforced (finding riêng, không phải lỗi JWT).
    def no_auth_resp(method, url, headers, payload):
        return 200, {"users": []}

    with patch("agent.exploits.httpx.Client", return_value=_mock_sync_client(no_auth_resp)):
        result = engine.test_jwt("/api/v1/vulnerable/users/list/")
    assert result["finding"] == "no_auth_enforced"
    assert result["exploited"] is False


def test_csrf_no_token_accepted_is_finding() -> None:
    def resp(method, url, headers, payload):
        return 200, {"created": True}

    engine = LogicExploitEngine(base_url="http://127.0.0.1:8000")
    with patch("agent.exploits.httpx.Client", return_value=_mock_sync_client(resp)):
        result = engine.test_csrf("/api/v1/vulnerable/reviews/", json_data={"book_id": 1, "comment": "x"})
    assert result["finding"] == "no_csrf_protection"
    assert result["exploited"] is True

    def blocked_resp(method, url, headers, payload):
        # Fix4 #6: the mock must reject the bogus token — accepting any
        # X-CSRFToken header would now mean no_csrf_protection.
        return (200, {"created": True}) if headers.get("X-CSRFToken") == "real-csrf-token" else (403, {"detail": "csrf failed"})

    with patch("agent.exploits.httpx.Client", return_value=_mock_sync_client(blocked_resp)):
        result = engine.test_csrf(
            "/api/v1/vulnerable/reviews/",
            json_data={"book_id": 1, "comment": "x"},
            csrf_token="real-csrf-token",
        )
    assert result["finding"] == "protected"
    assert result["exploited"] is False


def test_price_manipulation_echo_means_accepted() -> None:
    def resp(method, url, headers, payload):
        # Server echo đúng giá client gửi -> tôn trọng giá giả.
        return 200, dict(payload or {})

    engine = LogicExploitEngine(base_url="http://127.0.0.1:8000")
    with patch("agent.exploits.httpx.Client", return_value=_mock_sync_client(resp)):
        result = engine.test_price_manipulation(
            "/api/v1/vulnerable/orders/1/", method="PATCH", json_data={"status": "paid"})
    assert result["finding"] == "price_accepted"
    assert result["exploited"] is True
    assert any(v["echoed"] for v in result["variants"])

    def ignored_resp(method, url, headers, payload):
        return 200, {"status": "paid"}  # không echo giá

    with patch("agent.exploits.httpx.Client", return_value=_mock_sync_client(ignored_resp)):
        result = engine.test_price_manipulation(
            "/api/v1/vulnerable/orders/1/", method="PATCH", json_data={"status": "paid"})
    assert result["finding"] == "not_honored"
    assert result["exploited"] is False


def test_mass_assignment_privilege_escalation() -> None:
    def resp(method, url, headers, payload):
        merged = {"user_id": 1, **(payload or {})}
        return 200, merged

    engine = LogicExploitEngine(base_url="http://127.0.0.1:8000")
    with patch("agent.exploits.httpx.Client", return_value=_mock_sync_client(resp)):
        result = engine.test_mass_assignment(
            "/api/v1/vulnerable/users/profile/update/", json_data={"user_id": 1})
    assert result["finding"] == "privilege_escalation"
    assert result["exploited"] is True
    assert set(result["variants"][0]["echoed"]) == {"is_staff", "is_superuser", "role"}


def test_logic_suite_runs_all_requested_tests() -> None:
    def resp(method, url, headers, payload):
        return 200, dict(payload or {})

    engine = LogicExploitEngine(base_url="http://127.0.0.1:8000")
    mock_async = AsyncMock()
    mock_async.__aenter__.return_value = mock_async
    mock_async.__aexit__.return_value = False
    mock_async.request.side_effect = [httpx.Response(200), httpx.Response(200), httpx.Response(409)]

    targets = [
        {"endpoint": "/api/v1/vulnerable/users/list/", "method": "GET", "json_data": {}},
        {"endpoint": "/api/v1/vulnerable/reviews/", "method": "POST",
         "json_data": {"book_id": 1, "author": "a", "comment": "x"}},
    ]
    with (patch("agent.exploits.httpx.Client", return_value=_mock_sync_client(resp)),
          patch("agent.exploits.httpx.AsyncClient", return_value=mock_async)):
        report = asyncio.run(engine.run_logic_suite(targets, concurrency=3))
    kinds = {r["test"] for r in report["results"]}
    assert {"jwt", "csrf", "race_condition", "price_manipulation", "mass_assignment"} <= kinds
    assert report["findings"], "ít nhất CSRF/price/mass-assignment phải ra finding với mock echo-200"


# =============================================================================
# PoC curl
# =============================================================================

def test_poc_curl_matches_python_script_semantics() -> None:
    tricky = "a'b\"c; rm -rf /"
    for req_type in ("query", "form", "json"):
        cmd = PoCGenerator.generate_curl_command(
            method="post",
            url="http://127.0.0.1:8000/api/proxy/test",
            payload=tricky,
            param_name="q",
            request_type=req_type,
            extra_fields={"mode": "safe"},
        )
        assert cmd.startswith("curl ")
        # shlex parse lại được -> quoting an toàn, không vỡ lệnh.
        parts = shlex.split(cmd)
        assert parts[0] == "curl"
        if req_type == "json":
            # Payload nằm trong JSON body: decode --data rồi đối chiếu giá trị gốc.
            data_idx = parts.index("--data")
            decoded = json.loads(parts[data_idx + 1])
            assert decoded["q"] == tricky
            assert decoded["mode"] == "safe"
            assert "Content-Type: application/json" in cmd
        elif req_type == "query":
            assert "-G" in parts and "--data-urlencode" in parts
            assert f"q={tricky}" in parts
        else:  # form
            assert f"q={tricky}" in parts
    # path: payload đã nằm trong URL (runner thay vào path template trước khi
    # gọi generator — khớp ngữ nghĩa của generate_python_script).
    path_url = f"http://127.0.0.1:8000/api/proxy/items/{tricky}"
    cmd = PoCGenerator.generate_curl_command(
        "GET", path_url, tricky, "order_id", "path", extra_fields={"mode": "safe"})
    parts = shlex.split(cmd)
    assert parts[0] == "curl"
    assert tricky in " ".join(parts)
    assert "--data" in parts  # extra fields đi kèm dạng JSON
    # Query: payload phải đi qua --data-urlencode, không nhúng trần vào URL.
    cmd = PoCGenerator.generate_curl_command(
        "GET", "http://127.0.0.1:8000/api/proxy/search", "1' OR '1'='1", "q", "query")
    assert "--data-urlencode" in cmd
    assert "OR" in cmd


# =============================================================================
# Web UI: endpoint logic + stream nhận tham số mới
# =============================================================================

def test_web_ui_logic_endpoint() -> None:
    client = TestClient(web_ui.app)
    canned = {"target_url": "http://127.0.0.1:8000", "tests_requested": ["jwt"],
              "results": [{"test": "jwt", "endpoint": "/x", "finding": "protected", "exploited": False}],
              "findings": []}
    with patch.object(web_ui.LogicExploitEngine, "run_logic_suite", new=AsyncMock(return_value=canned)):
        resp = client.post("/api/logic/run", json={
            "target_url": "http://127.0.0.1:8000",
            "endpoint": "/api/v1/vulnerable/users/list/",
            "method": "GET",
            "tests": ["jwt"],
        })
    assert resp.status_code == 200
    assert resp.json()["results"][0]["finding"] == "protected"


def test_web_ui_logic_endpoint_accepts_any_host() -> None:
    # Giới hạn lab cũ đã gỡ (01/12/2026): /api/logic/run chấp nhận mọi host.
    # Mock engine để không gửi probe thật ra internet.
    client = TestClient(web_ui.app)
    seen: dict = {}

    class _FakeEngine:
        def __init__(self, base_url, timeout=6.0, proxy_prefix=""):
            seen["base_url"] = base_url

        async def run_logic_suite(self, targets, tests=None, token=None, concurrency=10, csrf_token=None):
            return {"target_url": "https://example.com", "tests_requested": [],
                    "results": [], "findings": []}

    with patch.object(web_ui, "LogicExploitEngine", _FakeEngine):
        resp = client.post("/api/logic/run", json={
            "target_url": "https://example.com",
            "endpoint": "/api/v1/vulnerable/users/list/",
        })
        assert resp.status_code == 200
        assert seen["base_url"] == "https://example.com"


def test_web_ui_stealth_helpers() -> None:
    headers = web_ui._next_stealth_headers(rotate_ua=True, xff_rotate=True)
    assert headers["User-Agent"] in DEFAULT_USER_AGENTS
    assert headers["X-Forwarded-For"].startswith(("10.", "192.168."))
    plain = web_ui._next_stealth_headers(rotate_ua=False, xff_rotate=False)
    assert plain == {"User-Agent": "PBL6-RedTeam-Console/1.0"}

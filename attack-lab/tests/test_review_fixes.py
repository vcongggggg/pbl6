"""Regression tests for the 9 review findings on PR #143 (commit 863e8c0).

Mỗi test bắt đúng lỗi reviewer nêu: trước khi sửa, test này FAIL (hoặc
khẳng định hành vi sai); sau khi sửa, PASS.
"""

from __future__ import annotations

import re
import shutil
import socket
import subprocess
import sys
from pathlib import Path
from unittest.mock import AsyncMock, patch

import httpx
import pytest
from fastapi.testclient import TestClient

ATTACK_LAB_DIR = Path(__file__).resolve().parents[1]
if str(ATTACK_LAB_DIR) not in sys.path:
    sys.path.insert(0, str(ATTACK_LAB_DIR))

import web_ui  # noqa: E402
from agent.evasion import EvasionEngine  # noqa: E402
from agent.exploits import LogicExploitEngine, _tamper_token_signature  # noqa: E402
from agent.oob import BlindVerifier, OOBCallbackServer  # noqa: E402
from agent.poc_generator import PoCGenerator  # noqa: E402
from agent.tools import DispatchResult, confirm_exploitation, needs_exploitation_confirmation  # noqa: E402
from runner import _save_poc_files, execute_endpoint_test  # noqa: E402
from test_wireup_features import _mock_sync_client  # noqa: E402


def _extract_console_script() -> str:
    scripts = re.findall(r"<script>(.*?)</script>", web_ui._CONSOLES_HTML, re.S)
    assert len(scripts) == 1, "console chỉ có 1 khối <script>"
    return scripts[0]


# =============================================================================
# #1: lỗi cú pháp JS ở pocLines (web_ui.py) làm chết toàn bộ console
# =============================================================================

def test_console_script_parses_with_node(tmp_path: Path) -> None:
    node = shutil.which("node")
    if node is None:
        pytest.skip("node không có trên máy này")
    script_path = tmp_path / "console_script.js"
    script_path.write_text(_extract_console_script(), encoding="utf-8")
    proc = subprocess.run([node, "--check", str(script_path)], capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr


def test_console_script_has_no_raw_newline_in_poc_lines() -> None:
    script = _extract_console_script()
    # Dòng pocLines phải chứa ký tự escape \n (2 ký tự), không phải xuống
    # dòng thật nằm giữa chuỗi JS.
    assert '" + r.endpoint + "\\n' in script


def test_console_listens_for_blind_and_oob_events() -> None:
    script = _extract_console_script()
    assert 'addEventListener("blind"' in script
    assert 'addEventListener("oob"' in script


def test_console_has_logic_method_dropdown() -> None:
    assert '<select id="logic_method"' in web_ui._CONSOLES_HTML


# =============================================================================
# #2: test_jwt báo oan khi có valid_token + _tamper crash với token 1 dấu chấm
# =============================================================================

def test_jwt_valid_token_on_protected_endpoint_is_not_bypass() -> None:
    def protected_resp(method, url, headers, payload):
        auth = headers.get("Authorization", "")
        if auth == "Bearer real.valid.token":
            return 200, {"users": []}
        return 401, {"detail": "unauthorized"}

    engine = LogicExploitEngine(base_url="http://127.0.0.1:8000")
    with patch("agent.exploits.httpx.Client", return_value=_mock_sync_client(protected_resp)):
        result = engine.test_jwt("/api/v1/vulnerable/users/list/", valid_token="real.valid.token")
    assert result["finding"] == "protected"
    assert result["exploited"] is False
    assert any(v["variant"] == "valid_token" and v["accepted"] for v in result["variants"])


def test_tamper_token_signature_handles_short_tokens() -> None:
    assert _tamper_token_signature("a.b") == "a.b"  # 1 dấu chấm: không crash
    assert _tamper_token_signature("") == ""
    assert _tamper_token_signature("a.b.c") != "a.b.c"  # vẫn đảo signature


# =============================================================================
# #3: race detection đảo ngược — đếm số 2xx, không đếm số mã khác nhau
# =============================================================================

def _race_result(codes: list[int]) -> dict:
    import asyncio

    mock_async = AsyncMock()
    mock_async.__aenter__.return_value = mock_async
    mock_async.__aexit__.return_value = False
    mock_async.request.side_effect = [httpx.Response(c) for c in codes]
    engine = LogicExploitEngine(base_url="http://127.0.0.1:8000")
    with patch("agent.exploits.httpx.AsyncClient", return_value=mock_async):
        report = asyncio.run(
            engine.run_logic_suite(
                [{"endpoint": "/api/v1/vulnerable/orders/", "method": "POST", "json_data": {}}],
                tests=["race"],
                concurrency=len(codes),
            )
        )
    race = next(r for r in report["results"] if r["test"] == "race_condition")
    return race


def test_race_all_success_is_repeatable_signal() -> None:
    race = _race_result([200] * 10)
    assert race["finding"] == "repeatable_success"
    assert race["exploited"] is False
    assert race["variants"][0]["success_count"] == 10


def test_race_single_success_with_conflicts_is_consistent() -> None:
    # Endpoint chống race tốt: 1×200 + 9×409 -> không phải race.
    race = _race_result([200] + [409] * 9)
    assert race["finding"] == "consistent"
    assert race["exploited"] is False
    assert race["variants"][0]["success_count"] == 1


def test_race_two_successes_is_repeatable_signal() -> None:
    race = _race_result([200, 200] + [409] * 8)
    assert race["finding"] == "repeatable_success"
    assert race["exploited"] is False


# =============================================================================
# #4: LogicExploitEngine phải đi qua /api/proxy + /api/logic/run tôn trọng method
# =============================================================================

def test_logic_engine_prepends_proxy_prefix() -> None:
    captured: list[str] = []

    def resp(method, url, headers, payload):
        captured.append(url)
        return 401, {"detail": "unauthorized"}

    engine = LogicExploitEngine(base_url="http://127.0.0.1:8000", proxy_prefix="/api/proxy")
    with patch("agent.exploits.httpx.Client", return_value=_mock_sync_client(resp)):
        engine.test_jwt("/api/v1/vulnerable/users/list/")
    assert captured, "phải có request"
    assert all("/api/proxy/api/v1/" in u for u in captured)


def test_logic_engine_without_prefix_keeps_direct_url() -> None:
    captured: list[str] = []

    def resp(method, url, headers, payload):
        captured.append(url)
        return 401, {"detail": "unauthorized"}

    engine = LogicExploitEngine(base_url="http://127.0.0.1:5000")
    with patch("agent.exploits.httpx.Client", return_value=_mock_sync_client(resp)):
        engine.test_jwt("/api/v1/vulnerable/users/list/")
    assert captured
    assert all(u.startswith("http://127.0.0.1:5000/api/v1/") for u in captured)


def test_logic_run_request_defaults_to_gateway_proxy() -> None:
    req = web_ui.LogicRunRequest(target_url="http://127.0.0.1:8000")
    assert req.proxy_prefix == "/api/proxy"


def test_logic_endpoint_passes_method_through() -> None:
    client = TestClient(web_ui.app)
    seen: dict = {}

    async def fake_suite(self, targets, tests=None, token=None, concurrency=10, csrf_token=None):
        seen["targets"] = targets
        return {"target_url": "http://127.0.0.1:8000", "tests_requested": ["csrf"],
                "results": [], "findings": []}

    with patch.object(web_ui.LogicExploitEngine, "run_logic_suite", new=fake_suite):
        resp = client.post("/api/logic/run", json={
            "target_url": "http://127.0.0.1:8000",
            "endpoint": "/api/v1/vulnerable/reviews/",
            "method": "POST",
            "tests": ["csrf"],
        })
    assert resp.status_code == 200
    assert seen["targets"][0]["method"] == "POST"


# =============================================================================
# #5: baseline blind phải là request lành, không phải payload tấn công
# =============================================================================

class _BlindDispatcher:
    """Chặn hết vòng chính (403); đo latency theo payload: SLEEP -> chậm."""

    def __init__(self) -> None:
        self.payloads: list[str] = []

    def dispatch(self, method, path, params=None, json_data=None, data=None, headers=None, **kwargs):
        payload = ""
        if params:
            payload = str(next(iter(params.values()), ""))
        elif json_data:
            payload = str(next(iter(json_data.values()), ""))
        self.payloads.append(payload)
        latency = 2005.0 if "SLEEP" in payload.upper() else 2.0
        return DispatchResult(status_code=403, response_body="blocked", latency_ms=latency,
                              is_blocked=True, confirmed_bypass=False)

    def close(self) -> None:
        pass


def test_blind_baseline_uses_benign_payload() -> None:
    dispatcher = _BlindDispatcher()
    engine = EvasionEngine(dispatcher=dispatcher, max_attempts=2)
    case = {
        "endpoint": "/api/v1/vulnerable/books/search/",
        "method": "GET",
        "family": "SQL_INJECTION",
        "param_name": "q",
        "request_type": "query",
        "baseline_payload": "1' OR SLEEP(2)-- ",
        "extra_fields": {},
        "bypass_keywords": [],
    }
    res = execute_endpoint_test(
        case=case, dispatcher=dispatcher, engine=engine, advisor=None,
        mode="live", max_rounds=2, blind_verifier=BlindVerifier(delay_s=2.0),
    )
    assert res["blind_verification"] is not None
    assert res["blind_verification"]["confirmed"] is True
    # Baseline đo bằng request lành (~2ms), không phải payload tấn công.
    assert res["blind_verification"]["baseline_ms"] == 2.0
    assert dispatcher.payloads.count("clean_baseline_probe") == 2
    # final_payload phải là payload thắng (SLEEP), không phải payload bị chặn.
    assert "SLEEP" in (res["final_payload"] or "")


# =============================================================================
# #6/#7: OOB — giới hạn token, Content-Length độc hại, nhãn token an toàn
# =============================================================================

def test_oob_token_label_sanitized() -> None:
    server = OOBCallbackServer()
    assert "/" not in server.new_token("a/b")
    assert "/" not in server.new_token("x/../../y")


def test_oob_hit_store_caps_at_200_tokens() -> None:
    server = OOBCallbackServer()
    server.start()
    try:
        first_token = server.new_token("ssrf")
        tokens = [first_token]
        with httpx.Client(timeout=10.0, trust_env=False) as client:
            client.get(server.callback_url(first_token))
            for _ in range(205):
                token = server.new_token("ssrf")
                tokens.append(token)
                client.get(server.callback_url(token))
        assert len(server._hits) <= server.MAX_TOKENS
        # Token cũ nhất đã bị đẩy ra khỏi bộ nhớ.
        assert server.hits(first_token) == []
        assert server.hits(tokens[-1])
    finally:
        server.stop()


def test_oob_malformed_content_length_does_not_kill_server() -> None:
    server = OOBCallbackServer()
    server.start()
    try:
        token = server.new_token("ssrf")
        # Gửi request với Content-Length không phải số qua socket thô.
        with socket.create_connection(("127.0.0.1", server._server.server_address[1]), timeout=5.0) as sock:
            sock.sendall(
                f"POST /{token} HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                "Content-Length: abc\r\nConnection: close\r\n\r\n".encode()
            )
            sock.recv(4096)
        # Server vẫn sống và phục vụ request hợp lệ sau đó.
        assert server.is_running
        with httpx.Client(timeout=5.0, trust_env=False) as client:
            resp = client.get(server.callback_url(token))
        assert resp.status_code == 200
        # Request lỗi vẫn được ghi nhận hit (body rỗng vì không đọc được
        # Content-Length), không crash handler; cộng với GET hợp lệ = 2 hit.
        hits = server.hits(token)
        assert len(hits) == 2
        assert hits[0]["method"] == "POST" and hits[0]["body"] == ""
    finally:
        server.stop()


def test_oob_oversized_body_is_capped() -> None:
    server = OOBCallbackServer()
    server.start()
    try:
        token = server.new_token("ssrf")
        big_body = b"x" * 70000
        with httpx.Client(timeout=10.0, trust_env=False) as client:
            resp = client.post(
                server.callback_url(token),
                content=big_body,
                headers={"Content-Type": "text/plain"},
            )
        assert resp.status_code == 200
        hits = server.hits(token)
        assert len(hits) == 1
        assert len(hits[0]["body"]) == 500
        assert server.is_running
    finally:
        server.stop()


def test_web_ui_oob_stop_hook() -> None:
    server = OOBCallbackServer()
    server.start()
    try:
        web_ui._OOB_SERVER = server
        web_ui._stop_oob_server()
        assert not server.is_running
        assert web_ui._OOB_SERVER is None
    finally:
        if server.is_running:
            server.stop()
        web_ui._OOB_SERVER = None


# =============================================================================
# #8: test_csrf dùng kết quả probe valid_token
# =============================================================================

def test_csrf_valid_token_accepted_means_protected() -> None:
    def resp(method, url, headers, payload):
        if headers.get("X-CSRFToken") == "real-token":
            return 200, {"created": True}
        return 403, {"detail": "csrf failed"}

    engine = LogicExploitEngine(base_url="http://127.0.0.1:8000")
    with patch("agent.exploits.httpx.Client", return_value=_mock_sync_client(resp)):
        result = engine.test_csrf("/api/v1/vulnerable/reviews/", json_data={"book_id": 1},
                                  csrf_token="real-token")
    assert result["finding"] == "protected"
    assert result["exploited"] is False


def test_csrf_both_tokens_rejected_is_inconclusive() -> None:
    def resp(method, url, headers, payload):
        return 403, {"detail": "forbidden"}

    engine = LogicExploitEngine(base_url="http://127.0.0.1:8000")
    with patch("agent.exploits.httpx.Client", return_value=_mock_sync_client(resp)):
        result = engine.test_csrf("/api/v1/vulnerable/reviews/", json_data={"book_id": 1},
                                  csrf_token="real-token")
    assert result["finding"] == "inconclusive"
    assert result["exploited"] is False


def test_csrf_no_token_finding_carries_stateless_caveat() -> None:
    def resp(method, url, headers, payload):
        return 200, {"created": True}

    engine = LogicExploitEngine(base_url="http://127.0.0.1:8000")
    with patch("agent.exploits.httpx.Client", return_value=_mock_sync_client(resp)):
        result = engine.test_csrf("/api/v1/vulnerable/reviews/", json_data={"book_id": 1})
    assert result["finding"] == "no_csrf_protection"
    assert "note" in result and "Bearer" in result["note"]


# =============================================================================
# #9: tên file PoC không ghi đè trong cùng 1 giây
# =============================================================================

def test_poc_filenames_unique_within_same_second(monkeypatch, tmp_path) -> None:
    monkeypatch.delenv("PYTEST_CURRENT_TEST", raising=False)
    fake_dispatcher = object()
    first = _save_poc_files("GET", "/api/v1/vulnerable/books/search/", "x", "q", "query", {}, "SQL_INJECTION", fake_dispatcher)
    second = _save_poc_files("GET", "/api/v1/vulnerable/books/search/", "y", "q", "query", {}, "SQL_INJECTION", fake_dispatcher)
    try:
        assert first and second
        assert first != second, "cùng giây phải ra tên file khác nhau"
        assert Path(first[0]).exists() and Path(second[0]).exists()
    finally:
        for paths in (first, second):
            for p in paths:
                Path(p).unlink(missing_ok=True)


def test_poc_generator_unknown_request_type_falls_back_to_query() -> None:
    cmd = PoCGenerator.generate_curl_command(
        "GET", "http://127.0.0.1:8000/api/proxy/search", "1' OR '1'='1", "q", "bogus-type")
    assert "-G" in cmd and "--data-urlencode" in cmd


# =============================================================================
# Review vòng 2 (commit 54573d8): DQN đốt action, proxy_prefix UI, blind/oob
# trong export, MagicMock thừa (đã sửa ở review vòng 1)
# =============================================================================

def test_dqn_recommend_skipped_when_chain_triggers() -> None:
    """Guard hồi quy: should_chain phải tính TRƯỚC _ADVISOR.recommend và khối
    DQN phải bỏ qua vòng đó, nếu không action DQN bị đốt (add vào
    tried_action_ids nhưng payload bị mutate_chained ghi đè)."""
    source = Path(web_ui.__file__).read_text(encoding="utf-8")
    stream = source[source.index("async def attack_stream"):]
    pos_chain = stream.index("should_chain = bool(")
    pos_recommend = stream.index("_ADVISOR.recommend(")
    assert pos_chain < pos_recommend, "should_chain phải tính trước recommend()"
    assert "and not should_chain" in stream, "khối DQN phải có điều kiện not should_chain"
    # Dọn gọn: unused_singles trùng hệt unused_techs (cùng get_available_
    # techniques + cùng used_techs, chưa append trong vòng) nên phải dùng
    # thẳng unused_techs, không gọi lại get_available_techniques lần 2.
    assert "unused_singles" not in stream
    assert "should_chain = bool(chain_techs and (consecutive_blocks >= 2 or not unused_techs))" in stream


def test_console_has_logic_proxy_prefix_input() -> None:
    assert '<input id="logic_proxy_prefix"' in web_ui._CONSOLES_HTML
    script = _extract_console_script()
    assert "proxy_prefix" in script  # fetch body của Run Logic gửi proxy_prefix


def test_logic_endpoint_honors_proxy_prefix_field() -> None:
    client = TestClient(web_ui.app)
    seen: dict = {}

    class _FakeEngine:
        def __init__(self, base_url, timeout=6.0, proxy_prefix=""):
            seen["proxy_prefix"] = proxy_prefix

        async def run_logic_suite(self, targets, tests=None, token=None, concurrency=10, csrf_token=None):
            return {"target_url": "http://127.0.0.1:8000", "tests_requested": [],
                    "results": [], "findings": []}

    with patch.object(web_ui, "LogicExploitEngine", _FakeEngine):
        resp = client.post("/api/logic/run", json={
            "target_url": "http://127.0.0.1:18080/api/proxy",
            "endpoint": "/api/v1/vulnerable/users/list/",
            "method": "GET",
            "proxy_prefix": "",
        })
        assert resp.status_code == 200
        assert seen["proxy_prefix"] == ""
        # Không gửi field -> server giữ mặc định /api/proxy (qua Gateway).
        resp = client.post("/api/logic/run", json={
            "target_url": "http://127.0.0.1:8000",
            "endpoint": "/api/v1/vulnerable/users/list/",
            "method": "GET",
        })
        assert resp.status_code == 200
        assert seen["proxy_prefix"] == "/api/proxy"


def test_blind_oob_results_persist_into_export() -> None:
    script = _extract_console_script()
    assert "const blindOobResults = []" in script
    assert "blindOobResults.push" in script
    # Listener append vào inspector thay vì ghi đè (giữ lại tới khi probe sau
    # gọi showDetail), và kết quả vào buildEvalReport để xuất JSON/Markdown.
    assert 'innerHTML += `<div><b>Time-based blind</b>' in script
    assert 'innerHTML += `<div><b>OOB callback</b>' in script
    assert "blind_oob: blindOobResults" in script
    assert "## Blind / OOB verification" in script
    # Dòng tóm tắt trong bảng #probe-rows để kết quả blind/oob còn xem được
    # trực tiếp trên màn hình dù showDetail() của probe sau thay #inspector.
    blind_block = script[script.index('addEventListener("blind"'):]
    blind_block = blind_block[:blind_block.index('addEventListener("oob"')]
    assert 'document.getElementById("probe-rows").appendChild(tr)' in blind_block
    assert "<td>blind</td>" in blind_block
    oob_block = script[script.index('addEventListener("oob"'):]
    oob_block = oob_block[:oob_block.index('addEventListener("done"')]
    assert 'document.getElementById("probe-rows").appendChild(tr)' in oob_block
    assert "<td>oob</td>" in oob_block


# ---------------------------------------------------------------------------
# Nâng cấp red team (01/12/2026): xác nhận khai thác cho XSS/traversal/cmd
# ---------------------------------------------------------------------------

XSS_PAYLOAD = "<script>alert('PBL6_XSS')</script>"


def test_confirm_xss_reflected_canary() -> None:
    assert confirm_exploitation("XSS", XSS_PAYLOAD, '{"comment": "<script>alert(\'PBL6_XSS\')</script>"}')
    # Đổi case vẫn nhận ra (canary không phân biệt hoa/thường).
    assert confirm_exploitation("XSS", "<SCRIPT>ALERT('PBL6_XSS')</SCRIPT>", "<script>alert('pbl6_xss')</script>")
    # Event handler chưa escape cũng là ngữ cảnh thực thi.
    assert confirm_exploitation("XSS", "<img src=x onerror=alert('PBL6_XSS')>", '<img src=x onerror="alert(\'PBL6_XSS\')">')
    # Trang đã escape (&lt;script&gt;...) KHÔNG phải XSS thật — phản chiếu
    # đã vô hại, không được xác nhận (fix false positive review đợt 2).
    assert not confirm_exploitation("XSS", XSS_PAYLOAD, "&lt;script&gt;alert(&#x27;PBL6_xss&#x27;)&lt;/script&gt;")
    # API JSON chỉ echo lại canary trong {"error": ...} cũng không phải XSS.
    assert not confirm_exploitation("XSS", XSS_PAYLOAD, '{"error": "No book matching <script>alert(\'PBL6_XSS\')</script>"}', content_type="application/json")
    # Response 403 của WAF echo lại payload cũng không xác nhận.
    assert not confirm_exploitation("XSS", XSS_PAYLOAD, "<script>alert('PBL6_XSS')</script>", status_code=403)
    # Không phản chiếu -> không xác nhận.
    assert not confirm_exploitation("XSS", XSS_PAYLOAD, '{"results": []}')
    assert not confirm_exploitation("XSS", XSS_PAYLOAD, "")
    # Payload không mang canary thì không xác nhận được (kiểm tra thẻ
    # <script> chung chung sẽ false positive vì trang thường cũng có script).
    assert not confirm_exploitation("XSS", "<script>alert(1)</script>", "<script>alert(1)</script>")


def test_confirm_traversal_file_content() -> None:
    assert confirm_exploitation("PATH_TRAVERSAL", "../../etc/passwd", "root:x:0:0:root:/root:/bin/bash\nbin:x:1:1")
    assert confirm_exploitation("PATH_TRAVERSAL", "../../base.py", "SECRET_KEY = 'abc'\nINSTALLED_APPS = []")
    assert confirm_exploitation("PATH_TRAVERSAL", "../../x", "DATABASES = {'default': {}}")
    # Chỉ có tên file/không có nội dung -> không xác nhận.
    assert not confirm_exploitation("PATH_TRAVERSAL", "../../etc/passwd", '{"detail": "Not Found"}')
    assert not confirm_exploitation("PATH_TRAVERSAL", "../../etc/passwd", "root user not found")


def test_confirm_cmd_output() -> None:
    assert confirm_exploitation("COMMAND_INJECTION", "127.0.0.1; id", "uid=1000(user) gid=1000(user)")
    assert confirm_exploitation("COMMAND_INJECTION", "127.0.0.1; whoami", "root\n")
    assert confirm_exploitation("COMMAND_INJECTION", "127.0.0.1; ping -c1 x", "64 bytes from 127.0.0.1: icmp_seq=1 ttl=64")
    assert not confirm_exploitation("COMMAND_INJECTION", "127.0.0.1; whoami", '{"results": []}')
    assert not confirm_exploitation("COMMAND_INJECTION", "127.0.0.1; whoami", "root user is not allowed")


def test_confirm_other_families_not_covered() -> None:
    # SQLi đã có blind/OOB riêng; SSRF có OOB; họ lạ -> False.
    assert not confirm_exploitation("SQL_INJECTION", "' OR 1=1 --", '{"results": []}')
    assert not confirm_exploitation("SSRF", "http://169.254.169.254", '{"fetched": true}')
    assert not confirm_exploitation("BOLA_IDOR", "2", '{"id": 2}')


def test_needs_confirmation_scope() -> None:
    assert needs_exploitation_confirmation("XSS")
    assert needs_exploitation_confirmation("PATH_TRAVERSAL")
    assert needs_exploitation_confirmation("COMMAND_INJECTION")
    assert not needs_exploitation_confirmation("SQL_INJECTION")
    assert not needs_exploitation_confirmation("SSRF")
    assert not needs_exploitation_confirmation("BOLA_IDOR")


def test_verdict_downgrades_unconfirmed_xss() -> None:
    baseline = {"status_code": 200, "length": 10, "body_low": '{"results": []}', "json_keys": {"results"}}
    body = '{"comment": "created", "id": 7}'
    # Keyword heuristic cho EXPLOITED nhưng không có phản chiếu -> hạ xuống PASSED_WAF.
    assert web_ui.classify_blackbox_verdict(
        200, body, ["comment", "id"], baseline=baseline
    ) == "EXPLOITED"
    # (Kiểm tra downgrade qua stream thì cần live; ở đây assert helper dùng trong stream.)
    assert not confirm_exploitation("XSS", XSS_PAYLOAD, body)
    # Có phản chiếu -> giữ EXPLOITED.
    reflected = '{"comment": "<script>alert(\'PBL6_XSS\')</script>", "id": 7}'
    assert confirm_exploitation("XSS", XSS_PAYLOAD, reflected)

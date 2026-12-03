# -*- coding: utf-8 -*-
"""Kiểm thử các fix review đợt 2 + đợt 2.5 (ghi nhận 02/12/2026).

Nhóm đợt 2 (mục 1-8): xác nhận XSS không unescape, khóa auth dispatcher,
lưu run tăng dần cho --resume, crawler giới hạn tải/fast-fail, curl
multipart qua stdin, login console qua POST /api/auth/login, /api/runs.

Nhóm đợt 2.5 (mục 9-14): round_counter song song, crawl giữ cookie,
PoC graphql/multipart-form, synthesizer xml_body + extra multipart-form,
sqlmap Content-Type + auth, khóa refresh_async + WS probe.
"""

from __future__ import annotations

import json
import os
import re
import shlex
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import AsyncMock, patch

import httpx
from fastapi.testclient import TestClient

ATTACK_LAB_DIR = Path(__file__).resolve().parents[1]
if str(ATTACK_LAB_DIR) not in sys.path:
    sys.path.insert(0, str(ATTACK_LAB_DIR))

import web_ui  # noqa: E402
from agent.crawler import Crawler  # noqa: E402
from agent.evasion import EvasionEngine  # noqa: E402
from agent.poc_generator import PoCGenerator  # noqa: E402
from agent.store import RunStore  # noqa: E402
from agent.synthesizer import OpenAPIPayloadSynthesizer  # noqa: E402
from agent.tools import AuthSession, DispatchResult, HttpDispatcher, confirm_exploitation  # noqa: E402
from runner import execute_endpoint_test, run_sqlmap_scans  # noqa: E402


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


# =============================================================================
# Đợt 2 mục 3: confirm_exploitation() — XSS không unescape + gate 2xx
# =============================================================================

def test_confirm_xss_needs_unescaped_executable_context() -> None:
    payload = "<script>alert('PBL6_XSS')</script>"
    # Thẻ script thô chứa canary -> xác nhận.
    assert confirm_exploitation("XSS", payload, "<html><script>alert('PBL6_XSS')</script></html>", status_code=200, content_type="text/html; charset=utf-8") is True
    # Đã escape -> không xác nhận (dù status 2xx + text/html).
    assert confirm_exploitation("XSS", payload, "&lt;script&gt;alert('PBL6_XSS')&lt;/script&gt;", status_code=200, content_type="text/html") is False
    # JSON API echo canary trong error -> không xác nhận.
    assert confirm_exploitation("XSS", payload, '{"error": "No book matching PBL6_XSS"}', status_code=200, content_type="application/json") is False
    # 403 WAF echo lại payload -> không xác nhận.
    assert confirm_exploitation("XSS", payload, "<script>alert('PBL6_XSS')</script>", status_code=403, content_type="text/html") is False


def test_runner_does_not_confirm_on_403_echo() -> None:
    """403 echo lại canary XSS thì exploitation_confirmed phải False."""

    class _BlockedDispatcher:
        def dispatch(self, *args, **kwargs):
            return DispatchResult(status_code=403, response_body="<script>alert('PBL6_XSS')</script>", latency_ms=1.0, is_blocked=True, headers={"content-type": "text/html"})

        def close(self) -> None:
            pass

    case = {
        "endpoint": "/api/books/search",
        "method": "GET",
        "family": "XSS",
        "param_name": "q",
        "request_type": "query",
        "baseline_payload": "<script>alert('PBL6_XSS')</script>",
        "extra_fields": {},
        "bypass_keywords": [],
    }
    res = execute_endpoint_test(case=case, dispatcher=_BlockedDispatcher(), engine=EvasionEngine(), advisor=None, mode="replay", max_rounds=1)
    assert res["exploitation_confirmed"] is False
    assert res["success"] is False


@patch("runner._save_poc_files", return_value=[])
def test_runner_blind_oob_dns_confirm_case(_mock_poc) -> None:
    """Blind / OOB / DNS OOB xác nhận thật thì case_confirmed phải True."""

    class _BlockedDispatcher:
        def dispatch(self, *args, **kwargs):
            return DispatchResult(status_code=403, response_body="blocked", latency_ms=1.0, is_blocked=True)

        def close(self) -> None:
            pass

    class _BlindOk:
        def verify(self, family, measure_fn):
            return {"confirmed": True, "attempts": [{"payload": "1' AND SLEEP(2)--", "confirmed": True}]}

    class _OobOk:
        def new_token(self, kind):
            return "tok1"

        def callback_url(self, token):
            return "http://127.0.0.1:9/cb/tok1"

        def wait_for_hit(self, token, timeout=5.0):
            return [{"token": token}]

    class _DnsOk:
        def new_token(self, kind):
            return "dnstok1"

        def dns_name(self, token):
            return "dnstok1.oob.example.com"

        def wait_for_hit(self, token, timeout=5.0):
            return [{"token": token}]

    base_case = {
        "endpoint": "/api/books/search",
        "method": "GET",
        "param_name": "q",
        "request_type": "query",
        "baseline_payload": "' OR 1=1--",
        "extra_fields": {},
        "bypass_keywords": [],
    }
    sqli_case = dict(base_case, family="SQL_INJECTION")
    res_blind = execute_endpoint_test(case=sqli_case, dispatcher=_BlockedDispatcher(), engine=EvasionEngine(), advisor=None, mode="replay", max_rounds=1, blind_verifier=_BlindOk())
    assert res_blind["exploitation_confirmed"] is True
    assert res_blind["blind_verification"]["confirmed"] is True

    ssrf_case = dict(base_case, family="SSRF", baseline_payload="http://169.254.169.254/")
    res_oob = execute_endpoint_test(case=ssrf_case, dispatcher=_BlockedDispatcher(), engine=EvasionEngine(), advisor=None, mode="replay", max_rounds=1, oob_server=_OobOk())
    assert res_oob["exploitation_confirmed"] is True
    assert res_oob["oob"]["hit"] is True

    res_dns = execute_endpoint_test(case=ssrf_case, dispatcher=_BlockedDispatcher(), engine=EvasionEngine(), advisor=None, mode="replay", max_rounds=1, dns_server=_DnsOk())
    assert res_dns["exploitation_confirmed"] is True
    assert res_dns["dns_oob"]["hit"] is True


# =============================================================================
# Đợt 2 mục 4: --resume lưu tăng dần (create_run + save_result + update_run)
# =============================================================================

def test_store_incremental_save_and_resume(tmp_path: Path) -> None:
    store = RunStore(tmp_path / "runs.db")
    cases = [
        {"endpoint": "/a", "method": "GET", "family": "SQL_INJECTION", "param_name": "q", "baseline_payload": "1"},
        {"endpoint": "/b", "method": "GET", "family": "XSS", "param_name": "q", "baseline_payload": "<script>"},
        {"endpoint": "/c", "method": "GET", "family": "SSRF", "param_name": "url", "baseline_payload": "http://x/"},
    ]
    run_id = store.create_run({"campaign": "all", "mode": "ai_agent", "target_url": "http://127.0.0.1:8000"}, cases)
    # Giả lập ngắt giữa chừng sau case 0: chỉ 1 kết quả được ghi.
    store.save_result(run_id, 0, dict(cases[0], target_param="q", success=True))
    mid = store.load_run(run_id)
    assert mid is not None
    assert mid["summary"].get("status") == "running"
    assert len(mid["results"]) == 1
    assert mid["results"][0]["endpoint"] == "/a"
    # --resume chạy tiếp: update_run gộp đủ 3 kết quả + summary cuối.
    store.save_result(run_id, 1, dict(cases[1], target_param="q", success=False))
    store.save_result(run_id, 2, dict(cases[2], target_param="url", success=False))
    store.update_run(run_id, {"summary": {"total_endpoints": 3, "bypass_count": 1}, "results": [
        dict(cases[0], target_param="q", success=True),
        dict(cases[1], target_param="q", success=False),
        dict(cases[2], target_param="url", success=False),
    ]})
    final = store.load_run(run_id)
    assert final is not None
    assert final["summary"]["total_endpoints"] == 3
    assert len(final["results"]) == 3
    store.close()


def test_store_concurrent_save_result(tmp_path: Path) -> None:
    """5 thread ghi save_result đồng thời: đủ 5 dòng, không lỗi sqlite."""
    store = RunStore(tmp_path / "runs.db")
    run_id = store.create_run({"campaign": "all", "mode": "ai_agent", "target_url": "http://127.0.0.1:8000"}, [])
    errors: list[Exception] = []

    def _save(i: int) -> None:
        try:
            store.save_result(run_id, i, {"endpoint": f"/e{i}", "method": "GET", "family": "XSS", "target_param": "q", "baseline_payload": "x", "success": False})
        except Exception as exc:  # noqa: BLE001 - ghi lại để assert sau
            errors.append(exc)

    threads = [threading.Thread(target=_save, args=(i,)) for i in range(5)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert not errors
    loaded = store.load_run(run_id)
    assert loaded is not None
    assert len(loaded["results"]) == 5
    store.close()


# =============================================================================
# Đợt 2 mục 5: dispatcher khóa auth + RNG khi chạy song song
# =============================================================================

def test_dispatcher_401_refresh_logs_in_once_under_concurrency() -> None:
    """2 thread cùng gặp 401: chỉ 1 lần login lại (double-checked locking)."""
    login_calls = [0]
    test_calls = [0]

    def _handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/login":
            login_calls[0] += 1
            return httpx.Response(200, json={"access_token": "fresh-tok"})
        test_calls[0] += 1
        if test_calls[0] <= 2:
            return httpx.Response(401, text="expired")
        return httpx.Response(200, text='{"results":[]}')

    auth = AuthSession(base_url="http://127.0.0.1:9", login_path="/login", username="u", password="p", proxy_prefix="")
    client = httpx.Client(transport=httpx.MockTransport(_handler))
    dispatcher = HttpDispatcher(base_url="http://127.0.0.1:9", proxy_prefix="", client=client, auth=auth)

    def _go() -> None:
        dispatcher.dispatch("GET", "/api/books/search", params={"q": "1"})

    threads = [threading.Thread(target=_go) for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert login_calls[0] == 1
    assert auth.token == "fresh-tok"


# =============================================================================
# Đợt 2 mục 2: curl multipart qua stdin (không dùng =<nội dung>)
# =============================================================================

def test_poc_multipart_curl_uses_stdin_pipe() -> None:
    cmd = PoCGenerator.generate_curl_command(
        method="POST",
        url="http://127.0.0.1:8000/api/files/upload/",
        payload="pbl6_shell.php",
        param_name="file",
        request_type="multipart",
        upload_content='<?php echo "PBL6_UPLOAD"; ?>',
    )
    assert "=<" not in cmd
    assert cmd.startswith("printf %s ")
    assert "-F 'file=@-;filename=pbl6_shell.php;type=application/octet-stream'" in cmd


def test_poc_multipart_curl_runs_against_real_server() -> None:
    """Chạy lệnh curl thật vào server local: server phải nhận đúng multipart
    (filename pbl6_shell.php + nội dung PBL6_UPLOAD)."""
    received: dict[str, bytes] = {}

    class _Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802 - tên theo BaseHTTPRequestHandler
            length = int(self.headers.get("Content-Length") or 0)
            received["body"] = self.rfile.read(length)
            received["ctype"] = (self.headers.get("Content-Type") or "").encode()
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"file": "ok", "content": "PBL6_UPLOAD"}')

        def log_message(self, *args) -> None:  # noqa: D102 - tắt log test
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        upload_content = '<?php echo "PBL6_UPLOAD"; ?>'
        cmd = PoCGenerator.generate_curl_command(
            method="POST",
            url=f"http://127.0.0.1:{port}/api/files/upload/",
            payload="pbl6_shell.php",
            param_name="file",
            request_type="multipart",
            upload_content=upload_content,
        )
        if os.name == "nt":
            # Windows: cmd.exe không hiểu pipeline POSIX (printf %s ... | curl ...),
            # cũng không có printf và hiểu sai dấu < > trong chuỗi PHP.
            # Tách phần curl ra, chạy curl.exe trực tiếp, đưa nội dung qua stdin.
            assert cmd.startswith("printf %s ") and " | " in cmd, cmd
            curl_part = cmd.split(" | ", 1)[1]
            proc = subprocess.run(
                shlex.split(curl_part),
                input=upload_content,
                capture_output=True,
                text=True,
                timeout=15,
            )
        else:
            proc = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=15)
        assert proc.returncode == 0, proc.stderr
        assert b"multipart/form-data" in received["ctype"]
        assert b'filename="pbl6_shell.php"' in received["body"]
        assert b"PBL6_UPLOAD" in received["body"]
    finally:
        server.shutdown()
        server.server_close()


# =============================================================================
# Đợt 2 mục 7: crawler giới hạn tải / JS bundle / fast-fail host chết
# =============================================================================

def test_crawler_caps_fetch_at_300kb() -> None:
    big_html = "<html><body>" + "x" * 400_000 + "</body></html>"

    def _handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/robots.txt":
            return httpx.Response(404, text="not found")
        if request.url.path == "/sitemap.xml":
            return httpx.Response(404, text="not found")
        return httpx.Response(200, text=big_html, headers={"content-type": "text/html"})

    crawler = Crawler(base_url="http://127.0.0.1:9", client=httpx.Client(transport=httpx.MockTransport(_handler)), max_pages=1, max_depth=0)
    text = crawler._fetch_text("http://127.0.0.1:9/")
    assert text is not None
    assert len(text) == 300_000


def test_crawler_caps_js_bundles_at_6() -> None:
    scripts = "".join(f'<script src="/static/app{i}.js"></script>' for i in range(10))
    html = f"<html><body>{scripts}</body></html>"

    def _handler(request: httpx.Request) -> httpx.Response:
        if request.url.path in ("/robots.txt", "/sitemap.xml"):
            return httpx.Response(404, text="not found")
        if request.url.path.endswith(".js"):
            return httpx.Response(200, text='fetch("/api/orders/search?q=1");', headers={"content-type": "application/javascript"})
        return httpx.Response(200, text=html, headers={"content-type": "text/html"})

    crawler = Crawler(base_url="http://127.0.0.1:9", client=httpx.Client(transport=httpx.MockTransport(_handler)), max_pages=1, max_depth=0)
    crawler.crawl()
    assert crawler.stats.js_bundles_fetched == 6


def test_crawler_fast_fails_on_dead_host() -> None:
    calls = [0]

    def _handler(request: httpx.Request) -> httpx.Response:
        calls[0] += 1
        raise httpx.ConnectError("connection refused", request=request)

    crawler = Crawler(base_url="http://127.0.0.1:9", client=httpx.Client(transport=httpx.MockTransport(_handler)), max_pages=20, max_depth=2)
    report = crawler.crawl()
    assert report.endpoints == []
    # Chỉ 2 request (robots.txt + sitemap.xml) rồi dừng, không BFS 20 trang.
    assert calls[0] == 2


# =============================================================================
# Đợt 2 mục 1 + 6: POST /api/auth/login, stream theo session_id, /api/runs
# =============================================================================

class _LoginFakeAsyncClient:
    """Fake AsyncClient: login trả token, probe sau đó trả 200."""

    def __init__(self, *args, **kwargs):
        pass

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        return False

    async def request(self, *args, **kwargs):
        url = str(args[1] if len(args) > 1 else kwargs.get("url", ""))
        if "auth/login" in url:
            return httpx.Response(200, json={"access_token": "login-tok"})
        return httpx.Response(200, text='{"results":[]}', headers={"content-type": "application/json"})


def test_auth_login_endpoint_stores_session_in_ram() -> None:
    test_client = TestClient(web_ui.app)
    with patch.object(web_ui.httpx, "AsyncClient", _LoginFakeAsyncClient):
        r = test_client.post(
            "/api/auth/login",
            json={"target_url": "http://127.0.0.1:8000", "username": "u1", "password": "p1"},
        )
    assert r.status_code == 200
    data = r.json()
    assert data["logged_in"] is True
    assert data["has_token"] is True
    assert data["session_id"]
    # Session nằm trong RAM của server (không lộ password/token ra response).
    assert "p1" not in json.dumps(data)
    # Session id sai -> stream từ chối 401 (không âm thầm chạy ẩn danh).
    # Wave 7 #9: stream bắt buộc stream_token, nên mint token với session
    # sai rồi mới gọi stream — 401 lúc này thực sự do session sai, không
    # phải do thiếu token.
    bad_token = _mint_stream_token(test_client, auth_session_id="nope")
    r_bad = test_client.get(f"/api/attack/stream?stream_token={bad_token}")
    assert r_bad.status_code == 401


def test_auth_login_rejects_bad_credentials() -> None:
    class _FailLoginClient(_LoginFakeAsyncClient):
        async def request(self, *args, **kwargs):
            url = str(args[1] if len(args) > 1 else kwargs.get("url", ""))
            if "auth/login" in url:
                return httpx.Response(401, text="bad credentials")
            return httpx.Response(200, text='{"results":[]}')

    test_client = TestClient(web_ui.app)
    with patch.object(web_ui.httpx, "AsyncClient", _FailLoginClient):
        r = test_client.post(
            "/api/auth/login",
            json={"target_url": "http://127.0.0.1:8000", "username": "u1", "password": "wrong"},
        )
    assert r.status_code == 401


def test_runs_endpoint_lists_store(tmp_path: Path) -> None:
    test_client = TestClient(web_ui.app)
    store = RunStore(tmp_path / "runs.db")
    run_id = store.create_run({"campaign": "sqli", "mode": "replay", "target_url": "http://127.0.0.1:8000"}, [])
    store.close()
    with patch.object(web_ui, "RunStore", lambda *a, **k: RunStore(tmp_path / "runs.db")):
        r = test_client.get("/api/runs")
    assert r.status_code == 200
    data = r.json()
    assert data["count"] >= 1
    assert any(row["run_id"] == run_id for row in data["runs"])


def test_console_html_wires_round2_features() -> None:
    """UI :8080 phải có input + listener cho 5 tính năng đợt 2."""
    html = web_ui._CONSOLES_HTML
    for input_id in ("auth_user", "auth_pass", "auth_token", "crawl", "payload_variants", "oob_dns_domain", "oob_dns_port", "retries", "concurrency"):
        assert f'id="{input_id}"' in html, f"thiếu input #{input_id}"
    for listener in ('addEventListener("auth"', 'addEventListener("dns_oob"'):
        assert listener in html, f"thiếu SSE listener {listener}"
    assert "/api/auth/login" in html
    assert "/api/runs" in html
    # Mật khẩu/token không còn đi qua URL stream: khối streamPayload gửi qua
    # POST /api/attack/token (stream_token=...) và không chứa auth_pass/auth_token.
    qs_block = re.search(r"const streamPayload = \{(.*?)\};", html, re.S)
    assert qs_block is not None
    assert "auth_pass" not in qs_block.group(1)
    assert "auth_token" not in qs_block.group(1)
    assert "/api/attack/token" in html
    assert "stream_token=" in html
    assert "auth_session_id" in html


# =============================================================================
# Đợt 2.5 mục 9: round_counter song song — mỗi probe một số round duy nhất
# =============================================================================

def test_stream_parallel_rounds_are_unique() -> None:
    """Concurrency=2: 2 case chạy song song, 2 probe phải có round khác nhau
    (trước fix cả 2 đều đọc ra cùng số round, frontend ghi đè mất 1 probe)."""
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

    rounds: list[int] = []
    for block in r_stream.text.strip().split("\n\n"):
        lines = block.splitlines()
        if any(ln == "event: probe" for ln in lines):
            data_ln = next(ln[5:].strip() for ln in lines if ln.startswith("data:"))
            rounds.append(json.loads(data_ln)["round"])
    assert len(rounds) == 2
    assert len(set(rounds)) == 2, f"trùng số round: {rounds}"


# =============================================================================
# Đợt 2.5 mục 10: crawl giữ cookie phiên đăng nhập
# =============================================================================

def test_synthesize_cases_crawl_passes_login_cookies() -> None:
    """_synthesize_cases(crawl=True, login_cookies=jar): Crawler nhận client
    mang đúng cookie phiên (app cookie-session mới crawl được trang sau login)."""
    jar = httpx.Cookies()
    jar.set("sessionid", "sess-abc")
    seen: dict[str, object] = {}

    class _RecordingCrawler:
        def __init__(self, base_url, client=None, auth=None, **kwargs):
            seen["client"] = client
            seen["auth"] = auth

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
        web_ui._synthesize_cases("http://127.0.0.1:8000", None, "all", crawl=True, login_cookies=jar)
    client = seen["client"]
    assert isinstance(client, httpx.Client)
    assert client.cookies.get("sessionid") == "sess-abc"


# =============================================================================
# Đợt 2.5 mục 11: PoC graphql + multipart-form (curl + python)
# =============================================================================

def test_poc_graphql_command_and_script() -> None:
    query = "{ books { id title } }"
    curl = PoCGenerator.generate_curl_command(
        method="POST",
        url="http://127.0.0.1:8000/graphql",
        payload=query,
        param_name="",
        request_type="graphql",
        extra_fields={"q": "x"},
    )
    assert "Content-Type: application/json" in curl
    assert '"query": "{ books { id title } }"' in curl
    assert '"variables": {"q": "x"}' in curl
    assert "-G" not in curl and "--data-urlencode" not in curl
    script = PoCGenerator.generate_python_script(
        method="POST",
        url="http://127.0.0.1:8000/graphql",
        payload=query,
        param_name="",
        request_type="graphql",
        extra_fields={"q": "x"},
    )
    assert 'kwargs["json"] = gql_body' in script
    assert '"query": PAYLOAD' in script


def test_poc_multipart_form_command_and_script() -> None:
    curl = PoCGenerator.generate_curl_command(
        method="POST",
        url="http://127.0.0.1:8000/api/forms/submit/",
        payload="1' OR '1'='1",
        param_name="title",
        request_type="multipart-form",
        extra_fields={"description": "d1"},
    )
    assert "--form-string" in curl
    assert "title=1" in curl and "description=d1" in curl
    assert "-G" not in curl
    script = PoCGenerator.generate_python_script(
        method="POST",
        url="http://127.0.0.1:8000/api/forms/submit/",
        payload="1' OR '1'='1",
        param_name="title",
        request_type="multipart-form",
        extra_fields={"description": "d1"},
    )
    assert 'kwargs["files"] = {PARAM_NAME: (None, PAYLOAD)}' in script
    assert 'kwargs["data"] = dict(EXTRA_FIELDS)' in script


def test_poc_multipart_uses_case_upload_content() -> None:
    """generate_curl_command(upload_content=<nội dung case>) phải dùng đúng
    nội dung đó, không rơi về canary mặc định."""
    cmd = PoCGenerator.generate_curl_command(
        method="POST",
        url="http://127.0.0.1:8000/api/files/upload/",
        payload="evil.php",
        param_name="file",
        request_type="multipart",
        upload_content="<?php echo 'CASE_CANARY_123'; ?>",
    )
    assert "CASE_CANARY_123" in cmd
    assert "PBL6_UPLOAD" not in cmd


# =============================================================================
# Đợt 2.5 mục 12: synthesizer — xml_body fallback + extra multipart-form
# =============================================================================

def _surface_with_endpoint(endpoint: dict) -> dict:
    return {
        "api_title": "Test",
        "openapi_version": "3.0.3",
        "target_url": "http://127.0.0.1:8000",
        "endpoints": [endpoint],
    }


def test_synthesizer_raw_xml_endpoint_yields_case() -> None:
    """Endpoint XML thô không khai fields: vẫn sinh case XXE với
    param_name xml_body (trước fix bị lọc bỏ -> 0 case)."""
    surface = _surface_with_endpoint(
        {
            "description": "Parses XML payloads.",
            "method": "POST",
            "parameters": [],
            "path": "/api/v1/vulnerable/xml/",
            "request_body": {"content_type": "application/xml", "fields": [], "required": True},
            "requires_auth": False,
            "summary": "XML import",
            "potential_vulnerabilities": [{"vuln_type": "XXE", "target_params": []}],
        }
    )
    cases = OpenAPIPayloadSynthesizer(surface).synthesize_test_cases(campaign="xxe")
    assert len(cases) >= 1
    assert cases[0]["request_type"] == "xml"
    assert cases[0]["param_name"] == "xml_body"


def test_synthesizer_multipart_form_fills_extra_fields() -> None:
    """Nhánh multipart-form điền field bắt buộc đi kèm vào extra (như nhánh
    FILE_UPLOAD / json / form) để backend khỏi trả 400."""
    surface = _surface_with_endpoint(
        {
            "description": "Submit form.",
            "method": "POST",
            "parameters": [],
            "path": "/api/forms/submit/",
            "request_body": {
                "content_type": "multipart/form-data",
                "fields": [
                    {"example": None, "field_type": "string", "name": "title", "required": True},
                    {"example": "d1", "field_type": "string", "name": "description", "required": True},
                ],
                "required": True,
            },
            "requires_auth": False,
            "summary": "Submit",
            "potential_vulnerabilities": [{"vuln_type": "SQL_INJECTION", "target_params": ["title"]}],
        }
    )
    cases = OpenAPIPayloadSynthesizer(surface).synthesize_test_cases(campaign="sqli")
    assert len(cases) >= 1
    assert cases[0]["request_type"] == "multipart-form"
    assert cases[0]["extra_fields"].get("description") == "d1"


# =============================================================================
# Đợt 2.5 mục 13: sqlmap Content-Type + auth headers/cookies
# =============================================================================

class _CapturingSqlmapWrapper:
    """Fake sqlmapapi: ghi lại options của start_scan để assert."""

    def __init__(self, api_url="http://127.0.0.1:8775", username=None, password=None):
        self.started: list[dict] = []

    def create_task(self):
        return "task-1"

    def delete_task(self, task_id):
        return True

    def start_scan(self, task_id, target_url, options=None, tamper=None):
        self.started.append({"task_id": task_id, "url": target_url, "options": options or {}})
        return True

    def get_scan_status(self, task_id):
        return {"status": "terminated"}

    def get_scan_data(self, task_id):
        return {"data": []}

    def get_scan_log(self, task_id):
        return []


def test_run_sqlmap_scans_sends_json_content_type_and_auth() -> None:
    auth = AuthSession(base_url="http://127.0.0.1:8000", token="tok-xyz")
    jar = httpx.Cookies()
    jar.set("sessionid", "sess-abc")
    cases = [
        {
            "endpoint": "/api/books/search/",
            "method": "POST",
            "family": "SQL_INJECTION",
            "param_name": "q",
            "request_type": "json",
            "baseline_payload": "' OR 1=1--",
            "extra_fields": {"title": "t"},
        },
        {
            "endpoint": "/api/xml/",
            "method": "POST",
            "family": "SQL_INJECTION",
            "param_name": "xml_body",
            "request_type": "xml",
            "baseline_payload": "<x>1</x>",
            "extra_fields": {},
        },
    ]
    wrapper = _CapturingSqlmapWrapper()
    findings = run_sqlmap_scans(
        cases,
        "http://127.0.0.1:8000",
        wrapper_cls=lambda **kw: wrapper,
        auth_session=auth,
        cookies=jar,
    )
    assert len(findings) == 2
    json_opts = wrapper.started[0]["options"]
    assert "Content-Type: application/json" in json_opts["headers"]
    assert "Authorization: Bearer tok-xyz" in json_opts["headers"]
    assert "Cookie: sessionid=sess-abc" in json_opts["headers"]
    assert json.loads(json_opts["data"]) == {"title": "t", "q": "1"}
    xml_opts = wrapper.started[1]["options"]
    assert "Content-Type: application/xml" in xml_opts["headers"]


def test_run_sqlmap_scans_without_auth_sends_no_headers() -> None:
    """Không có auth thì options không thêm headers lạ (hành vi cũ)."""
    cases = [
        {
            "endpoint": "/api/books/search/",
            "method": "GET",
            "family": "SQL_INJECTION",
            "param_name": "q",
            "request_type": "query",
            "baseline_payload": "' OR 1=1--",
            "extra_fields": {},
        },
    ]
    wrapper = _CapturingSqlmapWrapper()
    run_sqlmap_scans(cases, "http://127.0.0.1:8000", wrapper_cls=lambda **kw: wrapper)
    assert "headers" not in wrapper.started[0]["options"]


# =============================================================================
# Đợt 2.5 mục 14: /api/ws/probe + khóa refresh_async (kiểm qua endpoint)
# =============================================================================

def test_ws_probe_endpoint_validates_and_delegates() -> None:
    test_client = TestClient(web_ui.app)
    r_bad = test_client.post("/api/ws/probe", json={"ws_url": "http://127.0.0.1:8000/x", "payload": "hi"})
    assert r_bad.status_code == 400
    fake_result = {"connected": True, "echoed": True, "response": "PBL6_WS_PROBE", "error": None}
    with patch.object(web_ui, "probe_websocket", AsyncMock(return_value=fake_result)):
        r = test_client.post("/api/ws/probe", json={"ws_url": "ws://127.0.0.1:8765/echo", "payload": "PBL6_WS_PROBE"})
    assert r.status_code == 200
    assert r.json() == fake_result


def test_console_html_wires_ws_probe() -> None:
    html = web_ui._CONSOLES_HTML
    assert 'id="ws_url"' in html
    assert 'id="btn-ws-probe"' in html
    assert "/api/ws/probe" in html

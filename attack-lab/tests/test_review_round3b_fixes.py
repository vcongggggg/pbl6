# -*- coding: utf-8 -*-
"""Kiểm thử các fix review đợt 3 (follow-up sau round 3, ghi nhận 02/12/2026).

Nhóm Must fix (mục 1-4): PoC multipart-form --form-string, bảng listener
DNS OOB theo (domain, port), --resume chép kết quả cũ + cờ completed +
close(), export MD nhánh dns_oob.

Nhóm Should fix (mục 5-7): xem cuối file — lock refresh 401 theo
login_attempts, Recon nhận auth_session_id, crawler stream theo chunk.
"""

from __future__ import annotations

import os
import shlex
import shutil
import socket
import struct
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from unittest.mock import patch

import httpx
import pytest
from fastapi.testclient import TestClient

ATTACK_LAB_DIR = Path(__file__).resolve().parents[1]
if str(ATTACK_LAB_DIR) not in sys.path:
    sys.path.insert(0, str(ATTACK_LAB_DIR))

import web_ui  # noqa: E402
from agent.crawler import _MAX_FETCH_BYTES, Crawler  # noqa: E402
from agent.poc_generator import PoCGenerator  # noqa: E402
from agent.store import RunStore  # noqa: E402
from agent.tools import AuthSession, HttpDispatcher  # noqa: E402

# =============================================================================
# Đợt 3 mục 1: PoC multipart-form --form-string (giá trị bắt đầu < / @)
# =============================================================================

def _run_poc_curl(cmd: str) -> subprocess.CompletedProcess[str]:
    """Chạy lệnh curl PoC: POSIX dùng shell, Windows tách argv chạy curl.exe
    trực tiếp (cmd.exe không hiểu quote đơn — bài học round 3)."""
    if os.name == "nt":
        return subprocess.run(shlex.split(cmd), capture_output=True, text=True, timeout=15)
    return subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=15)


def _run_multipart_form_server(received: dict[str, bytes]) -> tuple[ThreadingHTTPServer, int]:
    class _Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802 - tên theo BaseHTTPRequestHandler
            length = int(self.headers.get("Content-Length") or 0)
            received["body"] = self.rfile.read(length)
            received["ctype"] = (self.headers.get("Content-Type") or "").encode()
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"ok": true}')

        def log_message(self, *args) -> None:  # noqa: D102 - tắt log test
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, server.server_address[1]


def test_poc_multipart_form_uses_form_string_for_lt_at_values() -> None:
    """Field multipart-form bắt đầu bằng < hoặc @ phải gửi đúng chuỗi gốc
    (curl -F hiểu chúng là đường dẫn file và báo lỗi curl (26))."""
    cmd = PoCGenerator.generate_curl_command(
        method="POST",
        url="http://127.0.0.1:8000/api/forms/submit/",
        payload="<hello>",
        param_name="title",
        request_type="multipart-form",
        extra_fields={"note": "@admin"},
    )
    assert "--form-string" in cmd
    assert "-F" not in cmd
    assert "title=<hello>" in cmd and "note=@admin" in cmd


def test_poc_multipart_form_curl_runs_against_real_server() -> None:
    """Chạy lệnh curl thật: server phải nhận đúng chuỗi <hello> / @admin."""
    received: dict[str, bytes] = {}
    server, port = _run_multipart_form_server(received)
    try:
        cmd = PoCGenerator.generate_curl_command(
            method="POST",
            url=f"http://127.0.0.1:{port}/api/forms/submit/",
            payload="<hello>",
            param_name="title",
            request_type="multipart-form",
            extra_fields={"note": "@admin"},
        )
        proc = _run_poc_curl(cmd)
        assert proc.returncode == 0, proc.stderr
        assert b"multipart/form-data" in received["ctype"]
        assert b"<hello>" in received["body"]
        assert b"@admin" in received["body"]
    finally:
        server.shutdown()
        server.server_close()


def test_poc_multipart_extras_use_form_string() -> None:
    """Nhánh multipart (upload file): extra field chữ cũng phải dùng
    --form-string; riêng file upload vẫn giữ -F file=@- (stdin)."""
    cmd = PoCGenerator.generate_curl_command(
        method="POST",
        url="http://127.0.0.1:8000/api/files/upload/",
        payload="pbl6_shell.php",
        param_name="file",
        request_type="multipart",
        extra_fields={"desc": "<tag>"},
        upload_content='<?php echo "PBL6_UPLOAD"; ?>',
    )
    assert "-F 'file=@-;filename=pbl6_shell.php;type=application/octet-stream'" in cmd
    assert "--form-string 'desc=<tag>'" in cmd


# =============================================================================
# Đợt 3 mục 2: bảng listener DNS OOB theo (domain, port)
# =============================================================================

def _dns_query_packet(qname: str) -> bytes:
    """Gói DNS query tối thiểu (A record) cho qname, tự build bằng tay."""
    labels = b"".join(bytes([len(part)]) + part.encode() for part in qname.rstrip(".").split("."))
    header = struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
    return header + labels + b"\x00" + struct.pack(">HH", 1, 1)


class _FakeUdpSocket:
    """Socket giả để gọi _handle trực tiếp (VM chặn sendto UDP thật)."""

    def __init__(self) -> None:
        self.sent: list[tuple[bytes, tuple[str, int]]] = []

    def sendto(self, data: bytes, addr: tuple[str, int]) -> int:
        self.sent.append((data, addr))
        return len(data)


def _deliver_dns(server, qname: str) -> None:
    """Đưa gói DNS vào listener mà không cần UDP thật; listener phải trả lời."""
    fake = _FakeUdpSocket()
    server._handle(_dns_query_packet(qname), ("127.0.0.1", 53535), fake)  # noqa: SLF001
    assert fake.sent, "server phải trả lời query hợp lệ"


def test_dns_oob_table_shares_port_across_domains() -> None:
    """2 domain khác nhau cùng cổng dùng chung 1 listener; query cho domain
    B phải ghi hit đúng domain; cổng khác thì listener riêng."""
    port_a, port_b = 15553, 15554
    try:
        srv1 = web_ui._get_dns_oob_server("a.oob.lab", port_a)
        srv2 = web_ui._get_dns_oob_server("b.oob.lab", port_a)
        assert srv1 is srv2
        assert {"a.oob.lab", "b.oob.lab"} <= set(srv1.domains)
        tok = srv1.new_token("ssrf")
        name_b = srv1.dns_name(tok, "b.oob.lab")
        assert name_b == f"{tok}.b.oob.lab"
        # Đưa query vào listener không cần UDP thật (VM chặn sendto).
        _deliver_dns(srv1, name_b)
        hits = srv1.wait_for_hit(tok, timeout=2.0)
        assert hits and hits[0]["qname"] == name_b
        # Cổng khác -> listener riêng, không đụng listener cũ.
        srv3 = web_ui._get_dns_oob_server("a.oob.lab", port_b)
        assert srv3 is not srv1
        assert srv3.is_running and srv1.is_running
    finally:
        web_ui._stop_oob_server()
    assert not web_ui._DNS_OOB_SERVERS


def test_dns_oob_table_real_udp_end_to_end() -> None:
    """Đường UDP thật end-to-end — skip trên VM chặn sendto (chạy trên Windows)."""
    port = 15556
    try:
        srv = web_ui._get_dns_oob_server("real.oob.lab", port)
        tok = srv.new_token("ssrf")
        name = srv.dns_name(tok, "real.oob.lab")
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.sendto(_dns_query_packet(name), ("127.0.0.1", port))
        except PermissionError:
            pytest.skip("VM chặn sendto UDP — logic đã cover bằng _deliver_dns")
        finally:
            sock.close()
        hits = srv.wait_for_hit(tok, timeout=3.0)
        assert hits and hits[0]["qname"] == name
    finally:
        web_ui._stop_oob_server()


def test_dns_oob_server_never_stopped_by_other_stream() -> None:
    """Stream B mở domain khác không được stop() listener của stream A:
    sau khi lấy listener cho domain B, listener domain A vẫn chạy."""
    port = 15555
    try:
        srv_a = web_ui._get_dns_oob_server("a.oob.lab", port)
        assert srv_a.is_running
        web_ui._get_dns_oob_server("khac.oob.lab", port)
        assert srv_a.is_running
    finally:
        web_ui._stop_oob_server()


# =============================================================================
# Đợt 3 mục 3: --resume chép kết quả cũ + cờ completed + close()
# =============================================================================

def _three_cases() -> list[dict[str, Any]]:
    return [
        {"endpoint": "/a", "method": "GET", "family": "SQL_INJECTION", "param_name": "q", "baseline_payload": "1"},
        {"endpoint": "/b", "method": "GET", "family": "XSS", "param_name": "q", "baseline_payload": "<script>"},
        {"endpoint": "/c", "method": "GET", "family": "SSRF", "param_name": "url", "baseline_payload": "http://x/"},
    ]


def test_resume_precopies_old_results_into_new_run(tmp_path: Path) -> None:
    """Mô phỏng đúng trình tự runner sau fix: run cũ có 2 kết quả, run mới
    chép sẵn 2 kết quả đó ngay sau create_run(); nếu run mới bị ngắt
    (update_summary interrupted + close) thì 2 kết quả cũ vẫn còn."""
    from agent.store import case_key, result_key

    store = RunStore(tmp_path / "runs.db")
    cases = _three_cases()
    old_id = store.create_run({"campaign": "all", "mode": "ai_agent", "target_url": "http://127.0.0.1:8000"}, cases)
    old_results = [
        dict(cases[0], target_param="q", success=True),
        dict(cases[1], target_param="q", success=False),
    ]
    for idx, res in enumerate(old_results):
        store.save_result(old_id, idx, res)

    # Resume: run mới chép sẵn kết quả cũ (đúng code mới trong runner.py).
    new_id = store.create_run(
        {"campaign": "all", "mode": "ai_agent", "target_url": "http://127.0.0.1:8000"}, cases, resumed_from=old_id
    )
    saved_index = {case_key(c): i for i, c in enumerate(cases)}
    copied = 0
    for res in old_results:
        idx = saved_index.get(result_key(res))
        assert idx is not None
        store.save_result(new_id, idx, res)
        copied += 1
    assert copied == 2
    # Ngắt lần 2 trước khi update_run(): interrupted + close như finally mới.
    store.update_summary(new_id, {"status": "interrupted", "results_saved": copied, "total_cases": len(cases)})
    store.close()

    reopened = RunStore(tmp_path / "runs.db")
    loaded = reopened.load_run(new_id)
    assert loaded is not None
    assert loaded["summary"].get("status") == "interrupted"
    assert len(loaded["results"]) == 2
    assert [r["endpoint"] for r in loaded["results"]] == ["/a", "/b"]
    # Resume lần 3 từ run mới vẫn thấy đủ 2 kết quả cũ.
    assert len(loaded["results"]) == len(old_results)
    reopened.close()


def test_runner_finally_only_marks_interrupted_when_not_completed() -> None:
    """Pin hành vi mới trong runner.py: finally chỉ ghi "interrupted" +
    close() khi cờ _run_completed False (chạy xong thì update_run lo)."""
    import runner as runner_mod

    src = Path(runner_mod.__file__).read_text(encoding="utf-8")
    assert "_run_completed = False" in src
    assert "_run_completed = True" in src
    assert "if _store is not None and _run_id is not None and not _run_completed:" in src


def test_runner_resume_precopies_before_campaign() -> None:
    """Pin khối chép kết quả cũ ngay sau create_run() trong runner.py."""
    import runner as runner_mod

    src = Path(runner_mod.__file__).read_text(encoding="utf-8")
    assert "if resumed_results:" in src
    assert "_saved_case_index.get(result_key(_old_res))" in src
    assert "_saved_count[0] = _copied" in src


# =============================================================================
# Đợt 3 mục 4: export MD nhánh dns_oob
# =============================================================================

def _extract_export_md_line() -> str:
    """Lấy dòng lines.push(...) của mục Blind / OOB trong template console."""
    for line in web_ui._CONSOLES_HTML.splitlines():
        if "## Blind / OOB verification" in line:
            return line.strip()
    raise AssertionError("không tìm thấy dòng export Blind / OOB trong template")


def test_export_md_dns_oob_branch() -> None:
    """Template phải có nhánh b.kind === "dns_oob" in đúng dns_name."""
    line = _extract_export_md_line()
    assert 'b.kind === "dns_oob"' in line
    assert '"HIT " + b.dns_name' in line


def test_export_md_dns_oob_renders_hit_and_no_hit() -> None:
    """Chạy thật biểu thức map() của export bằng node: hit DNS OOB in
    'HIT <dns_name>', không hit in 'no hit', không có 'undefined'."""
    node = shutil.which("node")
    if node is None:
        pytest.skip("node không có trên máy này")
    line = _extract_export_md_line()
    assert line.startswith("lines.push(")
    driver = (
        "const lines = [];\n"
        "const rep = {blind_oob: [\n"
        "  {kind: 'dns_oob', family: 'SSRF', endpoint: '/x', hit: true, dns_name: 'abc123.oob.lab'},\n"
        "  {kind: 'dns_oob', family: 'XXE', endpoint: '/y', hit: false, dns_name: null},\n"
        "  {kind: 'oob', family: 'SSRF', endpoint: '/z', hit: true, callback_url: 'http://127.0.0.1:9/tok'},\n"
        "  {kind: 'blind', family: 'SQL_INJECTION', endpoint: '/w', confirmed: true, baseline_ms: 120},\n"
        "]};\n"
        + line
        + "\nconsole.log(lines.join('\\n'));\n"
    )
    proc = subprocess.run([node, "-e", driver], capture_output=True, text=True, timeout=30)
    assert proc.returncode == 0, proc.stderr
    out = proc.stdout
    assert "DNS OOB SSRF /x: HIT abc123.oob.lab" in out
    assert "DNS OOB XXE /y: no hit" in out
    assert "OOB SSRF /z: HIT http://127.0.0.1:9/tok" in out
    assert "Blind SQL_INJECTION /w: CONFIRMED" in out
    assert "undefined" not in out


# =============================================================================
# Đợt 3 mục 5: lock refresh 401 — login_attempts + token chỉ đổi khi login mới OK
# =============================================================================

def test_dispatcher_401_refresh_logs_in_once_for_cookie_only_apps() -> None:
    """App chỉ dùng cookie (token luôn None): 2 thread cùng gặp 401 vẫn
    chỉ login lại 1 lần (nhận biết qua login_attempts + logged_in)."""
    login_calls = [0]
    test_calls = [0]

    def _handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/login":
            login_calls[0] += 1
            # Cookie-only: Set-Cookie, không có token JSON.
            return httpx.Response(200, json={}, headers={"Set-Cookie": "sessionid=abc; Path=/"})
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
    assert auth.token is None
    assert auth.logged_in is True


def test_refresh_keeps_old_token_when_login_fails() -> None:
    """refresh() khi login lại thất bại phải giữ nguyên token cũ (không
    xóa trước await) và đánh dấu logged_in False."""
    auth = AuthSession(base_url="http://127.0.0.1:9", login_path="/login", username="u", password="p", proxy_prefix="")
    auth.token = "old-tok"
    auth.logged_in = True

    def _handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, text="no")

    client = httpx.Client(transport=httpx.MockTransport(_handler))
    assert auth.refresh(client) is False
    assert auth.token == "old-tok"
    assert auth.logged_in is False


def test_refresh_updates_token_only_on_successful_login() -> None:
    """Login mới thành công có token -> cập nhật; thành công không token
    (app cookie-only) -> xóa token cũ, không giữ Bearer hết hạn."""
    auth = AuthSession(base_url="http://127.0.0.1:9", login_path="/login", username="u", password="p", proxy_prefix="")
    auth.token = "old-tok"
    auth.logged_in = True

    def _no_token_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={})

    client = httpx.Client(transport=httpx.MockTransport(_no_token_handler))
    assert auth.refresh(client) is True
    assert auth.token is None
    assert auth.logged_in is True

    auth.token = "old-tok"

    def _new_token_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"access_token": "fresh-tok"})

    client2 = httpx.Client(transport=httpx.MockTransport(_new_token_handler))
    assert auth.refresh(client2) is True
    assert auth.token == "fresh-tok"


# =============================================================================
# Đợt 3 mục 6: Recon nhận auth_session_id (crawl dùng chung phiên login)
# =============================================================================

def test_recon_uses_auth_session_when_provided() -> None:
    """POST /api/recon với auth_session_id hợp lệ phải truyền AuthSession +
    cookies vào _synthesize_cases (crawl sau login); session sai -> 401,
    session thuộc target khác -> 400."""
    auth = AuthSession(base_url="http://127.0.0.1:8000", username="u", password="p", token="tok")
    auth.logged_in = True
    sid = "recon-test-sid-round3b"
    web_ui._AUTH_SESSIONS[sid] = {
        "auth": auth,
        "cookies": None,
        "target": "http://127.0.0.1:8000",
        "logged_in": True,
        "created_at": time.monotonic(),
    }
    try:
        with patch.object(web_ui, "_synthesize_cases", return_value=({}, [])) as synth:
            client = TestClient(web_ui.app)
            r = client.post(
                "/api/recon",
                json={"target_url": "http://127.0.0.1:8000", "auth_session_id": sid},
            )
            assert r.status_code == 200
            args = synth.call_args[0]
            assert args[5] is auth
            assert args[6] is None
            # Không có session id -> chạy ẩn danh như cũ (auth None).
            r2 = client.post("/api/recon", json={"target_url": "http://127.0.0.1:8000"})
            assert r2.status_code == 200
            assert synth.call_args[0][5] is None
            # Session id sai -> 401; session thuộc target khác -> 400.
            r3 = client.post(
                "/api/recon",
                json={"target_url": "http://127.0.0.1:8000", "auth_session_id": "nope"},
            )
            assert r3.status_code == 401
            web_ui._AUTH_SESSIONS[sid]["target"] = "http://127.0.0.1:9999"
            r4 = client.post(
                "/api/recon",
                json={"target_url": "http://127.0.0.1:8000", "auth_session_id": sid},
            )
            assert r4.status_code == 400
    finally:
        web_ui._AUTH_SESSIONS.pop(sid, None)


def test_console_recon_shares_login_step_with_attack() -> None:
    """Nút Recon Target và Launch Attack dùng chung helper loginIfNeeded;
    recon gửi auth_session_id lên /api/recon."""
    html = web_ui._CONSOLES_HTML
    assert "async function loginIfNeeded(target_url)" in html
    assert "loginIfNeeded(target_url)" in html
    assert "auth_session_id: authResult.session_id" in html
    # Helper được định nghĩa trước cả 2 nút dùng nó (so với lệnh gán onclick,
    # không phải lần getElementById đầu tiên — setAttackRunning đã chạm
    # btn-recon từ trước).
    assert html.index("async function loginIfNeeded") < html.index('document.getElementById("btn-recon").onclick')
    assert html.index("async function loginIfNeeded") < html.index('document.getElementById("btn-attack").onclick')


# =============================================================================
# Đợt 3 mục 7: crawler stream theo chunk (cap 300 KB không tải hết body)
# =============================================================================

class _CountingByteStream(httpx.SyncByteStream):
    """Stream giả đếm số byte thực sự bị đọc (kéo lazy theo từng chunk)."""

    def __init__(self, data: bytes) -> None:
        self._data = data
        self.bytes_read = 0

    def __iter__(self):
        for i in range(0, len(self._data), 65536):
            chunk = self._data[i:i + 65536]
            self.bytes_read += len(chunk)
            yield chunk

    def close(self) -> None:
        pass


def test_crawler_streaming_stops_at_300kb() -> None:
    """Trang 5 MB: crawler chỉ đọc ~300 KB rồi dừng, không tải hết body."""
    big_html = ("<html><body>" + "x" * 5_000_000 + "</body></html>").encode()
    stream = _CountingByteStream(big_html)

    def _handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, headers={"Content-Type": "text/html"}, stream=stream)

    client = httpx.Client(transport=httpx.MockTransport(_handler))
    crawler = Crawler(base_url="http://127.0.0.1:9", client=client)
    text = crawler._fetch_text("http://127.0.0.1:9/")
    assert text is not None
    assert len(text) == _MAX_FETCH_BYTES
    assert text.startswith("<html><body>")
    # Chỉ đọc ~300 KB + tối đa 1 chunk thừa, không phải 5 MB.
    assert stream.bytes_read <= _MAX_FETCH_BYTES + 65536
    assert stream.bytes_read < len(big_html)


def test_crawler_streaming_caps_js_bundle() -> None:
    """Bundle JS lớn qua _fetch_any_text cũng chỉ đọc tới cap."""
    big_js = b"var x = '" + b"y" * 2_000_000 + b"';"
    stream = _CountingByteStream(big_js)

    def _handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, headers={"Content-Type": "application/javascript"}, stream=stream)

    client = httpx.Client(transport=httpx.MockTransport(_handler))
    crawler = Crawler(base_url="http://127.0.0.1:9", client=client)
    text = crawler._fetch_any_text("http://127.0.0.1:9/app.js")
    assert text is not None
    assert len(text) == _MAX_FETCH_BYTES
    assert stream.bytes_read <= _MAX_FETCH_BYTES + 65536
    assert stream.bytes_read < len(big_js)

# -*- coding: utf-8 -*-
"""Hồi quy + live-test FILE_UPLOAD và BRUTE_FORCE (đợt 2.5 mục 2).

Đợt 2 code đã có nhưng smoke chỉ chạy SSTI + XXE. Hai điểm sửa để
live-test được:
- confirm_exploitation chưa có nhánh BRUTE_FORCE (luôn False) -> thêm:
  response chứa token phiên (access_token/...) thì confirmed=true.
- Synthesizer chọn sai tên field multipart: recon đặt target_params
  ["multipart/form-data"] (mô tả content-type) -> case multipart có
  param_name là chuỗi đó thay vì tên field file thật.
"""
import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ATTACK_LAB_DIR = Path(__file__).resolve().parents[1]
if str(ATTACK_LAB_DIR) not in sys.path:
    sys.path.insert(0, str(ATTACK_LAB_DIR))

from agent.synthesizer import OpenAPIPayloadSynthesizer  # noqa: E402
from agent.tools import confirm_exploitation  # noqa: E402
from runner import run_campaign  # noqa: E402


def _upload_brute_surface() -> dict:
    return {
        "api_title": "Smoke Round 2.5 upload+brute",
        "openapi_version": "3.0.3",
        "target_url": "http://127.0.0.1:18081",
        "endpoints": [
            {
                "description": "Upload a file.",
                "method": "POST",
                "parameters": [],
                "path": "/api/v1/vulnerable/files/upload/",
                "request_body": {
                    "content_type": "multipart/form-data",
                    "fields": [{"field_type": "string", "name": "file", "required": True}],
                    "required": True,
                },
                "requires_auth": False,
                "summary": "File upload",
                "tags": [],
            },
            {
                "description": "Login with username and password.",
                "method": "POST",
                "parameters": [],
                "path": "/api/v1/vulnerable/auth/login/",
                "request_body": {
                    "content_type": "application/json",
                    "fields": [
                        {"example": "admin", "field_type": "string", "name": "username", "required": True},
                        {"example": "password123", "field_type": "string", "name": "password", "required": True},
                    ],
                    "required": True,
                },
                "requires_auth": False,
                "summary": "Login",
                "tags": [],
            },
        ],
    }


def test_confirm_exploitation_brute_force() -> None:
    assert confirm_exploitation("BRUTE_FORCE", "admin123", '{"access_token": "test-token", "token_type": "bearer"}') is True
    assert confirm_exploitation("BRUTE_FORCE", "admin123", '{"data": {"token": "abc"}}') is True
    assert confirm_exploitation("BRUTE_FORCE", "password123", '{"detail": "invalid credentials"}') is False
    assert confirm_exploitation("BRUTE_FORCE", "password123", "") is False


def test_synthesizer_upload_uses_real_file_field() -> None:
    """Case multipart phải có param_name là tên field file, không phải
    chuỗi content-type 'multipart/form-data'."""
    cases = OpenAPIPayloadSynthesizer(_upload_brute_surface()).synthesize_test_cases(campaign="upload")
    assert len(cases) == 1
    case = cases[0]
    assert case["endpoint"] == "/api/v1/vulnerable/files/upload/"
    assert case["request_type"] == "multipart"
    assert case["param_name"] == "file"
    assert case["baseline_payload"] == "pbl6_shell.php"
    assert "PBL6_UPLOAD" in (case.get("upload_content") or "")


def test_synthesizer_brute_variants() -> None:
    cases = OpenAPIPayloadSynthesizer(_upload_brute_surface()).synthesize_test_cases(
        campaign="brute", payload_variants=2
    )
    assert len(cases) == 2
    assert [c["baseline_payload"] for c in cases] == ["password123", "admin123"]
    assert all(c["request_type"] == "json" for c in cases)
    assert all(c["extra_fields"].get("username") == "admin" for c in cases)


class _UploadBruteStubHandler(BaseHTTPRequestHandler):
    """Stub tối thiểu: upload echo canary, login admin/admin123 -> token."""

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length > 0 else b""
        try:
            body_json = json.loads(body) if body else {}
        except Exception:
            body_json = {}
        if self.path.endswith("/api/v1/vulnerable/files/upload/"):
            if b"PBL6_UPLOAD" in body:
                data = json.dumps({"status": "uploaded", "content": "PBL6_UPLOAD"}).encode()
            else:
                data = json.dumps({"status": "uploaded"}).encode()
            status = 200
        elif self.path.endswith("/api/v1/vulnerable/auth/login/"):
            if body_json.get("username") == "admin" and body_json.get("password") == "admin123":
                data = json.dumps({"access_token": "test-token", "token_type": "bearer"}).encode()
                status = 200
            else:
                data = json.dumps({"detail": "invalid credentials"}).encode()
                status = 401
        else:
            data = json.dumps({"detail": "not found"}).encode()
            status = 404
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args) -> None:  # giữ log sạch
        pass


def _run_live(tmp_path: Path, campaign: str, variants: int) -> dict:
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _UploadBruteStubHandler)
    port = srv.server_address[1]
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        surface = _upload_brute_surface()
        surface["target_url"] = f"http://127.0.0.1:{port}"
        surface_path = tmp_path / "surface.json"
        surface_path.write_text(json.dumps(surface), encoding="utf-8")
        return run_campaign(
            mode="live",
            campaign=campaign,
            target=f"http://127.0.0.1:{port}",
            surface=surface_path,
            output=tmp_path / f"report-{campaign}.json",
            payload_variants=variants,
            quiet=True,
        )
    finally:
        srv.shutdown()
        srv.server_close()


def test_upload_live_against_local_stub(tmp_path: Path) -> None:
    report = _run_live(tmp_path, "upload", 1)
    assert len(report["results"]) == 1
    result = report["results"][0]
    assert result["endpoint"] == "/api/v1/vulnerable/files/upload/"
    assert result["exploitation_confirmed"] is True
    assert result["success"] is True
    # PoC không lưu trong pytest (_save_poc_files bỏ qua khi
    # PYTEST_CURRENT_TEST được set) — việc lưu PoC được kiểm chứng ở
    # live smoke với stub thật (poc_file_upload_* trong artifacts/).


def test_brute_live_against_local_stub(tmp_path: Path) -> None:
    report = _run_live(tmp_path, "brute", 2)
    by_payload = {r["baseline_payload"]: r for r in report["results"]}
    assert by_payload["password123"]["success"] is False
    assert by_payload["admin123"]["success"] is True
    assert by_payload["admin123"]["exploitation_confirmed"] is True

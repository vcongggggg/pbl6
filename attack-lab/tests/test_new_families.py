# -*- coding: utf-8 -*-
"""Kiểm thử họ tấn công mới (SSTI/XXE/File Upload/Brute-Force), thư viện
payload nhiều biến thể, tamper mới, xác nhận khai thác và sqlmap.
"""
import sys
from pathlib import Path
from unittest.mock import patch

import httpx

ATTACK_LAB_DIR = Path(__file__).resolve().parents[1]
if str(ATTACK_LAB_DIR) not in sys.path:
    sys.path.insert(0, str(ATTACK_LAB_DIR))

from agent.evasion import EvasionEngine  # noqa: E402
from agent.recon import APIReconAgent  # noqa: E402
from agent.synthesizer import (  # noqa: E402
    CANONICAL_FAMILY_PAYLOADS,
    OpenAPIPayloadSynthesizer,
    get_payload_variants,
)
from agent.tools import confirm_exploitation, needs_exploitation_confirmation  # noqa: E402
from runner import _request_parts_for_payload, filter_test_cases, run_sqlmap_scans  # noqa: E402


def _surface() -> dict:
    return {
        "endpoints": [
            {
                "path": "/api/greet/",
                "method": "GET",
                "potential_vulnerabilities": [
                    {"vuln_type": "SSTI", "target_params": ["name"]},
                    {"vuln_type": "SQL_INJECTION", "target_params": ["q"]},
                ],
                "parameters": [
                    {"name": "name", "location": "query"},
                    {"name": "q", "location": "query"},
                ],
                "request_body": {},
            },
            {
                "path": "/api/xml/parse/",
                "method": "POST",
                "potential_vulnerabilities": [{"vuln_type": "XXE", "target_params": ["data"]}],
                "parameters": [],
                "request_body": {
                    "content_type": "application/json",
                    "fields": [{"name": "data", "field_type": "string"}],
                },
            },
            {
                "path": "/api/files/upload/",
                "method": "POST",
                "potential_vulnerabilities": [{"vuln_type": "FILE_UPLOAD", "target_params": ["file"]}],
                "parameters": [],
                "request_body": {
                    "content_type": "multipart/form-data",
                    "fields": [{"name": "file", "field_type": "string"}],
                },
            },
            {
                "path": "/api/auth/login/",
                "method": "POST",
                "potential_vulnerabilities": [
                    {"vuln_type": "AUTH_BYPASS", "target_params": ["username", "password"]},
                    {"vuln_type": "BRUTE_FORCE", "target_params": ["password"]},
                ],
                "parameters": [],
                "request_body": {
                    "content_type": "application/json",
                    "fields": [
                        {"name": "username", "field_type": "string", "example": "admin"},
                        {"name": "password", "field_type": "string"},
                    ],
                },
            },
        ]
    }


def test_new_families_have_canonical_entries():
    for fam in ("SSTI", "XXE", "FILE_UPLOAD", "BRUTE_FORCE"):
        assert fam in CANONICAL_FAMILY_PAYLOADS
    assert CANONICAL_FAMILY_PAYLOADS["SSTI"]["query"] == "{{7*7}}"
    assert "PBL6_UPLOAD" in CANONICAL_FAMILY_PAYLOADS["FILE_UPLOAD"]["upload_content"]


def test_synthesizer_emits_new_family_cases():
    synth = OpenAPIPayloadSynthesizer(_surface())
    cases = synth.synthesize_test_cases(campaign="all")
    by_family = {}
    for c in cases:
        by_family.setdefault(c["family"], []).append(c)
    assert "SSTI" in by_family
    assert "XXE" in by_family
    assert "FILE_UPLOAD" in by_family
    assert "BRUTE_FORCE" in by_family
    upload = by_family["FILE_UPLOAD"][0]
    assert upload["request_type"] == "multipart"
    assert upload["baseline_payload"] == "pbl6_shell.php"
    assert upload["upload_content"] and "PBL6_UPLOAD" in upload["upload_content"]
    brute = by_family["BRUTE_FORCE"][0]
    assert brute["param_name"] == "password"
    assert brute["extra_fields"].get("username") == "admin"
    assert filter_test_cases("ssti", test_cases=cases)
    assert filter_test_cases("upload", test_cases=cases)
    assert filter_test_cases("brute", test_cases=cases)
    assert filter_test_cases("xxe", test_cases=cases)


def test_payload_library_variants():
    assert get_payload_variants("SQL_INJECTION", "query")[0].startswith("python'")
    assert len(get_payload_variants("SQL_INJECTION", "query")) == 4
    assert get_payload_variants("SSTI", "query") == ["{{7*7}}", "${7*7}", "{{7+7+7+7+7+7+7}}"]
    assert get_payload_variants("FILE_UPLOAD", "multipart")[1] == "pbl6_shell.php.jpg"

    synth = OpenAPIPayloadSynthesizer(_surface())
    one = synth.synthesize_test_cases(campaign="sqli", payload_variants=1)
    greet_one = [c for c in one if c["endpoint"] == "/api/greet/" and c["family"] == "SQL_INJECTION"]
    assert len(greet_one) == 1  # 1 biến thể / (endpoint, param, family)
    three = synth.synthesize_test_cases(campaign="sqli", payload_variants=3)
    sqli = [c for c in three if c["endpoint"] == "/api/greet/" and c["family"] == "SQL_INJECTION"]
    assert len(sqli) == 3
    assert len({c["baseline_payload"] for c in sqli}) == 3


def test_recon_detects_new_indicators():
    spec = {
        "openapi": "3.0.3",
        "info": {"title": "T", "version": "1.0.0"},
        "paths": {
            "/api/greet/": {
                "get": {
                    "parameters": [{"name": "name", "in": "query", "schema": {"type": "string"}}],
                    "responses": {"200": {"description": "OK"}},
                }
            },
            "/api/xml/parse/": {
                "post": {
                    "requestBody": {
                        "content": {
                            "application/xml": {
                                "schema": {"type": "object", "properties": {"data": {"type": "string"}}}
                            }
                        }
                    },
                    "responses": {"200": {"description": "OK"}},
                }
            },
            "/api/files/upload/": {
                "post": {
                    "requestBody": {
                        "content": {"multipart/form-data": {"schema": {"type": "object"}}}
                    },
                    "responses": {"200": {"description": "OK"}},
                }
            },
            "/api/auth/login/": {
                "post": {
                    "requestBody": {
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": {
                                        "username": {"type": "string"},
                                        "password": {"type": "string"},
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
    with patch.object(APIReconAgent, "_http_get_json", return_value=spec):
        report = APIReconAgent(target_base_url="http://127.0.0.1:8000").run()
    vulns = {ep["path"]: {v["vuln_type"] for v in ep["potential_vulnerabilities"]} for ep in report.to_dict()["endpoints"]}
    assert "SSTI" in vulns["/api/greet/"]
    assert "XXE" in vulns["/api/xml/parse/"]
    assert "FILE_UPLOAD" in vulns["/api/files/upload/"]
    assert "BRUTE_FORCE" in vulns["/api/auth/login/"]
    assert "AUTH_BYPASS" in vulns["/api/auth/login/"]


def test_tamper_catalog_covers_new_families():
    engine = EvasionEngine()
    for fam in ("SSTI", "XXE", "FILE_UPLOAD", "BRUTE_FORCE", "SSRF"):
        assert engine.get_available_techniques(fam), fam
    mutated, tech = engine.mutate("{{7*7}}", "SSTI", technique="ssti_delimiter_swap")
    assert mutated == "${7*7}" and tech == "ssti_delimiter_swap"
    mutated, _ = engine.mutate("pbl6_shell.php", "FILE_UPLOAD", technique="upload_double_extension")
    assert mutated == "pbl6_shell.php.jpg"
    mutated, _ = engine.mutate("http://169.254.169.254/latest/meta-data/", "SSRF", technique="ssrf_decimal_ip")
    assert mutated == "http://2852039166/latest/meta-data/"
    mutated, _ = engine.mutate("password123", "BRUTE_FORCE", technique="brute_case_variant")
    assert mutated == "Password123"


def test_confirm_exploitation_new_families():
    assert needs_exploitation_confirmation("SSTI") is True
    assert needs_exploitation_confirmation("XXE") is True
    assert needs_exploitation_confirmation("FILE_UPLOAD") is True
    assert needs_exploitation_confirmation("BRUTE_FORCE") is False
    # SSTI: 49 xuất hiện, template không bị echo nguyên văn -> confirmed.
    assert confirm_exploitation("SSTI", "{{7*7}}", "Hello 49!") is True
    assert confirm_exploitation("SSTI", "{{7*7}}", "Hello {{7*7}}!") is False
    assert confirm_exploitation("SSTI", "${7*7}", "result: 49") is True
    # XXE: đọc được /etc/passwd thật.
    assert confirm_exploitation("XXE", '<?xml?><!ENTITY xxe SYSTEM "file:///etc/passwd">', "root:x:0:0:root") is True
    assert confirm_exploitation("XXE", "xxe", "no file here") is False
    # Upload: canary trong nội dung file xuất hiện ở response.
    assert confirm_exploitation("FILE_UPLOAD", "pbl6_shell.php", '{"file": "ok", "content": "PBL6_UPLOAD"}') is True
    assert confirm_exploitation("FILE_UPLOAD", "pbl6_shell.php", '{"file": "ok"}') is False


def test_request_parts_multipart_upload():
    case = {
        "endpoint": "/api/files/upload/",
        "method": "POST",
        "family": "FILE_UPLOAD",
        "param_name": "file",
        "request_type": "multipart",
        "extra_fields": {"note": "x"},
        "upload_content": '<?php echo "PBL6_UPLOAD"; ?>',
        "upload_content_type": "application/octet-stream",
    }
    path, params, json_data, form_data, files, content, headers = _request_parts_for_payload(case, "pbl6_shell.php.jpg")
    assert path == "/api/files/upload/"
    assert params is None and json_data is None
    assert content is None and headers is None
    assert form_data == {"note": "x"}
    assert files["file"][0] == "pbl6_shell.php.jpg"
    assert "PBL6_UPLOAD" in files["file"][1]
    assert files["file"][2] == "application/octet-stream"


def test_dispatcher_sends_multipart_file():
    from agent.tools import HttpDispatcher

    seen: dict[str, str] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["content_type"] = request.headers.get("content-type", "")
        seen["body"] = request.read().decode("utf-8", errors="ignore")
        return httpx.Response(200, json={"ok": True, "content": "PBL6_UPLOAD"})

    client = httpx.Client(transport=httpx.MockTransport(handler), timeout=5.0)
    dispatcher = HttpDispatcher(base_url="http://localhost:8000", client=client)
    result = dispatcher.dispatch(
        "POST",
        "/api/files/upload/",
        files={"file": ("pbl6_shell.php", '<?php echo "PBL6_UPLOAD"; ?>', "application/octet-stream")},
    )
    assert result.status_code == 200
    assert "multipart/form-data" in seen["content_type"]
    assert "pbl6_shell.php" in seen["body"]
    assert "PBL6_UPLOAD" in seen["body"]


class _FakeSqlmap:
    def __init__(self, api_url: str = "") -> None:
        self.api_url = api_url
        self.calls: list[str] = []

    def create_task(self):
        self.calls.append("create")
        return "task-1"

    def start_scan(self, task_id, target_url, options=None, tamper=None):
        self.calls.append(f"start:{target_url}")
        self.started = {"task_id": task_id, "url": target_url, "options": options}
        return True

    def get_scan_status(self, task_id):
        return {"status": "terminated", "success": True}

    def get_scan_data(self, task_id):
        return {"data": [{"type": "boolean-based blind", "title": "MySQL boolean-based blind"}], "success": True}

    def delete_task(self, task_id):
        self.calls.append("delete")
        return True

    def close(self):
        pass


def test_run_sqlmap_scans_with_fake_wrapper():
    cases = [
        {
            "endpoint": "/api/books/search/",
            "method": "GET",
            "family": "SQL_INJECTION",
            "campaign": "sqli",
            "param_name": "q",
            "request_type": "query",
            "baseline_payload": "' OR 1=1--",
            "extra_fields": {},
        },
        {
            "endpoint": "/api/reviews/",
            "method": "POST",
            "family": "XSS",
            "campaign": "xss",
            "param_name": "comment",
            "request_type": "json",
            "baseline_payload": "<script>alert(1)</script>",
            "extra_fields": {},
        },
    ]
    results = run_sqlmap_scans(cases, "http://localhost:8000", wrapper_cls=_FakeSqlmap, timeout_s=1.0)
    assert len(results) == 1  # chỉ case SQLi được quét, XSS bị bỏ qua
    entry = results[0]
    assert entry["status"] == "terminated"
    assert entry["findings"][0]["type"] == "boolean-based blind"
    assert "q=" in entry["url"] and "8000" in entry["url"]


class _UnreachableSqlmap:
    def __init__(self, api_url: str = "") -> None:
        pass

    def create_task(self):
        return None

    def delete_task(self, task_id):
        return False

    def close(self):
        pass


def test_run_sqlmap_scans_unreachable_daemon_skips_gracefully():
    cases = [
        {
            "endpoint": "/api/books/search/",
            "method": "GET",
            "family": "SQL_INJECTION",
            "campaign": "sqli",
            "param_name": "q",
            "request_type": "query",
            "baseline_payload": "' OR 1=1--",
            "extra_fields": {},
        }
    ]
    results = run_sqlmap_scans(cases, "http://localhost:8000", wrapper_cls=_UnreachableSqlmap, timeout_s=1.0)
    assert len(results) == 1
    assert "unreachable" in results[0]["error"]


def test_poc_generator_multipart_upload():
    from agent.poc_generator import PoCGenerator

    curl = PoCGenerator.generate_curl_command(
        method="POST",
        url="http://localhost:8000/api/proxy/api/files/upload/",
        payload="pbl6_shell.php.jpg",
        param_name="file",
        request_type="multipart",
    )
    assert "-F" in curl
    assert "pbl6_shell.php.jpg" in curl
    assert "PBL6_UPLOAD" in curl
    assert "--data-urlencode" not in curl

    script = PoCGenerator.generate_python_script(
        method="POST",
        url="http://localhost:8000/api/proxy/api/files/upload/",
        payload="pbl6_shell.php.jpg",
        param_name="file",
        request_type="multipart",
    )
    assert 'kwargs["files"]' in script
    assert "PBL6_UPLOAD" in script
    assert "application/octet-stream" in script

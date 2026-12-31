"""Test adapter công cụ ngoài của Red Team Studio (parser, missing, redaction,
fake binary end-to-end, API status/run, store report redaction)."""

from __future__ import annotations

import json
import stat
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

_ATTACK_LAB = Path(__file__).resolve().parents[1]
if str(_ATTACK_LAB) not in sys.path:
    sys.path.insert(0, str(_ATTACK_LAB))

import web_ui  # noqa: E402
from agent import external_tools as ext  # noqa: E402
from agent import store as store_mod  # noqa: E402
from agent.store import RunStore, save_report_files  # noqa: E402


def test_parse_nuclei_jsonl() -> None:
    text = json.dumps({
        "template-id": "exposed-panel",
        "info": {"name": "Exposed Panel", "severity": "medium", "tags": ["exposure"]},
        "matched-at": "http://127.0.0.1:8000/api/proxy/admin",
        "type": "http",
    })
    findings = ext.parse_nuclei_jsonl(text + "\nnot-json\n")
    assert len(findings) == 1
    assert findings[0]["severity"] == "MEDIUM"
    assert findings[0]["endpoint"] == "/api/proxy/admin"
    assert findings[0]["confirmed"] is False  # finding ngoài không tự tính bypass


def test_parse_ffuf_and_katana_endpoints() -> None:
    ffuf = json.dumps({"results": [
        {"url": "http://127.0.0.1:5000/api/users", "status": 200},
        {"url": "http://127.0.0.1:5000/admin", "status": 403},
    ]})
    assert ext.parse_ffuf_json(ffuf) == ["/admin", "/api/users"]
    katana = "\n".join([
        json.dumps({"request": {"endpoint": "http://127.0.0.1:5000/api/books/search/?q=a"}}),
        "http://127.0.0.1:5000/login",
    ])
    assert ext.parse_katana_jsonl(katana) == ["/api/books/search/?q=a", "/login"]


def test_parse_dalfox_and_interactsh() -> None:
    dalfox = json.dumps({"url": "http://127.0.0.1:8000/search?q=x", "param": "q",
                         "payload": "<svg onload=alert(1)>", "severity": "high"})
    findings = ext.parse_dalfox_output(dalfox)
    assert findings[0]["family"] == "XSS"
    assert findings[0]["evidence"]["param"] == "q"
    oob = json.dumps({"protocol": "dns", "remote-address": "127.0.0.1", "timestamp": "t"})
    hits = ext.parse_interactsh_jsonl(oob)
    assert hits[0]["confirmed"] is True
    assert hits[0]["family"] == "OOB_DNS"


def test_missing_tool_returns_hint_not_crash(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("RED_TOOL_NUCLEI_PATH", "/nonexistent/nuclei-xyz")
    result = ext.run_external_tool("nuclei", "http://127.0.0.1:8000")
    assert result["status"] == "missing"
    assert "go install" in result["error"]


def test_redact_text_hides_secrets() -> None:
    raw = "curl -H 'Authorization: Bearer abcdef123456' -d password=hunter2secret http://x"
    out = ext.redact_text(raw)
    assert "abcdef123456" not in out
    assert "hunter2secret" not in out


def _fake_python_cli(tmp_path: Path, name: str, py_body: str) -> Path:
    """Tạo binary giả bằng Python chạy được trên cả Windows (.cmd) lẫn POSIX."""
    if sys.platform == "win32":
        py_file = tmp_path / f"{name}_impl.py"
        py_file.write_text(py_body, encoding="utf-8")
        cmd_file = tmp_path / f"{name}.cmd"
        cmd_file.write_text(
            f'@echo off\r\n"{sys.executable}" "{py_file}" %*\r\n',
            encoding="utf-8",
        )
        return cmd_file
    path = tmp_path / name
    path.write_text("#!/usr/bin/env python3\n" + py_body, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IEXEC)
    return path


def test_run_nuclei_with_fake_binary(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Binary giả: ghi 1 finding JSONL vào file sau cờ -o, in version khi -version.
    py_body = (
        "import json, pathlib, sys\n"
        "args = sys.argv[1:]\n"
        "if args and args[0] == '-version':\n"
        "    print('nuclei 3.0.0-fake')\n"
        "    sys.exit(0)\n"
        "out = ''\n"
        "for i, a in enumerate(args):\n"
        "    if a == '-o' and i + 1 < len(args):\n"
        "        out = args[i + 1]\n"
        "if out:\n"
        "    row = {'template-id': 't1', 'info': {'name': 'Fake', 'severity': 'high', 'tags': ['misconfig']}, 'matched-at': 'http://127.0.0.1:8000/admin'}\n"
        "    pathlib.Path(out).write_text(json.dumps(row) + '\\n', encoding='utf-8')\n"
    )
    fake = _fake_python_cli(tmp_path, "nuclei", py_body)
    monkeypatch.setenv("RED_TOOL_NUCLEI_PATH", str(fake))
    result = ext.run_external_tool(
        "nuclei", "http://127.0.0.1:8000",
        endpoints=["/api/v1/vulnerable/users/list/"],
        headers={"Authorization": "Bearer abcdef123456"},
    )
    assert result["status"] == "ok"
    assert len(result["findings"]) == 1
    assert "abcdef123456" not in " ".join(result["command_redacted"])


def test_tools_status_and_run_api(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("RED_API_KEY", raising=False)
    monkeypatch.setenv("RED_WEB_HOST", "127.0.0.1")
    client = TestClient(web_ui.app)
    resp = client.get("/api/tools/status")
    assert resp.status_code == 200
    tools = {t["tool"] for t in resp.json()["tools"]}
    assert {"nuclei", "ffuf", "katana", "dalfox", "schemathesis", "interactsh", "sqlmap"} <= tools

    monkeypatch.setenv("RED_TOOL_FFUF_PATH", "/nonexistent/ffuf-xyz")
    resp = client.post("/api/tools/run", json={
        "target_url": "http://127.0.0.1:5000", "tools": ["ffuf"],
    })
    assert resp.status_code == 200
    assert resp.json()["results"][0]["status"] == "missing"


def test_studio_html_has_external_tools_panel() -> None:
    html = web_ui._CONSOLES_HTML
    assert "Công cụ chuẩn ngành" in html
    assert 'id="btn-tools-run"' in html
    assert "/api/tools/status" in html
    assert "external_tools: selectedExternalTools()" in html
    # Inspector đọc đúng tên trường probe_event của server.
    assert "p.payload_sent" in html
    assert "p.body_preview" in html
    assert "p.q_ranking" in html


def test_store_report_redacts_poc_and_cases(tmp_path: Path) -> None:
    store = RunStore(tmp_path / "runs.db")
    run_id = store.create_run(
        {"campaign": "all", "mode": "dqn", "target_url": "http://127.0.0.1:8000"},
        [{"endpoint": "/x", "extra_fields": {"password": "hunter2secret"}}],
    )
    store.save_finding(run_id, {
        "finding_id": "f1", "family": "SQLI", "severity": "MEDIUM",
        "endpoint": "/x", "method": "GET", "verdict": "PASSED_WAF",
        "confirmed": False, "title": "t",
        "evidence": {"authorization": "Bearer abcdef123456"},
        "poc_curl": "curl -d password=hunter2secret http://x",
    })
    store.save_finding(run_id, {
        "finding_id": "f2", "family": "XSS", "severity": "CRITICAL",
        "endpoint": "/y", "method": "GET", "verdict": "EXPLOITED",
        "confirmed": True, "title": "t2", "evidence": {}, "poc_curl": "",
    })
    doc = store.load_run(run_id)
    store.close()
    assert doc is not None
    # Severity cao nhất đứng trước (không xếp theo alphabet).
    assert doc["findings"][0]["severity"] == "CRITICAL"
    paths = save_report_files(doc, tmp_path / "reports")
    md = Path(paths["md"]).read_text(encoding="utf-8")
    js = Path(paths["json"]).read_text(encoding="utf-8")
    assert "hunter2secret" not in md
    assert "hunter2secret" not in js
    assert "abcdef123456" not in js


def test_parse_sqlmap_output() -> None:
    text = """
Parameter: q (GET)
    Type: boolean-based blind
    Title: AND boolean-based blind - WHERE or HAVING clause
    Payload: q=test' AND 1234=1234 AND 'x'='x
    Type: UNION query
    Title: Generic UNION query (NULL) - 3 columns
    Payload: q=test' UNION ALL SELECT NULL,NULL,CONCAT(0x71)--
back-end DBMS: PostgreSQL
"""
    findings = ext.parse_sqlmap_output(text, "http://127.0.0.1:5000/api/books/search/?q=test")
    assert len(findings) == 1
    assert findings[0]["family"] == "SQLI"
    assert findings[0]["confirmed"] is True
    assert findings[0]["evidence"]["param"] == "q"
    assert findings[0]["evidence"]["dbms"] == "PostgreSQL"
    assert ext.parse_sqlmap_output("all tested parameters do not appear to be injectable") == []


class _FakeProc:
    returncode = None
    def poll(self): return None
    def terminate(self): self.returncode = 0
    def wait(self, timeout=None): return 0
    def kill(self): self.returncode = -9


def _fake_zap_api_factory(calls, *, spider_status="100", fail=False):
    def api(base, key, path, params=None, timeout_s=10):
        calls.append((path, dict(params or {}), key))
        if fail and "version" in path:
            raise ConnectionError("refused")
        if "version" in path:
            return {"version": "2.17.1"}
        if path.endswith("/action/scan/"):
            return {"scan": "1"}
        if "spider/view/status" in path:
            return {"status": spider_status}
        if "ascan/view/status" in path:
            return {"status": "100"}
        if "core/view/alerts" in path:
            return {"alerts": [
                {"pluginId": "40012", "name": "Cross Site Scripting (Reflected)", "risk": "High",
                 "confidence": "Medium", "url": "http://127.0.0.1:5000/search?q=x", "param": "q",
                 "evidence": "api.key=should-not-leak", "solution": "Encode output", "cweid": "79"},
                {"pluginId": "10038", "name": "CSP Header Not Set", "risk": "Medium",
                 "url": "http://127.0.0.1:5000/", "solution": "Set CSP"},
            ]}
        return {"Result": "OK"}
    return api


def test_parse_zap_alerts() -> None:
    findings = ext.parse_zap_alerts([{"pluginId": "40018", "name": "SQL Injection", "risk": "High",
                                      "url": "http://127.0.0.1:5000/s?q=1", "param": "q"}])
    assert findings[0]["severity"] == "HIGH" and findings[0]["confirmed"] is False
    assert findings[0]["verdict"] == "EXTERNAL_FINDING" and findings[0]["endpoint"] == "/s?q=1"


def test_run_zap_fake_api_end_to_end() -> None:
    calls: list = []
    seen: dict = {}
    def starter(binary, port, key):
        seen["key"] = key
        return _FakeProc()
    result = ext.run_zap("http://127.0.0.1:5000/", headers={"Authorization": "Bearer tok"},
                         timeout_s=30, _api=_fake_zap_api_factory(calls), _starter=starter, _poll_s=0.01)
    assert result["status"] == "ok" and len(result["findings"]) == 2
    paths = [c[0] for c in calls]
    assert "/JSON/spider/action/scan/" in paths and "/JSON/ascan/action/scan/" in paths
    assert "/JSON/core/action/shutdown/" in paths  # tat daemon sach
    blob = json.dumps(result)
    assert seen["key"] not in blob and "should-not-leak" not in blob
    assert "api.key=<redacted>" in " ".join(result["command_redacted"])


def test_run_zap_daemon_fail_and_timeout() -> None:
    calls: list = []
    result = ext.run_zap("http://127.0.0.1:5000/", timeout_s=10,
                         _api=_fake_zap_api_factory(calls, fail=True),
                         _starter=lambda b, p, k: _FakeProc(), _poll_s=0.01)
    assert result["status"] == "timeout"
    calls2: list = []
    result2 = ext.run_zap("http://127.0.0.1:5000/", timeout_s=10,
                          _api=_fake_zap_api_factory(calls2, spider_status="50"),
                          _starter=lambda b, p, k: _FakeProc(), _poll_s=0.01)
    assert result2["status"] == "timeout" and "spider" in result2["error"]


def test_zap_runnable_in_statuses() -> None:
    zap = [t for t in ext.tool_statuses(probe_versions=False) if t["tool"] == "zap"][0]
    assert zap["runnable"] is True and zap["stage"] == "scan"


def test_nuclei_profile_templates_and_argv(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert ext.nuclei_templates("safe") == [
        "http/exposures/", "http/misconfiguration/", "http/technologies/",
    ]
    full = ext.nuclei_templates("full")
    assert "http/vulnerabilities/" in full and "http/cves/" in full
    argv_file = tmp_path / "argv.txt"
    py_body = (
        f"import pathlib, sys\n"
        f"pathlib.Path({str(argv_file)!r}).write_text('\\n'.join(sys.argv[1:]) + '\\n', encoding='utf-8')\n"
    )
    fake = _fake_python_cli(tmp_path, "nuclei", py_body)
    monkeypatch.setenv("RED_TOOL_NUCLEI_PATH", str(fake))
    result = ext.run_external_tool("nuclei", "http://127.0.0.1:8000", profile="full")
    argv = argv_file.read_text(encoding="utf-8")
    assert "http/cves/" in argv and "-rl\n50\n" in argv  # trần rate giữ nguyên ở full
    assert result["profile"] == "full"
    assert "0 findings" in result["note"]  # giải thích thay vì trông như lỗi hiển thị


def test_select_scan_targets_prefers_query_params() -> None:
    urls = ext.select_scan_targets("http://127.0.0.1:8000", [
        "/admin", "/api/books/search/?q=test", "/login", "/api/users/?id=1",
    ], limit=2)
    assert urls[0].endswith("/api/books/search/?q=test")
    assert all("?" in u for u in urls)
    # Không có URL tham số: gắn q=test vào path đáng ngờ nhất.
    assert ext.select_scan_targets("http://127.0.0.1:8000", ["/about", "/search"])[0].endswith("/search?q=test")


def test_dalfox_sqlmap_full_profile_argv_and_note(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    argv_file = tmp_path / "dalfox-argv.txt"
    py_dal = (
        f"import pathlib, sys\n"
        f"pathlib.Path({str(argv_file)!r}).write_text('\\n'.join(sys.argv[1:]) + '\\n', encoding='utf-8')\n"
    )
    fake = _fake_python_cli(tmp_path, "dalfox", py_dal)
    monkeypatch.setenv("RED_TOOL_DALFOX_PATH", str(fake))
    result = ext.run_external_tool(
        "dalfox", "http://127.0.0.1:8000", profile="full",
        endpoints=["/admin", "/search?q=test"],
    )
    argv = argv_file.read_text(encoding="utf-8")
    assert "--deep-dom" in argv and "/search?q=test" in argv and "/admin" not in argv
    assert result["scanned_targets"] and "Dalfox đã chạy thật" in result["note"]

    argv_file2 = tmp_path / "sqlmap-argv.txt"
    py_sql = (
        f"import pathlib, sys\n"
        f"pathlib.Path({str(argv_file2)!r}).write_text('\\n'.join(sys.argv[1:]) + '\\n', encoding='utf-8')\n"
        f"print('not injectable')\n"
    )
    fake2 = _fake_python_cli(tmp_path, "sqlmap", py_sql)
    monkeypatch.setenv("RED_TOOL_SQLMAP_PATH", str(fake2))
    result2 = ext.run_external_tool(
        "sqlmap", "http://127.0.0.1:5000", profile="full",
        endpoints=["/api/books/search/?q=test"],
    )
    argv2 = argv_file2.read_text(encoding="utf-8")
    assert "--level\n2\n" in argv2 and "--risk\n2\n" in argv2
    assert "sqlmap đã chạy thật" in result2["note"]


def test_interactsh_session_callback_simulated(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Binary giả: ghi payload domain + 1 callback DNS vào file output rồi chờ bị dừng.
    py_body = (
        "import json, pathlib, sys, time\n"
        "args = sys.argv[1:]\n"
        "out = psf = ''\n"
        "for i, a in enumerate(args):\n"
        "    if a == '-o' and i + 1 < len(args):\n"
        "        out = args[i + 1]\n"
        "    if a == '-psf' and i + 1 < len(args):\n"
        "        psf = args[i + 1]\n"
        "if psf:\n"
        "    pathlib.Path(psf).write_text('abc123.oast.example\\n', encoding='utf-8')\n"
        "if out:\n"
        "    pathlib.Path(out).write_text(json.dumps({'protocol': 'dns', 'remote-address': '127.0.0.1', 'timestamp': 't'}) + '\\n', encoding='utf-8')\n"
        "time.sleep(30)\n"
    )
    fake = _fake_python_cli(tmp_path, "interactsh-client", py_body)
    monkeypatch.setenv("RED_TOOL_INTERACTSH_PATH", str(fake))
    session = ext.InteractshSession()
    assert session.start(wait_payload_s=5) is True
    assert session.payload_url == "https://abc123.oast.example"
    assert session.callback_url("tok1") == "https://abc123.oast.example/tok1"
    result = session.collect()
    assert len(result["findings"]) == 1
    assert result["findings"][0]["family"] == "OOB_DNS"
    assert result["findings"][0]["confirmed"] is True


def test_compare_discovery_and_report_section(tmp_path: Path) -> None:
    cmp_row = ext.compare_discovery(
        ["/admin", "/api/users", "/login"], ["/login", "/api/users"],
    )
    assert cmp_row["origin_count"] == 3 and cmp_row["waf_count"] == 2
    assert cmp_row["only_origin"] == ["/admin"]
    assert cmp_row["hidden_by_waf_pct"] == 33.3
    paths = save_report_files({
        "run_id": "cmp1", "target_url": "http://127.0.0.1:8000",
        "summary": {"discovery_compare": {"katana": cmp_row}},
        "findings": [], "steps": [],
    }, tmp_path / "reports")
    md = Path(paths["md"]).read_text(encoding="utf-8")
    assert "Đối chiếu trinh sát" in md and "/admin" in md


def test_redact_text_reused_from_store() -> None:
    assert ext.redact_text is store_mod.redact_text


def test_tools_run_rejects_cross_target_auth_session(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("RED_API_KEY", raising=False)
    monkeypatch.setenv("RED_WEB_HOST", "127.0.0.1")
    import time

    from agent.tools import AuthSession

    sid = "test-cross-target-sid"
    with web_ui._AUTH_SESSIONS_LOCK:
        web_ui._AUTH_SESSIONS[sid] = {
            "auth": AuthSession(base_url="http://127.0.0.1:8000", token="tok-secret"),
            "cookies": None,
            "target": "http://127.0.0.1:8000",
            "logged_in": True,
            "created_at": time.monotonic(),
        }
    try:
        client = TestClient(web_ui.app)
        resp = client.post("/api/tools/run", json={
            "target_url": "http://127.0.0.1:5000",
            "tools": ["ffuf"],
            "auth_session_id": sid,
        })
        assert resp.status_code == 400
    finally:
        with web_ui._AUTH_SESSIONS_LOCK:
            web_ui._AUTH_SESSIONS.pop(sid, None)


def test_run_sqlmap_skips_when_no_parameterized_endpoints(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ext, "find_tool", lambda tool: "sqlmap" if tool == "sqlmap" else None)
    result = ext.run_sqlmap("http://example.com", endpoints=["/health", "/about"])
    assert result["status"] == "skipped"
    assert result["findings"] == []
    assert result["endpoints"] == []


def test_run_sqlmap_unique_finding_ids_and_preserves_earlier_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    sqli_out = (
        "Parameter: q (GET)\n"
        "    Type: boolean-based blind\n"
        "    Title: AND boolean-based blind\n"
        "    Payload: q=test' AND 1=1--\n"
        "back-end DBMS: SQLite\n"
    )
    monkeypatch.setattr(ext, "find_tool", lambda tool: "sqlmap" if tool == "sqlmap" else None)

    # Case A: 2 URLs both vulnerable on ?q= -> distinct finding_ids, both kept in SQLite.
    monkeypatch.setattr(ext, "_run_argv", lambda argv, timeout_s: (0, sqli_out, "", False))
    res_ok = ext.run_sqlmap("http://127.0.0.1:5000", endpoints=["/a?q=1", "/b?q=2"])
    assert res_ok["status"] == "ok"
    assert len(res_ok["findings"]) == 2
    fids = [f["finding_id"] for f in res_ok["findings"]]
    assert len(set(fids)) == 2
    store = RunStore(tmp_path / "sqlmap_runs.db")
    run_id = store.create_run({"campaign": "sqli", "mode": "dqn", "target_url": "http://127.0.0.1:5000"}, [])
    for f in res_ok["findings"]:
        store.save_finding(run_id, f)
    doc = store.load_run(run_id)
    store.close()
    assert doc is not None
    assert len(doc["findings"]) == 2

    # Case B: URL #1 fails (rc=2, stderr="boom"), URL #2 succeeds (rc=0, empty) -> error preserved.
    calls = [(2, "", "boom url1 failed", False), (0, "", "", False)]
    monkeypatch.setattr(ext, "_run_argv", lambda argv, timeout_s: calls.pop(0))
    res_err = ext.run_sqlmap("http://127.0.0.1:5000", endpoints=["/a?q=1", "/b?q=2"])
    assert res_err["status"] == "error"
    assert "boom url1 failed" in res_err["error"]


def test_katana_discovered_endpoints_feed_probe_and_scan_phases(monkeypatch: pytest.MonkeyPatch) -> None:
    from unittest.mock import patch

    import httpx

    monkeypatch.delenv("RED_API_KEY", raising=False)
    monkeypatch.setenv("RED_WEB_HOST", "127.0.0.1")

    initial_cases = [{
        "endpoint": "/api/books/search",
        "method": "GET",
        "family": "SQL_INJECTION",
        "campaign": "sqli",
        "param_name": "q",
        "request_type": "query",
        "baseline_payload": "' OR 1=1--",
        "extra_fields": {},
        "bypass_keywords": [],
    }]
    nuclei_endpoints_seen: list[str] = []

    def _fake_run_external_tool(tool: str, target_url: str, **kwargs):
        if tool == "katana":
            return {
                "tool": "katana",
                "status": "ok",
                "command_redacted": ["katana"],
                "duration_ms": 12.0,
                "findings": [],
                "endpoints": ["/api/v1/hidden/search?q=1", "/static/app.js"],
                "raw_tail": "",
                "error": "",
            }
        if tool == "nuclei":
            nuclei_endpoints_seen.extend(kwargs.get("endpoints") or [])
            return {
                "tool": "nuclei",
                "status": "ok",
                "command_redacted": ["nuclei"],
                "duration_ms": 8.0,
                "findings": [],
                "endpoints": [],
                "raw_tail": "",
                "error": "",
            }
        raise AssertionError(f"Unexpected tool: {tool}")

    requested_urls: list[str] = []

    class _FakeAsyncClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, exc_type, exc, tb):
            return False

        async def request(self, method, url, **kwargs):
            requested_urls.append(str(url))
            return httpx.Response(200, text='{"ok": true}', headers={"content-type": "application/json"})

    client = TestClient(web_ui.app)
    with (
        patch.object(
            web_ui,
            "_synthesize_cases",
            return_value=(
                {
                    "target_url": "http://127.0.0.1:8000",
                    "spec_source": "mock_openapi",
                    "endpoints_discovered": 1,
                    "cases_synthesized": 1,
                    "used_fallback": False,
                    "endpoints": [],
                },
                initial_cases,
            ),
        ),
        patch.object(web_ui, "run_external_tool", side_effect=_fake_run_external_tool),
        patch.object(web_ui.httpx, "AsyncClient", _FakeAsyncClient),
    ):
        tok = client.post("/api/attack/token", json={
            "target_url": "http://127.0.0.1:8000",
            "strategy": "static",
            "campaign": "sqli",
            "max_cases": 1,
            "external_tools": ["katana", "nuclei"],
        })
        assert tok.status_code == 200, tok.text
        stream = client.get(f"/api/attack/stream?stream_token={tok.json()['stream_token']}")
        assert stream.status_code == 200

    assert "/api/v1/hidden/search?q=1" in nuclei_endpoints_seen
    assert "/static/app.js" not in nuclei_endpoints_seen
    assert any("/api/v1/hidden/search" in u for u in requested_urls)

    steps = []
    for block in stream.text.strip().split("\n\n"):
        lines = block.splitlines()
        if any(ln == "event: step" for ln in lines):
            data_ln = next(ln[5:].strip() for ln in lines if ln.startswith("data:"))
            steps.append(json.loads(data_ln))
    assert any(
        s.get("stage") == "probe" and (s.get("input") or {}).get("discovered_by") == "katana"
        for s in steps
    )


def test_redact_text_hides_json_and_escaped_json_secrets() -> None:
    plain = "curl -H 'Authorization: Bearer abc123' -d password=hunter2secret http://127.0.0.1"
    red_plain = ext.redact_text(plain)
    assert "abc123" not in red_plain
    assert "hunter2secret" not in red_plain

    js = '{"access_token": "tok_secret_987", "token": "jwt_xyz_456", "msg": "invalid token error"}'
    red_js = ext.redact_text(js)
    assert "tok_secret_987" not in red_js
    assert "jwt_xyz_456" not in red_js
    assert "invalid token error" in red_js

    escaped = r'{\"password\": \"p@ss_escaped\", \"access_token\": \"tok_esc_1\"}'
    red_esc = ext.redact_text(escaped)
    assert "p@ss_escaped" not in red_esc
    assert "tok_esc_1" not in red_esc


def test_extract_version_line_skips_warnings_and_banners() -> None:
    nuclei_err = (
        "WARNING: sonic/ast only supports amd64\n"
        "[\x1b[34mINF\x1b[0m] Nuclei Engine Version: v3.11.1\n"
        "[\x1b[34mINF\x1b[0m] Nuclei Config Directory: C:\\Users\\x\n"
    )
    assert ext._extract_version_line("", nuclei_err) == "[INF] Nuclei Engine Version: v3.11.1"

    katana_err = (
        "   __        __\n"
        "  / /_____ _/ /____\n"
        "/_/\\_\\\\_,_/\\__/\\_,_/\n"
        "\t\tprojectdiscovery.io\n\n"
        "[\x1b[34mINF\x1b[0m] Current version: v1.9.0\n"
    )
    assert ext._extract_version_line("", katana_err) == "[INF] Current version: v1.9.0"

    sqlmap_out = "1.10.12#pip\n\nPress Enter to continue...\n[06:54:16] [ERROR] exit\n"
    assert ext._extract_version_line(sqlmap_out, "") == "1.10.12#pip"

    assert ext._extract_version_line("nuclei 3.0.0-fake\n", "") == "nuclei 3.0.0-fake"


def test_zap_discovery_override_and_version_parse(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fake_zap = tmp_path / "zap.bat"
    fake_zap.write_text("@echo off\r\necho 2.17.1\r\n", encoding="utf-8")
    monkeypatch.setenv("RED_TOOL_ZAP_PATH", str(fake_zap))
    assert ext.find_tool("zap") == str(fake_zap)
    zap_out = (
        "C:\\Program Files\\ZAP\\Zed Attack Proxy>java -Xmx512m -jar zap-2.17.1.jar -version\n"
        "2.17.1\n"
    )
    assert ext._extract_version_line(zap_out, "") == "C:\\Program Files\\ZAP\\Zed Attack Proxy>java -Xmx512m -jar zap-2.17.1.jar -version" or "2.17.1" in ext._extract_version_line(zap_out, "")
    assert ext._extract_version_line("2.17.1\n", "") == "2.17.1"

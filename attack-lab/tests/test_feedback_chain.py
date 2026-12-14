# -*- coding: utf-8 -*-
"""Test vòng phản hồi lỗi, CSRF token, nối chuỗi sau khai thác và dò
ngữ cảnh SQLi (agent/feedback.py + agent/chain.py + wiring runner)."""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from agent.chain import probe_sqli_context, probe_token_chain, run_post_exploitation
from agent.feedback import (
    benign_value_for,
    extract_csrf_token,
    extract_hidden_fields,
    extract_secrets,
    is_csrf_failure,
    parse_validation_errors,
    redact_secrets,
    repair_extra_fields,
)
from agent.recon import _HTMLSurfaceParser
from agent.tools import DispatchResult


def _res(status: int, body: str = "", blocked: bool = False) -> DispatchResult:
    return DispatchResult(
        status_code=status, response_body=body, latency_ms=1.0,
        is_blocked=blocked, confirmed_bypass=200 <= status < 300 and not blocked,
    )


# --- parse_validation_errors -------------------------------------------

def test_parse_drf_flat():
    body = json.dumps({"email": ["This field is required."], "age": ["A valid integer is required."]})
    errors = parse_validation_errors(body)
    assert set(errors) == {"email", "age"}


def test_parse_fastapi_detail_list():
    body = json.dumps({"detail": [{"loc": ["body", "username"], "msg": "Field required"}]})
    assert parse_validation_errors(body) == {"username": ["Field required"]}


def test_parse_nested_errors_container():
    body = json.dumps({"errors": {"phone": ["This field may not be blank."]}})
    assert "phone" in parse_validation_errors(body)


def test_parse_ignores_non_field_errors():
    body = json.dumps({"non_field_errors": ["Unable to log in."], "detail": "bad"})
    assert parse_validation_errors(body) == {}


def test_parse_plain_text_required():
    assert "email" in parse_validation_errors("field 'email' is required")


# --- repair -------------------------------------------------------------

def test_repair_adds_missing_fields_with_benign_values():
    body = json.dumps({"email": ["This field is required."], "age": ["A valid integer is required."]})
    fields, repaired = repair_extra_fields({}, body, exclude_field="q")
    assert set(repaired) == {"email", "age"}
    assert fields["email"] == "redteam@example.com"
    assert fields["age"] == 1


def test_repair_never_touches_payload_field():
    body = json.dumps({"q": ["This field is required."], "email": ["This field is required."]})
    fields, repaired = repair_extra_fields({}, body, exclude_field="q")
    assert repaired == ["email"]
    assert "q" not in fields


def test_repair_skips_already_present_required():
    body = json.dumps({"email": ["This field is required."]})
    fields, repaired = repair_extra_fields({"email": "a@b.com"}, body)
    assert repaired == []
    assert fields["email"] == "a@b.com"


def test_benign_value_heuristics():
    assert benign_value_for("password") == "RedTeam@12345"
    assert benign_value_for("is_staff") is True
    assert benign_value_for("book_id") == 1
    assert benign_value_for("price") == 10000


# --- CSRF / hidden ------------------------------------------------------

_FORM_HTML = """
<form method="post" action="/users/profile/update/">
  <input type="hidden" name="csrfmiddlewaretoken" value="tok123abc">
  <input type="hidden" name="next" value="/home">
  <input type="text" name="display_name">
</form>
"""


def test_extract_csrf_and_hidden():
    assert extract_csrf_token(_FORM_HTML) == ("csrfmiddlewaretoken", "tok123abc")
    hidden = extract_hidden_fields(_FORM_HTML)
    assert hidden["next"] == "/home"


def test_is_csrf_failure():
    assert is_csrf_failure(403, "Forbidden (CSRF cookie not set.): /x")
    assert not is_csrf_failure(403, "Blocked by WAF")
    assert not is_csrf_failure(200, "csrf verification failed")


def test_recon_parser_keeps_hidden_values():
    parser = _HTMLSurfaceParser()
    parser.feed(_FORM_HTML)
    form = parser.forms[0]
    assert form["hidden"]["csrfmiddlewaretoken"] == "tok123abc"
    assert form["inputs"] == ["display_name"]


# --- secrets ------------------------------------------------------------

def test_extract_and_redact_secrets():
    body = json.dumps({"access_token": "abcdefgh12345678", "user": {"username": "admin", "is_staff": True}})
    secrets = extract_secrets(body)
    assert secrets["token"] == "abcdefgh12345678"
    assert secrets["is_staff"] is True
    redacted = redact_secrets(secrets)
    assert redacted["token"] == "***5678"
    assert redacted["token_present"] is True


# --- runner wiring: error repair ---------------------------------------

class _RepairDispatcher:
    """400 thiếu email lần đầu, 200 khi request đã có email."""

    base_url = "http://lab"
    proxy_prefix = ""

    def __init__(self):
        self.calls = []

    def dispatch(self, method, path, params=None, json_data=None, data=None,
                 headers=None, bypass_detection_keywords=None, files=None, content=None):
        self.calls.append(dict(json_data or {}))
        if not (json_data or {}).get("email"):
            return _res(400, json.dumps({"email": ["This field is required."]}))
        return _res(200, json.dumps({"ok": True, "access_token": "tokentoken1234"}))


def test_execute_endpoint_test_repairs_400_then_succeeds():
    from agent.evasion import EvasionEngine
    from runner import execute_endpoint_test

    dispatcher = _RepairDispatcher()
    case = {
        "endpoint": "/users/profile/update/", "method": "POST",
        "family": "XSS", "param_name": "display_name",
        "request_type": "json", "baseline_payload": "<script>PBL6_XSS</script>",
        "extra_fields": {},
    }
    result = execute_endpoint_test(
        case=case, dispatcher=dispatcher, engine=EvasionEngine(dispatcher=dispatcher),
        advisor=None, mode="ai_agent", max_rounds=4,
    )
    assert result["success"] is True
    assert result["repaired_fields"] == ["email"]
    assert len(dispatcher.calls) == 2
    assert dispatcher.calls[1]["email"] == "redteam@example.com"
    # Payload giữ nguyên qua vòng repair (không bị vá mất).
    assert dispatcher.calls[1]["display_name"] == "<script>PBL6_XSS</script>"
    assert result["harvested_secrets"]["token"] == "tokentoken1234"
    # Case gốc không bị sửa.
    assert case["extra_fields"] == {}


# --- token chain --------------------------------------------------------

class _ChainDispatcher:
    def dispatch(self, method, path, params=None, json_data=None, data=None,
                 headers=None, bypass_detection_keywords=None, files=None, content=None):
        authed = bool((headers or {}).get("Authorization"))
        if path.endswith("/admin/users/"):
            return _res(200, json.dumps([{"username": "admin"}])) if authed else _res(401, "unauthorized")
        if path.endswith("/users/me/"):
            return _res(200, json.dumps({"username": "victim", "is_staff": False})) if authed else _res(401, "unauthorized")
        return _res(404, "not found")


def test_probe_token_chain_detects_access_gained():
    steps = probe_token_chain(_ChainDispatcher(), "tok123", ["/api/v1/vulnerable/admin/users/"])
    gained = [s for s in steps if s.get("access_gained")]
    assert gained, steps
    assert any(s.get("privilege_escalation") for s in gained)


# --- SQLi context probe --------------------------------------------------

class _SqliDispatcher:
    """ORDER BY > 4 thì lỗi; UNION marker hiện; fingerprint sqlite."""

    def dispatch(self, method, path, params=None, json_data=None, data=None,
                 headers=None, bypass_detection_keywords=None, files=None, content=None):
        payload = str((params or {}).get("q", ""))
        if "ORDER BY" in payload:
            n = int(payload.split("ORDER BY")[1].split("--")[0])
            if n > 4:
                return _res(500, "OperationalError: 1st ORDER BY term out of range")
            return _res(200, "results page")
        if "UNION SELECT" in payload and "PBL6UNION" in payload:
            return _res(200, "row: PBL6UNION7f3a")
        if "sqlite_version()" in payload:
            return _res(200, "3.45.1")
        return _res(200, "results page")


def test_probe_sqli_context_counts_columns_and_fingerprints():
    case = {
        "endpoint": "/search/", "method": "GET", "family": "SQL_INJECTION",
        "param_name": "q", "request_type": "query", "extra_fields": {},
    }
    result = probe_sqli_context(_SqliDispatcher(), case)
    assert result["column_count"] == 4
    assert result["union_marker_visible"] is True
    assert result["db_fingerprint"]["db"] == "sqlite"


# --- post-exploitation orchestration + redaction -------------------------

def test_run_post_exploitation_redacts_token_in_results():
    cases = [{
        "endpoint": "/api/v1/vulnerable/admin/users/", "method": "POST",
        "family": "AUTH_BYPASS", "param_name": "username",
        "request_type": "json", "extra_fields": {},
    }]
    results = [{
        "endpoint": "/api/v1/vulnerable/admin/users/", "method": "POST",
        "family": "AUTH_BYPASS", "target_param": "username",
        "success": True, "exploitation_confirmed": True,
        "harvested_secrets": {"token": "supersecrettoken99"},
    }]
    report = run_post_exploitation(_ChainDispatcher(), cases, results)
    assert report["cases_chained"] >= 1
    assert results[0]["harvested_secrets"]["token"] == "***en99"
    assert "supersecrettoken99" not in json.dumps(report)


# --- review 07:42 fixes --------------------------------------------------

class _SafeDispatcher:
    """Endpoint an toàn/ORM: ORDER BY không bao giờ lỗi."""

    def dispatch(self, method, path, params=None, json_data=None, data=None,
                 headers=None, bypass_detection_keywords=None, files=None, content=None):
        return _res(200, "results page, app version 1.2.3")


def test_sqli_probe_safe_endpoint_indeterminate_not_12():
    case = {
        "endpoint": "/search/", "method": "GET", "family": "SQL_INJECTION",
        "param_name": "q", "request_type": "query", "extra_fields": {},
    }
    result = probe_sqli_context(_SafeDispatcher(), case)
    assert result["column_count"] is None
    assert "indeterminate" in result
    assert result["union_marker_visible"] is False


class _SqliteEmbeddedDispatcher(_SqliDispatcher):
    def dispatch(self, method, path, params=None, json_data=None, data=None,
                 headers=None, bypass_detection_keywords=None, files=None, content=None):
        payload = str((params or {}).get("q", ""))
        if "sqlite_version()" in payload:
            return _res(200, "<html><td>3.45.1</td></html>")
        return super().dispatch(method, path, params, json_data, data, headers,
                                bypass_detection_keywords, files, content)


def test_sqlite_fingerprint_embedded_in_html():
    case = {
        "endpoint": "/search/", "method": "GET", "family": "SQL_INJECTION",
        "param_name": "q", "request_type": "query", "extra_fields": {},
    }
    result = probe_sqli_context(_SqliteEmbeddedDispatcher(), case)
    assert result["db_fingerprint"]["db"] == "sqlite"


def test_post_exploitation_uses_repaired_extra_fields():
    seen = {}

    class _D(_ChainDispatcher):
        def dispatch(self, method, path, params=None, json_data=None, data=None,
                     headers=None, bypass_detection_keywords=None, files=None, content=None):
            if "ORDER BY" in str((params or {}).get("q", "")) or (json_data and "ORDER BY" in str(json_data)):
                seen["json"] = dict(json_data or {})
            return _res(200, "ok")

    cases = [{
        "endpoint": "/search/", "method": "POST", "family": "SQL_INJECTION",
        "param_name": "q", "request_type": "json", "extra_fields": {},
    }]
    results = [{
        "endpoint": "/search/", "method": "POST", "family": "SQL_INJECTION",
        "target_param": "q", "success": True, "exploitation_confirmed": True,
        "harvested_secrets": {},
        "final_extra_fields": {"email": "redteam@example.com", "csrfmiddlewaretoken": "tok"},
    }]
    run_post_exploitation(_D(), cases, results)
    assert seen["json"].get("email") == "redteam@example.com"
    assert seen["json"].get("csrfmiddlewaretoken") == "tok"


def test_token_chain_anon_uses_separate_dispatcher():
    calls = []

    class _Authed:
        base_url = "http://lab"
        proxy_prefix = ""
        timeout = 5.0

        def dispatch(self, method, path, params=None, json_data=None, data=None,
                     headers=None, bypass_detection_keywords=None, files=None, content=None):
            calls.append(("main", path, bool((headers or {}).get("Authorization"))))
            return _res(200, '{"username": "victim"}')

    # HttpDispatcher thật sẽ được tạo cho anon; monkeypatch qua subclass
    # không tiện nên kiểm chứng gián tiếp: anon không đi qua dispatcher
    # chính (calls chỉ chứa request authed có Authorization).
    import agent.chain as chain_mod
    orig = chain_mod._anonymous_dispatcher

    class _Anon:
        def dispatch(self, method, path, **kw):
            calls.append(("anon", path, False))
            return _res(401, "unauthorized")

        def close(self):
            pass

    chain_mod._anonymous_dispatcher = lambda d: (_Anon(), True)
    try:
        steps = probe_token_chain(_Authed(), "tok123", ["/users/me/"])
    finally:
        chain_mod._anonymous_dispatcher = orig
    assert any(c[0] == "anon" for c in calls)
    assert all(c[2] for c in calls if c[0] == "main")
    assert any(s.get("access_gained") for s in steps)


def test_crawler_hidden_fields_reach_synthesizer_extra():
    from agent.synthesizer import OpenAPIPayloadSynthesizer

    surface = {
        "endpoints": [{
            "path": "/users/profile/update/", "method": "POST",
            "parameters": [],
            "request_body": {
                "content_type": "application/x-www-form-urlencoded",
                "fields": [{"name": "display_name", "field_type": "string", "required": True}],
            },
            "potential_vulnerabilities": [{
                "vuln_type": "XSS", "target_params": ["display_name"],
            }],
            "hidden_fields": {"csrfmiddlewaretoken": "tok123abc"},
            "primary_category": "GENERAL",
        }]
    }
    cases = OpenAPIPayloadSynthesizer(attack_surface_source=surface).synthesize_test_cases(
        campaign="xss", payload_variants=1
    )
    assert cases
    assert cases[0]["extra_fields"].get("csrfmiddlewaretoken") == "tok123abc"

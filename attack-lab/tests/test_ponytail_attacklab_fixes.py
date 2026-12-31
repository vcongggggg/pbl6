# -*- coding: utf-8 -*-
"""Ponytail audit fixes (main @ 409d42c) — attack-lab area.

- #9: build_request_parts wire formats (HPP duplicate pairs, raw
  duplicate-key JSON, single-backslash \\u00XX) + technique passthrough.
- #10: intercepting proxy :8081 — 5 MB caps + CSRF scoped to the capture
  app's own control routes only (fix3 R2 adds a cross-site/foreign-origin
  guard on the forwarding path itself).
- #17: logic-test verdicts (a), btn-logic auth token (b), {param}
  expansion (c), mutate-on-400/422 + stop-on-404/405 (d), --blind-delay
  floor (e).
- Minor: SSTI expression rewrite uses distinctive 1337*7331 -> 9801547.
"""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

import httpx
import pytest
from fastapi.testclient import TestClient

ATTACK_LAB_DIR = Path(__file__).resolve().parents[1]
if str(ATTACK_LAB_DIR) not in sys.path:
    sys.path.insert(0, str(ATTACK_LAB_DIR))

import web_ui  # noqa: E402
from agent.evasion import (  # noqa: E402
    EvasionEngine,
    tamper_hpp_query_pollution,
    tamper_json_duplicate_key_tamper,
    tamper_ssti_expression_rewrite,
    tamper_xss_json_unicode_escape,
)
from agent.exploits import LogicExploitEngine  # noqa: E402
from agent.tools import DispatchResult, build_request_parts, confirm_exploitation  # noqa: E402
from runner import build_arg_parser, execute_endpoint_test, run_campaign  # noqa: E402
from web_ui_capture import MAX_PROXY_BODY_BYTES  # noqa: E402


def _wire_request(parts):
    """Build the httpx.Request the packer output would actually send."""
    method, target, params, json_data, form_data, files, content, headers = parts
    # The runner passes a bare path to the dispatcher, which prepends the
    # base URL; httpx needs an absolute URL, so do the same here.
    url = target if str(target).startswith("http") else "http://127.0.0.1:8000" + str(target)
    return httpx.Request(method, url, params=params, json=json_data, data=form_data, files=files, content=content, headers=headers)


def _case(request_type: str, param: str = "q", method: str = "GET") -> dict:
    return {
        "endpoint": "/api/v1/vulnerable/books/search/",
        "method": method,
        "family": "XSS",
        "param_name": param,
        "request_type": request_type,
        "extra_fields": {},
        "baseline_payload": "<script>alert(1)</script>",
    }


# =============================================================================
# #9 — wire formats
# =============================================================================


def test_hpp_query_duplicate_pairs_on_wire() -> None:
    mutated = tamper_hpp_query_pollution("<svg onload=alert(1)>", "q")
    assert mutated.startswith("1&q=")
    parts = build_request_parts(_case("query"), mutated, technique="hpp_query_pollution")
    method, target, params, json_data, *_ = parts
    assert params is None and json_data is None  # duplicates cannot live in a dict
    req = _wire_request(parts)
    assert method == "GET"
    assert req.url.params.get_list("q") == ["1", "<svg onload=alert(1)>"]


def test_hpp_query_untampered_payload_uses_safe_item_first() -> None:
    parts = build_request_parts(_case("query"), "PAYLOAD", technique="hpp_query_pollution")
    req = _wire_request(parts)
    assert req.url.params.get_list("q") == ["safe_item", "PAYLOAD"]


def test_hpp_json_case_duplicate_query_plus_json_body() -> None:
    case = _case("json", param="comment", method="POST")
    mutated = tamper_hpp_query_pollution("PAYLOAD", "comment")
    parts = build_request_parts(case, mutated, technique="hpp_query_pollution")
    _, _, params, json_data, *_ = parts
    assert params is None
    assert json_data == {"comment": "PAYLOAD"}
    req = _wire_request(parts)
    assert req.url.params.get_list("comment") == ["1", "PAYLOAD"]


def test_json_duplicate_key_raw_body_on_wire() -> None:
    case = _case("json", param="comment", method="POST")
    mutated = tamper_json_duplicate_key_tamper("PAYLOAD", "comment")
    parts = build_request_parts(case, mutated, technique="json_duplicate_key_tamper")
    _, _, params, json_data, _, _, content, headers = parts
    assert params is None and json_data is None
    assert content == mutated
    assert headers == {"Content-Type": "application/json"}
    req = _wire_request(parts)
    assert req.content.count(b'"comment"') == 2
    assert b'"comment": "benign_preview"' in req.content
    assert b'"comment": "PAYLOAD"' in req.content


def test_json_duplicate_key_built_from_plain_payload() -> None:
    case = _case("json", param="comment", method="POST")
    parts = build_request_parts(case, "PAYLOAD", technique="json_duplicate_key_tamper")
    req = _wire_request(parts)
    assert req.content.count(b'"comment"') == 2
    assert json.loads(req.content.decode())["comment"] == "PAYLOAD"  # last key wins on parse


def test_xss_json_unicode_escape_single_backslash_on_wire() -> None:
    case = _case("json", param="q", method="POST")
    mutated = tamper_xss_json_unicode_escape("<script>alert(1)</script>")
    assert "\\u003c" in mutated  # single backslash in the tamper output
    parts = build_request_parts(case, mutated, technique="xss_json_unicode_escape")
    _, _, _, json_data, _, _, content, headers = parts
    assert json_data is None
    assert headers == {"Content-Type": "application/json"}
    req = _wire_request(parts)
    # Single backslash \u003c on the wire — NOT the double-escaped \\u003c
    # httpx json= used to produce (which decodes to the literal text \u003c).
    assert b"\\u003c" in req.content
    assert b"\\\\u003c" not in req.content
    assert json.loads(req.content.decode())["q"] == "<script>alert(1)</script>"


def test_build_request_parts_default_packing_unchanged_without_technique() -> None:
    parts = build_request_parts(_case("query"), "plain")
    assert parts[2] == {"q": "plain"}


def test_runner_and_console_pass_technique_through() -> None:
    from runner import _request_parts_for_payload

    case = _case("json", param="comment", method="POST")
    mutated = tamper_json_duplicate_key_tamper("PAYLOAD", "comment")
    path, _, _, _, _, content, _ = _request_parts_for_payload(case, mutated, technique="json_duplicate_key_tamper")
    assert content == mutated
    method, url, _, json_data, _, _, content2, _ = web_ui._build_http_request_parts(
        "http://127.0.0.1:8000", case, mutated, technique="json_duplicate_key_tamper"
    )
    assert content2 == mutated and json_data is None


# =============================================================================
# #10 — intercepting proxy caps + CSRF scoping
# =============================================================================


class _ProxyStreamResponse:
    def __init__(self, response: httpx.Response) -> None:
        self._response = response
        self.status_code = response.status_code
        self.headers = response.headers

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False

    async def aiter_bytes(self):
        yield self._response.content


def _proxy_client_factory(mode: str):
    """Fake httpx.AsyncClient for the capture app.

    mode: "ok" | "upstream_huge_length" (Content-Length > 5 MB) |
    "upstream_huge_body" (chunked body > 5 MB, no Content-Length).
    """

    class _FakeClient:
        calls: list[dict] = []

        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            return False

        def stream(self, method, url, **kwargs):
            type(self).calls.append({"method": method, "url": url})
            if mode == "upstream_huge_length":
                resp = httpx.Response(
                    200,
                    text="small",
                    headers={"content-type": "text/plain", "content-length": str(MAX_PROXY_BODY_BYTES + 1)},
                )
            elif mode == "upstream_huge_body":
                resp = httpx.Response(200, content=b"x" * (MAX_PROXY_BODY_BYTES + 1), headers={"content-type": "text/plain"})
            else:
                resp = httpx.Response(200, text="ok", headers={"content-type": "text/plain"})
            return _ProxyStreamResponse(resp)

    return _FakeClient


@pytest.fixture
def _capture_env(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("RED_WEB_HOST", "127.0.0.1")
    monkeypatch.delenv("RED_API_KEY", raising=False)
    web_ui._CAPTURE_STORE.clear()
    yield
    web_ui._CAPTURE_STORE.clear()


def test_proxy_request_body_over_5mb_returns_413(_capture_env) -> None:
    fake = _proxy_client_factory("ok")
    fake.calls.clear()
    client = TestClient(web_ui.capture_app)
    with patch.object(web_ui.httpx, "AsyncClient", fake):
        resp = client.post("/api/echo", content=b"x" * (MAX_PROXY_BODY_BYTES + 1))
    assert resp.status_code == 413
    assert "5 MB" in resp.text
    assert fake.calls == []  # never forwarded upstream


def test_proxy_upstream_response_over_5mb_returns_502_by_length(_capture_env) -> None:
    fake = _proxy_client_factory("upstream_huge_length")
    fake.calls.clear()
    client = TestClient(web_ui.capture_app)
    with patch.object(web_ui.httpx, "AsyncClient", fake):
        resp = client.get("/api/v1/profile")
    assert resp.status_code == 502
    assert "5 MB" in resp.text


def test_proxy_upstream_response_over_5mb_returns_502_by_body(_capture_env) -> None:
    fake = _proxy_client_factory("upstream_huge_body")
    fake.calls.clear()
    client = TestClient(web_ui.capture_app)
    with patch.object(web_ui.httpx, "AsyncClient", fake):
        resp = client.get("/api/v1/profile")
    assert resp.status_code == 502
    assert "5 MB" in resp.text


def test_proxy_cross_site_blocked_but_legitimate_capture_still_forwards(_capture_env) -> None:
    """Fix3 R2: cross-site / foreign-origin requests are blocked on the
    forwarding path; legitimate captures still forward.

    Replaces the old #10 test, which asserted that a foreign Origin still
    forwarded — that was the R2 hole (a cross-site page could drive
    state-changing requests through the proxy with ambient cookies).
    """
    fake = _proxy_client_factory("ok")
    fake.calls.clear()
    client = TestClient(web_ui.capture_app)
    evil = {"Origin": "https://evil.example", "Sec-Fetch-Site": "cross-site"}
    with patch.object(web_ui.httpx, "AsyncClient", fake):
        # Cross-site POST to a state-changing endpoint is blocked, never forwarded.
        blocked = client.post(
            "/api/v1/vulnerable/profile/update/", json={"bio": "pwn"}, headers=evil
        )
        assert blocked.status_code == 403, blocked.text
        assert fake.calls == []
        # A foreign Origin alone (no Sec-Fetch-Site) is also blocked.
        blocked = client.get("/api/v1/profile", headers={"Origin": "https://evil.example"})
        assert blocked.status_code == 403
        assert fake.calls == []
        # A foreign Referer alone is also blocked.
        blocked = client.post(
            "/api/v1/vulnerable/profile/update/",
            json={"bio": "pwn"},
            headers={"Referer": "https://evil.example/"},
        )
        assert blocked.status_code == 403
        assert fake.calls == []
        # Legitimate captures still forward: no Origin, loopback Origin,
        # the target app's own Origin, and same-origin/same-site fetches.
        for headers in (
            {},
            {"Origin": "http://127.0.0.1:8000"},
            {"Origin": "http://127.0.0.1:8081"},
            {"Sec-Fetch-Site": "same-origin"},
            {"Sec-Fetch-Site": "same-site"},
        ):
            resp = client.get("/api/v1/profile", headers=headers)
            assert resp.status_code == 200, (headers, resp.text)
        assert len(fake.calls) == 5
    # The capture app's own control route stays CSRF-checked.
    assert client.get("/__capture__/status").status_code == 200
    assert client.get("/__capture__/status", headers={"Origin": "https://evil.example"}).status_code == 403


def test_proxy_target_origin_on_lan_ip_still_forwards(_capture_env) -> None:
    """Fix3 R2: the capture target's own origin is allowed even when it is
    a non-loopback (LAN) host — the operator browsing the lab target via
    its LAN IP must not be blocked."""
    from web_ui_capture import create_capture_app

    fake = _proxy_client_factory("ok")
    fake.calls.clear()
    app = create_capture_app(
        capture_store=web_ui._CAPTURE_STORE,
        get_target=lambda: "http://192.168.1.50:8000",
        auth_check=lambda req: None,
        httpx_client_factory=lambda **kw: fake(**kw),
    )
    client = TestClient(app)
    with patch.object(web_ui.httpx, "AsyncClient", fake):
        resp = client.get("/api/v1/profile", headers={"Origin": "http://192.168.1.50:8000"})
        assert resp.status_code == 200, resp.text
        resp = client.get("/api/v1/profile", headers={"Origin": "https://evil.example"})
        assert resp.status_code == 403


# =============================================================================
# #17(a) — logic verdicts on unusable probes
# =============================================================================


def _mock_sync_client(responses):
    mock_client = MagicMock()
    mock_client.__enter__.return_value = mock_client
    mock_client.__exit__.return_value = False

    def request(method, url, headers=None, **kwargs):
        status, body = responses(method, url, headers or {}, kwargs.get("json"))
        text = body if isinstance(body, str) else json.dumps(body)
        return httpx.Response(status, text=text)

    mock_client.request.side_effect = request
    return mock_client


def _engine_with_status(status: int) -> LogicExploitEngine:
    engine = LogicExploitEngine(base_url="http://127.0.0.1:8000")
    return engine


@pytest.mark.parametrize("status,expected", [(0, "error"), (404, "error"), (500, "error"), (401, "inconclusive")])
def test_jwt_unusable_probes_are_not_protected(status: int, expected: str) -> None:
    def resp(method, url, headers, payload):
        return status, {"detail": "x"}

    engine = _engine_with_status(status)
    with patch("agent.exploits.httpx.Client", return_value=_mock_sync_client(resp)):
        result = engine.test_jwt("/api/v1/vulnerable/users/list/")
    assert result["finding"] == expected
    assert result["exploited"] is False


def test_jwt_valid_token_accepted_is_still_protected() -> None:
    def resp(method, url, headers, payload):
        if headers.get("Authorization") == "Bearer real.valid.token":
            return 200, {"users": []}
        return 401, {"detail": "unauthorized"}

    engine = LogicExploitEngine(base_url="http://127.0.0.1:8000")
    with patch("agent.exploits.httpx.Client", return_value=_mock_sync_client(resp)):
        result = engine.test_jwt("/api/v1/vulnerable/users/list/", valid_token="real.valid.token")
    assert result["finding"] == "protected"


# Trial audit Must 2 (fix branch @ c508a16) — a valid token that is ALSO
# rejected proves nothing about JWT validation: "inconclusive", not
# "protected", mirroring test_csrf. Uniform 403 is usable evidence for
# _unusable_probe_finding, so this case needs the explicit valid-probe check.
def test_jwt_valid_token_rejected_all_403_is_inconclusive() -> None:
    def resp(method, url, headers, payload):
        return 403, {"detail": "forbidden"}

    engine = LogicExploitEngine(base_url="http://127.0.0.1:8000")
    with patch("agent.exploits.httpx.Client", return_value=_mock_sync_client(resp)):
        result = engine.test_jwt("/api/v1/vulnerable/users/list/", valid_token="real.valid.token")
    assert result["finding"] == "inconclusive"
    assert result["exploited"] is False
    valid_probe = next(v for v in result["variants"] if v["variant"] == "valid_token")
    assert valid_probe["status_code"] == 403
    assert valid_probe["accepted"] is False


def test_jwt_valid_token_accepted_forged_403_is_still_protected() -> None:
    def resp(method, url, headers, payload):
        if headers.get("Authorization") == "Bearer real.valid.token":
            return 200, {"users": []}
        return 403, {"detail": "forbidden"}

    engine = LogicExploitEngine(base_url="http://127.0.0.1:8000")
    with patch("agent.exploits.httpx.Client", return_value=_mock_sync_client(resp)):
        result = engine.test_jwt("/api/v1/vulnerable/users/list/", valid_token="real.valid.token")
    assert result["finding"] == "protected"
    assert result["exploited"] is False


def test_jwt_no_valid_token_all_403_is_still_inconclusive() -> None:
    # Fix5 #8: with no valid-token control, uniform 403 proves an outer gate
    # (role/CSRF/WAF) rejected everything alike, so "inconclusive" is reported.
    def resp(method, url, headers, payload):
        return 403, {"detail": "forbidden"}

    engine = LogicExploitEngine(base_url="http://127.0.0.1:8000")
    with patch("agent.exploits.httpx.Client", return_value=_mock_sync_client(resp)):
        result = engine.test_jwt("/api/v1/vulnerable/users/list/")
    assert result["finding"] == "inconclusive"
    assert result["exploited"] is False
    assert not any(v["variant"] == "valid_token" for v in result["variants"])


@pytest.mark.parametrize("status,expected", [(0, "error"), (404, "error"), (500, "error"), (401, "inconclusive")])
def test_csrf_unusable_probes_are_not_protected(status: int, expected: str) -> None:
    def resp(method, url, headers, payload):
        return status, {"detail": "x"}

    engine = LogicExploitEngine(base_url="http://127.0.0.1:8000")
    with patch("agent.exploits.httpx.Client", return_value=_mock_sync_client(resp)):
        result = engine.test_csrf("/api/v1/vulnerable/reviews/", json_data={"book_id": 1})
    assert result["finding"] == expected
    assert result["exploited"] is False


def test_csrf_valid_token_accepted_is_still_protected() -> None:
    def resp(method, url, headers, payload):
        # Fix4 #6: only the real token is accepted — the bogus-token probe
        # must be rejected, otherwise the verdict is no_csrf_protection.
        if headers.get("X-CSRFToken") == "real-csrf":
            return 200, {"created": True}
        return 403, {"detail": "csrf failed"}

    engine = LogicExploitEngine(base_url="http://127.0.0.1:8000")
    with patch("agent.exploits.httpx.Client", return_value=_mock_sync_client(resp)):
        result = engine.test_csrf("/api/v1/vulnerable/reviews/", json_data={"book_id": 1}, csrf_token="real-csrf")
    assert result["finding"] == "protected"


# =============================================================================
# #17(b) — btn-logic sends the auth token; server passes it through
# =============================================================================


def test_btn_logic_sends_auth_token() -> None:
    html = web_ui._CONSOLES_HTML
    idx = html.find('document.getElementById("btn-logic").onclick')
    assert idx != -1
    segment = html[idx:idx + 2000]
    assert "auth_token" in segment
    assert "token" in segment


def test_logic_run_endpoint_passes_token_to_suite() -> None:
    client = TestClient(web_ui.app)
    seen: dict = {}

    async def fake_suite(self, targets, tests=None, token=None, concurrency=10, csrf_token=None):
        seen["token"] = token
        return {"target_url": "http://127.0.0.1:8000", "tests_requested": ["jwt"], "results": [], "findings": []}

    with patch.object(web_ui.LogicExploitEngine, "run_logic_suite", new=fake_suite):
        resp = client.post("/api/logic/run", json={
            "target_url": "http://127.0.0.1:8000",
            "endpoint": "/api/v1/vulnerable/users/list/",
            "method": "GET",
            "tests": ["jwt"],
            "token": "tok-123",
        })
    assert resp.status_code == 200
    assert seen["token"] == "tok-123"


# =============================================================================
# #17(c) — {param} expansion in logic targets
# =============================================================================


def test_logic_target_url_expands_param_placeholders() -> None:
    engine = LogicExploitEngine(base_url="http://127.0.0.1:8000", proxy_prefix="/api/proxy")
    assert engine._target_url("/api/v1/vulnerable/books/{id}/") == (
        "http://127.0.0.1:8000/api/proxy/api/v1/vulnerable/books/1/"
    )
    engine_direct = LogicExploitEngine(base_url="http://127.0.0.1:5000")
    assert engine_direct._target_url("/api/orders/{order_id}/") == "http://127.0.0.1:5000/api/orders/1/"


def test_logic_suite_requests_expanded_endpoint_not_literal_braces() -> None:
    seen_urls: list[str] = []

    def resp(method, url, headers, payload):
        seen_urls.append(url)
        return 401, {"detail": "unauthorized"}

    engine = LogicExploitEngine(base_url="http://127.0.0.1:8000", proxy_prefix="")
    with patch("agent.exploits.httpx.Client", return_value=_mock_sync_client(resp)):
        asyncio.run(engine.run_logic_suite(
            [{"endpoint": "/api/v1/vulnerable/books/{id}/", "method": "GET", "json_data": {}}],
            tests=("jwt",),
        ))
    assert seen_urls
    assert all("{id}" not in u and "/books/1/" in u for u in seen_urls)


# =============================================================================
# #17(d) — mutate on 400/422, stop early on 404/405
# =============================================================================


class _SequenceDispatcher:
    """Returns a fixed status sequence, recording payloads sent."""

    def __init__(self, statuses: list[int]) -> None:
        self.statuses = statuses
        self.payloads: list[str] = []
        self.calls = 0

    def dispatch(self, method, path, params=None, json_data=None, data=None, headers=None, **kwargs):
        payload = ""
        if params:
            payload = str(next(iter(params.values()), ""))
        elif json_data:
            payload = str(next(iter(json_data.values()), ""))
        self.payloads.append(payload)
        status = self.statuses[min(self.calls, len(self.statuses) - 1)]
        self.calls += 1
        return DispatchResult(status_code=status, response_body="", latency_ms=1.0, is_blocked=(status in (403, 429)))


def _sqli_case() -> dict:
    return {
        "endpoint": "/api/v1/vulnerable/books/search/",
        "method": "GET",
        "family": "SQL_INJECTION",
        "param_name": "q",
        "request_type": "query",
        "baseline_payload": "' OR 1=1--",
        "extra_fields": {},
        "bypass_keywords": [],
    }


@pytest.mark.parametrize("status", [404, 405])
def test_runner_stops_early_on_dead_endpoint(status: int) -> None:
    dispatcher = _SequenceDispatcher([status] * 5)
    res = execute_endpoint_test(
        case=_sqli_case(), dispatcher=dispatcher, engine=EvasionEngine(),
        advisor=None, mode="live", max_rounds=4,
    )
    assert res["total_rounds"] == 1
    assert dispatcher.calls == 1


def test_runner_mutates_on_400_instead_of_repeating_payload() -> None:
    dispatcher = _SequenceDispatcher([400, 400, 400])
    res = execute_endpoint_test(
        case=_sqli_case(), dispatcher=dispatcher, engine=EvasionEngine(),
        advisor=None, mode="live", max_rounds=3,
    )
    assert res["total_rounds"] == 3
    assert len(set(dispatcher.payloads)) > 1  # round 2+ used a mutated payload
    assert dispatcher.payloads[0] == "' OR 1=1--"
    assert res["rounds"][1]["technique"] != "baseline_probe"


def test_runner_mutates_on_422() -> None:
    dispatcher = _SequenceDispatcher([422, 403, 403])
    res = execute_endpoint_test(
        case=_sqli_case(), dispatcher=dispatcher, engine=EvasionEngine(),
        advisor=None, mode="live", max_rounds=3,
    )
    assert res["total_rounds"] == 3
    assert len(set(dispatcher.payloads)) > 1


# =============================================================================
# #17(e) — --blind-delay floor
# =============================================================================


def test_blind_delay_below_one_is_rejected_by_argparse() -> None:
    parser = build_arg_parser()
    assert parser.parse_args([]).blind_delay == 2.0
    assert parser.parse_args(["--blind-delay", "1.0"]).blind_delay == 1.0
    with pytest.raises(SystemExit):
        parser.parse_args(["--blind-delay", "0.5"])
    with pytest.raises(SystemExit):
        parser.parse_args(["--blind-delay", "0.99"])


def test_run_campaign_rejects_blind_delay_below_one(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="blind-delay"):
        run_campaign(
            target="http://127.0.0.1:8000",
            dry_run=True,
            blind=True,
            blind_delay=0.5,
            output=str(tmp_path / "report.json"),
        )


# =============================================================================
# Minor — SSTI distinctive expression
# =============================================================================


def test_ssti_expression_rewrite_uses_distinctive_product() -> None:
    assert tamper_ssti_expression_rewrite("{{7*7}}") == "{{1337*7331}}"
    assert tamper_ssti_expression_rewrite("{{1337*7331}}") == "{{7*7}}"
    assert tamper_ssti_expression_rewrite("{{7+7+7+7+7+7+7}}") == "{{1337*7331}}"
    assert 1337 * 7331 == 9801547


def test_confirm_exploitation_ssti_distinctive_product() -> None:
    assert confirm_exploitation("SSTI", "{{1337*7331}}", "result: 9801547") is True
    assert confirm_exploitation("SSTI", "{{1337*7331}}", "result: 49") is False
    assert confirm_exploitation("SSTI", "{{1337*7331}}", "result: {{1337*7331}} 9801547") is False
    # Legacy 7*7 / 49 behaviour is unchanged.
    assert confirm_exploitation("SSTI", "{{7*7}}", "Hello 49!") is True

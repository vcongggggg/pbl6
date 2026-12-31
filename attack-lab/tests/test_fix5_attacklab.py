"""Fix5 regression tests for attack-lab findings #7, #8, #15, #16, #20, #30."""

from __future__ import annotations

import asyncio
import inspect
import sys
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

ATTACK_LAB_DIR = Path(__file__).resolve().parents[1]
if str(ATTACK_LAB_DIR) not in sys.path:
    sys.path.insert(0, str(ATTACK_LAB_DIR))

import runner  # noqa: E402
import web_ui  # noqa: E402
import web_ui_html  # noqa: E402
from agent.exploits import LogicExploitEngine  # noqa: E402


class _UniformRespClient:
    def __init__(self, status: int, data: dict | None = None, text: str = "Forbidden") -> None:
        self._status = status
        self._data = data or {"detail": text}
        self._text = text

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def request(self, *args, **kwargs):
        class _R:
            def __init__(self, s: int, d: dict, t: str) -> None:
                self.status_code = s
                self._d = d
                self.text = t

            def json(self) -> dict:
                return self._d

        return _R(self._status, self._data, self._text)


def test_fix5_07_blackbox_403_baseline_distinguished_from_400_baseline() -> None:
    """#7: 200 after a 403 auth baseline is EXPLOITED, whereas 200 after 400 validation baseline is PASSED_WAF."""
    b400 = {"status_code": 400, "body_low": '{"detail":"bad"}', "json_keys": {"detail"}, "length": 16}
    assert web_ui.classify_blackbox_verdict(200, '{"detail": "ok"}', baseline=b400) == "PASSED_WAF"

    b403 = {"status_code": 403, "body_low": '{"detail":"forbidden"}', "json_keys": {"detail"}, "length": 22}
    assert web_ui.classify_blackbox_verdict(200, '{"detail": "ok"}', baseline=b403) == "EXPLOITED"


def test_fix5_08_uniform_403_without_tokens_is_inconclusive() -> None:
    """#8: Without valid credentials/CSRF tokens, uniform 403 reports inconclusive across logic tests."""
    eng = LogicExploitEngine("http://127.0.0.1:8000")
    with patch("agent.exploits.httpx.Client", return_value=_UniformRespClient(403)):
        assert eng.test_jwt("/api/v1/orders/")["finding"] == "inconclusive"
        assert eng.test_csrf("/api/v1/orders/", csrf_token=None)["finding"] == "inconclusive"
        assert eng.test_price_manipulation("/api/v1/orders/", auth_token=None)["finding"] == "inconclusive"
        assert eng.test_mass_assignment("/api/v1/profile/", auth_token=None)["finding"] == "inconclusive"


def test_fix5_15_capture_proxy_cookie_auth_stripped_from_upstream_and_recording(
    monkeypatch,
) -> None:
    """#15: RED_API_KEY gates :8081 via /__capture__/auth cookie, never leaking proxy cookie upstream or to capture."""
    monkeypatch.setenv("RED_API_KEY", "testkey123")
    with web_ui._PROXY_AUTH_LOCK:
        web_ui._PROXY_AUTH_CODES.clear()
        web_ui._PROXY_SESSION_TOKENS.clear()

    console = TestClient(web_ui.app)
    r_target = console.post(
        "/api/capture/target",
        headers={"X-Red-Api-Key": "testkey123"},
        json={"target_url": "http://127.0.0.1:8000"},
    )
    assert r_target.status_code == 200
    code = r_target.json()["proxy_auth_code"]

    capture_client = TestClient(web_ui.capture_app)

    assert capture_client.get("/api/books/").status_code == 401

    auth_resp = capture_client.get(
        f"/__capture__/auth?code={code}&next=/api/books/",
        follow_redirects=False,
    )
    assert auth_resp.status_code == 302
    assert "pbl6_red_proxy_auth=" in auth_resp.headers.get("set-cookie", "")
    cookie_val = capture_client.cookies.get("pbl6_red_proxy_auth")
    assert cookie_val

    seen: dict[str, object] = {}

    class _FakeStreamCtx:
        async def __aenter__(self):
            class _Resp:
                status_code = 200
                headers = web_ui.httpx.Headers({"content-type": "application/json"})

                async def aiter_bytes(self):
                    yield b'{"ok": true}'

            return _Resp()

        async def __aexit__(self, *args):
            return False

    class _FakeClient:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        def stream(self, method, url, headers=None, content=None):
            seen["headers"] = dict(headers or {})
            return _FakeStreamCtx()

    web_ui._CAPTURE_STORE.clear()
    with patch("web_ui.httpx.AsyncClient", return_value=_FakeClient()):
        fwd = capture_client.get(
            "/api/books/",
            headers={"Cookie": f"sessionid=user_sess; pbl6_red_proxy_auth={cookie_val}"},
        )
    assert fwd.status_code == 200
    fwd_headers = {k.lower(): v for k, v in dict(seen["headers"]).items()}
    assert "pbl6_red_proxy_auth" not in fwd_headers.get("cookie", "")
    assert "sessionid=user_sess" in fwd_headers.get("cookie", "")
    recorded = web_ui._CAPTURE_STORE.list_entries()
    assert recorded
    rec_cookie = {k.lower(): v for k, v in recorded[0].get("replay_headers", {}).items()}.get("cookie", "")
    assert "pbl6_red_proxy_auth" not in rec_cookie


def test_fix5_16_runner_exposes_logic_csrf_token_cli_and_param() -> None:
    """#16: runner parser and run_campaign accept --logic-csrf-token / logic_csrf_token."""
    parser = runner.build_arg_parser()
    args = parser.parse_args(["--logic", "--logic-csrf-token", "csrf-xyz"])
    assert args.logic_csrf_token == "csrf-xyz"

    sig = inspect.signature(runner.run_campaign)
    assert "logic_csrf_token" in sig.parameters


def test_fix5_20_race_multi_200_reported_as_repeatable_success_not_exploited() -> None:
    """#20: Ten 200 responses on concurrent POST yield repeatable_success & exploited=False."""
    eng = LogicExploitEngine("http://127.0.0.1:8000")

    async def _fake_race(*args, **kwargs):
        return [200] * 10

    with patch.object(eng, "run_race_condition", side_effect=_fake_race):
        report = asyncio.run(
            eng.run_logic_suite(
                targets=[{"endpoint": "/api/comments/", "method": "POST"}],
                tests=("race",),
            )
        )
    assert len(report["results"]) == 1
    assert report["results"][0]["finding"] == "repeatable_success"
    assert report["results"][0]["exploited"] is False
    assert report["findings"] == []


def test_fix5_30_web_ui_token_inputs_masked_as_password() -> None:
    """#30: Console HTML masks auth_token and logic_csrf_token inputs with type='password'."""
    for field_id in ("auth_token", "logic_csrf_token"):
        assert f'id="{field_id}" type="password"' in web_ui_html.CONSOLES_HTML

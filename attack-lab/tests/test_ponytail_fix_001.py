"""Regression tests for pbl6-ponytail-fix-001 Attack-Lab telemetry/DQN items (#5, #6)."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

from fastapi.testclient import TestClient

_ATTACK_LAB_DIR = Path(__file__).resolve().parents[1]
if str(_ATTACK_LAB_DIR) not in sys.path:
    sys.path.insert(0, str(_ATTACK_LAB_DIR))

import runner  # noqa: E402
import web_ui  # noqa: E402
from agent.evasion import EvasionEngine  # noqa: E402
from agent.pentest_advisor import PentestDQNAdvisor  # noqa: E402
from agent.tools import DispatchResult  # noqa: E402


def test_runner_passes_wire_waf_score_to_dqn_state(tmp_path) -> None:
    """#6: runner.py passes dispatch_res.waf_threat_score into encode_pentest_state_64d."""
    captured_scores: list[tuple[float, float]] = []
    orig_encode = runner.encode_pentest_state_64d

    def _spy_encode(**kwargs):
        captured_scores.append((float(kwargs["rule_score"]), float(kwargs["threat_score"])))
        return orig_encode(**kwargs)

    class _FakeDispatcher:
        def __init__(self):
            self.calls = 0

        def dispatch(self, **kwargs):
            self.calls += 1
            if self.calls == 1:
                return DispatchResult(
                    status_code=403,
                    response_body='{"blocked":true,"error":"WAF_ACCESS_DENIED","threat_score":91.5}',
                    latency_ms=4.0,
                    is_blocked=True,
                    waf_action="BLOCKED",
                    waf_decision="BLOCK",
                    waf_threat_score=91.5,
                )
            return DispatchResult(
                status_code=200,
                response_body="ok",
                latency_ms=3.0,
                is_blocked=False,
                confirmed_bypass=True,
                waf_action="ALLOW",
                waf_threat_score=10.0,
            )

    advisor = MagicMock(spec=PentestDQNAdvisor)
    advisor.available = True
    action_spec = MagicMock()
    action_spec.transformation = "url_encode"
    action_spec.action_id = "act_url"
    advisor.recommend.return_value = (action_spec, [])

    case = {
        "family": "SQL_INJECTION",
        "method": "GET",
        "endpoint": "/api/items",
        "path": "/api/items",
        "param_name": "q",
        "baseline_payload": "' OR 1=1--",
        "request_type": "query",
        "bypass_keywords": [],
    }
    with (
        patch.object(runner, "encode_pentest_state_64d", side_effect=_spy_encode),
        patch.object(runner, "_save_poc_files", return_value=[]),
    ):
        res = runner.execute_endpoint_test(
            case=case,
            dispatcher=_FakeDispatcher(),
            engine=EvasionEngine(),
            advisor=advisor,
            mode="ai_agent",
            max_rounds=2,
            chain_mode="off",
        )

    assert res["success"] is True
    assert captured_scores == [(91.5, 91.5)]


def test_web_ui_extracts_wire_waf_score_and_passes_to_dqn_state() -> None:
    """#6: web_ui._extract_wire_waf_score + stream loop pass real WAF score to encode_pentest_state_64d."""
    assert (
        web_ui._extract_wire_waf_score(
            {"X-WAF-Risk-Score": "88.5"},
            '{"blocked":true,"error":"WAF_ACCESS_DENIED"}',
            403,
        )
        == 88.5
    )
    assert (
        web_ui._extract_wire_waf_score(
            {},
            json.dumps({"blocked": True, "error": "WAF_ACCESS_DENIED", "threat_score": 84.0}),
            403,
        )
        == 84.0
    )

    captured: list[tuple[float, float]] = []
    orig_encode = web_ui.encode_pentest_state_64d

    def _spy_encode(**kwargs):
        if kwargs.get("last_status") is not None:
            captured.append((float(kwargs["rule_score"]), float(kwargs["threat_score"])))
        return orig_encode(**kwargs)

    class _FakeResp:
        def __init__(self, status_code: int, text: str, headers: dict[str, str]):
            self.status_code = status_code
            self.text = text
            self.headers = headers

    calls = {"n": 0}

    class _FakeAsyncClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def request(self, *args, **kwargs):
            calls["n"] += 1
            if calls["n"] == 1:
                return _FakeResp(200, "benign", {})
            if calls["n"] == 2:
                return _FakeResp(
                    403,
                    '{"blocked":true,"error":"WAF_ACCESS_DENIED","threat_score":93.0}',
                    {"X-WAF-Risk-Score": "93.0", "content-type": "application/json"},
                )
            return _FakeResp(200, "welcome", {"content-type": "text/plain"})

    fake_meta = {
        "spec_source": "test",
        "endpoints_discovered": 1,
        "cases_synthesized": 1,
        "used_fallback": False,
    }
    fake_case = [
        {
            "family": "SQL_INJECTION",
            "method": "GET",
            "endpoint": "/api/items",
            "path": "/api/items",
            "param_name": "q",
            "baseline_payload": "' OR 1=1--",
            "request_type": "query",
            "bypass_keywords": [],
        }
    ]
    client = TestClient(web_ui.app)
    token_res = client.post(
        "/api/attack/token",
        json={
            "target_url": "http://127.0.0.1:8000",
            "strategy": "dqn",
            "max_attempts": 2,
            "campaign": "sqli",
        },
    )
    assert token_res.status_code == 200
    token = token_res.json()["stream_token"]

    with (
        patch.object(web_ui, "encode_pentest_state_64d", side_effect=_spy_encode),
        patch.object(web_ui, "_synthesize_cases", return_value=(fake_meta, fake_case)),
        patch.object(web_ui.httpx, "AsyncClient", _FakeAsyncClient),
        patch.object(web_ui._ADVISOR, "available", True),
        patch.object(
            web_ui._ADVISOR,
            "recommend",
            side_effect=lambda st, specs, **kw: (specs[0], []),
        ),
    ):
        r = client.get(f"/api/attack/stream?stream_token={token}")
    assert r.status_code == 200
    assert captured == [(93.0, 93.0)]

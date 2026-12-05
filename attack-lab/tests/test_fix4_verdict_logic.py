"""Regression tests for fix4-b verdict-logic findings #5, #6, #7, #20, #28, #29.

Fresh ponytail audit on fix branch @ 82b56a9 (attack-lab verdict logic).
Each test pins the fixed behaviour: before the fix it FAILs (or asserts the
wrong verdict); after the fix it PASSes. All probes are mocked — no live
target needed.
"""

from __future__ import annotations

import asyncio
import inspect
import json
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

import httpx
import pytest

ATTACK_LAB_DIR = Path(__file__).resolve().parents[1]
if str(ATTACK_LAB_DIR) not in sys.path:
    sys.path.insert(0, str(ATTACK_LAB_DIR))

from agent.exploits import LogicExploitEngine  # noqa: E402
from runner import DQNEvasionAdvisor  # noqa: E402


def _mock_sync_client(responses):
    """responses: hàm (method, url, headers, json_body) -> (status, body)."""
    mock_client = MagicMock()
    mock_client.__enter__.return_value = mock_client
    mock_client.__exit__.return_value = False

    def request(method, url, headers=None, **kwargs):
        status, body = responses(method, url, headers or {}, kwargs.get("json"))
        text = body if isinstance(body, str) else json.dumps(body)
        return httpx.Response(status, text=text)

    mock_client.request.side_effect = request
    return mock_client


def _engine() -> LogicExploitEngine:
    return LogicExploitEngine(base_url="http://127.0.0.1:8000")


def _uniform(status: int):
    def resp(method, url, headers, payload):
        return status, {"detail": "x"}

    return resp


# =============================================================================
# #5 — uniform 400/422/405/429 is unusable evidence, never "protected"
# =============================================================================


@pytest.mark.parametrize("status", [400, 422, 405, 429])
def test_fix4_5_jwt_no_valid_token_uniform_rejection_is_inconclusive(status: int) -> None:
    with patch("agent.exploits.httpx.Client", return_value=_mock_sync_client(_uniform(status))):
        result = _engine().test_jwt("/api/v1/vulnerable/users/list/")
    assert result["finding"] == "inconclusive"
    assert result["exploited"] is False


@pytest.mark.parametrize("status", [400, 422, 405, 429])
def test_fix4_5_csrf_uniform_rejection_is_inconclusive(status: int) -> None:
    with patch("agent.exploits.httpx.Client", return_value=_mock_sync_client(_uniform(status))):
        result = _engine().test_csrf("/api/v1/vulnerable/reviews/", json_data={"book_id": 1})
    assert result["finding"] == "inconclusive"
    assert result["exploited"] is False


def test_fix4_5_uniform_403_no_token_is_inconclusive() -> None:
    # Fix5 #8: uniform 403 with no valid control is inconclusive (could be a gateway/WAF gate).
    with patch("agent.exploits.httpx.Client", return_value=_mock_sync_client(_uniform(403))):
        assert _engine().test_jwt("/api/v1/vulnerable/users/list/")["finding"] == "inconclusive"
    with patch("agent.exploits.httpx.Client", return_value=_mock_sync_client(_uniform(403))):
        assert _engine().test_csrf("/api/v1/vulnerable/reviews/", json_data={"book_id": 1})["finding"] == "inconclusive"


# =============================================================================
# #6 — a bogus CSRF token being accepted means no CSRF protection
# =============================================================================


def test_fix4_6_csrf_bogus_token_accepted_is_no_protection() -> None:
    def resp(method, url, headers, payload):
        # no-token 403, bogus token 200 — the audit's [403, 200] case.
        return (200, {"created": True}) if "X-CSRFToken" in headers else (403, {"detail": "csrf failed"})

    with patch("agent.exploits.httpx.Client", return_value=_mock_sync_client(resp)):
        result = _engine().test_csrf("/api/v1/vulnerable/reviews/", json_data={"book_id": 1})
    assert result["finding"] == "no_csrf_protection"
    assert result["exploited"] is True


def test_fix4_6_csrf_bogus_accepted_even_with_valid_token_is_no_protection() -> None:
    def resp(method, url, headers, payload):
        return (200, {"created": True}) if "X-CSRFToken" in headers else (403, {"detail": "csrf failed"})

    with patch("agent.exploits.httpx.Client", return_value=_mock_sync_client(resp)):
        result = _engine().test_csrf(
            "/api/v1/vulnerable/reviews/", json_data={"book_id": 1}, csrf_token="real-csrf"
        )
    assert result["finding"] == "no_csrf_protection"
    assert result["exploited"] is True


def test_fix4_6_csrf_bogus_rejected_valid_accepted_is_protected() -> None:
    def resp(method, url, headers, payload):
        return (200, {"created": True}) if headers.get("X-CSRFToken") == "real-csrf" else (403, {"detail": "csrf failed"})

    with patch("agent.exploits.httpx.Client", return_value=_mock_sync_client(resp)):
        result = _engine().test_csrf(
            "/api/v1/vulnerable/reviews/", json_data={"book_id": 1}, csrf_token="real-csrf"
        )
    assert result["finding"] == "protected"
    assert result["exploited"] is False


# =============================================================================
# #7 — a "tampered" token identical to the valid one must not fake a bypass
# =============================================================================


@pytest.mark.parametrize("token", ["opaque-token-no-dots", "aaa.bbb."])
def test_fix4_7_jwt_untamperable_valid_token_is_not_bypass(token: str) -> None:
    def resp(method, url, headers, payload):
        return (200, {"users": []}) if headers.get("Authorization") == f"Bearer {token}" else (401, {"detail": "unauthorized"})

    with patch("agent.exploits.httpx.Client", return_value=_mock_sync_client(resp)):
        result = _engine().test_jwt("/api/v1/vulnerable/users/list/", valid_token=token)
    assert result["finding"] != "jwt_bypass_confirmed"
    assert result["finding"] == "protected"
    assert result["exploited"] is False
    assert not any(v["variant"] == "tampered_signature" for v in result["variants"])


def test_fix4_7_jwt_genuine_tampered_token_accepted_is_still_bypass() -> None:
    # Pin: a real tamper (last signature char flipped) that IS accepted is
    # still a genuine bypass. "real.valid.token" tampers to "real.valid.tokeA".
    def resp(method, url, headers, payload):
        auth = headers.get("Authorization", "")
        if auth in ("Bearer real.valid.token", "Bearer real.valid.tokeA"):
            return 200, {"users": []}
        return 401, {"detail": "unauthorized"}

    with patch("agent.exploits.httpx.Client", return_value=_mock_sync_client(resp)):
        result = _engine().test_jwt("/api/v1/vulnerable/users/list/", valid_token="real.valid.token")
    assert result["finding"] == "jwt_bypass_confirmed"
    assert result["exploited"] is True
    assert any(v["variant"] == "tampered_signature" and v["accepted"] for v in result["variants"])


# =============================================================================
# #28 — DQN recommend_action never returns an action outside the offered set
# =============================================================================


def _stub_advisor() -> DQNEvasionAdvisor:
    import torch

    class _StubNet:
        def __call__(self, x):
            return torch.tensor([[1.0, 5.0]])

    advisor = DQNEvasionAdvisor.__new__(DQNEvasionAdvisor)
    advisor.available = True
    advisor.network = _StubNet()
    advisor.action_ids = ["action_a", "action_b"]
    return advisor


def test_fix4_28_recommend_action_no_overlap_returns_available_action() -> None:
    advisor = _stub_advisor()
    result = advisor.recommend_action([0.0, 0.0, 0.0, 0.0], ["nonexistent_action"])
    assert result == "nonexistent_action"


def test_fix4_28_recommend_action_empty_available_returns_none() -> None:
    advisor = _stub_advisor()
    assert advisor.recommend_action([0.0, 0.0, 0.0, 0.0], []) is None


def test_fix4_28_recommend_action_overlap_picks_best_available() -> None:
    advisor = _stub_advisor()
    # Both overlap: higher Q wins (action_b, q=5.0).
    assert advisor.recommend_action([0.0, 0.0, 0.0, 0.0], ["action_a", "action_b"]) == "action_b"
    # Only action_a offered: masking must pick it, not the higher-Q action_b.
    assert advisor.recommend_action([0.0, 0.0, 0.0, 0.0], ["action_a"]) == "action_a"


# =============================================================================
# #29 — price/mass tests say "inconclusive" on uniform 404/500, not "not_honored"
# =============================================================================


@pytest.mark.parametrize("status", [404, 500])
def test_fix4_29_price_uniform_error_is_inconclusive(status: int) -> None:
    with patch("agent.exploits.httpx.Client", return_value=_mock_sync_client(_uniform(status))):
        result = _engine().test_price_manipulation("/api/v1/vulnerable/orders/1/", method="PATCH", json_data={"status": "paid"})
    assert result["finding"] == "inconclusive"
    assert result["exploited"] is False


@pytest.mark.parametrize("status", [404, 500])
def test_fix4_29_mass_uniform_error_is_inconclusive(status: int) -> None:
    with patch("agent.exploits.httpx.Client", return_value=_mock_sync_client(_uniform(status))):
        result = _engine().test_mass_assignment("/api/v1/vulnerable/users/profile/update/", json_data={"user_id": 1})
    assert result["finding"] == "inconclusive"
    assert result["exploited"] is False


def test_fix5_8_price_mass_uniform_403_is_inconclusive() -> None:
    # Fix5 #8: uniform 403 means probes never reached price/mass logic -> inconclusive.
    with patch("agent.exploits.httpx.Client", return_value=_mock_sync_client(_uniform(403))):
        result = _engine().test_price_manipulation("/api/v1/vulnerable/orders/1/", method="PATCH", json_data={"status": "paid"})
    assert result["finding"] == "inconclusive"
    with patch("agent.exploits.httpx.Client", return_value=_mock_sync_client(_uniform(403))):
        result = _engine().test_mass_assignment("/api/v1/vulnerable/users/profile/update/", json_data={"user_id": 1})
    assert result["finding"] == "inconclusive"


# =============================================================================
# #20 — run_logic_suite passes csrf_token through to test_csrf
# =============================================================================


def test_fix4_20_run_logic_suite_signature_has_csrf_token() -> None:
    params = inspect.signature(LogicExploitEngine.run_logic_suite).parameters
    assert "csrf_token" in params
    assert params["csrf_token"].default is None


def test_fix4_20_run_logic_suite_passes_csrf_token_to_test_csrf() -> None:
    def resp(method, url, headers, payload):
        # Only the real CSRF token is accepted; no-token and bogus are 403.
        return (200, {"created": True}) if headers.get("X-CSRFToken") == "real-csrf" else (403, {"detail": "csrf failed"})

    targets = [{"endpoint": "/api/v1/vulnerable/reviews/", "method": "POST", "json_data": {"book_id": 1}}]
    with patch("agent.exploits.httpx.Client", return_value=_mock_sync_client(resp)):
        report = asyncio.run(
            _engine().run_logic_suite(targets, tests=("csrf",), csrf_token="real-csrf")
        )
    csrf = next(r for r in report["results"] if r["test"] == "csrf")
    assert csrf["finding"] == "protected"
    valid_probe = next(v for v in csrf["variants"] if v["variant"] == "valid_token")
    assert valid_probe["accepted"] is True


def test_fix4_20_run_logic_suite_without_csrf_token_has_no_valid_probe() -> None:
    def resp(method, url, headers, payload):
        return (200, {"created": True}) if headers.get("X-CSRFToken") == "real-csrf" else (403, {"detail": "csrf failed"})

    targets = [{"endpoint": "/api/v1/vulnerable/reviews/", "method": "POST", "json_data": {"book_id": 1}}]
    with patch("agent.exploits.httpx.Client", return_value=_mock_sync_client(resp)):
        report = asyncio.run(_engine().run_logic_suite(targets, tests=("csrf",)))
    csrf = next(r for r in report["results"] if r["test"] == "csrf")
    assert not any(v["variant"] == "valid_token" for v in csrf["variants"])

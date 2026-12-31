"""Fix5 regression tests for gateway findings #2, #3, #5, #14, #17, #27, #28."""

from __future__ import annotations

import socket
import time
from unittest.mock import patch

from starlette.requests import Request

from app.api import proxy_responses
from app.core.config import get_settings
from app.security.decision import DecisionEngine, PolicyAction
from app.security.engine import RuleEngine
from app.security.protocol_detector import ApiProtocol, UniversalPayloadExtractor
from app.security.response_dlp import ResponseDLPGuard
from app.security.risk_engine import RiskScoreBreakdown
from app.security.schema_validator import SchemaValidator


def test_fix5_02_multipart_preamble_still_flagged_as_mass_assignment() -> None:
    """#2: RFC 2046 preamble text before first --boundary must not bypass RuleEngine."""
    engine = RuleEngine()
    body = (
        b"This is an RFC 2046 multipart preamble.\r\n"
        b"--abc123\r\n"
        b'Content-Disposition: form-data; name="is_admin"\r\n\r\n'
        b"true\r\n"
        b"--abc123--\r\n"
    )
    res = engine.inspect_request(
        path="/api/v1/vulnerable/users/profile/update/",
        query_params="",
        headers={"Content-Type": "multipart/form-data; boundary=abc123"},
        body_bytes=body,
    )
    assert res.is_attack is True
    assert any(m.rule_id.startswith("MASS") for m in res.matches)


def test_fix5_03_ssrf_wildcard_dns_and_private_dns_resolution() -> None:
    """#3: Wildcard-DNS loopback/LAN hosts blocked; mocked private DNS blocked; offline benign fails open."""
    engine = RuleEngine()
    for host in (
        "http://127.0.0.1.nip.io/admin",
        "http://169.254.169.254.nip.io/latest/meta-data/",
        "http://10.0.0.5.sslip.io/internal",
        "http://app.lvh.me:8001/secret",
    ):
        res = engine.inspect_request(
            path="/api/v1/vulnerable/books/fetch-cover/",
            query_params=f"url={host}",
        )
        assert res.is_attack is True, f"Expected SSRF block for wildcard host {host}"

    fake_addrinfo = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 80))]
    with patch("app.security.rules.ssrf.socket.getaddrinfo", return_value=fake_addrinfo):
        res = engine.inspect_request(
            path="/api/v1/vulnerable/books/fetch-cover/",
            query_params="url=https://rebind.attacker.example/hook",
        )
        assert res.is_attack is True

    with patch("app.security.rules.ssrf.socket.getaddrinfo", side_effect=socket.gaierror("offline")):
        benign = engine.inspect_request(
            path="/api/books/",
            query_params="ref=https://example.com/javascript-tutorial",
        )
        assert benign.is_attack is False


def test_fix5_05_dual_ai_consensus_fires_even_when_rule_score_nonzero() -> None:
    """#5: Mild rule_score > 0 (e.g. 25 or 38.25) must not disable dual-AI consensus override."""
    decider = DecisionEngine()
    for mild_rule in (0.0, 25.0, 38.25):
        breakdown = RiskScoreBreakdown(
            weighted_score=50.0,
            rule_score=mild_rule,
            ml_score=80.0,
            anomaly_score=80.0,
        )
        decision = decider.evaluate(breakdown, waf_mode="ACTIVE_BLOCKING")
        assert decision.action == PolicyAction.BLOCK
        assert decision.is_blocked is True
        assert f"Rule: {mild_rule:.1f}" in decision.reason


def test_fix5_14_schema_validator_multipart_and_strict_content_type() -> None:
    """#14: SchemaValidator parses multipart fields and rejects mismatched prefix Content-Type."""
    spec = {
        "openapi": "3.0.3",
        "paths": {
            "/api/v1/vulnerable/users/profile/update/": {
                "post": {
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "required": ["bio"],
                                    "properties": {
                                        "bio": {"type": "string"},
                                    },
                                    "additionalProperties": False,
                                }
                            }
                        },
                    }
                }
            }
        },
    }
    validator = SchemaValidator(spec=spec, enforcement_policy="strict_all")

    spoofed = validator.validate_request(
        method="POST",
        path="/api/v1/vulnerable/users/profile/update/",
        body_bytes=b'{"is_admin": true}',
        content_type="application/json-evil",
    )
    assert any(v.violation_type == "UNSUPPORTED_MEDIA_TYPE" and v.is_penalty for v in spoofed)

    multipart_body = (
        b"--bound123\r\n"
        b'Content-Disposition: form-data; name="bio"\r\n\r\n'
        b"hi\r\n"
        b"--bound123\r\n"
        b'Content-Disposition: form-data; name="is_admin"\r\n\r\n'
        b"true\r\n"
        b"--bound123--\r\n"
    )
    mp_violations = validator.validate_request(
        method="POST",
        path="/api/v1/vulnerable/users/profile/update/",
        body_bytes=multipart_body,
        content_type="multipart/form-data; boundary=bound123",
    )
    assert mp_violations
    assert not any(v.violation_type == "UNSUPPORTED_MEDIA_TYPE" for v in mp_violations)
    assert any(v.field == "is_admin" and v.is_penalty for v in mp_violations)


def test_fix5_17_dlp_fails_closed_on_utf8_bom_json() -> None:
    """#17: UTF-8 BOM JSON is flagged uninspectable instead of silently treated as clean."""
    guard = ResponseDLPGuard()
    bom_json = b'\xef\xbb\xbf{"password_hash": "pbkdf2_sha256$600000$salt$hash"}'
    res = guard.inspect_and_redact(bom_json, "application/json", 200)
    assert res.has_leak is True
    assert res.uninspectable is True


def test_fix5_27_graphql_depth_ignores_braces_in_strings_and_comments() -> None:
    """#27: Braces inside GraphQL string literals, block strings, and comments do not inflate depth."""
    q = (
        "# comment with {{{{{{{{{\n"
        '{ user { note(text: "{{{{{{{{{{", bio: """}}}}}}""") { id } } }'
    )
    assert UniversalPayloadExtractor._calculate_graphql_depth(q) == 3


def test_fix5_28_ratelimit_reset_header_is_unix_epoch_timestamp() -> None:
    """#28: X-RateLimit-Reset header must be Unix epoch timestamp >= now + retry_after, not small delta."""
    req = Request({"type": "http", "method": "GET", "path": "/api/books/", "headers": []})
    now = int(time.time())
    resp, _ = proxy_responses.build_risk_rate_limit_response(
        req,
        settings=get_settings(),
        request_id="req-rl-1",
        path="api/books/",
        path_norm="/api/books/",
        client_ip="127.0.0.1",
        scope="ip",
        quota_limit=10,
        quota_current=11,
        retry_after_sec=15,
        risk_score=65.0,
        active_waf_mode="ACTIVE_BLOCKING",
        api_protocol=ApiProtocol.REST,
    )
    reset_val = int(resp.headers["X-RateLimit-Reset"])
    assert reset_val >= now + 10, f"Expected epoch timestamp, got X-RateLimit-Reset={reset_val}"

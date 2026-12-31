"""Regression tests for fix4-a: fresh ponytail audit findings #1, #2, #3, #15, #19 (gateway area).

- #1  Spoofed X-Forwarded-For defeats the upstream per-IP lockout (services/proxy.py)
- #2  Mass Assignment bypass via multipart/form-data (security/engine.py)
- #3  SSRF short-form IPs (security/rules/ssrf.py)
- #15 Response DLP passes secret tokens (security/response_dlp.py)
- #19 Response DLP silently treats uninspectable responses as clean (security/response_dlp.py)

Also re-pins the fix3 R1 invariants the #2 change must preserve (JSON key
inspection: bare key for all rules, ``key=<literal>`` only for MASS-001).
"""

import json

import respx
from fastapi.testclient import TestClient
from httpx import Response

from app.api.proxy import get_rate_limiter, invalidate_waf_mode_cache
from app.core.config import get_settings
from app.db.models import SecurityEvent, WafConfigModel
from app.db.session import SessionLocal
from app.security.engine import RuleEngine
from app.security.response_dlp import REDACTED_PLACEHOLDER, ResponseDLPGuard

ADMIN_HEADERS = {"X-API-Key": get_settings().admin_api_key}

PROFILE_UPDATE_PATH = "/api/v1/vulnerable/users/profile/update/"
PROFILE_UPDATE_PROXY_PATH = f"/api/proxy{PROFILE_UPDATE_PATH}"
PROFILE_UPDATE_UPSTREAM = f"http://vulnerable-api:5000{PROFILE_UPDATE_PATH}"


def _set_waf_mode(mode: str) -> None:
    with SessionLocal() as db:
        cfg = db.query(WafConfigModel).filter(WafConfigModel.key == "waf_mode").first()
        if cfg is None:
            db.add(WafConfigModel(key="waf_mode", value=mode))
        else:
            cfg.value = mode
        db.commit()
    invalidate_waf_mode_cache()


def _multipart_body(fields: list[tuple[str, str]], boundary: str = "----Fix4TestBoundary"):
    """Builds a multipart/form-data body; returns (bytes, content-type)."""
    parts: list[str] = []
    for name, value in fields:
        parts.append(
            f'--{boundary}\r\nContent-Disposition: form-data; name="{name}"\r\n\r\n{value}\r\n'
        )
    parts.append(f"--{boundary}--\r\n")
    return "".join(parts).encode("utf-8"), f"multipart/form-data; boundary={boundary}"


def _multipart_with_file(fields, boundary="----Fix4TestBoundary"):
    """Multipart body with one file part plus plain fields."""
    body, ct = _multipart_body(fields, boundary)
    file_part = (
        f"--{boundary}\r\n"
        'Content-Disposition: form-data; name="avatar"; filename="pic.png"\r\n'
        "Content-Type: image/png\r\n\r\n"
        "FAKEPNGDATA\r\n"
    ).encode("utf-8")
    closing = f"--{boundary}--\r\n".encode("utf-8")
    return body[: -len(closing)] + file_part + closing, ct


MASS_MULTIPART_FIELDS = [("is_admin", "true"), ("role", "admin")]


# ---------------------------------------------------------------------------
# #1 — Spoofed X-Forwarded-For must be stripped; only the TCP peer is forwarded
# ---------------------------------------------------------------------------


@respx.mock
def test_fix4_spoofed_xff_single_ip_dropped(client: TestClient):
    """A client-sent X-Forwarded-For: 9.9.9.9 must NOT reach upstream; only the peer IP is stamped."""
    get_rate_limiter().reset()
    route = respx.get("http://vulnerable-api:5000/rest/headers-check").mock(
        return_value=Response(200, json={"status": "ok"})
    )
    try:
        client.get(
            "/api/proxy/rest/headers-check",
            headers={"X-Forwarded-For": "9.9.9.9"},
        )
    finally:
        get_rate_limiter().reset()
    assert route.called
    assert route.calls.last.request.headers["x-forwarded-for"] == "testclient"


@respx.mock
def test_fix4_spoofed_xff_chain_dropped(client: TestClient):
    """A spoofed multi-entry chain is dropped wholesale, not appended to."""
    get_rate_limiter().reset()
    route = respx.get("http://vulnerable-api:5000/rest/headers-check").mock(
        return_value=Response(200, json={"status": "ok"})
    )
    try:
        client.get(
            "/api/proxy/rest/headers-check",
            headers={"X-Forwarded-For": "203.0.113.7, 198.51.100.2"},
        )
    finally:
        get_rate_limiter().reset()
    assert route.called
    assert route.calls.last.request.headers["x-forwarded-for"] == "testclient"


# ---------------------------------------------------------------------------
# #2 — Mass Assignment via multipart/form-data (engine level)
# ---------------------------------------------------------------------------


def test_fix4_multipart_mass_assignment_blocked_at_engine():
    """Multipart is_admin=true + role=admin must fire MASS-001/002 like urlencoded does."""
    engine = RuleEngine()
    body, ct = _multipart_body(MASS_MULTIPART_FIELDS)
    result = engine.inspect_request(
        path=PROFILE_UPDATE_PATH,
        body_bytes=body,
        headers={"content-type": ct},
    )
    assert result.is_attack
    assert any(m.rule_id == "MASS-001" for m in result.matches)
    assert any(m.rule_id == "MASS-002" for m in result.matches)
    # 92.2 = 88.2 (CRITICAL 0.98) + 4.0 (second match). The urlencoded
    # twin scores 96.2 because its raw_body scan also matches once;
    # multipart text never contains "key=value", so no raw match — the
    # two field matches alone already clear the 85.0 critical threshold.
    assert result.rule_risk_score == 92.2, result.rule_risk_score


def test_fix4_multipart_mass_assignment_without_content_type_header():
    """Boundary from the body's first line works when no Content-Type is supplied."""
    engine = RuleEngine()
    body, _ct = _multipart_body(MASS_MULTIPART_FIELDS)
    result = engine.inspect_request(path=PROFILE_UPDATE_PATH, body_bytes=body)
    assert result.is_attack
    assert any(m.rule_id == "MASS-001" for m in result.matches)
    assert any(m.rule_id == "MASS-002" for m in result.matches)


def test_fix4_multipart_benign_fields_no_match():
    """Benign multipart fields must not false-positive on MASS rules."""
    engine = RuleEngine()
    body, ct = _multipart_body([("username", "alice"), ("bio", "hello world")])
    result = engine.inspect_request(
        path=PROFILE_UPDATE_PATH,
        body_bytes=body,
        headers={"content-type": ct},
    )
    assert not result.is_attack, result.matches
    assert result.rule_risk_score == 0.0


def test_fix4_multipart_file_part_does_not_hide_fields():
    """A file part in the same body must not stop field inspection."""
    engine = RuleEngine()
    body, ct = _multipart_with_file(MASS_MULTIPART_FIELDS)
    result = engine.inspect_request(
        path=PROFILE_UPDATE_PATH,
        body_bytes=body,
        headers={"content-type": ct},
    )
    assert result.is_attack
    assert any(m.rule_id == "MASS-001" for m in result.matches)
    assert any(m.rule_id == "MASS-002" for m in result.matches)


def test_fix4_multipart_sqli_value_still_caught():
    """Attack strings inside multipart field values are caught, not just MASS keys.

    The value fires SQLI-002 at both raw_body and the field location —
    the exact same matches the urlencoded twin produces.
    """
    engine = RuleEngine()
    body, ct = _multipart_body([("comment", "' UNION SELECT 1,2--")])
    result = engine.inspect_request(
        path="/api/comments",
        body_bytes=body,
        headers={"content-type": ct},
    )
    assert result.is_attack
    assert any(m.rule_id == "SQLI-002" for m in result.matches)
    assert result.rule_risk_score == 89.5, result.rule_risk_score


def test_fix4_urlencoded_mass_assignment_unchanged():
    """The urlencoded twin still scores 96.2 (MASS-001 x2 + MASS-002)."""
    engine = RuleEngine()
    result = engine.inspect_request(
        path=PROFILE_UPDATE_PATH, body_bytes=b"is_admin=true&role=admin"
    )
    assert result.is_attack
    assert result.rule_risk_score == 96.2, result.rule_risk_score
    assert [m.rule_id for m in result.matches] == ["MASS-001", "MASS-001", "MASS-002"]


# ---------------------------------------------------------------------------
# #2 — Mass Assignment via multipart/form-data (gateway level)
# ---------------------------------------------------------------------------


@respx.mock
def test_fix4_multipart_mass_assignment_blocked_at_gateway(client: TestClient):
    """Multipart POST to profile-update in ACTIVE_BLOCKING -> 403, upstream NEVER called."""
    get_rate_limiter().reset()
    _set_waf_mode("ACTIVE_BLOCKING")
    route = respx.post(PROFILE_UPDATE_UPSTREAM).mock(
        return_value=Response(200, json={"status": "ok"})
    )
    try:
        response = client.post(
            PROFILE_UPDATE_PROXY_PATH,
            files={"is_admin": (None, "true"), "role": (None, "admin")},
        )
    finally:
        _set_waf_mode("MONITOR_ONLY")
        get_rate_limiter().reset()
    assert response.status_code == 403, response.text
    assert response.json()["blocked"] is True
    # The block must come from the MASS rules, not schema/ML.
    assert response.json()["attack_type"] == "MASS_ASSIGNMENT"
    assert "MASS-001" in response.json()["matched_rules"]
    assert "MASS-002" in response.json()["matched_rules"]
    assert not route.called, "multipart MASS payload reached the upstream"
    req_id = response.headers["X-Request-ID"]
    with SessionLocal() as db:
        event = (
            db.query(SecurityEvent)
            .filter(SecurityEvent.request_id == req_id)
            .first()
        )
    assert event is not None
    assert event.attack_type == "MASS_ASSIGNMENT"
    assert event.action == "BLOCKED"


# ---------------------------------------------------------------------------
# Fix3 R1 invariants the #2 change must preserve (JSON key inspection)
# ---------------------------------------------------------------------------


def test_fix4_r1_benign_json_keys_no_sqli_fp():
    """Benign JSON keys containing SQL words must NOT trigger SQLI-001 (R1)."""
    engine = RuleEngine()
    result = engine.inspect_request(
        path="/api/test",
        body_bytes=json.dumps({"yes or no": "yes"}).encode("utf-8"),
    )
    assert not result.is_attack, result.matches
    assert result.rule_risk_score == 0.0
    assert result.total_matches == 0


def test_fix4_r1_attack_value_score_unchanged():
    """Attack values keep their ORIGINAL score and match count (R1)."""
    engine = RuleEngine()
    result = engine.inspect_request(
        path="/api/test",
        body_bytes=json.dumps({"comment": "' UNION SELECT 1,2--"}).encode("utf-8"),
    )
    assert result.is_attack
    assert result.rule_risk_score == 85.5, result.rule_risk_score
    assert result.total_matches == 1, result.matches


def test_fix4_r1_mass001_still_value_aware():
    """MASS-001 still judges the value at key level after the R1 split."""
    engine = RuleEngine()
    for payload in ({"is_admin": False}, {"permissions": None}):
        result = engine.inspect_request(
            path="/api/users", body_bytes=json.dumps(payload).encode("utf-8")
        )
        assert not any(m.rule_id == "MASS-001" for m in result.matches), (
            f"MASS-001 false positive on {payload}: {result.matches}"
        )
    for payload in ({"is_admin": True}, {"role": "admin"}):
        result = engine.inspect_request(
            path="/api/users", body_bytes=json.dumps(payload).encode("utf-8")
        )
        assert any(m.rule_id == "MASS-001" for m in result.matches), (
            f"missed MASS-001 on {payload}: {result.matches}"
        )


# ---------------------------------------------------------------------------
# #3 — SSRF short-form IPs
# ---------------------------------------------------------------------------


def test_fix4_ssrf_short_form_ips_blocked():
    """All 6 short forms from the audit must be blocked by SSRF-005."""
    engine = RuleEngine()
    for url in (
        "http://127.1/admin",
        "http://127.0.1/admin",
        "http://0/admin",
        "http://10.1/admin",
        "http://0x7f.0.0.1/admin",
        "http://[::ffff:127.0.0.1]/admin",
    ):
        result = engine.inspect_request(
            path="/api/v1/vulnerable/books/fetch-cover/",
            query_params=f"url={url}",
        )
        assert result.is_attack, f"SSRF short form not blocked: {url}"
        assert any(m.rule_id == "SSRF-005" for m in result.matches), (
            f"SSRF-005 missing for {url}: {result.matches}"
        )


def test_fix4_ssrf_full_quad_and_localhost_still_blocked():
    """127.0.0.1 (SSRF-003) and localhost stay blocked."""
    engine = RuleEngine()
    for url in (
        "http://127.0.0.1/admin",
        "http://127.0.0.1:8001/health",
        "http://localhost:8001/health",
        "http://192.168.1.10/admin",
        "http://10.0.0.5/admin",
        "http://172.16.0.9/admin",
        "http://169.254.169.254/latest/meta-data/",
        "http://2130706433:8000/admin",
    ):
        result = engine.inspect_request(
            path="/api/v1/vulnerable/books/fetch-cover/",
            query_params=f"url={url}",
        )
        assert result.is_attack, f"SSRF URL not blocked: {url}"


def test_fix4_ssrf_short_form_in_json_body_blocked():
    """Short forms are blocked in JSON body values too, not just query params."""
    engine = RuleEngine()
    result = engine.inspect_request(
        path="/api/v1/vulnerable/books/fetch-cover/",
        body_bytes=json.dumps({"url": "http://127.1:8001/health"}).encode("utf-8"),
    )
    assert result.is_attack
    assert any(m.rule_id == "SSRF-005" for m in result.matches)


def test_fix4_ssrf_public_ips_still_allowed():
    """Public IPs and public hosts must NOT be blocked."""
    engine = RuleEngine()
    for url in (
        "http://8.8.8.8/admin",
        "http://93.184.216.34/cover.jpg",
        "https://covers.openlibrary.org/b/id/240727-S.jpg",
        "https://example.com/admin",
    ):
        result = engine.inspect_request(
            path="/api/v1/vulnerable/books/fetch-cover/",
            query_params=f"url={url}",
        )
        assert not result.is_attack, f"false positive on public URL {url}: {result.matches}"


# ---------------------------------------------------------------------------
# #15 — Response DLP must redact token-ish keys
# ---------------------------------------------------------------------------


def _users_list_payload():
    return {
        "users": [
            {
                "username": "alice",
                "email": "alice@example.com",
                "password_hash": "pbkdf2_sha256$260000$abc$def",
                "internal_secret_token": "tok-live-123",
                "api_key": "sk-live-456",
                "access_token": "eyJhbGciOiJIUzI1NiJ9",
            }
        ]
    }


def test_fix4_dlp_redacts_token_keys_in_users_list():
    """Token fields in the users-list payload shape must be redacted like password_hash."""
    guard = ResponseDLPGuard()
    result = guard.inspect_and_redact(
        json.dumps(_users_list_payload()).encode("utf-8"),
        "application/json",
        200,
    )
    assert result.has_leak
    assert result.redacted
    assert result.redacted_bytes is not None
    redacted = json.loads(result.redacted_bytes)
    user = redacted["users"][0]
    assert user["password_hash"] == REDACTED_PLACEHOLDER
    assert user["internal_secret_token"] == REDACTED_PLACEHOLDER
    assert user["api_key"] == REDACTED_PLACEHOLDER
    assert user["access_token"] == REDACTED_PLACEHOLDER
    # Benign fields survive untouched.
    assert user["username"] == "alice"
    assert user["email"] == "alice@example.com"
    for leaked in (
        "response.users[0].password_hash",
        "response.users[0].internal_secret_token",
        "response.users[0].api_key",
        "response.users[0].access_token",
    ):
        assert leaked in result.leaked_fields, result.leaked_fields
    assert result.finding_count == 4


def test_fix4_dlp_token_key_match_is_case_insensitive():
    """API_KEY / Access_Token / REFRESH_TOKEN casing variants are redacted too."""
    guard = ResponseDLPGuard()
    payload = {"API_KEY": "k1", "Access_Token": "t1", "refresh_token": "t2", "session": "ok"}
    result = guard.inspect_and_redact(
        json.dumps(payload).encode("utf-8"), "application/json", 200
    )
    assert result.has_leak
    redacted = json.loads(result.redacted_bytes)
    assert redacted["API_KEY"] == REDACTED_PLACEHOLDER
    assert redacted["Access_Token"] == REDACTED_PLACEHOLDER
    assert redacted["refresh_token"] == REDACTED_PLACEHOLDER
    assert redacted["session"] == "ok"


def test_fix4_dlp_empty_token_values_not_flagged():
    """Empty/None token values are not leaks (same guard as the exact-match keys)."""
    guard = ResponseDLPGuard()
    payload = {"api_key": "", "access_token": None, "username": "bob"}
    result = guard.inspect_and_redact(
        json.dumps(payload).encode("utf-8"), "application/json", 200
    )
    assert not result.has_leak


# ---------------------------------------------------------------------------
# #19 — Response DLP fail-closed on uninspectable responses
# ---------------------------------------------------------------------------


def test_fix4_dlp_oversize_body_flagged_uninspectable():
    """A 600 KB body carrying password_hash must be flagged, not reported clean."""
    guard = ResponseDLPGuard()
    big = json.dumps(
        {"users": [{"password_hash": "pbkdf2_sha256$abc", "pad": "x" * 600_000}]}
    ).encode("utf-8")
    assert len(big) > ResponseDLPGuard.MAX_INSPECT_BYTES
    result = guard.inspect_and_redact(big, "application/json", 200)
    assert result.has_leak, "oversize response reported clean"
    assert result.uninspectable is True
    assert result.redacted is False
    assert result.redacted_bytes is None, "uninspectable body must pass through unredacted"
    assert result.uninspectable_reason is not None
    assert "exceeds" in result.uninspectable_reason
    assert "524288" in result.uninspectable_reason
    assert any("uninspectable" in f for f in result.leaked_fields)


def test_fix4_dlp_deep_nesting_flagged_uninspectable():
    """A password_hash nested 30 levels deep must be flagged, not reported clean."""
    guard = ResponseDLPGuard()
    deep: dict = {"password_hash": "pbkdf2_sha256$abc"}
    for _ in range(30):
        deep = {"layer": deep}
    result = guard.inspect_and_redact(
        json.dumps(deep).encode("utf-8"), "application/json", 200
    )
    assert result.has_leak, "over-depth response reported clean"
    assert result.uninspectable is True
    assert result.redacted is False
    assert result.uninspectable_reason is not None
    assert "depth" in result.uninspectable_reason


def test_fix4_dlp_small_leak_still_redacted_normally():
    """Normal inspectable leaks are unchanged: redacted, NOT uninspectable."""
    guard = ResponseDLPGuard()
    result = guard.inspect_and_redact(
        json.dumps({"password_hash": "pbkdf2_sha256$abc"}).encode("utf-8"),
        "application/json",
        200,
    )
    assert result.has_leak
    assert result.redacted
    assert result.uninspectable is False
    assert json.loads(result.redacted_bytes)["password_hash"] == REDACTED_PLACEHOLDER


def test_fix4_dlp_clean_small_body_still_clean():
    """A small body with no sensitive fields is still a clean result."""
    guard = ResponseDLPGuard()
    result = guard.inspect_and_redact(
        json.dumps({"users": [{"username": "alice"}]}).encode("utf-8"),
        "application/json",
        200,
    )
    assert not result.has_leak
    assert result.uninspectable is False


@respx.mock
def test_fix4_dlp_oversize_body_surfaces_monitor_alert_at_gateway(client: TestClient):
    """An uninspectable upstream response must surface as a MONITOR DLP alert, not silence.

    In MONITOR_ONLY the 600 KB body passes through to the client, but the
    gateway must log a DLP MONITOR SecurityEvent and set X-WAF-DLP-Alert.
    """
    get_rate_limiter().reset()
    _set_waf_mode("MONITOR_ONLY")
    big_payload = {"users": [{"username": "u", "password_hash": "pbkdf2_sha256$abc", "pad": "x" * 600_000}]}
    big_body = json.dumps(big_payload).encode("utf-8")
    assert len(big_body) > ResponseDLPGuard.MAX_INSPECT_BYTES
    route = respx.get("http://vulnerable-api:5000/api/v1/vulnerable/users/list/").mock(
        return_value=Response(200, content=big_body, headers={"content-type": "application/json"})
    )
    try:
        response = client.get("/api/proxy/api/v1/vulnerable/users/list/")
    finally:
        get_rate_limiter().reset()
    assert route.called
    assert response.status_code == 200
    # Body passes through unredacted (the guard could not inspect it)...
    assert "pbkdf2_sha256$abc" in response.text
    # ...but the alert must surface.
    assert response.headers.get("X-WAF-DLP-Alert") == "MONITOR"
    req_id = response.headers["X-Request-ID"]
    with SessionLocal() as db:
        event = (
            db.query(SecurityEvent)
            .filter(SecurityEvent.request_id == req_id)
            .first()
        )
    assert event is not None, "no DLP SecurityEvent recorded for uninspectable response"
    assert event.attack_type == "EXCESSIVE_DATA_EXPOSURE"
    assert event.action == "MONITOR"
    details = json.loads(event.details or "{}")
    assert "uninspectable" in json.dumps(details).lower()

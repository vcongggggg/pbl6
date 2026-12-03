import datetime

from fastapi.testclient import TestClient

from app.core.config import get_settings
from app.db.models import RequestLog, SecurityEvent
from app.db.session import SessionLocal

ADMIN_HEADERS = {"X-API-Key": get_settings().admin_api_key}


def _now() -> datetime.datetime:
    return datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)


def test_a17_stats_mutually_exclusive_actions_and_safe_requests(client: TestClient):
    """A-17: MONITOR rate-limit is not double-counted and safe_requests reflects clean RequestLogs."""
    client.post("/dashboard/reset-demo", headers=ADMIN_HEADERS)
    db = SessionLocal()
    try:
        now = _now()
        # Clean benign request
        db.add(
            RequestLog(
                request_id="req-clean-1",
                timestamp=now,
                client_ip="10.0.0.10",
                method="GET",
                url="/api/v1/books",
                path="/api/v1/books",
            )
        )
        # Single malicious request generating 2 SecurityEvents (multi-detector / request+response)
        db.add(
            RequestLog(
                request_id="req-multi-attack-1",
                timestamp=now,
                client_ip="10.0.0.20",
                method="POST",
                url="/api/v1/login",
                path="/api/v1/login",
            )
        )
        db.add(
            SecurityEvent(
                event_id="evt-a17-1",
                request_id="req-multi-attack-1",
                timestamp=now,
                client_ip="10.0.0.20",
                attack_type="RATE_LIMIT_EXCEEDED",
                severity="MEDIUM",
                action="MONITOR",
                risk_score=62.0,
                rule_score=0.0,
            )
        )
        db.add(
            SecurityEvent(
                event_id="evt-a17-2",
                request_id="req-multi-attack-1",
                timestamp=now,
                client_ip="10.0.0.20",
                attack_type="SQL_INJECTION",
                severity="CRITICAL",
                action="BLOCKED",
                risk_score=95.0,
                rule_score=95.0,
            )
        )
        # Enforced rate limit event
        db.add(
            RequestLog(
                request_id="req-rl-2",
                timestamp=now,
                client_ip="10.0.0.21",
                method="GET",
                url="/api/v1/books",
                path="/api/v1/books",
            )
        )
        db.add(
            SecurityEvent(
                event_id="evt-a17-3",
                request_id="req-rl-2",
                timestamp=now,
                client_ip="10.0.0.21",
                attack_type="RATE_LIMIT_EXCEEDED",
                severity="HIGH",
                action="RATE_LIMIT",
                risk_score=70.0,
                rule_score=0.0,
            )
        )
        db.commit()
    finally:
        db.close()

    res = client.get("/dashboard/stats", headers=ADMIN_HEADERS)
    assert res.status_code == 200
    data = res.json()
    assert data["total_requests"] == 3
    assert data["attacks_detected"] == 3
    assert data["blocked_count"] == 1
    assert data["rate_limited_count"] == 1
    assert data["monitored_count"] == 1
    assert data["safe_requests"] == 1
    assert data["safe_request_rate"] == 33.3


def test_a17_distribution_includes_dynamic_attack_types(client: TestClient):
    """A-17: /distribution dynamically includes non-core families such as BOLA_IDOR and SSRF."""
    client.post("/dashboard/reset-demo", headers=ADMIN_HEADERS)
    db = SessionLocal()
    try:
        now = _now()
        for idx, atype in enumerate(["SQL_INJECTION", "BOLA_IDOR", "SSRF", "RATE_LIMIT_EXCEEDED"]):
            db.add(
                SecurityEvent(
                    event_id=f"evt-dist-{idx}",
                    request_id=f"req-dist-{idx}",
                    timestamp=now,
                    client_ip="10.0.0.30",
                    attack_type=atype,
                    severity="HIGH",
                    action="BLOCKED",
                    risk_score=85.0,
                    rule_score=85.0,
                )
            )
        db.commit()
    finally:
        db.close()

    res = client.get("/dashboard/distribution", headers=ADMIN_HEADERS)
    assert res.status_code == 200
    items = res.json()
    by_key = {item["key"]: item for item in items}
    assert by_key["SQL_INJECTION"]["percentage"] == 25.0
    assert by_key["BOLA_IDOR"]["count"] == 1
    assert by_key["BOLA_IDOR"]["percentage"] == 25.0
    assert by_key["SSRF"]["percentage"] == 25.0
    assert by_key["RATE_LIMIT_EXCEEDED"]["percentage"] == 25.0
    assert sum(item["count"] for item in items) == 4


def test_a17_and_a16_sessions_filters_and_null_risk_coalesce(client: TestClient):
    """A-17 & A-16: /sessions filters nested events by stage/client_ip and coalesces null risk_score."""
    client.post("/dashboard/reset-demo", headers=ADMIN_HEADERS)
    db = SessionLocal()
    try:
        now = _now()
        db.add_all([
            SecurityEvent(
                event_id="evt-sess-1",
                request_id="req-sess-1",
                timestamp=now,
                client_ip="10.0.0.50",
                attack_type="BOLA_IDOR",
                severity="MEDIUM",
                action="MONITOR",
                risk_score=None,
                session_id="sess-shared-1",
                kill_chain_stage="RECONNAISSANCE",
            ),
            SecurityEvent(
                event_id="evt-sess-2",
                request_id="req-sess-2",
                timestamp=now + datetime.timedelta(seconds=2),
                client_ip="10.0.0.50",
                attack_type="SQL_INJECTION",
                severity="CRITICAL",
                action="BLOCKED",
                risk_score=95.0,
                session_id="sess-shared-1",
                kill_chain_stage="EXPLOITATION",
            ),
        ])
        db.commit()
    finally:
        db.close()

    res = client.get("/dashboard/sessions?stage=RECONNAISSANCE", headers=ADMIN_HEADERS)
    assert res.status_code == 200
    data = res.json()
    assert data["total"] == 1
    sess = data["items"][0]
    assert sess["total_events"] == 1
    assert len(sess["events"]) == 1
    assert sess["events"][0]["kill_chain_stage"] == "RECONNAISSANCE"
    assert sess["events"][0]["risk_score"] == 0.0

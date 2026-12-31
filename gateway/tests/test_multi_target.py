import socket
from unittest.mock import patch

import httpx
import pytest
import respx
from fastapi.testclient import TestClient

from app.core.config import get_settings
from app.db.models import RequestLog, SecurityEvent, UpstreamTarget, WafConfigModel
from app.db.session import SessionLocal
from app.services.targets import (
    invalidate_targets_cache,
    validate_match_host,
    validate_target_base_url,
)

_PUBLIC_ADDRINFO = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]


@pytest.fixture(autouse=True)
def cleanup_targets_table():
    """Keep upstream_targets clean before and after each test."""
    with SessionLocal() as db:
        db.query(UpstreamTarget).delete()
        db.commit()
    invalidate_targets_cache()
    yield
    with SessionLocal() as db:
        db.query(UpstreamTarget).delete()
        db.commit()
    invalidate_targets_cache()


def _admin_headers() -> dict[str, str]:
    return {"X-API-Key": get_settings().admin_api_key}


def test_ssrf_and_self_loop_rejected_on_target_create(client: TestClient):
    headers = _admin_headers()

    # Cloud metadata IP must fail
    r_meta = client.post(
        "/api/dashboard/targets",
        headers=headers,
        json={
            "action": "create",
            "slug": "aws-meta",
            "base_url": "http://169.254.169.254/latest/meta-data",
        },
    )
    assert r_meta.status_code == 422

    # Self-loop back to gateway port 8000 must fail
    r_loop = client.post(
        "/api/dashboard/targets",
        headers=headers,
        json={
            "action": "create",
            "slug": "self-loop",
            "base_url": "http://127.0.0.1:8000",
        },
    )
    assert r_loop.status_code == 422

    # Reserved slug must fail
    r_res = client.post(
        "/api/dashboard/targets",
        headers=headers,
        json={
            "action": "create",
            "slug": "dashboard",
            "base_url": "https://lingual-web.onrender.com",
        },
    )
    assert r_res.status_code == 422


@respx.mock
def test_multi_target_routing_waf_override_and_telemetry_filtering(client: TestClient):
    headers = _admin_headers()

    # Reset demo logs first for deterministic counts
    client.post("/api/dashboard/reset-demo", headers=headers)

    # Mock health probes & traffic endpoints for two distinct upstream URLs
    lingual_probe = respx.get("https://lingual-web.onrender.com/").mock(
        return_value=httpx.Response(200, json={"site": "lingual"})
    )
    lingual_vocab = respx.get("https://lingual-web.onrender.com/api/vocabulary").mock(
        return_value=httpx.Response(200, json={"items": ["hello"]})
    )
    partner_api = respx.get("https://partner-api.example.com/v1/status").mock(
        return_value=httpx.Response(200, json={"partner": "ok"})
    )
    respx.get("https://partner-api.example.com/v1").mock(
        return_value=httpx.Response(200, json={"health": "ok"})
    )
    respx.get("http://vulnerable-api:5000").mock(
        return_value=httpx.Response(200, json={"default": "ok"})
    )

    with patch("app.services.targets.socket.getaddrinfo", return_value=_PUBLIC_ADDRINFO):
        # 1. Register Target A (ACTIVE_BLOCKING override) and Target B (MONITOR_ONLY override + Host match)
        r1 = client.post(
            "/api/dashboard/targets",
            headers=headers,
            json={
                "action": "create",
                "slug": "lingual-web",
                "name": "Lingual Web",
                "base_url": "https://lingual-web.onrender.com/",
                "waf_mode_override": "ACTIVE_BLOCKING",
            },
        )
        assert r1.status_code == 200, r1.text

        r2 = client.post(
            "/api/dashboard/targets",
            headers=headers,
            json={
                "action": "create",
                "slug": "partner",
                "name": "Partner Service",
                "base_url": "https://partner-api.example.com/v1",
                "match_host": "partner.local",
                "waf_mode_override": "MONITOR_ONLY",
            },
        )
        assert r2.status_code == 200, r2.text

        # 2. Benign request via /t/lingual-web/... forwards to lingual-web
        benign_resp = client.get("/t/lingual-web/api/vocabulary")
        assert benign_resp.status_code == 200
        assert benign_resp.json() == {"items": ["hello"]}
        assert lingual_vocab.called

        # 3. SQLi attack via /t/lingual-web/... is BLOCKED (403) because of ACTIVE_BLOCKING override
        sqli_lingual = client.get(
            "/t/lingual-web/api/vocabulary",
            params={"q": "1' UNION SELECT username, password FROM users--"},
        )
        assert sqli_lingual.status_code == 403

        # 4. Same SQLi via Host: partner.local is MONITORED (200 forwarded) because partner override is MONITOR_ONLY
        sqli_partner = client.get(
            "/status",
            params={"q": "1' UNION SELECT username, password FROM users--"},
            headers={"Host": "partner.local"},
        )
        assert sqli_partner.status_code == 200
        assert partner_api.called

        # 5. Unknown slug returns 404, disabled target returns 503 (both logged via S-14), Host to disabled returns 503 (S-3)
        assert client.get("/t/nonexistent-site/test").status_code == 404
        client.post(
            "/api/dashboard/targets",
            headers=headers,
            json={"action": "toggle_enabled", "slug": "partner", "enabled": False},
        )
        assert client.get("/t/partner/status").status_code == 503
        host_disabled = client.get("/status", headers={"Host": "partner.local"})
        assert host_disabled.status_code == 503
        assert host_disabled.json()["error"] == "TARGET_DISABLED"

        # 6. Set lingual-web as primary default -> root catch-all routes to lingual-web
        client.post(
            "/api/dashboard/targets",
            headers=headers,
            json={"action": "set_default", "slug": "lingual-web"},
        )
        root_resp = client.get("/api/vocabulary")
        assert root_resp.status_code == 200
        assert lingual_probe.called or lingual_vocab.called

        # 7. Verify per-target telemetry filtering on /stats and /events
        stats_lingual = client.get(
            "/api/dashboard/stats", params={"target": "lingual-web"}, headers=headers
        ).json()
        stats_partner = client.get(
            "/api/dashboard/stats", params={"target": "partner"}, headers=headers
        ).json()
        assert stats_lingual["total_requests"] >= 3
        assert stats_lingual["blocked_count"] >= 1
        assert stats_partner["total_requests"] >= 1
        assert stats_partner["monitored_count"] >= 1

        events_lingual = client.get(
            "/api/dashboard/events", params={"target": "lingual-web"}, headers=headers
        ).json()
        assert events_lingual["total"] >= 1
        assert all(it["target_slug"] == "lingual-web" for it in events_lingual["items"])

        targets_list = client.get("/api/dashboard/targets", headers=headers).json()
        by_slug = {it["slug"]: it for it in targets_list["items"]}
        assert by_slug["lingual-web"]["is_default"] is True
        assert by_slug["partner"]["enabled"] is False


def test_target_crud_validation_404_default_and_ssrf_bypasses(client: TestClient):
    headers = _admin_headers()

    # #1: Updating unknown slug without base_url must return 404, not 500 AttributeError
    r_missing = client.post(
        "/api/dashboard/targets",
        headers=headers,
        json={"action": "update", "slug": "missing-target", "name": "Renamed"},
    )
    assert r_missing.status_code == 404

    # #3: Creating slug="default" must be rejected with 422
    r_def = client.post(
        "/api/dashboard/targets",
        headers=headers,
        json={"action": "create", "slug": "default", "base_url": "https://example.com"},
    )
    assert r_def.status_code == 422

    # #4 & M-1: Decimal/hex/octal metadata, loopback, private LAN, wildcard/local suffixes, and single-label hosts must return 422
    for bad_url in (
        "http://2852039166/latest/meta-data",
        "http://0xa9fea9fe/latest/meta-data",
        "http://0177.0.0.1:8000",
        "http://127.0.0.2:8000",
        "http://[::ffff:127.0.0.1]:8000",
        "http://192.168.1.1/admin",
        "http://10.0.0.5:2375/containers/json",
        "http://127.0.0.1:5000/",
        "http://127.0.0.1:8001/",
        "http://127.0.0.1:6379/",
        "http://[::1]:5000/",
        "http://100.100.100.200/latest/meta-data/",
        "http://169.254.170.2/v2/credentials",
        "http://internal.corp.local/",
        "http://lvh.me:5000/",
        "http://redis:6379/",
    ):
        r_bad = client.post(
            "/api/dashboard/targets",
            headers=headers,
            json={"action": "create", "slug": "ssrf-test", "base_url": bad_url},
        )
        assert r_bad.status_code == 422, f"Expected 422 for {bad_url}, got {r_bad.status_code}"

    # DNS resolution returning private IP must be rejected even on public-looking hostnames
    with patch(
        "app.services.targets.socket.getaddrinfo",
        return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.5", 443))],
    ):
        with pytest.raises(ValueError):
            validate_target_base_url("https://rebind.example.com")

    # Explicit internal host allowlist permits only configured host:port, still blocking gateway port self-loop
    assert (
        validate_target_base_url(
            "http://127.0.0.1:5000/",
            gateway_port=8000,
            allowed_internal_hosts=["127.0.0.1:5000"],
        )
        == "http://127.0.0.1:5000"
    )
    with pytest.raises(ValueError):
        validate_target_base_url(
            "http://127.0.0.1:8000/",
            gateway_port=8000,
            allowed_internal_hosts=["127.0.0.1:5000"],
        )

    # S-1: Per-target waf_mode_override='OFF' must be rejected via Dashboard API
    r_off = client.post(
        "/api/dashboard/targets",
        headers=headers,
        json={
            "action": "create",
            "slug": "no-waf",
            "base_url": "https://demo.example.com",
            "waf_mode_override": "OFF",
        },
    )
    assert r_off.status_code == 422

    # Happy-path create -> update (without base_url) -> delete
    with patch("app.services.targets.socket.getaddrinfo", return_value=_PUBLIC_ADDRINFO):
        assert (
            client.post(
                "/api/dashboard/targets",
                headers=headers,
                json={"action": "create", "slug": "demo-app", "base_url": "https://demo.example.com"},
            ).status_code
            == 200
        )
    assert (
        client.post(
            "/api/dashboard/targets",
            headers=headers,
            json={"action": "update", "slug": "demo-app", "name": "Demo Updated"},
        ).status_code
        == 200
    )
    assert (
        client.post(
            "/api/dashboard/targets",
            headers=headers,
            json={"action": "delete", "slug": "demo-app"},
        ).status_code
        == 200
    )


@respx.mock
def test_stats_global_mode_disabled_status_and_isolated_buckets(client: TestClient):
    from app.api.proxy import get_rate_limiter

    headers = _admin_headers()
    get_rate_limiter().reset()
    try:
        respx.get("https://site-a.example.com/").mock(return_value=httpx.Response(200))
        respx.post("https://site-a.example.com/rest/user/login").mock(return_value=httpx.Response(200, json={"ok": True}))
        respx.post("https://site-b.example.com/rest/user/login").mock(return_value=httpx.Response(200, json={"ok": True}))

        with patch("app.services.targets.socket.getaddrinfo", return_value=_PUBLIC_ADDRINFO):
            assert (
                client.post(
                    "/api/dashboard/targets",
                    headers=headers,
                    json={
                        "action": "create",
                        "slug": "site-a",
                        "base_url": "https://site-a.example.com",
                        "waf_mode_override": "MONITOR_ONLY",
                    },
                ).status_code
                == 200
            )
            assert (
                client.post(
                    "/api/dashboard/targets",
                    headers=headers,
                    json={
                        "action": "create",
                        "slug": "site-b",
                        "base_url": "https://site-b.example.com",
                        "waf_mode_override": "ACTIVE_BLOCKING",
                    },
                ).status_code
                == 200
            )

            # #2: Selecting site-a keeps global waf_mode while exposing target_waf_mode_override separately
            client.post("/api/dashboard/toggle-waf-mode", headers=headers, json={"mode": "ACTIVE_BLOCKING"})
            stats_a = client.get("/api/dashboard/stats", params={"target": "site-a"}, headers=headers).json()
            assert stats_a["waf_mode"] == "ACTIVE_BLOCKING"
            assert stats_a["target_waf_mode_override"] == "MONITOR_ONLY"

            # #5: Both targets enforcing ACTIVE_BLOCKING — exhausting site-b auth bucket (429) must NOT throttle site-a
            client.post(
                "/api/dashboard/targets",
                headers=headers,
                json={"action": "update", "slug": "site-a", "waf_mode_override": "ACTIVE_BLOCKING"},
            )
            for _ in range(10):
                assert client.post("/t/site-b/rest/user/login").status_code == 200
            assert client.post("/t/site-b/rest/user/login").status_code == 429
            assert client.post("/t/site-a/rest/user/login").status_code == 200

            # #8: Disabled target skips upstream probe and reports target_status="disabled"
            client.post(
                "/api/dashboard/targets",
                headers=headers,
                json={"action": "toggle_enabled", "slug": "site-a", "enabled": False},
            )
            stats_disabled = client.get("/api/dashboard/stats", params={"target": "site-a"}, headers=headers).json()
            assert stats_disabled["target_status"] == "disabled"
            assert stats_disabled["target_latency_ms"] == 0.0
    finally:
        get_rate_limiter().reset()


@respx.mock
def test_forward_time_dns_rebind_refused_before_outbound_http(client: TestClient):
    """M-1: Re-validating DNS at forward time blocks rebound/private IPs without touching upstream."""
    headers = _admin_headers()
    rebind_upstream = respx.get("https://rebind.example.com/secret").mock(
        return_value=httpx.Response(200, json={"leaked": True})
    )
    with patch("app.services.targets.socket.getaddrinfo", return_value=_PUBLIC_ADDRINFO):
        r = client.post(
            "/api/dashboard/targets",
            headers=headers,
            json={"action": "create", "slug": "rebind-app", "base_url": "https://rebind.example.com"},
        )
        assert r.status_code == 200

    rebind_addr = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 443))]
    with patch("app.services.targets.socket.getaddrinfo", return_value=rebind_addr):
        resp = client.get("/t/rebind-app/secret")
        assert resp.status_code == 502
        assert resp.json()["error"]["code"] == "SSRF_BLOCKED_UPSTREAM"
        assert not rebind_upstream.called


@respx.mock
def test_slug_names_do_not_poison_rate_limit_scope_and_unknown_logs_persist(client: TestClient):
    """M-2, S-14, S-8, S-2: slugs 'login'/'admin'/'files' get global quota; 404/503 log; stats unknown doesn't probe."""
    from app.api.proxy import get_rate_limiter

    headers = _admin_headers()
    get_rate_limiter().reset()
    client.post("/api/dashboard/reset-demo", headers=headers)
    try:
        respx.get("https://login-site.example.com/api/items").mock(return_value=httpx.Response(200, json={"ok": True}))
        with patch("app.services.targets.socket.getaddrinfo", return_value=_PUBLIC_ADDRINFO):
            assert (
                client.post(
                    "/api/dashboard/targets",
                    headers=headers,
                    json={
                        "action": "create",
                        "slug": "login",
                        "base_url": "https://login-site.example.com",
                        "waf_mode_override": "ACTIVE_BLOCKING",
                    },
                ).status_code
                == 200
            )
            # M-2: 12 requests to /t/login/api/items must NOT hit auth quota (10/min); scope is global (60/min)
            for _ in range(12):
                assert client.get("/t/login/api/items").status_code == 200
            assert client.get("/t/login/api/items").status_code == 200

            # S-2: Global OFF kill-switch cannot be overridden by per-target ACTIVE_BLOCKING
            with SessionLocal() as db:
                db.query(WafConfigModel).filter(WafConfigModel.key == "waf_mode").delete()
                db.add(WafConfigModel(key="waf_mode", value="OFF"))
                db.commit()
            try:
                sqli_under_off = client.get(
                    "/t/login/api/items",
                    params={"q": "1' UNION SELECT username, password FROM users--"},
                )
                assert sqli_under_off.status_code == 200
            finally:
                with SessionLocal() as db:
                    db.query(WafConfigModel).filter(WafConfigModel.key == "waf_mode").delete()
                    db.add(WafConfigModel(key="waf_mode", value="MONITOR_ONLY"))
                    db.commit()

        # S-14: 404 unknown slug is recorded in RequestLog
        miss = client.get("/t/does-not-exist/probe")
        assert miss.status_code == 404
        with SessionLocal() as db:
            row = db.query(RequestLog).filter(RequestLog.target_slug == "does-not-exist").first()
            assert row is not None
            assert row.response_status == 404
            assert row.path == "/t/does-not-exist/probe"

        # S-8: /stats?target=nonexistent reports unknown without probing .env upstream
        stats_unknown = client.get("/api/dashboard/stats", params={"target": "nonexistent-slug"}, headers=headers).json()
        assert stats_unknown["target_status"] == "unknown"
        assert stats_unknown["target_latency_ms"] == 0.0
    finally:
        get_rate_limiter().reset()


@respx.mock
def test_schema_validation_inheritance_semantics_and_match_host_normalization(client: TestClient):
    """S-5 (#10) & S-6: None inherits global SchemaValidator; False skips schema; match_host rejects locals & matches portless."""
    headers = _admin_headers()
    client.post("/api/dashboard/reset-demo", headers=headers)

    # S-6 validation checks
    for bad_host in ("localhost", "gateway", "127.0.0.1", "app..example.com", "singlelabel"):
        with pytest.raises(ValueError):
            validate_match_host(bad_host)
    assert validate_match_host("Partner.Local.:80") == "partner.local"
    assert validate_match_host("partner.local:8080") == "partner.local:8080"

    respx.post("https://inherit.example.com/api/v1/vulnerable/auth/login/").mock(
        return_value=httpx.Response(200, json={"ok": True})
    )
    respx.post("https://noschema.example.com/api/v1/vulnerable/auth/login/").mock(
        return_value=httpx.Response(200, json={"ok": True})
    )

    with patch("app.services.targets.socket.getaddrinfo", return_value=_PUBLIC_ADDRINFO):
        # Omit schema_validation_enabled -> inherits Settings.schema_validation_enabled (True)
        assert (
            client.post(
                "/api/dashboard/targets",
                headers=headers,
                json={
                    "action": "create",
                    "slug": "inherit-schema",
                    "base_url": "https://inherit.example.com",
                    "match_host": "inherit.local:8080",
                },
            ).status_code
            == 200
        )
        # Explicit False disables schema validation even though global is True
        assert (
            client.post(
                "/api/dashboard/targets",
                headers=headers,
                json={
                    "action": "create",
                    "slug": "skip-schema",
                    "base_url": "https://noschema.example.com",
                    "schema_validation_enabled": False,
                },
            ).status_code
            == 200
        )

        # S-6 portless Host header 'inherit.local' matches target saved as 'inherit.local:8080'
        r_inherit = client.post(
            "/api/v1/vulnerable/auth/login/",
            content=b"{not-valid-json",
            headers={"Content-Type": "application/json", "Host": "inherit.local"},
        )
        assert r_inherit.status_code == 200

        r_skip = client.post(
            "/t/skip-schema/api/v1/vulnerable/auth/login/",
            content=b"{not-valid-json",
            headers={"Content-Type": "application/json"},
        )
        assert r_skip.status_code == 200

        with SessionLocal() as db:
            inherit_events = (
                db.query(SecurityEvent)
                .filter(SecurityEvent.target_slug == "inherit-schema")
                .all()
            )
            skip_events = (
                db.query(SecurityEvent)
                .filter(SecurityEvent.target_slug == "skip-schema")
                .all()
            )
            assert any(ev.attack_type == "SCHEMA_VIOLATION" for ev in inherit_events)
            assert not any(ev.attack_type == "SCHEMA_VIOLATION" for ev in skip_events)


@respx.mock
def test_q1_q2_q3_q4_q7_hardening_guarantees(client: TestClient, tmp_path):
    """Verify Q1 SQLite migration, Q2 DNS fail-closed forward, Q3 health/static 503, Q4 OFF sanitize, Q7 violations_count."""
    from sqlalchemy import create_engine, text

    from app.db.session import init_db
    from app.security.rate_limiter import SlidingWindowRateLimiter

    headers = _admin_headers()

    # Q1 + Q4: Legacy SQLite schema (NOT NULL schema_validation_enabled + 'OFF' override row) migrates cleanly
    legacy_db = tmp_path / "legacy_targets.db"
    legacy_engine = create_engine(f"sqlite:///{legacy_db}", connect_args={"check_same_thread": False})
    try:
        with legacy_engine.connect() as conn:
            conn.execute(
                text(
                    "CREATE TABLE upstream_targets ("
                    "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                    "slug VARCHAR(64) NOT NULL UNIQUE, "
                    "name VARCHAR(120) NOT NULL, "
                    "base_url VARCHAR(512) NOT NULL, "
                    "match_host VARCHAR(255) UNIQUE, "
                    "enabled BOOLEAN NOT NULL, "
                    "is_default BOOLEAN NOT NULL, "
                    "waf_mode_override VARCHAR(32), "
                    "schema_validation_enabled BOOLEAN NOT NULL DEFAULT 0, "
                    "created_at DATETIME NOT NULL, "
                    "updated_at DATETIME NOT NULL)"
                )
            )
            conn.execute(
                text(
                    "INSERT INTO upstream_targets "
                    "(slug, name, base_url, match_host, enabled, is_default, waf_mode_override, schema_validation_enabled, created_at, updated_at) "
                    "VALUES ('old-app', 'Old', 'https://example.com', NULL, 1, 0, 'OFF', 0, '2026-01-01', '2026-01-01')"
                )
            )
            conn.commit()
        init_db(target_engine=legacy_engine)
        with legacy_engine.connect() as conn:
            cols = conn.execute(text("PRAGMA table_info(upstream_targets)")).fetchall()
            schema_col = next(c for c in cols if c[1] == "schema_validation_enabled")
            assert schema_col[3] == 0  # nullable after migration
            # Inserting NULL schema_validation_enabled now succeeds without IntegrityError
            conn.execute(
                text(
                    "INSERT INTO upstream_targets "
                    "(slug, name, base_url, match_host, enabled, is_default, waf_mode_override, schema_validation_enabled, created_at, updated_at) "
                    "VALUES ('new-app', 'New', 'https://example.com', NULL, 1, 0, NULL, NULL, '2026-01-01', '2026-01-01')"
                )
            )
            old_mode = conn.execute(
                text("SELECT waf_mode_override FROM upstream_targets WHERE slug='old-app'")
            ).scalar()
            assert old_mode is None
            conn.commit()
    finally:
        legacy_engine.dispose()

    # Q2: Forward-time DNS failure (gaierror) fails closed with 502 SSRF_BLOCKED_UPSTREAM
    with patch("app.services.targets.socket.getaddrinfo", return_value=_PUBLIC_ADDRINFO):
        assert (
            client.post(
                "/api/dashboard/targets",
                headers=headers,
                json={
                    "action": "create",
                    "slug": "dns-check",
                    "base_url": "https://dnscheck.example.com",
                    "match_host": "dnscheck.local",
                },
            ).status_code
            == 200
        )
    with patch("app.services.targets.socket.getaddrinfo", side_effect=socket.gaierror("offline")):
        dns_err = client.get("/t/dns-check/ping")
        assert dns_err.status_code == 502
        assert dns_err.json()["error"]["code"] == "SSRF_BLOCKED_UPSTREAM"

    # Q3: /health/target and /static/... with Host of disabled target must NOT fall back to .env
    assert (
        client.post(
            "/api/dashboard/targets",
            headers=headers,
            json={"action": "toggle_enabled", "slug": "dns-check", "enabled": False},
        ).status_code
        == 200
    )
    h_disabled = client.get("/health/target", headers={"Host": "dnscheck.local"})
    assert h_disabled.status_code == 200
    assert h_disabled.json()["status"] == "disabled"
    assert h_disabled.json()["reachable"] is False

    static_disabled = client.get("/static/app.js", headers={"Host": "dnscheck.local"})
    assert static_disabled.status_code == 503
    assert static_disabled.json()["error"] == "TARGET_DISABLED"

    # Q7: violations_count reads and writes strictly per target_slug namespace
    rl = SlidingWindowRateLimiter(default_limit=2, sensitive_limits={"auth": 2, "admin": 2, "files": 2})
    for _ in range(4):
        rl.check_rate_limit("10.1.2.3", "/items", now=1000.0, target_slug="site-b")
    res_b = rl.check_rate_limit("10.1.2.3", "/items", now=1001.0, target_slug="site-b")
    res_a = rl.check_rate_limit("10.1.2.3", "/items", now=1001.0, target_slug="site-a")
    assert res_b.is_limited is True
    assert res_b.violations_count >= 1
    assert res_a.is_limited is False
    assert res_a.violations_count == 0


@pytest.mark.asyncio
@respx.mock
async def test_h1_dns_rebinding_toctou_between_validate_and_connect_blocked(client: TestClient):
    """H-1 / #4: Connect-time DNS drift/rebind fails closed in _PinnedNetworkBackend.connect_tcp & ProxyService returns 502."""
    from app.services.targets import UpstreamRebindBlockedError, _PinnedNetworkBackend, close_pinned_http_clients

    await close_pinned_http_clients()
    headers = _admin_headers()
    upstream_get = respx.get("https://toctou.example.com/secret").mock(
        side_effect=UpstreamRebindBlockedError("DNS rebinding detected for 'toctou.example.com'")
    )
    upstream_probe = respx.get("https://toctou.example.com").mock(
        side_effect=UpstreamRebindBlockedError("DNS rebinding detected for 'toctou.example.com'")
    )
    with patch("app.services.targets.socket.getaddrinfo", return_value=_PUBLIC_ADDRINFO):
        assert (
            client.post(
                "/api/dashboard/targets",
                headers=headers,
                json={"action": "create", "slug": "toctou-app", "base_url": "https://toctou.example.com"},
            ).status_code
            == 200
        )

    # ProxyService surfaces connect-time UpstreamRebindBlockedError as 502 SSRF_BLOCKED_UPSTREAM
    with patch("app.services.targets.socket.getaddrinfo", return_value=_PUBLIC_ADDRINFO):
        resp = client.get("/t/toctou-app/secret")
        assert resp.status_code == 502
        assert resp.json()["error"]["code"] == "SSRF_BLOCKED_UPSTREAM"
        assert upstream_get.called

    # Dashboard probe surfaces connect-time UpstreamRebindBlockedError as unreachable
    with patch("app.services.targets.socket.getaddrinfo", return_value=_PUBLIC_ADDRINFO):
        stats = client.get("/api/dashboard/stats", params={"target": "toctou-app"}, headers=headers).json()
        assert stats["target_status"] == "unreachable"
        assert upstream_probe.called

    rebind_priv = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.5", 443))]
    drift_pub = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("1.1.1.1", 443))]

    # _PinnedNetworkBackend with verify_rebind=True checks DNS at connect_tcp BEFORE TCP dial
    verifying_backend = _PinnedNetworkBackend(
        "toctou.example.com",
        ("93.184.216.34",),
        effective_port=443,
        allowlisted=False,
        gateway_port=8000,
        verify_rebind=True,
    )
    with patch("httpcore._backends.anyio.AnyIOBackend.connect_tcp", return_value="mock_stream") as tcp_spy:
        with patch("app.services.targets.socket.getaddrinfo", return_value=rebind_priv):
            with pytest.raises(UpstreamRebindBlockedError):
                await verifying_backend.connect_tcp("toctou.example.com", 443)
            tcp_spy.assert_not_called()

        with patch("app.services.targets.socket.getaddrinfo", return_value=drift_pub):
            with pytest.raises(UpstreamRebindBlockedError):
                await verifying_backend.connect_tcp("toctou.example.com", 443)
            tcp_spy.assert_not_called()

        with patch("app.services.targets.socket.getaddrinfo", return_value=_PUBLIC_ADDRINFO):
            stream = await verifying_backend.connect_tcp("toctou.example.com", 443)
            assert stream == "mock_stream"
            tcp_spy.assert_awaited_once()
            assert tcp_spy.call_args.kwargs["host"] == "93.184.216.34"
            assert tcp_spy.call_args.kwargs["port"] == 443

    # Verify 2-arg _PinnedNetworkBackend pins TCP IP without invoking DNS when verify_rebind=False
    backend = _PinnedNetworkBackend("toctou.example.com", ("93.184.216.34",))
    with patch("httpcore._backends.anyio.AnyIOBackend.connect_tcp", return_value="mock_stream") as tcp_spy:
        stream = await backend.connect_tcp("toctou.example.com", 443)
        assert stream == "mock_stream"
        tcp_spy.assert_awaited_once()
        assert tcp_spy.call_args.kwargs["host"] == "93.184.216.34"
        assert tcp_spy.call_args.kwargs["port"] == 443
    await close_pinned_http_clients()


def test_h2_migration_error_is_logged_restores_table_and_raises(tmp_path, caplog):
    """H-2: Failed SQLite migration logs ERROR, restores legacy table rows, and fails fast."""
    import logging

    from sqlalchemy import create_engine, text

    from app.db.session import init_db

    broken_db = tmp_path / "broken_legacy.db"
    broken_engine = create_engine(f"sqlite:///{broken_db}", connect_args={"check_same_thread": False})
    try:
        with broken_engine.connect() as conn:
            # Missing 'updated_at' column forces INSERT INTO ... SELECT to fail mid-migration
            conn.execute(
                text(
                    "CREATE TABLE upstream_targets ("
                    "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                    "slug VARCHAR(64) NOT NULL UNIQUE, "
                    "name VARCHAR(120) NOT NULL, "
                    "base_url VARCHAR(512) NOT NULL, "
                    "match_host VARCHAR(255) UNIQUE, "
                    "enabled BOOLEAN NOT NULL, "
                    "is_default BOOLEAN NOT NULL, "
                    "waf_mode_override VARCHAR(32), "
                    "schema_validation_enabled BOOLEAN NOT NULL DEFAULT 0, "
                    "created_at DATETIME NOT NULL)"
                )
            )
            conn.execute(
                text(
                    "INSERT INTO upstream_targets "
                    "(slug, name, base_url, match_host, enabled, is_default, waf_mode_override, schema_validation_enabled, created_at) "
                    "VALUES ('keep-me', 'Keep', 'https://example.com', NULL, 1, 0, NULL, 0, '2026-01-01')"
                )
            )
            conn.commit()

        with caplog.at_level(logging.ERROR, logger="waf.gateway.db"):
            with pytest.raises(Exception):
                init_db(target_engine=broken_engine)

        assert any(
            "upstream_targets" in rec.message and "copy_and_swap" in rec.message
            for rec in caplog.records
        )
        with broken_engine.connect() as conn:
            # Original table and row must be intact (not stuck empty or in *_legacy_mig)
            rows = conn.execute(text("SELECT slug FROM upstream_targets")).fetchall()
            assert [r[0] for r in rows] == ["keep-me"]
    finally:
        broken_engine.dispose()


@respx.mock
def test_h3_h4_probe_is_env_default_and_config_env_parsing(client: TestClient, monkeypatch):
    """H-3: DB target matching .env URL still re-validates on probe; H-4: Settings parses CSV and JSON arrays."""
    from app.core.config import Settings

    headers = _admin_headers()
    env_url = get_settings().target_api_url.rstrip("/")
    env_route = respx.get(env_url).mock(return_value=httpx.Response(200, json={"default": "ok"}))

    with SessionLocal() as db:
        db.add(
            UpstreamTarget(
                slug="mirror-env",
                name="DB Mirror of Env URL",
                base_url=env_url,
                enabled=True,
                is_default=False,
            )
        )
        db.commit()
    invalidate_targets_cache()

    # H-3: Built-in default probes cleanly; DB mirror-env (is_env_default=False) must be blocked by SSRF check
    stats_env = client.get("/api/dashboard/stats", params={"target": "default"}, headers=headers).json()
    assert stats_env["target_status"] == "ok"
    assert env_route.called

    env_route.reset()
    stats_mirror = client.get("/api/dashboard/stats", params={"target": "mirror-env"}, headers=headers).json()
    assert stats_mirror["target_status"] == "unreachable"
    assert not env_route.called

    # H-4: Settings parses both CSV and JSON-array strings (including leading whitespace)
    s_csv = Settings(
        admin_api_key="test-key-strong-123",
        allowed_internal_target_hosts="127.0.0.1:5000, host.docker.internal",
    )
    assert s_csv.allowed_internal_target_hosts == ["127.0.0.1:5000", "host.docker.internal"]

    s_json = Settings(
        admin_api_key="test-key-strong-123",
        allowed_internal_target_hosts=' ["127.0.0.1:5000", "host.docker.internal"] ',
    )
    assert s_json.allowed_internal_target_hosts == ["127.0.0.1:5000", "host.docker.internal"]

    monkeypatch.setenv("ALLOWED_INTERNAL_TARGET_HOSTS", '["127.0.0.1:5000", "vulnerable-api:5000"]')
    s_env = Settings(admin_api_key="test-key-strong-123")
    assert s_env.allowed_internal_target_hosts == ["127.0.0.1:5000", "vulnerable-api:5000"]


def test_h4_env_decode_csv_json_empty_unset_and_app_main_boot(monkeypatch, tmp_path):
    """H-4 (fix-004): OS env vars (CSV, JSON array, empty, unset) for both list[str] fields boot cleanly without SettingsError."""
    import os
    import subprocess
    import sys
    from pathlib import Path

    from app.core.config import Settings

    # Ensure .env does not mask explicit unset/empty cases
    # Case 1: ALLOWED_INTERNAL_TARGET_HOSTS via OS env (CSV, JSON, empty, unset)
    monkeypatch.setenv("ALLOWED_INTERNAL_TARGET_HOSTS", "127.0.0.1:5000, host.docker.internal")
    assert Settings(_env_file=None, admin_api_key="test-key-strong-123").allowed_internal_target_hosts == [
        "127.0.0.1:5000",
        "host.docker.internal",
    ]

    monkeypatch.setenv("ALLOWED_INTERNAL_TARGET_HOSTS", '["127.0.0.1:5000", "vulnerable-api:5000"]')
    assert Settings(_env_file=None, admin_api_key="test-key-strong-123").allowed_internal_target_hosts == [
        "127.0.0.1:5000",
        "vulnerable-api:5000",
    ]

    monkeypatch.setenv("ALLOWED_INTERNAL_TARGET_HOSTS", "")
    assert Settings(_env_file=None, admin_api_key="test-key-strong-123").allowed_internal_target_hosts == []

    monkeypatch.delenv("ALLOWED_INTERNAL_TARGET_HOSTS", raising=False)
    assert Settings(_env_file=None, admin_api_key="test-key-strong-123").allowed_internal_target_hosts == []

    # Case 2: CORS_ORIGINS via OS env (CSV, JSON, empty -> default, unset -> default)
    default_cors = ["http://localhost:3000", "http://127.0.0.1:3000"]
    monkeypatch.setenv("CORS_ORIGINS", "http://localhost:3000, http://localhost:3001")
    assert Settings(_env_file=None, admin_api_key="test-key-strong-123").cors_origins == [
        "http://localhost:3000",
        "http://localhost:3001",
    ]

    monkeypatch.setenv("CORS_ORIGINS", '["http://localhost:3000", "http://127.0.0.1:3001"]')
    assert Settings(_env_file=None, admin_api_key="test-key-strong-123").cors_origins == [
        "http://localhost:3000",
        "http://127.0.0.1:3001",
    ]

    monkeypatch.setenv("CORS_ORIGINS", "")
    assert Settings(_env_file=None, admin_api_key="test-key-strong-123").cors_origins == default_cors

    monkeypatch.delenv("CORS_ORIGINS", raising=False)
    assert Settings(_env_file=None, admin_api_key="test-key-strong-123").cors_origins == default_cors

    # Case 3: Subprocess boot check of `import app.main` matching docker-compose empty-env defaults
    gateway_dir = Path(__file__).resolve().parents[1]
    env = os.environ.copy()
    env.update({
        "APP_ENV": "test",
        "ADMIN_API_KEY": "pbl6-boot-smoke-key-2026",
        "DATABASE_URL": f"sqlite:///{tmp_path / 'boot_check.db'}",
        "ALLOWED_INTERNAL_TARGET_HOSTS": "",
        "CORS_ORIGINS": "",
    })
    proc = subprocess.run(
        [sys.executable, "-c", "import app.main; print('BOOT_OK', app.main.app.title)"],
        cwd=str(gateway_dir),
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert proc.returncode == 0, f"import app.main failed: {proc.stderr}"
    assert "BOOT_OK" in proc.stdout


@pytest.mark.asyncio
async def test_audit_gateway_hardening_items(client: TestClient):
    """Regressions for audit items #1, #4, #5, #6, #7, #8, #15."""
    import json
    from collections import deque

    from app.security.bola_detector import BOLADetector
    from app.security.models import InspectionLocation
    from app.security.rate_limiter import SlidingWindowRateLimiter
    from app.security.rules.ssrf import NormalizedHostIPRule
    from app.security.schema_validator import SchemaValidator
    from app.services.targets import close_pinned_http_clients, get_pooled_pinned_http_client

    # #1: SSRF-005 DNS TTL cache + dedup + per-evaluate max 3 live DNS lookups
    rule = NormalizedHostIPRule()
    calls: list[str] = []

    def fake_getaddrinfo(host, port=None, *args, **kwargs):
        calls.append(host)
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 80))]

    with patch("app.security.rules.ssrf.socket.getaddrinfo", side_effect=fake_getaddrinfo):
        # 5 distinct hosts in one payload -> capped at 3 live DNS lookups
        payload = " ".join(f"https://h{i}.audit-cache.example/x" for i in range(5))
        payload += " https://h0.audit-cache.example/dup"
        assert rule.evaluate(payload, InspectionLocation.QUERY, "q") is None
        assert len(calls) == 3

        # Repeated evaluation hits cache -> 0 new DNS calls for h0..h2
        calls.clear()
        assert rule.evaluate("https://h0.audit-cache.example/y", InspectionLocation.QUERY, "q") is None
        assert calls == []

    # #4: Pooled pinned client reuses instance across requests, resets on cache invalidation, and skips DNS on IP literal
    await close_pinned_http_clients()
    dns_calls: list[str] = []

    def pool_getaddrinfo(host, port=None, *args, **kwargs):
        dns_calls.append(host)
        return _PUBLIC_ADDRINFO

    settings = get_settings()
    with patch("app.services.targets.socket.getaddrinfo", side_effect=pool_getaddrinfo):
        _, c1 = await get_pooled_pinned_http_client("https://pooled.example.com", settings, 2.0)
        _, c2 = await get_pooled_pinned_http_client("https://pooled.example.com", settings, 2.0)
        assert c1 is c2
        assert len(dns_calls) == 1

        invalidate_targets_cache()
        _, c3 = await get_pooled_pinned_http_client("https://pooled.example.com", settings, 2.0)
        assert c3 is not c1
        assert len(dns_calls) == 2

        dns_calls.clear()
        _, ip_c1 = await get_pooled_pinned_http_client("https://93.184.216.34:8443", settings, 2.0)
        _, ip_c2 = await get_pooled_pinned_http_client("https://93.184.216.34:8443", settings, 2.0)
        assert ip_c1 is ip_c2
        assert dns_calls == []
    await close_pinned_http_clients()

    # #5: Static assets use 'static' scope so 60 static hits do NOT trigger 429 on first API call
    rl = SlidingWindowRateLimiter(window_seconds=60.0, default_limit=5)
    for i in range(15):
        s_res = rl.check_rate_limit("10.5.5.1", f"/static/img_{i}.png", custom_limit=50, now=1000.0 + i)
        assert s_res.scope == "static"
        assert s_res.is_limited is False
    api_res = rl.check_rate_limit("10.5.5.1", "/api/books", now=1020.0)
    assert api_res.scope == "global"
    assert api_res.is_limited is False

    # #6: Target slug 'books' must NOT disable BOLA and slug '0' must NOT trigger BOLA-001 on /health
    bola = BOLADetector(enumeration_threshold=4)
    sentinel_res = bola.inspect("10.9.9.1", "/api/orders/0", target_slug="books")
    assert sentinel_res.is_bola is True
    assert sentinel_res.rule_match is not None and sentinel_res.rule_match.rule_id == "BOLA-001"
    health_res = bola.inspect("10.9.9.1", "/health", target_slug="0")
    assert health_res.is_bola is False

    # #7: Bookie staff route POST /dashboard/users/5/role/ forwards past gateway instead of 404
    with respx.mock(assert_all_called=False) as mock_box:
        role_route = mock_box.post("http://vulnerable-api:5000/dashboard/users/5/role/").mock(
            return_value=httpx.Response(200, json={"role": "updated"})
        )
        role_resp = client.post("/dashboard/users/5/role/", json={"role": "Viewer"})
        assert role_resp.status_code == 200
        assert role_route.called

    # #8: SchemaValidator caps violations at MAX_VIOLATIONS + 1 truncated marker and bounds parse_qs
    many_fields = "&".join(f"k{i}=1" for i in range(1050))
    sv = SchemaValidator(enforcement_policy="strict_all")
    v_query = sv.validate_request(
        method="GET",
        path="/api/v1/vulnerable/books/search/",
        query_params=many_fields,
    )
    assert any(v.violation_type == "TOO_MANY_FIELDS" for v in v_query)

    form_spec = {
        "paths": {
            "/submit": {
                "post": {
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/x-www-form-urlencoded": {
                                "schema": {"type": "object", "properties": {"a": {"type": "string"}}}
                            }
                        },
                    }
                }
            }
        }
    }
    sv_form = SchemaValidator(spec=form_spec, enforcement_policy="strict_all")
    v_form = sv_form.validate_request(
        method="POST",
        path="/submit",
        body_bytes=many_fields.encode("utf-8"),
        content_type="application/x-www-form-urlencoded",
    )
    assert len(v_form) <= 5
    assert any(v.violation_type == "TOO_MANY_FIELDS" for v in v_form)

    huge_json = json.dumps({"username": "a", "password": "b", **{f"extra_{i}": i for i in range(200)}}).encode("utf-8")
    v_json = sv.validate_request(
        method="POST",
        path="/api/v1/vulnerable/auth/login/",
        body_bytes=huge_json,
        content_type="application/json",
    )
    assert len(v_json) == SchemaValidator.MAX_VIOLATIONS + 1
    assert v_json[-1].violation_type == "VIOLATIONS_TRUNCATED"

    # #15: Rate limiter caps _violation_history deque at 64 and backoff multiplier stays small int
    rl15 = SlidingWindowRateLimiter(window_seconds=60.0, default_limit=1)
    rl15.check_rate_limit("10.7.7.7", "/api/test", now=100.0)
    last_rl = None
    for idx in range(80):
        last_rl = rl15.check_rate_limit("10.7.7.7", "/api/test", now=100.0 + idx * 0.01)
    assert last_rl is not None and last_rl.is_limited is True
    assert last_rl.retry_after == SlidingWindowRateLimiter.MAX_BACKOFF_RETRY_AFTER
    assert isinstance(rl15._violation_history["10.7.7.7::default"], deque)
    assert rl15._violation_history["10.7.7.7::default"].maxlen == 64

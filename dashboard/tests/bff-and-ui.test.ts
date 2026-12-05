import assert from "node:assert/strict";
import test from "node:test";
import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { NextRequest } from "next/server";

import * as bffRoute from "@/app/api/gateway/[...path]/route";
import { middleware } from "@/middleware";
import {
  checkOperatorBasicAuth,
  isOriginAllowedForPost,
  parseBasicAuthHeader,
} from "@/lib/bffSecurity";
import DashboardError from "@/app/error";
import SOCDashboard from "@/app/page";
import { Header } from "@/components/Header";
import { LiveEventsTable, PayloadEvidenceDrawer } from "@/components/events";
import { copyTextSafely } from "@/lib/clipboard";
import {
  fetchAttackSessions,
  fetchDashboardEvents,
  fetchDashboardStats,
  resetLogsData,
  toggleWafMode,
} from "@/services/api";
import type { SecurityEventItem } from "@/types/dashboard";

const TEST_USER = "pbl6admin";
const TEST_PASS = "pbl6-soc-test-pass";
const TEST_API_KEY = "unit-test-admin-key-value";
const BASIC_HEADER = `Basic ${Buffer.from(`${TEST_USER}:${TEST_PASS}`).toString("base64")}`;

function withEnv<T>(
  overrides: Record<string, string | undefined>,
  fn: () => Promise<T> | T
): Promise<T> {
  const prev: Record<string, string | undefined> = {};
  for (const [k, v] of Object.entries(overrides)) {
    prev[k] = process.env[k];
    if (v === undefined) {
      delete process.env[k];
    } else {
      process.env[k] = v;
    }
  }
  return Promise.resolve()
    .then(fn)
    .finally(() => {
      for (const [k, v] of Object.entries(prev)) {
        if (v === undefined) {
          delete process.env[k];
        } else {
          process.env[k] = v;
        }
      }
    });
}

function makeRequest(
  url: string,
  options: {
    method?: string;
    headers?: Record<string, string>;
    body?: string;
  } = {}
): NextRequest {
  return new NextRequest(url, {
    method: options.method || "GET",
    headers: options.headers || {},
    body: options.body,
  });
}

test("BFF & middleware fail closed (500) when operator credentials or ADMIN_API_KEY are missing even in development", async () => {
  await withEnv(
    {
      NODE_ENV: "development",
      DASHBOARD_ADMIN_USER: undefined,
      DASHBOARD_ADMIN_PASS: undefined,
      ADMIN_API_KEY: undefined,
    },
    async () => {
      const req = makeRequest("http://127.0.0.1:3000/api/gateway/api/dashboard/stats", {
        headers: { Authorization: BASIC_HEADER },
      });
      const res = await bffRoute.GET(req, { params: { path: ["api", "dashboard", "stats"] } });
      assert.equal(res.status, 500);

      const mwRes = middleware(makeRequest("http://127.0.0.1:3000/"));
      assert.equal(mwRes.status, 500);
    }
  );

  await withEnv(
    {
      DASHBOARD_ADMIN_USER: TEST_USER,
      DASHBOARD_ADMIN_PASS: TEST_PASS,
      ADMIN_API_KEY: undefined,
    },
    async () => {
      const req = makeRequest("http://127.0.0.1:3000/api/gateway/api/dashboard/stats", {
        headers: { Authorization: BASIC_HEADER },
      });
      const res = await bffRoute.GET(req, { params: { path: ["api", "dashboard", "stats"] } });
      assert.equal(res.status, 500);
    }
  );
});

test("BFF & middleware reject unauthenticated or bad Basic Auth requests with 401", async () => {
  await withEnv(
    {
      DASHBOARD_ADMIN_USER: TEST_USER,
      DASHBOARD_ADMIN_PASS: TEST_PASS,
      ADMIN_API_KEY: TEST_API_KEY,
    },
    async () => {
      const noAuthMw = middleware(makeRequest("http://127.0.0.1:3000/"));
      assert.equal(noAuthMw.status, 401);
      assert.ok(noAuthMw.headers.get("www-authenticate")?.startsWith("Basic "));

      const wrongHeader = `Basic ${Buffer.from(`${TEST_USER}:wrong`).toString("base64")}`;
      const badBff = await bffRoute.GET(
        makeRequest("http://127.0.0.1:3000/api/gateway/api/dashboard/stats", {
          headers: { Authorization: wrongHeader },
        }),
        { params: { path: ["api", "dashboard", "stats"] } }
      );
      assert.equal(badBff.status, 401);

      const goodMw = middleware(
        makeRequest("http://127.0.0.1:3000/", { headers: { Authorization: BASIC_HEADER } })
      );
      assert.equal(goodMw.status, 200);
    }
  );
});

test("BFF enforces path validation, whitelist, method locks, PUT/DELETE removal, and Origin CSRF check", async () => {
  await withEnv(
    {
      DASHBOARD_ADMIN_USER: TEST_USER,
      DASHBOARD_ADMIN_PASS: TEST_PASS,
      ADMIN_API_KEY: TEST_API_KEY,
      BACKEND_URL: "http://127.0.0.1:8000",
    },
    async () => {
      assert.equal("PUT" in bffRoute, false);
      assert.equal("DELETE" in bffRoute, false);

      const authHeaders = { Authorization: BASIC_HEADER, Host: "127.0.0.1:3000" };

      // Traversal / invalid segments -> 400
      const traversalRes = await bffRoute.GET(
        makeRequest("http://127.0.0.1:3000/api/gateway/dashboard/..", { headers: authHeaders }),
        { params: { path: ["dashboard", ".."] } }
      );
      assert.equal(traversalRes.status, 400);

      // Non-whitelisted endpoint -> 403
      const forbiddenEndpoint = await bffRoute.GET(
        makeRequest("http://127.0.0.1:3000/api/gateway/dashboard/secrets", { headers: authHeaders }),
        { params: { path: ["dashboard", "secrets"] } }
      );
      assert.equal(forbiddenEndpoint.status, 403);

      // GET on POST-only endpoint -> 405
      const getOnPost = await bffRoute.GET(
        makeRequest("http://127.0.0.1:3000/api/gateway/api/dashboard/reset-demo", {
          headers: authHeaders,
        }),
        { params: { path: ["api", "dashboard", "reset-demo"] } }
      );
      assert.equal(getOnPost.status, 405);

      // POST on GET-only endpoint -> 405
      const postOnGet = await bffRoute.POST(
        makeRequest("http://127.0.0.1:3000/api/gateway/api/dashboard/stats", {
          method: "POST",
          headers: { ...authHeaders, Origin: "http://127.0.0.1:3000" },
        }),
        { params: { path: ["api", "dashboard", "stats"] } }
      );
      assert.equal(postOnGet.status, 405);

      // POST missing Origin/Referer -> 403
      const missingOrigin = await bffRoute.POST(
        makeRequest("http://127.0.0.1:3000/api/gateway/api/dashboard/toggle-waf-mode", {
          method: "POST",
          headers: authHeaders,
        }),
        { params: { path: ["api", "dashboard", "toggle-waf-mode"] } }
      );
      assert.equal(missingOrigin.status, 403);

      // POST cross-origin -> 403
      const crossOrigin = await bffRoute.POST(
        makeRequest("http://127.0.0.1:3000/api/gateway/api/dashboard/toggle-waf-mode", {
          method: "POST",
          headers: { ...authHeaders, Origin: "http://evil.attacker.local" },
        }),
        { params: { path: ["api", "dashboard", "toggle-waf-mode"] } }
      );
      assert.equal(crossOrigin.status, 403);
    }
  );
});

test("BFF forwards same-origin POST with X-API-Key and returns 504 on upstream timeout", async () => {
  const originalFetch = globalThis.fetch;
  try {
    let seenUrl = "";
    let seenApiKey = "";
    let seenSignalPresent = false;
    globalThis.fetch = async (input: URL | RequestInfo, init?: RequestInit) => {
      seenUrl = String(input);
      seenApiKey = new Headers(init?.headers).get("X-API-Key") || "";
      seenSignalPresent = Boolean(init?.signal);
      return new Response(JSON.stringify({ status: "success", waf_mode: "ACTIVE_BLOCKING" }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    };

    await withEnv(
      {
        DASHBOARD_ADMIN_USER: TEST_USER,
        DASHBOARD_ADMIN_PASS: TEST_PASS,
        ADMIN_API_KEY: TEST_API_KEY,
        BACKEND_URL: "http://127.0.0.1:8000",
      },
      async () => {
        const res = await bffRoute.POST(
          makeRequest("http://127.0.0.1:3000/api/gateway/api/dashboard/toggle-waf-mode", {
            method: "POST",
            headers: {
              Authorization: BASIC_HEADER,
              Host: "127.0.0.1:3000",
              Origin: "http://127.0.0.1:3000",
            },
            body: "{}",
          }),
          { params: { path: ["api", "dashboard", "toggle-waf-mode"] } }
        );
        assert.equal(res.status, 200);
        assert.equal(seenUrl, "http://127.0.0.1:8000/api/dashboard/toggle-waf-mode");
        assert.equal(seenApiKey, TEST_API_KEY);
        assert.equal(seenSignalPresent, true);

        globalThis.fetch = async () => {
          const timeoutErr = new Error("Aborted due to timeout");
          timeoutErr.name = "TimeoutError";
          throw timeoutErr;
        };
        const timeoutRes = await bffRoute.GET(
          makeRequest("http://127.0.0.1:3000/api/gateway/api/dashboard/stats", {
            headers: { Authorization: BASIC_HEADER },
          }),
          { params: { path: ["api", "dashboard", "stats"] } }
        );
        assert.equal(timeoutRes.status, 504);
      }
    );
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("Dashboard core components, error boundary, and clipboard fallback render/execute safely", async () => {
  const sampleEvent: SecurityEventItem = {
    event_id: "evt-ui-1",
    request_id: "req-ui-1",
    timestamp: "2026-12-02T12:00:00Z",
    client_ip: "127.0.0.1",
    attack_type: "SQL_INJECTION",
    severity: "CRITICAL",
    action: "BLOCKED",
    risk_score: undefined,
    rule_score: 95,
    ml_score: 92,
    anomaly_score: 70,
    rule_id: "SQLI-001",
    rule_name: "SQL Injection",
    location: "QUERY",
    evidence: "q=' OR 1=1--",
  };

  const pageHtml = renderToStaticMarkup(React.createElement(SOCDashboard));
  assert.ok(pageHtml.includes("Blue Team WAF SOC"));

  const errorHtml = renderToStaticMarkup(
    React.createElement(DashboardError, {
      error: new Error("Telemetry stream failed"),
      reset: () => {},
    })
  );
  assert.ok(errorHtml.includes("SOC Dashboard Render Error"));
  assert.ok(errorHtml.includes("Telemetry stream failed"));

  const headerHtml = renderToStaticMarkup(
    React.createElement(Header, {
      stats: null,
      pollingInterval: 3,
      setPollingInterval: () => {},
      onRefresh: () => {},
      onResetLogs: () => {},
      onToggleWafMode: () => {},
    })
  );
  assert.ok(headerHtml.includes("ACTIVE_BLOCKING"));

  const tableHtml = renderToStaticMarkup(
    React.createElement(LiveEventsTable, {
      events: [sampleEvent],
      totalEvents: 1,
      page: 1,
      limit: 12,
      setPage: () => {},
      severityFilter: "ALL",
      setSeverityFilter: () => {},
      attackTypeFilter: "ALL",
      setAttackTypeFilter: () => {},
      searchQuery: "",
      setSearchQuery: () => {},
      onSelectEvent: () => {},
      selectedEventId: sampleEvent.event_id,
    })
  );
  assert.ok(tableHtml.includes("SQL_INJECTION"));

  const drawerHtml = renderToStaticMarkup(
    React.createElement(PayloadEvidenceDrawer, {
      event: sampleEvent,
      onClose: () => {},
    })
  );
  assert.ok(drawerHtml.includes("req-ui-1"));

  // Clipboard helper fails safe cleanly when navigator/document are unavailable (HTTP LAN / headless)
  const copied = await copyTextSafely("test-payload");
  assert.equal(copied, false);
});

// Wave 7 #10: middleware gắn header chống clickjacking + MIME sniffing
// cho cả response 200 (đã auth) lẫn 401 (chưa auth).
test("Wave 7 #10: middleware sets anti-clickjacking and nosniff headers", async () => {
  await withEnv(
    {
      DASHBOARD_ADMIN_USER: TEST_USER,
      DASHBOARD_ADMIN_PASS: TEST_PASS,
      ADMIN_API_KEY: TEST_API_KEY,
    },
    async () => {
      const authed = middleware(makeRequest("http://127.0.0.1:3000/", { headers: { Authorization: BASIC_HEADER } }));
      assert.equal(authed.status, 200);
      assert.equal(authed.headers.get("x-frame-options"), "DENY");
      assert.equal(authed.headers.get("content-security-policy"), "frame-ancestors 'none'");
      assert.equal(authed.headers.get("x-content-type-options"), "nosniff");

      const unauthed = middleware(makeRequest("http://127.0.0.1:3000/"));
      assert.equal(unauthed.status, 401);
      assert.equal(unauthed.headers.get("x-frame-options"), "DENY");
      assert.equal(unauthed.headers.get("content-security-policy"), "frame-ancestors 'none'");
    }
  );
});

// Wave 7 #11: Basic Auth giải mã Base64 theo UTF-8 — mật khẩu có dấu
// ("mật khẩu") không còn bị atob() Latin-1 làm khóa 401.
test("Wave 7 #11: Basic Auth accepts UTF-8 passwords", async () => {
  const utf8Pass = "mật khẩu";
  const utf8Header = `Basic ${Buffer.from(`${TEST_USER}:${utf8Pass}`, "utf8").toString("base64")}`;
  const parsed = parseBasicAuthHeader(utf8Header);
  assert.equal(parsed?.user, TEST_USER);
  assert.equal(parsed?.pass, utf8Pass);

  await withEnv(
    {
      DASHBOARD_ADMIN_USER: TEST_USER,
      DASHBOARD_ADMIN_PASS: utf8Pass,
      ADMIN_API_KEY: TEST_API_KEY,
    },
    async () => {
      assert.equal(checkOperatorBasicAuth(utf8Header).ok, true);
      const mwRes = middleware(makeRequest("http://127.0.0.1:3000/", { headers: { Authorization: utf8Header } }));
      assert.equal(mwRes.status, 200);
    }
  );
});

// Wave 7 #10: Origin check chỉ chấp nhận http/https và chuẩn hóa cổng
// mặc định :80/:443 khi so sánh Host với Origin.
test("Wave 7 #10: Origin check normalizes default ports and rejects non-http(s) schemes", async () => {
  assert.equal(isOriginAllowedForPost("https://app.local", null, "app.local:443"), true);
  assert.equal(isOriginAllowedForPost("http://app.local", null, "app.local:80"), true);
  assert.equal(isOriginAllowedForPost("https://app.local:443", null, "app.local"), true);
  assert.equal(isOriginAllowedForPost("http://app.local:80", null, "app.local"), true);
  assert.equal(isOriginAllowedForPost("http://127.0.0.1:3000", null, "127.0.0.1:3000"), true);
  assert.equal(isOriginAllowedForPost("javascript:alert(1)", null, "app.local"), false);
  assert.equal(isOriginAllowedForPost("ftp://app.local", null, "app.local"), false);
  assert.equal(isOriginAllowedForPost("http://app.local:8080", null, "app.local"), false);
  assert.equal(isOriginAllowedForPost("http://app.local", null, "app.local:8080"), false);
  assert.equal(isOriginAllowedForPost("http://evil.local", null, "app.local"), false);
});

// Wave 7 #10: BFF mặc định dùng Host thật, không tin x-forwarded-host
// (kẻ tấn công tự đặt được); chỉ opt-in qua BFF_TRUST_X_FORWARDED_HOST=true.
test("Wave 7 #10: BFF ignores spoofed x-forwarded-host unless explicitly trusted", async () => {
  const postWithSpoofedHost = () =>
    bffRoute.POST(
      makeRequest("http://127.0.0.1:3000/api/gateway/api/dashboard/toggle-waf-mode", {
        method: "POST",
        headers: {
          Authorization: BASIC_HEADER,
          Host: "evil.local",
          "X-Forwarded-Host": "127.0.0.1:3000",
          Origin: "http://127.0.0.1:3000",
        },
        body: "{}",
      }),
      { params: { path: ["api", "dashboard", "toggle-waf-mode"] } }
    );

  await withEnv(
    {
      DASHBOARD_ADMIN_USER: TEST_USER,
      DASHBOARD_ADMIN_PASS: TEST_PASS,
      ADMIN_API_KEY: TEST_API_KEY,
      BACKEND_URL: "http://127.0.0.1:8000",
    },
    async () => {
      // Mặc định: Host thật (evil.local) != Origin -> 403 dù x-forwarded-host khớp.
      assert.equal((await postWithSpoofedHost()).status, 403);
    }
  );

  const originalFetch = globalThis.fetch;
  try {
    globalThis.fetch = async () =>
      new Response(JSON.stringify({ status: "success" }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    await withEnv(
      {
        DASHBOARD_ADMIN_USER: TEST_USER,
        DASHBOARD_ADMIN_PASS: TEST_PASS,
        ADMIN_API_KEY: TEST_API_KEY,
        BACKEND_URL: "http://127.0.0.1:8000",
        BFF_TRUST_X_FORWARDED_HOST: "true",
      },
      async () => {
        // Opt-in: x-forwarded-host được tin -> POST đi qua.
        assert.equal((await postWithSpoofedHost()).status, 200);
      }
    );
  } finally {
    globalThis.fetch = originalFetch;
  }
});

// Wave 7 #12: filter attack_type dùng đúng enum gateway lưu vào
// SecurityEvent.attack_type (BOLA_IDOR / EXCESSIVE_DATA_EXPOSURE /
// NOSQL_INJECTION / ANOMALY_ZERO_DAY / SCHEMA_VIOLATION).
test("Wave 7 #12: LiveEventsTable attack-type filter uses gateway enums", async () => {
  const sampleEvent: SecurityEventItem = {
    event_id: "evt-ui-2",
    request_id: "req-ui-2",
    timestamp: "2026-12-02T12:00:00Z",
    client_ip: "127.0.0.1",
    attack_type: "BOLA_IDOR",
    severity: "HIGH",
    action: "BLOCKED",
    risk_score: undefined,
    rule_score: 80,
    ml_score: 10,
    anomaly_score: 5,
    rule_id: "BOLA-001",
    rule_name: "BOLA / IDOR",
    location: "PATH",
    evidence: "/api/v1/users/1/orders/2",
  };

  const tableHtml = renderToStaticMarkup(
    React.createElement(LiveEventsTable, {
      events: [sampleEvent],
      totalEvents: 1,
      page: 1,
      limit: 12,
      setPage: () => {},
      severityFilter: "ALL",
      setSeverityFilter: () => {},
      attackTypeFilter: "ALL",
      setAttackTypeFilter: () => {},
      searchQuery: "",
      setSearchQuery: () => {},
      onSelectEvent: () => {},
      selectedEventId: sampleEvent.event_id,
    })
  );
  for (const value of ["BOLA_IDOR", "EXCESSIVE_DATA_EXPOSURE", "NOSQL_INJECTION", "ANOMALY_ZERO_DAY", "SCHEMA_VIOLATION"]) {
    assert.ok(tableHtml.includes(`value="${value}"`), `missing filter option ${value}`);
  }
  assert.ok(!tableHtml.includes('value="BOLA"'), "stale filter option BOLA must be gone");
  assert.ok(!tableHtml.includes('value="SENSITIVE_DATA_EXPOSURE"'), "stale filter option SENSITIVE_DATA_EXPOSURE must be gone");
  assert.ok(tableHtml.includes("BOLA_IDOR"));
});

test("PayloadEvidenceDrawer prefers override event.risk_score over weighted_score and BFF enforces 16KB POST cap", async () => {
  const overrideEvent: SecurityEventItem = {
    event_id: "evt-override-1",
    request_id: "req-override-1",
    timestamp: "2026-12-03T12:00:00Z",
    client_ip: "192.168.1.50",
    attack_type: "SQL_INJECTION",
    severity: "CRITICAL",
    action: "BLOCKED",
    risk_score: 95,
    rule_score: 95,
    ml_score: 10,
    anomaly_score: 0,
    rule_id: "SQLI-001",
    rule_name: "SQL Injection",
    location: "QUERY",
    evidence: "q=' OR 1=1--",
    details: {
      breakdown: {
        rule_score: 95,
        ml_score: 10,
        anomaly_score: 0,
        weighted_score: 41.5,
      },
    },
  };
  const html = renderToStaticMarkup(
    React.createElement(PayloadEvidenceDrawer, {
      event: overrideEvent,
      onClose: () => {},
    })
  );
  assert.ok(html.includes("95.0/100"));
  assert.ok(!html.includes("41.5/100"));

  await withEnv(
    {
      DASHBOARD_ADMIN_USER: TEST_USER,
      DASHBOARD_ADMIN_PASS: TEST_PASS,
      ADMIN_API_KEY: TEST_API_KEY,
      BACKEND_URL: "http://127.0.0.1:8000",
    },
    async () => {
      const largeBody = "a".repeat(20_000);
      const res = await bffRoute.POST(
        makeRequest("http://127.0.0.1:3000/api/gateway/api/dashboard/toggle-waf-mode", {
          method: "POST",
          headers: {
            Authorization: BASIC_HEADER,
            Host: "127.0.0.1:3000",
            Origin: "http://127.0.0.1:3000",
          },
          body: largeBody,
        }),
        { params: { path: ["api", "dashboard", "toggle-waf-mode"] } }
      );
      assert.equal(res.status, 413);
    }
  );
});

test("Frontend api.ts omits ALL filters, encodes query params, and throws on HTTP error", async () => {
  const originalFetch = globalThis.fetch;
  const calls: Array<{ url: string; method: string }> = [];
  try {
    globalThis.fetch = async (input: URL | RequestInfo, init?: RequestInit) => {
      const url = String(input);
      calls.push({ url, method: init?.method || "GET" });
      if (url.includes("/stats")) {
        return new Response("upstream down", { status: 503 });
      }
      if (url.includes("/reset-demo")) {
        return new Response("err", { status: 500 });
      }
      if (url.includes("/toggle-waf-mode")) {
        return new Response("err", { status: 502 });
      }
      return new Response(JSON.stringify({ total: 0, page: 1, limit: 12, items: [] }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    };

    await fetchDashboardEvents({
      page: 2,
      limit: 12,
      severity: "ALL",
      attack_type: "SQL_INJECTION",
      q: " ' OR 1=1 ",
    });
    assert.ok(calls[0].url.startsWith("/api/gateway/api/dashboard/events?"));
    assert.ok(!calls[0].url.includes("severity="));
    assert.ok(calls[0].url.includes("attack_type=SQL_INJECTION"));
    assert.ok(calls[0].url.includes("q=%27+OR+1%3D1"));

    await fetchAttackSessions({ stage: "ALL", client_ip: " 10.0.0.1 " });
    assert.ok(!calls[1].url.includes("stage="));
    assert.ok(calls[1].url.includes("client_ip=10.0.0.1"));

    await assert.rejects(() => fetchDashboardStats(), /HTTP 503/);
    await assert.rejects(() => resetLogsData(), /HTTP 500/);
    await assert.rejects(() => toggleWafMode(), /HTTP 502/);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("BFF aborts oversized chunked POST stream at 16KB limit with 413 before reading trailing chunks", async () => {
  await withEnv(
    {
      DASHBOARD_ADMIN_USER: TEST_USER,
      DASHBOARD_ADMIN_PASS: TEST_PASS,
      ADMIN_API_KEY: TEST_API_KEY,
      BACKEND_URL: "http://127.0.0.1:8000",
    },
    async () => {
      let chunksPulled = 0;
      const chunk = new Uint8Array(9_000).fill(65);
      const stream = new ReadableStream<Uint8Array>({
        pull(controller) {
          chunksPulled += 1;
          if (chunksPulled <= 10) {
            controller.enqueue(chunk);
          } else {
            controller.close();
          }
        },
      });
      const req = new NextRequest("http://127.0.0.1:3000/api/gateway/api/dashboard/toggle-waf-mode", {
        method: "POST",
        headers: {
          Authorization: BASIC_HEADER,
          Host: "127.0.0.1:3000",
          Origin: "http://127.0.0.1:3000",
        },
        body: stream,
        duplex: "half",
      } as unknown as ConstructorParameters<typeof NextRequest>[1]);

      const res = await bffRoute.POST(req, {
        params: { path: ["api", "dashboard", "toggle-waf-mode"] },
      });
      assert.equal(res.status, 413);
      assert.ok(chunksPulled <= 3, `Expected early abort, pulled ${chunksPulled} chunks`);
    }
  );
});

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
import { formatTimelineBucketLocal } from "@/components/ThreatTimelineChart";
import {
  TargetsModal,
  buildTargetWafUrl,
  confirmDeleteTarget,
  deriveSlugFromUrl,
  handleTargetsModalKeyDown,
} from "@/components/TargetsModal";
import { LiveEventsTable, PayloadEvidenceDrawer } from "@/components/events";
import { isLanIp } from "@/components/events/LiveEventsTable";
import { copyTextSafely } from "@/lib/clipboard";
import {
  fetchAttackSessions,
  fetchDashboardEvents,
  fetchDashboardStats,
  manageDashboardTarget,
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

test("BFF allows GET and POST /api/dashboard/targets for multi-target SOC management", async () => {
  const originalFetch = globalThis.fetch;
  try {
    globalThis.fetch = async (input: URL | RequestInfo, init?: RequestInit) => {
      const url = String(input);
      assert.ok(url.endsWith("/api/dashboard/targets"));
      return new Response(
        JSON.stringify({
          status: init?.method === "POST" ? "success" : undefined,
          items: [],
          total: 0,
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      );
    };

    await withEnv(
      {
        DASHBOARD_ADMIN_USER: TEST_USER,
        DASHBOARD_ADMIN_PASS: TEST_PASS,
        ADMIN_API_KEY: TEST_API_KEY,
        BACKEND_URL: "http://127.0.0.1:8000",
      },
      async () => {
        const getRes = await bffRoute.GET(
          makeRequest("http://127.0.0.1:3000/api/gateway/api/dashboard/targets", {
            headers: { Authorization: BASIC_HEADER },
          }),
          { params: { path: ["api", "dashboard", "targets"] } }
        );
        assert.equal(getRes.status, 200);

        const postRes = await bffRoute.POST(
          makeRequest("http://127.0.0.1:3000/api/gateway/api/dashboard/targets", {
            method: "POST",
            headers: {
              Authorization: BASIC_HEADER,
              Host: "127.0.0.1:3000",
              Origin: "http://127.0.0.1:3000",
              "Content-Type": "application/json",
            },
            body: JSON.stringify({
              action: "create",
              slug: "lingual-web",
              base_url: "https://lingual-web.onrender.com",
            }),
          }),
          { params: { path: ["api", "dashboard", "targets"] } }
        );
        assert.equal(postRes.status, 200);

        // Negative BFF checks for /targets: unauthenticated -> 401; wrong Origin -> 403
        const noAuthPost = await bffRoute.POST(
          makeRequest("http://127.0.0.1:3000/api/gateway/api/dashboard/targets", {
            method: "POST",
            headers: {
              Host: "127.0.0.1:3000",
              Origin: "http://127.0.0.1:3000",
              "Content-Type": "application/json",
            },
            body: JSON.stringify({ action: "create", slug: "bad", base_url: "https://example.com" }),
          }),
          { params: { path: ["api", "dashboard", "targets"] } }
        );
        assert.equal(noAuthPost.status, 401);

        const wrongOriginPost = await bffRoute.POST(
          makeRequest("http://127.0.0.1:3000/api/gateway/api/dashboard/targets", {
            method: "POST",
            headers: {
              Authorization: BASIC_HEADER,
              Host: "127.0.0.1:3000",
              Origin: "https://evil.attacker.com",
              "Content-Type": "application/json",
            },
            body: JSON.stringify({ action: "create", slug: "bad", base_url: "https://example.com" }),
          }),
          { params: { path: ["api", "dashboard", "targets"] } }
        );
        assert.equal(wrongOriginPost.status, 403);
      }
    );
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("Header hides Override badge when ALL is selected and shows effective mode when filtered, and TargetsModal enforces S-1/S-5/S-12", () => {
  const baseStats = {
    total_requests: 10,
    attacks_detected: 1,
    safe_requests: 9,
    safe_request_rate: 90,
    avg_threat_score: 12,
    target_status: "ok" as const,
    target_latency_ms: 4.2,
    target_url: "https://lingual-web.onrender.com",
    waf_mode: "ACTIVE_BLOCKING",
    target_waf_mode_override: "MONITOR_ONLY",
    active_phase: "test",
    family_counts: {},
  };

  const allHtml = renderToStaticMarkup(
    React.createElement(Header, {
      stats: baseStats,
      selectedTarget: "ALL",
      pollingInterval: 3,
      setPollingInterval: () => {},
      onRefresh: () => {},
      onResetLogs: () => {},
      onToggleWafMode: () => {},
    })
  );
  assert.ok(!allHtml.includes("Override: MONITOR_ONLY"));
  assert.ok(allHtml.includes("<span>ACTIVE_BLOCKING</span>"));

  const filteredHtml = renderToStaticMarkup(
    React.createElement(Header, {
      stats: baseStats,
      selectedTarget: "lingual-web",
      pollingInterval: 3,
      setPollingInterval: () => {},
      onRefresh: () => {},
      onResetLogs: () => {},
      onToggleWafMode: () => {},
    })
  );
  assert.ok(filteredHtml.includes("Override: MONITOR_ONLY"));
  assert.ok(filteredHtml.includes("<span>MONITOR_ONLY</span>"));

  const modalHtml = renderToStaticMarkup(
    React.createElement(TargetsModal, {
      isOpen: true,
      onClose: () => {},
      targets: [],
      onManageTarget: async () => true,
    })
  );
  assert.ok(modalHtml.includes('role="dialog"'));
  assert.ok(modalHtml.includes('aria-modal="true"'));
  assert.ok(!modalHtml.includes('value="OFF"'));
  assert.ok(modalHtml.includes("Schema: Inherit Global"));

  // Q6: Interactive Escape close, Tab focus trap wrap, and confirm-delete behavior
  let closed = false;
  let prevented = false;
  handleTargetsModalKeyDown(
    {
      key: "Escape",
      preventDefault: () => {
        prevented = true;
      },
    },
    null,
    null,
    () => {
      closed = true;
    }
  );
  assert.equal(closed, true);
  assert.equal(prevented, true);

  let focusedTag = "";
  const firstEl = { focus: () => { focusedTag = "first"; } } as unknown as HTMLElement;
  const lastEl = { focus: () => { focusedTag = "last"; } } as unknown as HTMLElement;
  const fakeContainer = { querySelectorAll: () => [firstEl, lastEl] };
  handleTargetsModalKeyDown(
    { key: "Tab", shiftKey: false, preventDefault: () => {} },
    fakeContainer,
    lastEl,
    () => {}
  );
  assert.equal(focusedTag, "first");
  handleTargetsModalKeyDown(
    { key: "Tab", shiftKey: true, preventDefault: () => {} },
    fakeContainer,
    firstEl,
    () => {}
  );
  assert.equal(focusedTag, "last");

  assert.equal(confirmDeleteTarget("site-a", "https://site-a.example.com", () => false), false);
  assert.equal(confirmDeleteTarget("site-a", "https://site-a.example.com", () => true), true);
});

test("S-12: isOriginAllowedForPost rejects Origin null", () => {
  assert.equal(isOriginAllowedForPost("null", null, "127.0.0.1:3000"), false);
});

test("#9 & S-12: CSRF allows Referer fallback and BFF GET sets no-store + redirect manual", async () => {
  assert.equal(
    isOriginAllowedForPost(null, "http://127.0.0.1:3000/dashboard", "127.0.0.1:3000"),
    true
  );

  const originalFetch = globalThis.fetch;
  let capturedInit: RequestInit | undefined;
  try {
    globalThis.fetch = (async (_url: RequestInfo | URL, init?: RequestInit) => {
      capturedInit = init;
      return new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }) as typeof fetch;

    await withEnv(
      {
        DASHBOARD_ADMIN_USER: TEST_USER,
        DASHBOARD_ADMIN_PASS: TEST_PASS,
        ADMIN_API_KEY: TEST_API_KEY,
        BACKEND_URL: "http://127.0.0.1:8000",
      },
      async () => {
        const res = await bffRoute.GET(
          new NextRequest("http://127.0.0.1:3000/api/gateway/api/dashboard/stats", {
            method: "GET",
            headers: { Authorization: BASIC_HEADER, Host: "127.0.0.1:3000" },
          }),
          { params: { path: ["api", "dashboard", "stats"] } }
        );
        assert.equal(res.status, 200);
        assert.equal(res.headers.get("Cache-Control"), "no-store");
        assert.equal(capturedInit?.redirect, "manual");
      }
    );
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("S-12: BFF rejects extra path segment with 403", async () => {
  await withEnv(
    {
      DASHBOARD_ADMIN_USER: TEST_USER,
      DASHBOARD_ADMIN_PASS: TEST_PASS,
      ADMIN_API_KEY: TEST_API_KEY,
      BACKEND_URL: "http://127.0.0.1:8000",
    },
    async () => {
      const extraSeg = await bffRoute.GET(
        new NextRequest("http://127.0.0.1:3000/api/gateway/api/dashboard/stats/extra", {
          method: "GET",
          headers: { Authorization: BASIC_HEADER, Host: "127.0.0.1:3000" },
        }),
        { params: { path: ["api", "dashboard", "stats", "extra"] } }
      );
      assert.equal(extraSeg.status, 403);
    }
  );
});

test("S-12: BFF returns 502 when upstream Gateway fetch rejects", async () => {
  const originalFetch = globalThis.fetch;
  try {
    globalThis.fetch = (async () => {
      throw new Error("ECONNREFUSED");
    }) as typeof fetch;

    await withEnv(
      {
        DASHBOARD_ADMIN_USER: TEST_USER,
        DASHBOARD_ADMIN_PASS: TEST_PASS,
        ADMIN_API_KEY: TEST_API_KEY,
        BACKEND_URL: "http://127.0.0.1:8000",
      },
      async () => {
        const badGw = await bffRoute.GET(
          new NextRequest("http://127.0.0.1:3000/api/gateway/api/dashboard/stats", {
            method: "GET",
            headers: { Authorization: BASIC_HEADER, Host: "127.0.0.1:3000" },
          }),
          { params: { path: ["api", "dashboard", "stats"] } }
        );
        assert.equal(badGw.status, 502);
      }
    );
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("S-12: manageDashboardTarget extracts string detail, array detail, and HTTP 500", async () => {
  const originalFetch = globalThis.fetch;
  try {
    globalThis.fetch = (async () =>
      new Response(JSON.stringify({ detail: "Slug reserved" }), {
        status: 400,
        headers: { "Content-Type": "application/json" },
      })) as typeof fetch;
    await assert.rejects(
      manageDashboardTarget({ action: "create", slug: "api", base_url: "https://example.com" }),
      /Slug reserved/
    );

    globalThis.fetch = (async () =>
      new Response(JSON.stringify({ detail: [{ msg: "Invalid URL" }] }), {
        status: 422,
        headers: { "Content-Type": "application/json" },
      })) as typeof fetch;
    await assert.rejects(
      manageDashboardTarget({ action: "create", slug: "x", base_url: "ftp://bad" }),
      /Invalid URL/
    );

    globalThis.fetch = (async () =>
      new Response("Internal Error", { status: 500 })) as typeof fetch;
    await assert.rejects(
      manageDashboardTarget({ action: "delete", slug: "x" }),
      /HTTP 500/
    );
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("#16: PayloadEvidenceDrawer uses 0 weight for absent pillars in partial normalized_weights", () => {
  const partialEvent: SecurityEventItem = {
    event_id: "evt-ablation",
    request_id: "req-ablation",
    timestamp: "2026-12-07T00:00:00Z",
    client_ip: "127.0.0.1",
    attack_type: "SQLI",
    severity: "HIGH",
    rule_id: "SQLI-001",
    rule_name: "SQL Injection",
    location: "query",
    action: "BLOCK",
    risk_score: 90,
    rule_score: 90,
    ml_score: null,
    anomaly_score: null,
    evidence: "' OR 1=1--",
    details: {
      breakdown: {
        rule_score: 90,
        ml_score: null,
        anomaly_score: null,
        normalized_weights: { rule: 1.0 },
      },
    },
  };
  const drawerHtml = renderToStaticMarkup(
    React.createElement(PayloadEvidenceDrawer, { event: partialEvent, onClose: () => {} })
  );
  assert.ok(!drawerHtml.includes("w=35%"));
  assert.ok(!drawerHtml.includes("w=25%"));
});

test("S-10 & S-12: isLanIp enforces 172.16.0.0/12 and Header shows Degraded badge / hides Override when OFF", () => {
  const degradedOffHtml = renderToStaticMarkup(
    React.createElement(Header, {
      stats: {
        total_requests: 5,
        attacks_detected: 0,
        safe_requests: 5,
        safe_request_rate: 100,
        avg_threat_score: 0,
        target_status: "degraded",
        target_latency_ms: 42.5,
        target_url: "https://site-a.example.com",
        waf_mode: "OFF",
        target_waf_mode_override: "MONITOR_ONLY",
        active_phase: "test",
        family_counts: {},
      },
      selectedTarget: "site-a",
      pollingInterval: 3,
      setPollingInterval: () => {},
      onRefresh: () => {},
      onResetLogs: () => {},
      onToggleWafMode: () => {},
    })
  );
  assert.ok(degradedOffHtml.includes("Degraded (42.5ms)"));
  assert.ok(!degradedOffHtml.includes("Override: MONITOR_ONLY"));
  assert.ok(degradedOffHtml.includes("<span>OFF</span>"));

  assert.equal(isLanIp("172.15.255.254"), false);
  assert.equal(isLanIp("172.16.0.1"), true);
  assert.equal(isLanIp("172.31.255.254"), true);
  assert.equal(isLanIp("172.32.0.1"), false);
});

test("#8: fetchAttackSessions forwards page & limit query params for pager", async () => {
  const originalFetch = globalThis.fetch;
  let capturedUrl = "";
  try {
    globalThis.fetch = (async (url: RequestInfo | URL) => {
      capturedUrl = String(url);
      return new Response(JSON.stringify({ total: 45, page: 2, limit: 20, items: [] }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }) as typeof fetch;
    const data = await fetchAttackSessions({ page: 2, limit: 20, stage: "EXPLOITATION" });
    assert.equal(data.total, 45);
    assert.ok(capturedUrl.includes("page=2"));
    assert.ok(capturedUrl.includes("limit=20"));
    assert.ok(capturedUrl.includes("stage=EXPLOITATION"));
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("#16: PayloadEvidenceDrawer explains override when risk_score differs from contribution sum", () => {
  const baseEvent: SecurityEventItem = {
    event_id: "evt-ov-1",
    request_id: "req-ov-1",
    timestamp: "2026-12-07T00:00:00Z",
    client_ip: "127.0.0.1",
    attack_type: "SQLI",
    severity: "CRITICAL",
    rule_id: "SQLI-001",
    rule_name: "SQL Injection",
    location: "query",
    action: "BLOCKED",
    request_method: "GET",
    request_url: "/api/search?q=1",
    risk_score: 95,
    rule_score: 90,
    ml_score: 10,
    anomaly_score: 8,
    evidence: "' OR 1=1--",
    details: {
      breakdown: {
        rule_score: 90,
        ml_score: 10,
        anomaly_score: 8,
        rule_contribution: 36,
        ml_contribution: 3.5,
        anomaly_contribution: 2,
        weighted_score: 95,
        normalized_weights: { rule: 0.4, ml: 0.35, anomaly: 0.25 },
      },
    },
  };
  const htmlOv = renderToStaticMarkup(
    React.createElement(PayloadEvidenceDrawer, { event: baseEvent, onClose: () => {} })
  );
  assert.ok(htmlOv.includes("Áp dụng ép chặn: Luật &gt;= 85 (tổng trọng số 41.5 -&gt; điểm cuối 95.0)"));
  assert.ok(htmlOv.includes("Request URL:"));
  assert.ok(htmlOv.includes("/api/search?q=1"));

  const matchingEvent: SecurityEventItem = { ...baseEvent, risk_score: 41.5, action: "MONITOR" };
  const htmlNoOv = renderToStaticMarkup(
    React.createElement(PayloadEvidenceDrawer, { event: matchingEvent, onClose: () => {} })
  );
  assert.ok(!htmlNoOv.includes("Áp dụng ép chặn:"));
});

test("#17: deriveSlugFromUrl disambiguates hosts and ports without collapsing to first octet", () => {
  assert.equal(deriveSlugFromUrl("http://192.168.1.10"), "192-168-1-10");
  assert.equal(deriveSlugFromUrl("http://192.168.1.20"), "192-168-1-20");
  assert.equal(deriveSlugFromUrl("http://localhost:5000"), "localhost-5000");
  assert.equal(deriveSlugFromUrl("https://api.example.com/v1"), "api-example-com");
});

test("buildTargetWafUrl prefers host-routed URL when match_host is set", () => {
  assert.equal(
    buildTargetWafUrl({ match_host: "lingual.vcong.ggff.net", proxy_path: "/t/lingual" }),
    "https://lingual.vcong.ggff.net/"
  );
  assert.equal(
    buildTargetWafUrl({ match_host: "lingual.vcong.ggff.net:443", proxy_path: "/t/lingual" }),
    "https://lingual.vcong.ggff.net:443/"
  );
  assert.equal(
    buildTargetWafUrl({ match_host: "app.local", proxy_path: "/t/app" }),
    "http://app.local/"
  );
  assert.equal(
    buildTargetWafUrl({ match_host: "bookie.local:8000", proxy_path: "/t/bookie" }),
    "http://bookie.local:8000/"
  );
  assert.equal(
    buildTargetWafUrl(
      { match_host: null, proxy_path: "/t/lingual" },
      { protocol: "http:", hostname: "127.0.0.1" }
    ),
    "http://127.0.0.1:8000/t/lingual"
  );
  assert.equal(
    buildTargetWafUrl({ match_host: null, proxy_path: "/t/lingual" }, null),
    "/t/lingual"
  );
});

test("Package 1 UI: LiveEventsTable shows MONITOR badge and Drawer displays ML >= 93 without Layer 1 misattribution", () => {
  const dlpMonitorEvent: SecurityEventItem = {
    event_id: "evt-dlp-ui-1",
    request_id: "req-dlp-ui-1",
    timestamp: "2026-12-13T08:45:49Z",
    client_ip: "203.0.113.5",
    attack_type: "EXCESSIVE_DATA_EXPOSURE",
    severity: "CRITICAL",
    rule_id: "DLP-RESP",
    rule_name: "EXCESSIVE_DATA_EXPOSURE",
    location: "response",
    action: "MONITOR",
    risk_score: 88.0,
    rule_score: 0,
    ml_score: 94.0,
    anomaly_score: 11.4,
    evidence: "",
    details: {
      breakdown: {
        rule_score: 0,
        ml_score: 94.0,
        anomaly_score: 11.4,
        rule_contribution: 0,
        ml_contribution: 32.9,
        anomaly_contribution: 2.9,
        weighted_score: 35.8,
        normalized_weights: { rule: 0.4, ml: 0.35, anomaly: 0.25 },
      },
    },
  };

  const tableHtml = renderToStaticMarkup(
    React.createElement(LiveEventsTable, {
      events: [dlpMonitorEvent],
      totalEvents: 1,
      page: 1,
      limit: 15,
      searchQuery: "",
      setSearchQuery: () => {},
      severityFilter: "ALL",
      setSeverityFilter: () => {},
      attackTypeFilter: "ALL",
      setAttackTypeFilter: () => {},
      setPage: () => {},
      selectedEventId: null,
      onSelectEvent: () => {},
    })
  );
  assert.ok(tableHtml.includes("MONITOR"));
  assert.ok(tableHtml.includes("DLP-RESP"));

  const drawerHtml = renderToStaticMarkup(
    React.createElement(PayloadEvidenceDrawer, { event: dlpMonitorEvent, onClose: () => {} })
  );
  assert.ok(drawerHtml.includes("ML ≥ 93"));
  assert.ok(drawerHtml.includes("Áp dụng ép chặn: ML &gt;= 93"));
  assert.ok(drawerHtml.includes("Không khớp mẫu luật"));
  assert.ok(!drawerHtml.includes("ML ≥ 90"));
});

test("Package 2 UI: PayloadEvidenceDrawer renders Sanitized Request Body, redacted badges, and truncated flag", () => {
  const xssBodyEvent: SecurityEventItem = {
    event_id: "evt-body-ui-1",
    request_id: "req-body-ui-1",
    timestamp: "2026-12-13T10:15:00Z",
    client_ip: "203.0.113.9",
    attack_type: "XSS",
    severity: "CRITICAL",
    rule_id: "XSS-001",
    rule_name: "XSS",
    location: "body",
    action: "BLOCKED",
    request_method: "POST",
    request_url: "/api/v1/vulnerable/reviews/",
    risk_score: 94.2,
    rule_score: 85.5,
    ml_score: 100.0,
    anomaly_score: 100.0,
    evidence: "<script>",
    details: {
      sanitized_body: '{"author":"DemoUser","password":"[REDACTED]","comment":"<script>alert(1)</script>"}',
      body_truncated: true,
      redacted_fields: ["password"],
    },
  };

  const drawerHtml = renderToStaticMarkup(
    React.createElement(PayloadEvidenceDrawer, { event: xssBodyEvent, onClose: () => {} })
  );
  assert.ok(drawerHtml.includes("Nội dung Request (đã che bí mật):"));
  assert.ok(drawerHtml.includes("password ▸ REDACTED"));
  assert.ok(drawerHtml.includes("truncated"));
  assert.ok(drawerHtml.includes("alert(1)"));
});

test("ThreatTimelineChart converts UTC bucket timestamps to local 24h HH:mm", () => {
  const expectedLocal = new Date("2026-12-13T07:05:00Z").toLocaleTimeString("en-GB", {
    hour: "2-digit",
    minute: "2-digit",
    hour12: false,
  });
  assert.equal(
    formatTimelineBucketLocal({ time: "07:05", bucket: "2026-12-13 07:05" }),
    expectedLocal
  );
  assert.equal(formatTimelineBucketLocal({ time: "07:05" }), "07:05");
});

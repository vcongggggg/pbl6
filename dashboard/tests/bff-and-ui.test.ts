import assert from "node:assert/strict";
import test from "node:test";
import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { NextRequest } from "next/server";

import * as bffRoute from "@/app/api/gateway/[...path]/route";
import { middleware } from "@/middleware";
import DashboardError from "@/app/error";
import SOCDashboard from "@/app/page";
import { Header } from "@/components/Header";
import { LiveEventsTable, PayloadEvidenceDrawer } from "@/components/events";
import { copyTextSafely } from "@/lib/clipboard";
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

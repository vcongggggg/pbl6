import { NextRequest, NextResponse } from "next/server";
import {
  ALLOWED_GET_ENDPOINTS,
  ALLOWED_POST_ENDPOINTS,
  checkOperatorBasicAuth,
  isOriginAllowedForPost,
} from "@/lib/bffSecurity";

export const dynamic = "force-dynamic";

const UPSTREAM_TIMEOUT_MS = 10_000;

function isAllowedDashboardEndpoint(endpoint: string): boolean {
  return ALLOWED_GET_ENDPOINTS.has(endpoint) || ALLOWED_POST_ENDPOINTS.has(endpoint);
}

/**
 * Next.js Server-Side BFF Proxy Route (SEC-PBL6-004 / A-15 / A-19)
 *
 * Enforces:
 *   (a) Fail-closed HTTP Basic operator authentication (DASHBOARD_ADMIN_USER/PASS)
 *   (b) Fail-closed server-side ADMIN_API_KEY configuration (no default secret fallback)
 *   (c) Strict segment validation, endpoint whitelist, and per-route HTTP method lock
 *   (d) Origin/Host CSRF validation on state-mutating POST endpoints
 *   (e) 10s upstream timeout returning HTTP 504 on hang
 */
async function proxyRequest(request: NextRequest, { params }: { params: { path: string[] } }) {
  const authResult = checkOperatorBasicAuth(request.headers.get("authorization"));
  if (!authResult.ok) {
    if (authResult.status === 500) {
      return NextResponse.json({ error: authResult.error }, { status: 500 });
    }
    return NextResponse.json(
      { error: authResult.error },
      {
        status: 401,
        headers: {
          "WWW-Authenticate": 'Basic realm="PBL6 SOC Dashboard", charset="UTF-8"',
        },
      }
    );
  }

  const adminApiKey = (process.env.ADMIN_API_KEY || "").trim();
  if (!adminApiKey) {
    return NextResponse.json(
      { error: "Server misconfiguration: ADMIN_API_KEY is not configured." },
      { status: 500 }
    );
  }

  const pathSegments = params?.path || [];
  if (!Array.isArray(pathSegments) || pathSegments.length === 0) {
    return NextResponse.json({ error: "Missing path parameter." }, { status: 400 });
  }

  for (const seg of pathSegments) {
    if (!seg || !/^[a-zA-Z0-9_-]+$/.test(seg)) {
      return NextResponse.json({ error: "Invalid path segment." }, { status: 400 });
    }
  }

  const segments = pathSegments[0] === "api" ? pathSegments.slice(1) : pathSegments;
  if (segments.length < 2 || segments[0] !== "dashboard") {
    return NextResponse.json(
      { error: "Forbidden: BFF proxy only serves dashboard endpoints." },
      { status: 403 }
    );
  }

  const targetEndpoint = segments[1];
  if (!isAllowedDashboardEndpoint(targetEndpoint)) {
    return NextResponse.json(
      { error: `Forbidden: Endpoint '${targetEndpoint}' is not allowed.` },
      { status: 403 }
    );
  }
  if (segments.length !== 2) {
    return NextResponse.json(
      { error: "Forbidden: Unexpected extra dashboard path segments." },
      { status: 403 }
    );
  }

  if (request.method === "GET") {
    if (!ALLOWED_GET_ENDPOINTS.has(targetEndpoint)) {
      return NextResponse.json(
        { error: `Method GET not allowed for endpoint '${targetEndpoint}'.` },
        { status: 405 }
      );
    }
  } else if (request.method === "POST") {
    if (!ALLOWED_POST_ENDPOINTS.has(targetEndpoint)) {
      return NextResponse.json(
        { error: `Method POST not allowed for endpoint '${targetEndpoint}'.` },
        { status: 405 }
      );
    }
    // Wave 7 #10: không mặc định tin x-forwarded-host (kẻ tấn công tự đặt
    // được) — chỉ dùng khi opt-in qua BFF_TRUST_X_FORWARDED_HOST=true
    // (đằng sau reverse proxy đáng tin của chính mình).
    const trustForwardedHost =
      (process.env.BFF_TRUST_X_FORWARDED_HOST || "").toLowerCase() === "true";
    const hostHeader = trustForwardedHost
      ? request.headers.get("x-forwarded-host") || request.headers.get("host")
      : request.headers.get("host");
    if (
      !isOriginAllowedForPost(
        request.headers.get("origin"),
        request.headers.get("referer"),
        hostHeader
      )
    ) {
      return NextResponse.json(
        { error: "Forbidden: Cross-origin or missing Origin/Referer on POST." },
        { status: 403 }
      );
    }
  } else {
    return NextResponse.json({ error: "Method Not Allowed." }, { status: 405 });
  }

  const cleanPath = `api/${segments.join("/")}`;
  const backendUrl = (process.env.BACKEND_URL || "http://gateway:8000").replace(/\/$/, "");
  const targetUrl = `${backendUrl}/${cleanPath}${request.nextUrl.search}`;

  try {
    const targetParsed = new URL(targetUrl);
    const backendParsed = new URL(backendUrl);
    if (
      targetParsed.origin !== backendParsed.origin ||
      !targetParsed.pathname.startsWith("/api/dashboard/")
    ) {
      return NextResponse.json({ error: "Forbidden: Target URL violation." }, { status: 403 });
    }
  } catch {
    return NextResponse.json({ error: "Invalid backend URL configuration." }, { status: 500 });
  }

  const forwardHeaders = new Headers();
  forwardHeaders.set("Content-Type", request.headers.get("Content-Type") || "application/json");
  forwardHeaders.set("Accept", request.headers.get("Accept") || "application/json");
  forwardHeaders.set("X-API-Key", adminApiKey);

  const maxPostBodyBytes = 16_384;

  try {
    let body: BodyInit | null = null;
    if (request.method === "POST") {
      const contentLength = Number(request.headers.get("content-length") || "0");
      if (Number.isFinite(contentLength) && contentLength > maxPostBodyBytes) {
        return NextResponse.json({ error: "Payload Too Large." }, { status: 413 });
      }
      if (request.body) {
        const reader = request.body.getReader();
        const chunks: Uint8Array[] = [];
        let totalBytes = 0;
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          if (!value) continue;
          totalBytes += value.byteLength;
          if (totalBytes > maxPostBodyBytes) {
            await reader.cancel().catch(() => {});
            return NextResponse.json({ error: "Payload Too Large." }, { status: 413 });
          }
          chunks.push(value);
        }
        const merged = new Uint8Array(totalBytes);
        let offset = 0;
        for (const chunk of chunks) {
          merged.set(chunk, offset);
          offset += chunk.byteLength;
        }
        body = new TextDecoder().decode(merged);
      } else {
        const rawText = await request.text();
        if (new TextEncoder().encode(rawText).length > maxPostBodyBytes) {
          return NextResponse.json({ error: "Payload Too Large." }, { status: 413 });
        }
        body = rawText;
      }
    }

    const upstreamRes = await fetch(targetUrl, {
      method: request.method,
      headers: forwardHeaders,
      body,
      cache: "no-store",
      redirect: "manual",
      signal: AbortSignal.timeout(UPSTREAM_TIMEOUT_MS),
    });

    const contentType = upstreamRes.headers.get("content-type") || "application/json";
    const responseBody =
      upstreamRes.status === 204 || upstreamRes.status === 304
        ? null
        : await upstreamRes.text();
    return new NextResponse(responseBody, {
      status: upstreamRes.status,
      headers: {
        "Content-Type": contentType,
        "Cache-Control": "no-store",
      },
    });
  } catch (err) {
    if (err instanceof Error && (err.name === "TimeoutError" || err.name === "AbortError")) {
      return NextResponse.json(
        { error: "Gateway Timeout: WAF Gateway did not respond within 10s." },
        { status: 504 }
      );
    }
    console.error(`BFF Proxy failed to reach Gateway at ${backendUrl}/${cleanPath}:`, err);
    return NextResponse.json(
      { error: "Bad Gateway: Unable to connect to WAF Gateway backend." },
      { status: 502 }
    );
  }
}

export async function GET(request: NextRequest, context: { params: { path: string[] } }) {
  return proxyRequest(request, context);
}

export async function POST(request: NextRequest, context: { params: { path: string[] } }) {
  return proxyRequest(request, context);
}

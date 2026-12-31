export const ALLOWED_GET_ENDPOINTS = new Set([
  "stats",
  "events",
  "timeline",
  "distribution",
  "sessions",
  "targets",
]);

export const ALLOWED_POST_ENDPOINTS = new Set([
  "reset-demo",
  "toggle-waf-mode",
  "targets",
]);

export type BasicAuthCheckResult =
  | { ok: true; user: string }
  | { ok: false; status: 401 | 500; error: string };

const utf8Encoder = new TextEncoder();

export function constantTimeEqual(a: string, b: string): boolean {
  const bytesA = utf8Encoder.encode(a);
  const bytesB = utf8Encoder.encode(b);
  const maxLen = Math.max(bytesA.length, bytesB.length);
  let diff = bytesA.length ^ bytesB.length;
  for (let i = 0; i < maxLen; i += 1) {
    diff |= (bytesA[i] ?? 0) ^ (bytesB[i] ?? 0);
  }
  return diff === 0;
}

export function parseBasicAuthHeader(authHeader: string | null): { user: string; pass: string } | null {
  if (!authHeader || !authHeader.startsWith("Basic ")) {
    return null;
  }
  const encoded = authHeader.slice(6).trim();
  if (!encoded) {
    return null;
  }
  let decoded = "";
  try {
    // Wave 7 #11: atob() trả chuỗi Latin-1 (1 char = 1 byte) — mật khẩu
    // UTF-8 (vd "mật khẩu") bị biến dạng và luôn 401. Giải mã bytes rồi
    // decode UTF-8 cho khớp charset="UTF-8" của WWW-Authenticate.
    const bytes = Uint8Array.from(atob(encoded), (c) => c.charCodeAt(0));
    decoded = new TextDecoder().decode(bytes);
  } catch {
    return null;
  }
  const sepIdx = decoded.indexOf(":");
  if (sepIdx < 0) {
    return null;
  }
  return {
    user: decoded.slice(0, sepIdx),
    pass: decoded.slice(sepIdx + 1),
  };
}

export function checkOperatorBasicAuth(
  authHeader: string | null,
  env: Record<string, string | undefined> = process.env
): BasicAuthCheckResult {
  const expectedUser = (env.DASHBOARD_ADMIN_USER || "").trim();
  const expectedPass = env.DASHBOARD_ADMIN_PASS || "";

  // Fail-closed regardless of APP_ENV/NODE_ENV when operator credentials are unset
  if (!expectedUser || !expectedPass) {
    return {
      ok: false,
      status: 500,
      error: "Server misconfiguration: DASHBOARD_ADMIN_USER and DASHBOARD_ADMIN_PASS are required.",
    };
  }

  const parsed = parseBasicAuthHeader(authHeader);
  if (!parsed) {
    return { ok: false, status: 401, error: "Operator authentication required." };
  }

  const userMatch = constantTimeEqual(parsed.user, expectedUser);
  const passMatch = constantTimeEqual(parsed.pass, expectedPass);
  if (!userMatch || !passMatch) {
    return { ok: false, status: 401, error: "Invalid operator credentials." };
  }

  return { ok: true, user: parsed.user };
}

/** Strip a default port (:80 for http, :443 for https) so Host/Origin compare equal. */
export function normalizeHostForScheme(host: string, protocol: string): string {
  const h = (host || "").toLowerCase();
  if (protocol === "http:" && h.endsWith(":80")) {
    return h.slice(0, -3);
  }
  if (protocol === "https:" && h.endsWith(":443")) {
    return h.slice(0, -4);
  }
  return h;
}

export function isOriginAllowedForPost(
  originHeader: string | null,
  refererHeader: string | null,
  hostHeader: string | null
): boolean {
  const expectedHost = (hostHeader || "").split(",")[0].trim().toLowerCase();
  if (!expectedHost) {
    return false;
  }

  const candidate = originHeader || refererHeader;
  if (!candidate || candidate === "null") {
    return false;
  }

  try {
    const parsed = new URL(candidate);
    // Wave 7 #10: chỉ chấp nhận http/https, chuẩn hóa cổng mặc định
    // (:80/:443) ở cả hai phía trước khi so sánh Host với Origin.
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return false;
    }
    const expected = normalizeHostForScheme(expectedHost, parsed.protocol);
    return normalizeHostForScheme(parsed.host.toLowerCase(), parsed.protocol) === expected;
  } catch {
    return false;
  }
}

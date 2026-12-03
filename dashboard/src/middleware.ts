import { NextRequest, NextResponse } from "next/server";
import { checkOperatorBasicAuth } from "@/lib/bffSecurity";

// Wave 7 #10: chống clickjacking (iframe nút Toggle WAF) + MIME sniffing.
const SECURITY_HEADERS: Record<string, string> = {
  "X-Frame-Options": "DENY",
  "Content-Security-Policy": "frame-ancestors 'none'",
  "X-Content-Type-Options": "nosniff",
};

function applySecurityHeaders(response: NextResponse): NextResponse {
  for (const [key, value] of Object.entries(SECURITY_HEADERS)) {
    response.headers.set(key, value);
  }
  return response;
}

export function middleware(request: NextRequest) {
  const auth = checkOperatorBasicAuth(request.headers.get("authorization"));
  if (!auth.ok) {
    if (auth.status === 500) {
      return applySecurityHeaders(NextResponse.json({ error: auth.error }, { status: 500 }));
    }
    return applySecurityHeaders(
      new NextResponse("Authentication required", {
        status: 401,
        headers: {
          "WWW-Authenticate": 'Basic realm="PBL6 SOC Dashboard", charset="UTF-8"',
        },
      })
    );
  }
  return applySecurityHeaders(NextResponse.next());
}

export const config = {
  matcher: ["/((?!_next/static|_next/image|favicon.ico).*)"],
};

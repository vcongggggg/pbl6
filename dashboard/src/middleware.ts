import { NextRequest, NextResponse } from "next/server";
import { checkOperatorBasicAuth } from "@/lib/bffSecurity";

export function middleware(request: NextRequest) {
  const auth = checkOperatorBasicAuth(request.headers.get("authorization"));
  if (!auth.ok) {
    if (auth.status === 500) {
      return NextResponse.json({ error: auth.error }, { status: 500 });
    }
    return new NextResponse("Authentication required", {
      status: 401,
      headers: {
        "WWW-Authenticate": 'Basic realm="PBL6 SOC Dashboard", charset="UTF-8"',
      },
    });
  }
  return NextResponse.next();
}

export const config = {
  matcher: ["/((?!_next/static|_next/image|favicon.ico).*)"],
};

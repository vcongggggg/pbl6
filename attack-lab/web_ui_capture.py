"""Intercepting HTTP proxy app (:8081) split from web_ui."""

from __future__ import annotations

import hmac
import html
import ipaddress
import json
import os
import urllib.parse
from typing import Any, Callable

import httpx
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response

# Ponytail #10: same 5 MB cap as /api/capture/import-har on the console.
MAX_PROXY_BODY_BYTES = 5 * 1024 * 1024

# The capture app's OWN (non-proxied) control route. Everything else the app
# serves is forwarded browser traffic, so this prefix is the only surface
# where an Origin/Referer CSRF check is safe to apply (see below).
CAPTURE_CONTROL_PREFIX = "/__capture__/"

_SKIP_REQ_HEADERS = {"host", "content-length", "accept-encoding", "connection", "keep-alive", "x-red-api-key"}
_SKIP_RESP_HEADERS = {"content-encoding", "content-length", "transfer-encoding", "connection"}


# Loopback hosts (:8081 serves only the local lab; the capture target is
# the loopback gateway). An Origin/Referer host outside this set — and
# outside the capture target's own host — is foreign (fix3 R2).
_LOOPBACK_HOST_NAMES = {"127.0.0.1", "localhost", "::1"}


def _is_loopback_host(host: str) -> bool:
    """True for loopback hostnames and the whole 127.0.0.0/8 range."""
    name = (host or "").strip().lower().strip("[]")
    if name in _LOOPBACK_HOST_NAMES:
        return True
    try:
        return ipaddress.ip_address(name).is_loopback
    except ValueError:
        return False


def _check_proxy_request_origin(request: Request, target: str) -> None:
    """CSRF guard for the forwarding path (fix3 R2).

    The :8081 proxy forwards the browser's ambient cookies upstream, so a
    cross-site page could drive state-changing requests through it (the
    agent's R2: POST /api/v1/vulnerable/profile/update/ with
    Origin: https://evil.example + Sec-Fetch-Site: cross-site sailed
    through to a 502 upstream attempt). Block exactly that shape:

    - ``Sec-Fetch-Site: cross-site`` -> 403 (the browser's own verdict
      that the initiator is cross-site to the destination);
    - a foreign ``Origin``/``Referer`` (host neither loopback, nor the
      request Host, nor the capture target's host) -> 403.

    Allowed through: same-origin / same-site / no Origin at all (curl, the
    agent's own httpx tooling), loopback origins (the target app lives on
    loopback), and the capture target's own origin (the operator browsing
    the lab target, e.g. via a LAN IP).
    """
    sec_fetch_site = (request.headers.get("sec-fetch-site") or "").strip().lower()
    if sec_fetch_site == "cross-site":
        raise HTTPException(status_code=403, detail="Cross-site request blocked.")
    host = (request.headers.get("host") or "").strip().lower()
    host_name = host.rsplit(":", 1)[0].strip("[]") if host else ""
    allowed_hosts = {host_name} | _LOOPBACK_HOST_NAMES
    try:
        target_host = urllib.parse.urlsplit(target).hostname or ""
    except ValueError:
        target_host = ""
    if target_host:
        allowed_hosts.add(target_host.lower())
    for header_name in ("origin", "referer"):
        value = (request.headers.get(header_name) or "").strip()
        if not value:
            continue
        netloc = urllib.parse.urlsplit(value).netloc.lower()
        origin_host = netloc.rsplit("@", 1)[-1].rsplit(":", 1)[0].strip("[]") if netloc else ""
        if not origin_host:
            # Malformed or relative Origin/Referer — fail closed.
            raise HTTPException(status_code=403, detail="Cross-origin request blocked.")
        if origin_host in allowed_hosts or _is_loopback_host(origin_host):
            return
        raise HTTPException(status_code=403, detail="Cross-origin request blocked.")


def _strip_proxy_auth_cookie(cookie_header: str) -> str | None:
    """Remove pbl6_red_proxy_auth from Cookie so the proxy session never leaks upstream."""
    kept = [
        part.strip()
        for part in cookie_header.split(";")
        if part.strip() and not part.strip().startswith("pbl6_red_proxy_auth=")
    ]
    return "; ".join(kept) if kept else None


def _is_red_api_key_bearer(auth_header: str, red_key: str) -> bool:
    """True when Authorization carries the proxy's own RED_API_KEY as a Bearer token.

    Such a credential authenticates the caller *to the proxy* (:8081) and must
    never be forwarded upstream nor stored for replay — unlike a target app's
    own Bearer token, which is legitimate replay material.
    """
    if not red_key:
        return False
    auth = (auth_header or "").strip()
    if not auth.lower().startswith("bearer "):
        return False
    token = auth[7:].strip()
    return bool(token) and hmac.compare_digest(token, red_key)


def create_capture_app(
    *,
    capture_store: Any,
    get_target: Callable[[], str],
    auth_check: Callable[[Request], None],
    httpx_client_factory: Callable[..., httpx.AsyncClient],
    csrf_check: Callable[[Request], None] | None = None,
    proxy_code_exchanger: Callable[[str], str | None] | None = None,
) -> FastAPI:
    """Create the intercepting proxy FastAPI app bound to a shared TrafficCaptureStore.

    CSRF scoping (ponytail #10, fix3 R2): ``auth_check`` (RED_API_KEY, no
    CSRF) guards the proxied forwarding path together with
    ``_check_proxy_request_origin`` — which blocks cross-site pages and
    foreign origins from driving requests through the proxy while still
    allowing the target app's own Origin (legitimate captures).
    ``csrf_check`` (RED_API_KEY + Origin/Referer check) applies ONLY to
    the app's own non-proxied control routes below (``/__capture__/*``)
    — the only routes this app serves itself instead of forwarding
    upstream. Request bodies over 5 MB are rejected with 413; upstream
    responses over 5 MB are aborted with 502 (the upstream, not the
    client, is at fault for an oversized response).
    """
    capture_app = FastAPI(
        title="Red Team Intercepting Proxy",
        description="Burp/ZAP-style local intercepting proxy capturing real browser requests for replay fuzzing.",
        version="1.0.0",
    )

    # Own control route — registered BEFORE the catch-all so it is served
    # here, never forwarded upstream. This is the capture app's only
    # non-proxied route, hence the only one under the CSRF check.
    @capture_app.get(f"{CAPTURE_CONTROL_PREFIX}auth")
    async def capture_proxy_auth(code: str = "") -> Response:
        if proxy_code_exchanger is None or not code:
            raise HTTPException(status_code=401, detail="Invalid or missing proxy auth code.")
        session_tok = proxy_code_exchanger(code)
        if not session_tok:
            raise HTTPException(status_code=401, detail="Invalid or expired proxy auth code.")
        resp = RedirectResponse(url="/", status_code=302)
        resp.set_cookie(
            key="pbl6_red_proxy_auth",
            value=session_tok,
            httponly=True,
            samesite="lax",
            path="/",
        )
        return resp

    @capture_app.get(f"{CAPTURE_CONTROL_PREFIX}status")
    async def capture_status(request: Request) -> dict[str, Any]:
        auth_check(request)
        if csrf_check is not None:
            csrf_check(request)
        return {"status": "ok", "target": get_target()}

    @capture_app.api_route(
        "/{full_path:path}",
        methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"],
    )
    async def intercept_proxy(full_path: str, request: Request) -> Response:
        auth_check(request)
        capture_target = get_target()
        # Fix3 R2: the forwarding path forwards ambient browser cookies, so
        # a cross-site page must not be able to drive requests through it.
        # (The full _check_csrf would break legitimate captures, whose
        # Origin is the target app's own — this guard allows exactly those.)
        _check_proxy_request_origin(request, capture_target)
        norm_path = "/" + full_path.lstrip("/")
        query_str = request.url.query
        upstream_url = f"{capture_target}{norm_path}" + (f"?{query_str}" if query_str else "")

        # Cap the request body at 5 MB (fast path on Content-Length, then a
        # streaming read so a lying/missing length cannot buffer unboundedly).
        try:
            content_len = int(request.headers.get("content-length") or 0)
        except ValueError:
            content_len = 0
        if content_len > MAX_PROXY_BODY_BYTES:
            return JSONResponse({"detail": "Request body exceeds 5 MB limit."}, status_code=413)
        body_chunks: list[bytes] = []
        body_len = 0
        async for chunk in request.stream():
            body_chunks.append(chunk)
            body_len += len(chunk)
            if body_len > MAX_PROXY_BODY_BYTES:
                return JSONResponse({"detail": "Request body exceeds 5 MB limit."}, status_code=413)
        body_bytes = b"".join(body_chunks)
        red_key = (os.getenv("RED_API_KEY", "") or "").strip()
        # Wave 7C #6: filter Authorization per (name, value) pair, not by
        # the first header value — duplicate Authorization headers would
        # otherwise let a trailing `Bearer <RED_API_KEY>` through when the
        # first one is a legitimate target-app token (Headers.get returns
        # the first value, a dict comprehension keeps the last).
        fwd_headers: dict[str, str] = {}
        for k, v in request.headers.items():
            lk = k.lower()
            if lk in _SKIP_REQ_HEADERS:
                continue
            if lk == "authorization" and _is_red_api_key_bearer(v, red_key):
                continue
            if lk == "cookie":
                cleaned_cookie = _strip_proxy_auth_cookie(v)
                if not cleaned_cookie:
                    continue
                v = cleaned_cookie
            fwd_headers[k] = v

        async with httpx_client_factory(
            timeout=httpx.Timeout(connect=5.0, read=15.0, write=5.0, pool=5.0),
            follow_redirects=False,
        ) as client:
            try:
                # Stream the upstream response so a >5 MB body is aborted
                # mid-read instead of buffered whole into memory (the old
                # `client.request(...).content` had no cap at all).
                async with client.stream(
                    method=request.method,
                    url=upstream_url,
                    headers=fwd_headers,
                    content=body_bytes,
                ) as upstream_resp:
                    try:
                        upstream_len = int(upstream_resp.headers.get("content-length") or 0)
                    except ValueError:
                        upstream_len = 0
                    if upstream_len > MAX_PROXY_BODY_BYTES:
                        return HTMLResponse(
                            "<h3>Intercepting Proxy Error</h3>"
                            "<p>Upstream response exceeds 5 MB limit.</p>",
                            status_code=502,
                        )
                    upstream_chunks: list[bytes] = []
                    upstream_total = 0
                    async for chunk in upstream_resp.aiter_bytes():
                        upstream_chunks.append(chunk)
                        upstream_total += len(chunk)
                        if upstream_total > MAX_PROXY_BODY_BYTES:
                            return HTMLResponse(
                                "<h3>Intercepting Proxy Error</h3>"
                                "<p>Upstream response exceeds 5 MB limit.</p>",
                                status_code=502,
                            )
                    upstream_status = upstream_resp.status_code
                    upstream_headers = list(upstream_resp.headers.multi_items())
                    upstream_body = b"".join(upstream_chunks)
            except Exception as exc:
                safe_url = html.escape(upstream_url, quote=True)
                safe_exc = html.escape(str(exc), quote=True)
                return HTMLResponse(
                    f"<h3>Intercepting Proxy Error</h3><p>Cannot reach {safe_url}: {safe_exc}</p>",
                    status_code=502,
                )

        req_type = "query"
        body_fields: dict[str, Any] = {}
        ctype = request.headers.get("content-type", "").lower()
        if body_bytes:
            if "application/json" in ctype:
                try:
                    parsed_json = json.loads(body_bytes.decode("utf-8", errors="replace"))
                    if isinstance(parsed_json, dict):
                        req_type = "json"
                        body_fields = parsed_json
                except Exception:
                    pass
            elif "application/x-www-form-urlencoded" in ctype:
                req_type = "form"
                for k, vals in urllib.parse.parse_qs(
                    body_bytes.decode("utf-8", errors="replace"),
                    keep_blank_values=True,
                ).items():
                    body_fields[k] = vals[0] if vals else ""

        record_headers: dict[str, str] = {}
        for k, v in request.headers.items():
            lk = k.lower()
            if lk == "authorization" and _is_red_api_key_bearer(v, red_key):
                continue
            if lk == "cookie":
                cleaned_cookie = _strip_proxy_auth_cookie(v)
                if not cleaned_cookie:
                    continue
                v = cleaned_cookie
            record_headers[k] = v
        capture_store.record(
            method=request.method,
            path=norm_path,
            query_params=dict(request.query_params),
            request_type=req_type,
            body_fields=body_fields,
            headers=record_headers,
            status_code=upstream_status,
            source="proxy",
        )

        resp_headers: list[tuple[str, str]] = []
        for k, v in upstream_headers:
            lk = k.lower()
            if lk in _SKIP_RESP_HEADERS:
                continue
            if lk == "location" and v.startswith(capture_target):
                v = v[len(capture_target):] or "/"
            resp_headers.append((k, v))

        proxy_resp = Response(
            content=upstream_body,
            status_code=upstream_status,
        )
        for k, v in resp_headers:
            proxy_resp.headers.append(k, v)
        return proxy_resp

    return capture_app

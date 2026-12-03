"""Intercepting HTTP proxy app (:8081) split from web_ui."""

from __future__ import annotations

import hmac
import html
import json
import os
import urllib.parse
from typing import Any, Callable

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, Response

_SKIP_REQ_HEADERS = {"host", "content-length", "accept-encoding", "connection", "keep-alive", "x-red-api-key"}
_SKIP_RESP_HEADERS = {"content-encoding", "content-length", "transfer-encoding", "connection"}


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
) -> FastAPI:
    """Create the intercepting proxy FastAPI app bound to a shared TrafficCaptureStore."""
    capture_app = FastAPI(
        title="Red Team Intercepting Proxy",
        description="Burp/ZAP-style local intercepting proxy capturing real browser requests for replay fuzzing.",
        version="1.0.0",
    )

    @capture_app.api_route(
        "/{full_path:path}",
        methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"],
    )
    async def intercept_proxy(full_path: str, request: Request) -> Response:
        auth_check(request)
        capture_target = get_target()
        norm_path = "/" + full_path.lstrip("/")
        query_str = request.url.query
        upstream_url = f"{capture_target}{norm_path}" + (f"?{query_str}" if query_str else "")

        body_bytes = await request.body()
        red_key = (os.getenv("RED_API_KEY", "") or "").strip()
        # Wave 7C #6: filter Authorization per (name, value) pair, not by
        # the first header value — duplicate Authorization headers would
        # otherwise let a trailing `Bearer <RED_API_KEY>` through when the
        # first one is a legitimate target-app token (Headers.get returns
        # the first value, a dict comprehension keeps the last).
        fwd_headers = {
            k: v
            for k, v in request.headers.items()
            if k.lower() not in _SKIP_REQ_HEADERS
            and not (
                k.lower() == "authorization"
                and _is_red_api_key_bearer(v, red_key)
            )
        }

        async with httpx_client_factory(
            timeout=httpx.Timeout(connect=5.0, read=15.0, write=5.0, pool=5.0),
            follow_redirects=False,
        ) as client:
            try:
                upstream_resp = await client.request(
                    method=request.method,
                    url=upstream_url,
                    headers=fwd_headers,
                    content=body_bytes,
                )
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

        record_headers = {
            k: v
            for k, v in request.headers.items()
            if not (
                k.lower() == "authorization"
                and _is_red_api_key_bearer(v, red_key)
            )
        }
        capture_store.record(
            method=request.method,
            path=norm_path,
            query_params=dict(request.query_params),
            request_type=req_type,
            body_fields=body_fields,
            headers=record_headers,
            status_code=upstream_resp.status_code,
            source="proxy",
        )

        resp_headers: list[tuple[str, str]] = []
        for k, v in upstream_resp.headers.multi_items():
            lk = k.lower()
            if lk in _SKIP_RESP_HEADERS:
                continue
            if lk == "location" and v.startswith(capture_target):
                v = v[len(capture_target):] or "/"
            resp_headers.append((k, v))

        proxy_resp = Response(
            content=upstream_resp.content,
            status_code=upstream_resp.status_code,
        )
        for k, v in resp_headers:
            proxy_resp.headers.append(k, v)
        return proxy_resp

    return capture_app

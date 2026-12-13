import logging
import time

import httpx
from fastapi import Request, Response
from fastapi.responses import JSONResponse

from app.core.config import Settings
from app.services.targets import (
    UpstreamRebindBlockedError,
    get_pooled_pinned_http_client,
)

logger = logging.getLogger("waf.gateway.proxy")

# Hop-by-hop headers that must not be forwarded between client and upstream
HOP_BY_HOP_HEADERS = {
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
    "host",
    "content-length",
}

# Sensitive Gateway-only headers that must never leak to upstream Target API (SEC-PBL6-007)
SENSITIVE_GATEWAY_HEADERS = {
    "x-api-key",
}

# Gateway-managed headers a client must not spoof or advertise past httpx's codecs:
# strip Accept-Encoding so httpx only negotiates gzip/deflate (no undecodable br/zstd breaking Response DLP).
GATEWAY_MANAGED_HEADERS = {
    "x-request-id",
    "accept-encoding",
}

# Response headers stripped before returning upstream responses to clients
# (httpx already decompresses gzip/brotli bodies into upstream_response.content)
RESPONSE_STRIP_HEADERS = HOP_BY_HOP_HEADERS | {"content-encoding"}


def filter_request_headers(
    request_headers: dict[str, str] | list[tuple[str, str]],
) -> dict[str, str]:
    """Strip hop-by-hop and sensitive Gateway-only headers (e.g. X-API-Key) before upstream forward."""
    header_dict = dict(request_headers) if isinstance(request_headers, list) else request_headers
    blocked = HOP_BY_HOP_HEADERS | SENSITIVE_GATEWAY_HEADERS | GATEWAY_MANAGED_HEADERS
    filtered: dict[str, str] = {}
    for key, value in header_dict.items():
        if key.lower() not in blocked:
            filtered[key] = value
    return filtered


def filter_response_header_items(upstream_headers: httpx.Headers) -> list[tuple[str, str]]:
    """Strip hop-by-hop and content-encoding response headers while preserving multi-value headers like Set-Cookie (SEC-PBL6-007)."""
    items: list[tuple[str, str]] = []
    for key, value in upstream_headers.multi_items():
        if key.lower() not in RESPONSE_STRIP_HEADERS:
            items.append((key, value))
    return items


class ProxyService:
    """Handles reverse proxying requests to the upstream Target Web API."""

    def __init__(self, settings: Settings, client: httpx.AsyncClient | None = None):
        self.settings = settings
        self._client = client

    def get_client(self) -> httpx.AsyncClient:
        """Returns or creates the AsyncClient with configured timeouts."""
        if self._client is not None:
            return self._client
        return httpx.AsyncClient(
            timeout=httpx.Timeout(
                connect=self.settings.proxy_timeout_connect,
                read=self.settings.proxy_timeout_read,
                write=self.settings.proxy_timeout_write,
                pool=self.settings.proxy_timeout_pool,
            ),
            follow_redirects=False,
        )

    async def forward(
        self,
        request: Request,
        path: str,
        request_id: str,
        body_bytes: bytes,
        target_base_url: str | None = None,
        skip_ssrf_recheck: bool | None = None,
        resolved_client_ip: str | None = None,
    ) -> tuple[Response, float, int]:
        """Forward an incoming HTTP request to the configured or resolved target API.

        Returns:
            tuple[Response, response_time_ms, response_size]
        """
        def _ssrf_blocked_response() -> tuple[Response, float, int]:
            resp = JSONResponse(
                status_code=502,
                content={
                    "status": "error",
                    "error": {
                        "code": "SSRF_BLOCKED_UPSTREAM",
                        "message": "Upstream target resolution failed security validation.",
                    },
                },
                headers={"X-Request-ID": request_id},
            )
            return resp, 0.0, len(resp.body)

        # Strict target URL construction + pooled forward-time SSRF / DNS-rebind IP pinning
        target_base = (target_base_url or self.settings.target_api_url).rstrip("/")
        should_skip = (target_base_url is None) if skip_ssrf_recheck is None else skip_ssrf_recheck
        use_pooled_pinned = not should_skip and (
            self._client is None or type(self._client) is httpx.AsyncClient
        )
        timeout = httpx.Timeout(
            connect=self.settings.proxy_timeout_connect,
            read=self.settings.proxy_timeout_read,
            write=self.settings.proxy_timeout_write,
            pool=self.settings.proxy_timeout_pool,
        )
        if use_pooled_pinned:
            try:
                target_base, client = await get_pooled_pinned_http_client(
                    target_base_url=target_base,
                    settings=self.settings,
                    timeout=timeout,
                )
            except ValueError as err:
                logger.warning(f"Blocked unsafe upstream forward [{request_id}]: {err}")
                return _ssrf_blocked_response()
            close_client = False
        else:
            close_client = self._client is None
            client = self.get_client()

        target_path = path.lstrip("/")
        target_url = f"{target_base}/{target_path}" if target_path else f"{target_base}/"

        query_params = str(request.url.query) if request.url.query else None
        if query_params:
            target_url = f"{target_url}?{query_params}"

        forward_headers = filter_request_headers(dict(request.headers))
        forward_headers["X-Request-ID"] = request_id

        # Fix4 #1: strip any client-sent X-Forwarded-For and stamp ONLY
        # the TCP peer IP. Appending preserved a spoofed leftmost entry,
        # and the bookstore takes the leftmost entry as the actor IP for
        # its per-IP login lockout — a rotating spoofed value defeated
        # the lockout that fix #5 was meant to provide. The upstream only
        # trusts this header when the gateway IP is in its
        # TRUSTED_PROXY_IPS, so per-client rate-limit/lockout buckets work.
        client_ip = resolved_client_ip or (request.client.host if request.client else None)
        if client_ip:
            for _hdr_key in list(forward_headers):
                if _hdr_key.lower() == "x-forwarded-for":
                    forward_headers.pop(_hdr_key)
            forward_headers["X-Forwarded-For"] = client_ip

        start_time = time.perf_counter()
        max_resp_bytes = int(getattr(self.settings, "max_response_body_bytes", 10485760))

        def _too_large_response() -> tuple[Response, float, int]:
            latency_ms = round((time.perf_counter() - start_time) * 1000.0, 3)
            resp = JSONResponse(
                status_code=502,
                content={
                    "status": "error",
                    "error": {
                        "code": "RESPONSE_TOO_LARGE",
                        "message": f"Upstream response body exceeded {max_resp_bytes} byte buffer limit.",
                    },
                },
                headers={"X-Request-ID": request_id},
            )
            return resp, latency_ms, len(resp.body)

        try:
            if type(client) is httpx.AsyncClient:
                async with client.stream(
                    method=request.method,
                    url=target_url,
                    headers=forward_headers,
                    content=body_bytes if body_bytes else None,
                ) as upstream_response:
                    cl_raw = upstream_response.headers.get("content-length")
                    # Wave 7 S-02: HEAD responses have no body, so a large
                    # Content-Length must not trigger a false 502.
                    if (
                        request.method.upper() != "HEAD"
                        and cl_raw
                        and cl_raw.isdigit()
                        and int(cl_raw) > max_resp_bytes
                    ):
                        return _too_large_response()
                    chunks: list[bytes] = []
                    total_resp_bytes = 0
                    async for chunk in upstream_response.aiter_bytes():
                        total_resp_bytes += len(chunk)
                        if total_resp_bytes > max_resp_bytes:
                            return _too_large_response()
                        chunks.append(chunk)
                    response_content = b"".join(chunks)
                    resp_status = upstream_response.status_code
                    resp_header_items = filter_response_header_items(upstream_response.headers)
            else:
                upstream_response = await client.request(
                    method=request.method,
                    url=target_url,
                    headers=forward_headers,
                    content=body_bytes if body_bytes else None,
                )
                response_content = upstream_response.content
                if len(response_content) > max_resp_bytes:
                    return _too_large_response()
                resp_status = upstream_response.status_code
                resp_header_items = filter_response_header_items(upstream_response.headers)

            latency_ms = round((time.perf_counter() - start_time) * 1000.0, 3)
            response_size = len(response_content)

            response = Response(
                content=response_content,
                status_code=resp_status,
            )
            for key, value in resp_header_items:
                response.headers.append(key, value)
            response.headers["X-Request-ID"] = request_id
            return response, latency_ms, response_size

        except UpstreamRebindBlockedError as err:
            logger.warning(f"Blocked DNS-rebound upstream forward [{request_id}]: {err}")
            return _ssrf_blocked_response()

        except (httpx.ConnectError, httpx.NetworkError) as err:
            latency_ms = round((time.perf_counter() - start_time) * 1000.0, 3)
            logger.warning(f"Upstream target unavailable [{request_id}]: {err}")
            error_payload = {
                "status": "error",
                "error": {
                    "code": "TARGET_UNAVAILABLE",
                    "message": "The upstream target service is currently unreachable.",
                },
            }
            resp = JSONResponse(
                status_code=502,
                content=error_payload,
                headers={"X-Request-ID": request_id},
            )
            return resp, latency_ms, len(resp.body)

        except httpx.TimeoutException as err:
            latency_ms = round((time.perf_counter() - start_time) * 1000.0, 3)
            logger.warning(f"Upstream target timeout [{request_id}]: {err}")
            error_payload = {
                "status": "error",
                "error": {
                    "code": "GATEWAY_TIMEOUT",
                    "message": "The upstream target service timed out.",
                },
            }
            resp = JSONResponse(
                status_code=504,
                content=error_payload,
                headers={"X-Request-ID": request_id},
            )
            return resp, latency_ms, len(resp.body)

        except Exception as err:
            latency_ms = round((time.perf_counter() - start_time) * 1000.0, 3)
            logger.error(f"Upstream proxy internal error [{request_id}]: {err}")
            error_payload = {
                "status": "error",
                "error": {
                    "code": "BAD_GATEWAY",
                    "message": (
                        "An unexpected error occurred while proxying to the upstream service."
                    ),
                },
            }
            resp = JSONResponse(
                status_code=502,
                content=error_payload,
                headers={"X-Request-ID": request_id},
            )
            return resp, latency_ms, len(resp.body)
        finally:
            if close_client:
                await client.aclose()

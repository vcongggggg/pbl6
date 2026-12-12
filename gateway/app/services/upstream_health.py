"""Shared upstream health probe for the gateway.

One implementation of the "GET the configured target and report reachability"
probe, used by both GET /health/target (``app.api.health``) and the dashboard
stats endpoint (``app.api.dashboard``). Each call site keeps its own TTL cache
with its own semantics; this module only performs the single probe.
"""

from __future__ import annotations

import time
from dataclasses import dataclass

import anyio
import httpx
from fastapi import Request

from app.core.config import get_settings
from app.services.targets import (
    build_pinned_http_client,
    is_configured_default_upstream,
    resolve_and_validate_target_url,
)


@dataclass
class UpstreamProbeResult:
    """Outcome of a single upstream GET probe (raw, unrounded latency)."""

    reachable: bool
    upstream_status: int | None
    latency_ms: float
    error: str | None


async def probe_upstream_health(
    request: Request,
    target_url: str,
    timeout: float = 2.0,
    skip_ssrf_recheck: bool | None = None,
) -> UpstreamProbeResult:
    """GETs ``target_url`` with the app's shared HTTP client (or a throwaway one).

    Any HTTP response (even 5xx) counts as reachable; only a transport
    exception counts as unreachable. ``latency_ms`` is the raw float — call
    sites round it to their own precision to preserve their exact behavior.
    """
    settings = get_settings()
    should_skip = (
        is_configured_default_upstream(target_url, settings)
        if skip_ssrf_recheck is None
        else skip_ssrf_recheck
    )
    pinned_ips: tuple[str, ...] = ()
    if not should_skip:
        try:
            _, pinned_ips = await anyio.to_thread.run_sync(
                resolve_and_validate_target_url,
                target_url,
                settings.app_port,
                settings.allowed_internal_target_hosts,
                True,
            )
        except ValueError as err:
            return UpstreamProbeResult(
                reachable=False,
                upstream_status=None,
                latency_ms=0.0,
                error=str(err),
            )
        client = build_pinned_http_client(
            target_url=target_url,
            pinned_ips=pinned_ips,
            settings=settings,
            timeout=timeout,
            follow_redirects=False,
        )
        close_client = True
    else:
        client = getattr(request.app.state, "http_client", None)
        close_client = False
        if client is None:
            client = httpx.AsyncClient(timeout=timeout)
            close_client = True

    start_time = time.perf_counter()
    try:
        resp = await client.get(target_url, timeout=timeout)
        return UpstreamProbeResult(
            reachable=True,
            upstream_status=resp.status_code,
            latency_ms=(time.perf_counter() - start_time) * 1000,
            error=None,
        )
    except Exception as err:
        return UpstreamProbeResult(
            reachable=False,
            upstream_status=None,
            latency_ms=(time.perf_counter() - start_time) * 1000,
            error=str(err),
        )
    finally:
        if close_client:
            await client.aclose()

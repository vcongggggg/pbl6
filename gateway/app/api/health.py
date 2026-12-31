import secrets
import time

import anyio
from fastapi import APIRouter, Depends, Header, Request

from app.core.config import Settings, get_settings
from app.db.session import engine
from app.schemas.health import HealthResponse, TargetHealthResponse
from app.services.targets import (
    get_cached_target_snapshot,
    get_targets_cache_version,
    load_target_snapshot_sync,
    resolve_target_from_snapshot,
)
from app.services.upstream_health import probe_upstream_health

router = APIRouter(tags=["Health"])

# shortcut: process-local upstream probe cache (5s TTL); prevents unauthenticated probe amplification on single-worker Gateway
_TARGET_HEALTH_CACHE: dict[tuple[str, bool], tuple[float, bool, int | None, float, str | None]] = {}
_TARGET_HEALTH_TTL_SEC = 5.0
_LAST_HEALTH_TARGETS_VER = -1


@router.get(
    "/health",
    response_model=HealthResponse,
    summary="Health check endpoint",
    description="Returns the current operating status and environment metadata of the Gateway.",
)
async def get_health(
    settings: Settings = Depends(get_settings),
) -> HealthResponse:
    """Returns gateway application health status including ML model availability."""
    from app.api.proxy import get_ml_detector
    detector = get_ml_detector()
    ml_status = "available" if (detector and detector.ml_available) else "unavailable"
    return HealthResponse(
        status="ok",
        app=settings.app_name,
        environment=settings.app_env,
        version="0.1.0",
        ml_status=ml_status,
    )


@router.get(
    "/health/target",
    response_model=TargetHealthResponse,
    summary="Target API connectivity check",
    description="Probes the configured upstream target API to verify network connectivity.",
)
async def get_target_health(
    request: Request,
    settings: Settings = Depends(get_settings),
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
) -> TargetHealthResponse:
    """Probes the configured Target Web API (with 5s TTL cache and detail redaction outside debug/admin)."""
    global _LAST_HEALTH_TARGETS_VER
    cur_ver = get_targets_cache_version()
    if cur_ver != _LAST_HEALTH_TARGETS_VER:
        _TARGET_HEALTH_CACHE.clear()
        _LAST_HEALTH_TARGETS_VER = cur_ver

    snap = get_cached_target_snapshot(engine)
    if snap is None:
        snap = await anyio.to_thread.run_sync(load_target_snapshot_sync, engine)
    resolved, target_err_code, target_err_msg = resolve_target_from_snapshot(
        snap, settings, host_header=request.headers.get("host")
    )
    allow_details = bool(
        getattr(settings, "expose_debug_headers", False)
        or (
            settings.admin_api_key
            and x_api_key
            and secrets.compare_digest(x_api_key, settings.admin_api_key)
        )
    )
    if resolved is None:
        return TargetHealthResponse(
            status="disabled" if target_err_code == 503 else "unreachable",
            target_url="disabled" if allow_details else "upstream",
            reachable=False,
            upstream_status=None,
            latency_ms=0.0,
            error=(target_err_msg if allow_details else "Target disabled"),
        )
    target_url = resolved.base_url.rstrip("/")
    health_cache_key = (target_url, resolved.is_env_default)
    use_cache = settings.app_env != "test"
    if use_cache:
        cached = _TARGET_HEALTH_CACHE.get(health_cache_key)
        if cached is not None and (time.monotonic() - cached[0]) < _TARGET_HEALTH_TTL_SEC:
            _, reachable, upstream_status, latency_ms, err_msg = cached
            return TargetHealthResponse(
                status="ok" if reachable else "unreachable",
                target_url=target_url if allow_details else "upstream",
                reachable=reachable,
                upstream_status=upstream_status,
                latency_ms=latency_ms,
                error=(err_msg if allow_details else ("Upstream unreachable" if err_msg else None)),
            )

    probe = await probe_upstream_health(
        request,
        target_url,
        timeout=2.0,
        skip_ssrf_recheck=resolved.is_env_default,
    )
    latency = round(probe.latency_ms, 2)
    reachable = probe.reachable
    upstream_status = probe.upstream_status
    err_msg = probe.error

    if use_cache:
        _TARGET_HEALTH_CACHE[health_cache_key] = (time.monotonic(), reachable, upstream_status, latency, err_msg)

    return TargetHealthResponse(
        status="ok" if reachable else "unreachable",
        target_url=target_url if allow_details else "upstream",
        reachable=reachable,
        upstream_status=upstream_status,
        latency_ms=latency,
        error=(err_msg if allow_details else ("Upstream unreachable" if err_msg else None)),
    )

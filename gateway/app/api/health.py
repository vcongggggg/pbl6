import secrets
import time

import httpx
from fastapi import APIRouter, Depends, Header, Request

from app.core.config import Settings, get_settings
from app.schemas.health import HealthResponse, TargetHealthResponse

router = APIRouter(tags=["Health"])

# shortcut: process-local upstream probe cache (5s TTL); prevents unauthenticated probe amplification on single-worker Gateway
_TARGET_HEALTH_CACHE: dict[str, tuple[float, bool, int | None, float, str | None]] = {}
_TARGET_HEALTH_TTL_SEC = 5.0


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
    target_url = settings.target_api_url.rstrip("/")
    allow_details = bool(
        getattr(settings, "expose_debug_headers", False)
        or (
            settings.admin_api_key
            and x_api_key
            and secrets.compare_digest(x_api_key, settings.admin_api_key)
        )
    )
    use_cache = settings.app_env != "test"
    if use_cache:
        cached = _TARGET_HEALTH_CACHE.get(target_url)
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

    client = getattr(request.app.state, "http_client", None)
    close_client = False
    if client is None:
        client = httpx.AsyncClient(timeout=2.0)
        close_client = True

    start_time = time.perf_counter()
    try:
        resp = await client.get(target_url, timeout=2.0)
        latency = round((time.perf_counter() - start_time) * 1000, 2)
        reachable = True
        upstream_status: int | None = resp.status_code
        err_msg: str | None = None
    except Exception as err:
        latency = round((time.perf_counter() - start_time) * 1000, 2)
        reachable = False
        upstream_status = None
        err_msg = str(err)
    finally:
        if close_client:
            await client.aclose()

    if use_cache:
        _TARGET_HEALTH_CACHE[target_url] = (time.monotonic(), reachable, upstream_status, latency, err_msg)

    return TargetHealthResponse(
        status="ok" if reachable else "unreachable",
        target_url=target_url if allow_details else "upstream",
        reachable=reachable,
        upstream_status=upstream_status,
        latency_ms=latency,
        error=(err_msg if allow_details else ("Upstream unreachable" if err_msg else None)),
    )

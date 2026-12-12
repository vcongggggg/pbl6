import asyncio
from contextlib import asynccontextmanager

import httpx
from fastapi import BackgroundTasks, FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware

from app.api.proxy import _is_browser_html_request, flush_background_logs, get_rate_limiter, proxy_endpoint
from app.api.router import api_router
from app.core.config import get_settings
from app.core.errors import register_error_handlers
from app.core.logging import setup_logging
from app.core.request_id import resolve_request_id
from app.db.session import engine, init_db
from app.services.targets import close_pinned_http_clients, validate_default_target_url

settings = get_settings()
logger = setup_logging(settings.log_level)


class RequestContextMiddleware:
    """Pure ASGI middleware ensuring every HTTP request/response has a validated X-Request-ID (PERF-PBL6-001)."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        incoming_rid = None
        for key, val in scope.get("headers", ()):
            if key == b"x-request-id":
                incoming_rid = val.decode("latin-1", errors="ignore")
                break

        request_id = resolve_request_id(incoming_rid)
        scope.setdefault("state", {})["request_id"] = request_id
        rid_bytes = request_id.encode("latin-1")

        async def send_with_request_id(message):
            if message["type"] == "http.response.start":
                headers = [
                    (k, v)
                    for k, v in message.get("headers", [])
                    if k.lower() != b"x-request-id"
                ]
                headers.append((b"x-request-id", rid_bytes))
                message = {**message, "headers": headers}
            await send(message)

        await self.app(scope, receive, send_with_request_id)


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifespan context for startup and shutdown routines."""
    logger.info(f"Starting {settings.app_name} in [{settings.app_env}] environment...")

    # Initialize SQLite database schema
    init_db()
    logger.info("Database schema verified and initialized.")

    # Fail closed if configured default TARGET_API_URL violates SSRF policy (#10)
    if settings.app_env != "test":
        _, validated_ips = validate_default_target_url(settings)
        logger.info(
            f"Default upstream target validated: {settings.target_api_url} (pinned={len(validated_ips)})"
        )

    # Initialize shared AsyncClient for reverse proxy with connection pooling
    app.state.http_client = httpx.AsyncClient(
        timeout=httpx.Timeout(
            connect=settings.proxy_timeout_connect,
            read=settings.proxy_timeout_read,
            write=settings.proxy_timeout_write,
            pool=settings.proxy_timeout_pool,
        ),
        follow_redirects=False,
        limits=httpx.Limits(max_keepalive_connections=20, max_connections=100),
    )
    logger.info(f"Reverse proxy HTTP client initialized targeting: {settings.target_api_url}")

    # Register periodic background task for in-memory rate limiter cleanup (Anti-RAM bloat)
    async def periodic_rate_limiter_cleanup():
        limiter = get_rate_limiter()
        while True:
            try:
                await asyncio.sleep(300)  # Runs every 5 minutes
                removed = await asyncio.to_thread(limiter.cleanup_expired_records, max_idle_seconds=300.0)
                if removed > 0:
                    logger.info(f"RateLimiter periodic cleanup: evicted {removed} stale client records.")
            except asyncio.CancelledError:
                break
            except Exception as exc:
                logger.error(f"Error during rate limiter periodic cleanup: {exc}")

    cleanup_task = asyncio.create_task(periodic_rate_limiter_cleanup())
    logger.info("Periodic RateLimiter memory cleanup task registered (5-minute interval).")

    yield

    # Cleanly close HTTP client on shutdown
    logger.info(f"Shutting down {settings.app_name}...")
    await close_pinned_http_clients()
    if hasattr(app.state, "http_client") and app.state.http_client is not None:
        await app.state.http_client.aclose()
        logger.info("Reverse proxy HTTP client closed.")

    # Gracefully cancel periodic rate limiter cleanup task
    cleanup_task.cancel()
    try:
        await cleanup_task
    except asyncio.CancelledError:
        pass
    # Wave 7 S-01: flush queued background SQLite logs before disposing the
    # engine so the last logs are not lost on shutdown.
    await asyncio.to_thread(flush_background_logs)
    engine.dispose()
    logger.info("Periodic RateLimiter cleanup task cancelled cleanly.")


def create_application() -> FastAPI:
    """Factory creating and configuring the FastAPI Gateway application."""
    application = FastAPI(
        title=settings.app_name,
        version="0.1.0",
        description="Web API Security Platform — Gateway Component (Phase 1 Proxy Infrastructure)",
        docs_url="/docs" if settings.expose_debug_headers else None,
        redoc_url="/redoc" if settings.expose_debug_headers else None,
        openapi_url="/openapi.json" if settings.expose_debug_headers else None,
        lifespan=lifespan,
    )

    # Register standardized error handlers
    register_error_handlers(application)

    # Register Request Context Middleware
    application.add_middleware(RequestContextMiddleware)

    # Configure CORS Middleware (Master Plan A4)
    # Per W3C spec, allow_credentials=True MUST NOT be used with allow_origins=["*"]
    allow_credentials = "*" not in settings.cors_origins
    if "*" in settings.cors_origins:
        logger.warning(
            "CORS allows wildcard origin '*'. Disabling allow_credentials for compliance."
        )

    application.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=allow_credentials,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"],
        allow_headers=["*"],
    )

    # Mount API routers
    application.include_router(api_router)

    # Direct root health endpoint for standard container orchestrators,
    # or transparent Bookie Bookstore entry for browser navigations (Accept: text/html)
    @application.get("/", tags=["Health"])
    async def root_ping(request: Request, background_tasks: BackgroundTasks):
        if not get_settings().expose_debug_headers or _is_browser_html_request(request):
            return await proxy_endpoint(path="", request=request, background_tasks=background_tasks)
        return {
            "status": "ok",
            "message": "Web API Security Platform Gateway is operational.",
            "docs": "/docs",
        }

    # Catch-all transparent reverse proxy mounted LAST after built-in & Gateway routes
    _RESERVED_GATEWAY_PREFIXES = (
        "health",
        "docs",
        "redoc",
        "openapi.json",
        "api/dashboard",
        "dashboard/stats",
        "dashboard/events",
        "dashboard/timeline",
        "dashboard/distribution",
        "dashboard/reset-demo",
        "dashboard/toggle-waf-mode",
        "dashboard/sessions",
        "dashboard/targets",
    )

    @application.api_route(
        "/{full_path:path}",
        methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"],
        include_in_schema=False,
    )
    async def transparent_catchall_proxy(
        full_path: str,
        request: Request,
        background_tasks: BackgroundTasks,
    ):
        norm = full_path.lstrip("/").lower()
        if any(norm == p or norm.startswith(f"{p}/") for p in _RESERVED_GATEWAY_PREFIXES):
            raise HTTPException(status_code=404, detail="Not Found")
        return await proxy_endpoint(path=full_path, request=request, background_tasks=background_tasks)

    return application


app = create_application()

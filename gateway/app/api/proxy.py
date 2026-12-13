import hashlib
import ipaddress
import json
import logging
import queue
import threading
import time
from typing import Any

import anyio
from fastapi import APIRouter, BackgroundTasks, Depends, Request, Response
from sqlalchemy import event, func
from sqlalchemy.orm import sessionmaker

from app.api.proxy_responses import (
    attach_debug_waf_headers as _attach_debug_waf_headers,
)
from app.api.proxy_responses import (
    build_block_response,
    build_risk_rate_limit_response,
)
from app.api.proxy_responses import (
    is_browser_html_request as _is_browser_html_request,
)
from app.api.proxy_responses import (
    render_waf_block_html as _render_waf_block_html,
)
from app.core.config import Settings, get_settings
from app.core.request_id import resolve_request_id
from app.db.models import RequestLog, SecurityEvent, WafConfigModel
from app.db.session import SessionLocal, engine
from app.security.anomaly import AnomalyDetector, get_anomaly_detector
from app.security.bola_detector import BOLADetector
from app.security.decision import DecisionEngine, PolicyAction
from app.security.engine import RuleEngine
from app.security.ml_detector import MLDetector, extract_27_from_http
from app.security.models import AttackType, DetectionResult
from app.security.protocol_detector import (
    ApiProtocol,
    ApiProtocolDetector,
    ExtractedApiPayload,
    UniversalPayloadExtractor,
)
from app.security.rate_limiter import SlidingWindowRateLimiter
from app.security.response_dlp import ResponseDLPGuard
from app.security.risk_engine import RiskEngine
from app.security.schema_validator import SchemaValidator, SchemaViolation
from app.security.scoring import RuleScorer
from app.services.proxy import ProxyService
from app.services.security import SecurityEventService, sanitize_request_body_snippet
from app.services.targets import (
    get_cached_target_snapshot,
    load_target_snapshot_sync,
    resolve_target_from_snapshot,
)
from app.services.traffic import TrafficService

logger = logging.getLogger("waf.gateway.api.proxy")

router = APIRouter(tags=["Proxy"])

# Global shared security engine instances for gateway
_rule_engine = RuleEngine()
_risk_engine = RiskEngine()
_decision_engine = DecisionEngine()
_rate_limiter = SlidingWindowRateLimiter()
_ml_detector = MLDetector()
_anomaly_detector = get_anomaly_detector()
_schema_validator = SchemaValidator()
_bola_detector = BOLADetector()
_response_dlp = ResponseDLPGuard()

# shortcut: _WAF_MODE_CACHE, _rate_limiter, and _bola_detector live in single-process RAM; keep uvicorn --workers=1 with SQLite and upgrade to Redis for multi-worker scaling.
_WAF_MODE_CACHE: dict[int, tuple[str | None, float]] = {}
_WAF_MODE_CACHE_TTL: float = 5.0
_WAF_MODE_LOCK = threading.Lock()
_WAF_MODE_GEN: int = 0


def invalidate_waf_mode_cache() -> None:
    """Clears cached runtime WAF mode across all DB engine bindings."""
    global _WAF_MODE_GEN
    with _WAF_MODE_LOCK:
        _WAF_MODE_GEN += 1
        _WAF_MODE_CACHE.clear()


@event.listens_for(WafConfigModel, "after_insert")
@event.listens_for(WafConfigModel, "after_update")
@event.listens_for(WafConfigModel, "after_delete")
def _auto_invalidate_waf_mode_cache(_mapper: Any, _connection: Any, target: Any) -> None:
    """Automatically invalidates RAM cache whenever WafConfigModel('waf_mode') mutates."""
    if getattr(target, "key", None) == "waf_mode":
        invalidate_waf_mode_cache()


def _get_cached_waf_mode(bind: Any, settings: Settings) -> str | None:
    """Returns the cached WAF mode without I/O, or None on a cache miss/expiry.

    The cache-hit path is a dict lookup under _WAF_MODE_LOCK with no I/O, so
    it is safe to run inline on the asyncio event loop; only a miss needs the
    thread offload in _resolve_active_waf_mode (which opens SQLite).
    """
    cache_key = id(bind)
    now = time.monotonic()
    with _WAF_MODE_LOCK:
        cached = _WAF_MODE_CACHE.get(cache_key)
        if cached is not None:
            cached_val, cached_at = cached
            if (now - cached_at) < _WAF_MODE_CACHE_TTL:
                return cached_val if cached_val is not None else settings.waf_mode
    return None


def _resolve_active_waf_mode(bind: Any, settings: Settings) -> str:
    """Returns active runtime WAF mode from RAM TTL cache, opening SQLite ONLY on cache miss."""
    cache_key = id(bind)
    now = time.monotonic()
    with _WAF_MODE_LOCK:
        cached = _WAF_MODE_CACHE.get(cache_key)
        if cached is not None:
            cached_val, cached_at = cached
            if (now - cached_at) < _WAF_MODE_CACHE_TTL:
                return cached_val if cached_val is not None else settings.waf_mode
        gen = _WAF_MODE_GEN

    db_mode: str | None = None
    session_factory = (
        SessionLocal
        if (bind is None or bind is engine)
        else _SESSION_FACTORY_CACHE.setdefault(
            cache_key, sessionmaker(autocommit=False, autoflush=False, bind=bind)
        )
    )
    try:
        with session_factory() as db:
            cfg = db.query(WafConfigModel).filter(WafConfigModel.key == "waf_mode").first()
            if cfg and cfg.value:
                db_mode = cfg.value
    except Exception:
        pass

    with _WAF_MODE_LOCK:
        if _WAF_MODE_GEN == gen:
            _WAF_MODE_CACHE[cache_key] = (db_mode, time.monotonic())
    return db_mode if db_mode is not None else settings.waf_mode


def _run_security_inspection(
    path_norm: str,
    method: str,
    query_str: str | None,
    req_headers: dict[str, str],
    body_bytes: bytes,
    active_waf_mode: str,
    rule_engine: RuleEngine,
    schema_validator: SchemaValidator,
    ml_detector: MLDetector,
    anomaly_detector: AnomalyDetector,
    settings: Settings,
    request_id: str,
    schema_enabled: bool,
) -> tuple[
    ApiProtocol,
    ExtractedApiPayload,
    DetectionResult,
    bool,
    list[SchemaViolation],
    bool,
    Any,
    bool,
    float | None,
    Any,
    float | None,
]:
    """Executes CPU-bound synchronous WAF inspection off the asyncio event loop (PERF-PBL6-001)."""
    rule_failed = False

    # 1. Multi-Protocol Web API Sniffer & Protocol-Specific Decapsulation (LOGIC-PBL6-002)
    try:
        api_protocol = ApiProtocolDetector.classify_protocol(
            path=path_norm,
            headers=req_headers,
            body_bytes=body_bytes,
            query_params=query_str,
        )
        extracted_api = UniversalPayloadExtractor.extract(
            protocol=api_protocol,
            path=path_norm,
            query_params=query_str,
            headers=req_headers,
            body_bytes=body_bytes,
        )
    except Exception as proto_err:
        rule_failed = True
        logger.error(f"Protocol inspection failed for request [{request_id}]: {proto_err}")
        api_protocol = ApiProtocol.REST
        extracted_api = ExtractedApiPayload(
            protocol=ApiProtocol.REST,
            canonical_payload=path_norm,
            raw_payload=path_norm,
        )
    payload_content = extracted_api.canonical_payload or path_norm

    # 2. Deterministic Signature Rule Engine (including decapsulated payload)
    detection_result = DetectionResult()
    try:
        detection_result = rule_engine.inspect_request(
            path=path_norm,
            query_params=query_str,
            headers=req_headers,
            body_bytes=body_bytes,
            canonical_payload=(
                extracted_api.canonical_payload
                if api_protocol in (ApiProtocol.SOAP_XML, ApiProtocol.GRAPHQL, ApiProtocol.JSON_RPC)
                else None
            ),
        )
    except Exception as sec_err:
        rule_failed = True
        logger.error(f"Security inspection failed for request [{request_id}]: {sec_err}")

    # 3. Positive Security Model: OpenAPI Schema Validation (Master Plan B1 & LOGIC-PBL6-003)
    schema_violations: list[SchemaViolation] = []
    if schema_enabled:
        content_type = req_headers.get("content-type")
        try:
            schema_violations = schema_validator.validate_request(
                method=method,
                path=path_norm,
                query_params=query_str,
                body_bytes=body_bytes,
                content_type=content_type,
                policy=getattr(settings, "schema_enforcement_policy", "route_tiered"),
            )
        except Exception as schema_err:
            rule_failed = True
            logger.error(f"Schema validation failed for request [{request_id}]: {schema_err}")
            schema_violations = []
        has_penalty_violations = any(v.is_penalty for v in schema_violations)
        if (
            has_penalty_violations
            and settings.schema_strict_mode
            and active_waf_mode not in ("OFF", "MONITOR_ONLY", "MONITOR")
        ):
            # Early short-circuit on strict schema block to avoid unnecessary ML CPU work
            return (
                api_protocol,
                extracted_api,
                detection_result,
                rule_failed,
                schema_violations,
                True,
                None,
                True,
                None,
                None,
                None,
            )

    # 4. Single-pass 27-D feature extraction shared across ML and Anomaly detectors (SCI-PBL6-001)
    try:
        raw_decoded = body_bytes.decode("utf-8", errors="replace") if body_bytes else None
        if api_protocol == ApiProtocol.SOAP_XML and not extracted_api.is_protocol_anomaly:
            extracted_text = str(extracted_api.metadata.get("extracted_text") or "").strip()
            # Wave 7A #4: only trust the SOAP-decapsulated text when the raw
            # body really is XML (starts with "<"). A JSON body misclassified
            # as SOAP_XML (e.g. via a stray SOAPAction header) must keep its
            # full raw JSON as ml_body, not the ">"-stripped fragment.
            body_is_xml = bool(raw_decoded) and raw_decoded.lstrip("\ufeff \t\r\n").startswith("<")
            ml_body: str | None = extracted_text if (extracted_text and body_is_xml) else raw_decoded
        else:
            ml_body = raw_decoded
    except Exception:
        ml_body = None

    feature_vector_27: list[float] | None = None
    ml_result = None
    if settings.ml_enabled:
        ml_is_available = False
        ml_score = None
        if callable(getattr(ml_detector, "predict_http", None)):
            try:
                ml_out = ml_detector.predict_http(
                    path=path_norm,
                    query_params=query_str,
                    body=ml_body,
                )
                if isinstance(ml_out, tuple) and len(ml_out) == 2:
                    ml_result, feature_vector_27 = ml_out
                else:
                    ml_result = ml_out
            except Exception as ml_err:
                logger.error(f"ML inference failed for request [{request_id}]: {ml_err}")
                ml_result = None
        else:
            try:
                feature_vector_27 = extract_27_from_http(
                    path=path_norm,
                    query_params=query_str,
                    body=ml_body,
                ).tolist()
                ml_result = ml_detector.predict(payload_content, feature_vector=feature_vector_27)
            except Exception as ml_err:
                logger.error(f"ML inference failed for request [{request_id}]: {ml_err}")
                ml_result = None

        if ml_result is not None:
            ml_is_available = bool(ml_result.model_loaded and ml_detector.ml_available)
            ml_score = ml_result.risk_score if ml_is_available else None
    else:
        ml_is_available = True
        ml_score = None
        if settings.anomaly_enabled:
            try:
                feature_vector_27 = extract_27_from_http(
                    path=path_norm,
                    query_params=query_str,
                    body=ml_body,
                ).tolist()
            except Exception:
                feature_vector_27 = None

    anomaly_result = None
    anomaly_score = None
    if settings.anomaly_enabled:
        try:
            anomaly_result = anomaly_detector.predict(payload_content, feature_vector=feature_vector_27)
            anomaly_score = anomaly_result.anomaly_score if anomaly_result.model_loaded else None
        except Exception as anom_err:
            logger.error(f"Anomaly detection failed for request [{request_id}]: {anom_err}")
            anomaly_result = None
            anomaly_score = None

    return (
        api_protocol,
        extracted_api,
        detection_result,
        rule_failed,
        schema_violations,
        False,
        ml_result,
        ml_is_available,
        ml_score,
        anomaly_result,
        anomaly_score,
    )


# Single dedicated SQLite writer thread fed by bounded queue (A-38)
_QUEUE_LOCK = threading.Lock()
_PENDING_WRITES: dict[
    int,
    list[
        tuple[
            Any,
            dict[str, Any] | None,
            dict[str, Any] | None,
            dict[str, Any] | None,
            threading.Event,
        ]
    ],
] = {}
_BIND_CACHE: dict[int, Any] = {}
_SESSION_FACTORY_CACHE: dict[int, sessionmaker] = {}
_WRITE_QUEUE: queue.Queue[int] = queue.Queue(maxsize=2048)
# Wave 7 S-01: bind_keys with a drain signal already queued (coalescing) and
# bind_keys whose drain is currently running (flush waits for both).
_SCHEDULED_BINDS: set[int] = set()
_IN_FLIGHT_BINDS: set[int] = set()
_WRITER_LOCK = threading.Lock()
_WRITER_THREAD: threading.Thread | None = None
_PRUNE_INTERVAL = 250
_PRUNE_COUNTER = 0


def _prune_old_sqlite_rows(bg_db: Any, max_rows: int) -> None:
    """Keep SQLite tables bounded to latest ``max_rows`` records."""
    if max_rows <= 0:
        return
    for model_cls in (RequestLog, SecurityEvent):
        total = bg_db.query(func.count(model_cls.id)).scalar() or 0
        if total > max_rows:
            cutoff_row = (
                bg_db.query(model_cls.id)
                .order_by(model_cls.id.desc())
                .offset(max_rows - 1)
                .limit(1)
                .scalar()
            )
            if cutoff_row is not None:
                bg_db.query(model_cls).filter(model_cls.id < cutoff_row).delete(synchronize_session=False)


def _write_det(bg_db: Any, payload: Any) -> None:
    if payload is None:
        return
    items = payload if isinstance(payload, list) else [payload]
    for det_kw in items:
        if det_kw is not None:
            SecurityEventService.record_detection(db=bg_db, commit=False, **det_kw)


def _drain_bind_batches(bind_key: int) -> None:
    global _PRUNE_COUNTER
    while True:
        with _QUEUE_LOCK:
            batch = _PENDING_WRITES.pop(bind_key, [])
            bind = _BIND_CACHE.get(bind_key) or (batch[0][0] if batch else None)
        if not batch or bind is None:
            break
        session_factory = _SESSION_FACTORY_CACHE.get(bind_key)
        if session_factory is None:
            session_factory = sessionmaker(autocommit=False, autoflush=False, bind=bind)
            _SESSION_FACTORY_CACHE[bind_key] = session_factory
        # Wave 7 S-01: ev.set() lives in a finally OUTSIDE `with
        # session_factory()` so a session-open failure can never leave the
        # caller hanging on done_event; prune runs after the main commit in
        # its own try/except so a prune failure cannot roll back the logs.
        try:
            with session_factory() as bg_db:
                try:
                    for _b, d_payload, rl_kw, tr_kw, _ev in batch:
                        if rl_kw is not None:
                            SecurityEventService.record_rate_limit(db=bg_db, commit=False, **rl_kw)
                        _write_det(bg_db, d_payload)
                        if tr_kw is not None:
                            TrafficService.record_traffic(db=bg_db, commit=False, **tr_kw)
                    bg_db.commit()
                except Exception as err:
                    bg_db.rollback()
                    logger.warning(f"Batch commit failed (batch={len(batch)}), retrying per item: {err}")
                    for _b, d_payload, rl_kw, tr_kw, _ev in batch:
                        try:
                            if rl_kw is not None:
                                SecurityEventService.record_rate_limit(db=bg_db, commit=False, **rl_kw)
                            _write_det(bg_db, d_payload)
                            if tr_kw is not None:
                                TrafficService.record_traffic(db=bg_db, commit=False, **tr_kw)
                            bg_db.commit()
                        except Exception as item_err:
                            bg_db.rollback()
                            logger.error(f"Per-item background log persistence error: {item_err}")
                _PRUNE_COUNTER += len(batch)
                if _PRUNE_COUNTER >= _PRUNE_INTERVAL:
                    _PRUNE_COUNTER = 0
                    try:
                        _prune_old_sqlite_rows(bg_db, get_settings().max_sqlite_log_rows)
                        bg_db.commit()
                    except Exception as prune_err:
                        bg_db.rollback()
                        logger.warning(f"SQLite prune failed, logs kept: {prune_err}")
        finally:
            for _b, _d, _r, _t, ev in batch:
                ev.set()


def _sqlite_writer_loop() -> None:
    while True:
        bind_key = _WRITE_QUEUE.get()
        try:
            with _QUEUE_LOCK:
                _SCHEDULED_BINDS.discard(bind_key)
                _IN_FLIGHT_BINDS.add(bind_key)
            _drain_bind_batches(bind_key)
        except Exception as exc:
            logger.error(f"SQLite writer thread error: {exc}")
        finally:
            with _QUEUE_LOCK:
                _IN_FLIGHT_BINDS.discard(bind_key)
            _WRITE_QUEUE.task_done()


def _ensure_writer_started() -> None:
    global _WRITER_THREAD
    if _WRITER_THREAD is not None and _WRITER_THREAD.is_alive():
        return
    with _WRITER_LOCK:
        if _WRITER_THREAD is None or not _WRITER_THREAD.is_alive():
            _WRITER_THREAD = threading.Thread(
                target=_sqlite_writer_loop,
                name="gateway-sqlite-writer",
                daemon=True,
            )
            _WRITER_THREAD.start()


def _persist_background_logs(
    bind: Any,
    detection_kwargs: dict[str, Any] | None = None,
    dlp_kwargs: dict[str, Any] | None = None,
    rate_limit_kwargs: dict[str, Any] | None = None,
    traffic_kwargs: dict[str, Any] | None = None,
) -> None:
    """Persists SecurityEvent and RequestLog via single bounded-queue SQLite writer thread."""
    bind_key = id(bind)
    done_event = threading.Event()
    if detection_kwargs is not None and dlp_kwargs is not None:
        det_payload: Any = [detection_kwargs, dlp_kwargs]
    else:
        det_payload = detection_kwargs or dlp_kwargs
    if traffic_kwargs is not None and traffic_kwargs.get("body_bytes"):
        raw_body = traffic_kwargs["body_bytes"]
        traffic_kwargs = {
            **traffic_kwargs,
            "body_hash": traffic_kwargs.get("body_hash") or hashlib.sha256(raw_body).hexdigest(),
            "body_bytes": b"",
        }
    with _QUEUE_LOCK:
        _BIND_CACHE[bind_key] = bind
        # Keep 5-tuple item shape in _PENDING_WRITES so direct queue test callers remain compatible.
        pending = _PENDING_WRITES.setdefault(bind_key, [])
        if len(pending) >= 2048:
            dropped = pending.pop(0)
            dropped[-1].set()
            logger.warning("SQLite background-log pending cap reached; dropped oldest batch for this bind.")
        pending.append((bind, det_payload, rate_limit_kwargs, traffic_kwargs, done_event))

    _ensure_writer_started()
    # Wave 7 S-01: coalesce queue signals per bind_key so N persists of the
    # same engine enqueue at most one drain signal; warn when the queue cap
    # is hit instead of silently swallowing the signal.
    with _QUEUE_LOCK:
        if bind_key not in _SCHEDULED_BINDS:
            try:
                _WRITE_QUEUE.put_nowait(bind_key)
            except queue.Full:
                logger.warning("SQLite background-log queue full; log batch will drain with the queued signal.")
            else:
                _SCHEDULED_BINDS.add(bind_key)
    # Non-blocking in production: only wait for the writer in tests, or via
    # flush_background_logs() (called from lifespan at shutdown).
    if get_settings().app_env == "test":
        done_event.wait(timeout=5.0)


def flush_background_logs(timeout: float = 5.0) -> bool:
    """Block (up to ``timeout`` seconds) until queued background log batches are persisted.

    Used by the lifespan shutdown hook and by tests that need a synchronous
    flush; production request handling never waits (see S-01).
    """
    deadline = time.monotonic() + max(timeout, 0.0)
    while True:
        with _QUEUE_LOCK:
            pending_empty = not any(_PENDING_WRITES.values())
            quiet = pending_empty and not _SCHEDULED_BINDS and not _IN_FLIGHT_BINDS
        if _WRITE_QUEUE.empty() and quiet:
            return True
        if time.monotonic() >= deadline:
            logger.warning("flush_background_logs timed out with queued log batches still pending.")
            return False
        time.sleep(0.01)


def _schedule_background_logs(
    background_tasks: BackgroundTasks,
    settings: Settings,
    bind: Any,
    **kwargs: Any,
) -> None:
    """Persist logs inline outside tests (S-13), or via BackgroundTasks in tests."""
    if getattr(settings, "app_env", "") != "test":
        _persist_background_logs(bind, **kwargs)
    else:
        background_tasks.add_task(_persist_background_logs, bind, **kwargs)


def get_schema_validator() -> SchemaValidator:
    """Dependency injecting the OpenAPI schema validator instance."""
    return _schema_validator


def get_bola_detector() -> BOLADetector:
    """Dependency injecting the stateful BOLA/IDOR detector instance."""
    return _bola_detector


def _ip_matches_trusted(ip_str: str, trusted_entries: list[str]) -> bool:
    """Return True if ip_str matches any exact entry or CIDR range in trusted_entries."""
    cleaned_ip = (ip_str or "").strip()
    if not cleaned_ip or not trusted_entries:
        return False
    ip_obj = None
    try:
        parsed = ipaddress.ip_address(cleaned_ip)
        ip_obj = getattr(parsed, "ipv4_mapped", None) or parsed
    except ValueError:
        ip_obj = None

    for raw_entry in trusted_entries:
        entry = (raw_entry or "").strip()
        if not entry:
            continue
        if cleaned_ip.lower() == entry.lower():
            return True
        if ip_obj is None:
            continue
        try:
            net = ipaddress.ip_network(entry, strict=False)
            if ip_obj.version == net.version and ip_obj in net:
                return True
        except ValueError:
            continue
    return False


def resolve_client_ip(request: Request, trusted_proxy_ips: list[str]) -> str:
    """Resolve real client IP from CF-Connecting-IP/X-Forwarded-For only when peer is a trusted proxy."""
    peer_ip = request.client.host if request.client else "127.0.0.1"
    if not trusted_proxy_ips or not _ip_matches_trusted(peer_ip, trusted_proxy_ips):
        return peer_ip

    cf_ip = (request.headers.get("cf-connecting-ip") or "").strip()
    if cf_ip:
        try:
            return str(ipaddress.ip_address(cf_ip))
        except ValueError:
            pass

    xff = (
        ",".join(request.headers.getlist("x-forwarded-for"))
        if hasattr(request.headers, "getlist")
        else (request.headers.get("x-forwarded-for") or "")
    )
    if xff:
        valid_ips: list[str] = []
        for part in xff.split(","):
            cand = part.strip()
            if not cand:
                continue
            try:
                valid_ips.append(str(ipaddress.ip_address(cand)))
            except ValueError:
                continue
        if valid_ips:
            for cand in reversed(valid_ips):
                if not _ip_matches_trusted(cand, trusted_proxy_ips):
                    return cand
            return valid_ips[0]

    return peer_ip


def get_proxy_service(
    request: Request,
    settings: Settings = Depends(get_settings),
) -> ProxyService:
    """Dependency injecting ProxyService with shared AsyncClient from app state."""
    client = getattr(request.app.state, "http_client", None)
    return ProxyService(settings=settings, client=client)


def get_rule_engine() -> RuleEngine:
    """Dependency injecting the rule engine instance."""
    return _rule_engine


def get_risk_engine() -> RiskEngine:
    """Dependency injecting the risk engine instance."""
    return _risk_engine


def get_decision_engine(settings: object = Depends(get_settings)) -> DecisionEngine:
    """Dependency injecting the policy decision engine instance configured with settings thresholds."""
    cfg = settings if isinstance(settings, Settings) else get_settings()
    if (
        float(cfg.risk_rate_limit_threshold) == _decision_engine.monitor_threshold
        and float(cfg.risk_block_threshold) == _decision_engine.rate_limit_threshold
    ):
        return _decision_engine
    return DecisionEngine(
        monitor_threshold=float(cfg.risk_rate_limit_threshold),
        rate_limit_threshold=float(cfg.risk_block_threshold),
    )


def get_rate_limiter(settings: object = Depends(get_settings)) -> SlidingWindowRateLimiter:
    """Dependency injecting the in-memory sliding window rate limiter instance."""
    cfg = settings if isinstance(settings, Settings) else get_settings()
    if _rate_limiter.default_limit != cfg.rate_limit_per_minute:
        with _rate_limiter._lock:
            _rate_limiter.default_limit = cfg.rate_limit_per_minute
    return _rate_limiter


def get_ml_detector() -> MLDetector:
    """Dependency injecting the machine learning inference service instance."""
    return _ml_detector


def get_anomaly_detector_dep() -> AnomalyDetector:
    """Dependency injecting the anomaly detection service instance."""
    return _anomaly_detector


@router.api_route(
    "/t/{target_slug}",
    methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"],
    summary="Multi-Target Reverse Proxy Root Endpoint",
)
@router.api_route(
    "/t/{target_slug}/{path:path}",
    methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"],
    summary="Multi-Target Reverse Proxy Endpoint",
)
@router.api_route(
    "/api/proxy/t/{target_slug}",
    methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"],
    include_in_schema=False,
)
@router.api_route(
    "/api/proxy/t/{target_slug}/{path:path}",
    methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"],
    include_in_schema=False,
)
async def targeted_proxy_endpoint(
    target_slug: str,
    request: Request,
    background_tasks: BackgroundTasks,
    path: str = "",
) -> Response:
    """Routes incoming traffic to a specific registered upstream target by slug with full WAF inspection."""
    return await proxy_endpoint(
        path=path,
        request=request,
        background_tasks=background_tasks,
        target_slug=target_slug,
    )


@router.api_route(
    "/api/proxy/{path:path}",
    methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"],
    summary="Reverse Proxy Endpoint with Security Inspection",
    description=(
        "Inspects requests using signature-based Rule Engine and Hybrid Risk Engine (Phase 7), "
        "evaluates policy decisions (ALLOW / MONITOR / RATE_LIMIT / BLOCK), persists security events "
        "asynchronously via BackgroundTasks, forwards authorized requests to the upstream Target Web API, "
        "and records traffic metadata."
    ),
)
async def proxy_endpoint(
    path: str,
    request: Request,
    background_tasks: BackgroundTasks,
    target_slug: str | None = None,
) -> Response:
    """Handles async offloaded security inspection, reverse proxying, and non-blocking DB logging."""
    req_start = time.perf_counter()

    # Resolve in-memory dependencies directly without per-dependency FastAPI threadpool hops (PERF-PBL6-001)
    settings = get_settings()
    proxy_service = get_proxy_service(request=request, settings=settings)
    rule_engine = get_rule_engine()
    risk_engine = get_risk_engine()
    decision_engine = get_decision_engine(settings=settings)
    rate_limiter = get_rate_limiter(settings=settings)
    ml_detector = get_ml_detector()
    anomaly_detector = get_anomaly_detector_dep()
    schema_validator = get_schema_validator()

    # 1. Obtain unified request ID
    request_id = getattr(request.state, "request_id", None) or resolve_request_id(
        request.headers.get("x-request-id")
    )
    client_ip = resolve_client_ip(request, settings.trusted_proxy_ips)
    user_agent = request.headers.get("user-agent")
    req_headers_dict = dict(request.headers)
    db_bind = engine

    # 1b. Resolve protected upstream target (path slug -> Host header -> active DB default -> .env fallback)
    target_snapshot = get_cached_target_snapshot(db_bind)
    if target_snapshot is None:
        target_snapshot = await anyio.to_thread.run_sync(load_target_snapshot_sync, db_bind)
    resolved_target, target_err_code, target_err_msg = resolve_target_from_snapshot(
        target_snapshot,
        settings,
        explicit_slug=target_slug,
        host_header=request.headers.get("host"),
    )
    if resolved_target is None:
        err_status = target_err_code or 404
        err_code = "TARGET_DISABLED" if err_status == 503 else "UNKNOWN_TARGET"
        err_body = json.dumps({
            "error": err_code,
            "detail": target_err_msg,
            "request_id": request_id,
        }).encode("utf-8")
        err_path_norm = f"/{path}" if not path.startswith("/") else path
        logged_path = (
            f"/t/{target_slug.strip().lower()}{err_path_norm}"
            if target_slug
            else err_path_norm
        )
        logged_slug = target_slug.strip().lower() if target_slug else "default"
        _schedule_background_logs(
            background_tasks,
            settings,
            db_bind,
            traffic_kwargs={
                "request_id": request_id,
                "client_ip": client_ip,
                "user_agent": user_agent,
                "method": request.method,
                "url": str(request.url),
                "path": logged_path,
                "headers": req_headers_dict,
                "query_params": str(request.url.query) if request.url.query else None,
                "body_bytes": b"",
                "response_status": err_status,
                "response_time_ms": round((time.perf_counter() - req_start) * 1000.0, 3),
                "response_size": len(err_body),
                "target_slug": logged_slug,
            },
        )
        return Response(
            content=err_body,
            status_code=err_status,
            media_type="application/json",
            headers={"X-Request-ID": request_id},
        )
    effective_target_slug = resolved_target.slug
    effective_target_url = resolved_target.base_url
    effective_schema_enabled = (
        settings.schema_validation_enabled
        if resolved_target.schema_validation_enabled is None
        else (settings.schema_validation_enabled and resolved_target.schema_validation_enabled)
    )

    # SEC-PBL6-002: Check Content-Length and stream body with cumulative byte counter
    content_length_header = request.headers.get("content-length")
    if content_length_header:
        try:
            content_length = int(content_length_header)
            if content_length > settings.max_request_body_bytes:
                body_resp = json.dumps({
                    "type": "https://tools.ietf.org/html/rfc7231#section-6.5.11",
                    "title": "Payload Too Large",
                    "status": 413,
                    "detail": f"Request body size exceeds maximum limit of {settings.max_request_body_bytes} bytes",
                    "request_id": request_id,
                }).encode("utf-8")
                return Response(
                    content=body_resp,
                    status_code=413,
                    media_type="application/problem+json",
                    headers={
                        "X-Request-ID": request_id,
                        **(
                            {"X-WAF-Decision": "BLOCK", "X-WAF-Block-Reason": "BODY_TOO_LARGE"}
                            if getattr(settings, "expose_debug_headers", False)
                            else {}
                        ),
                    },
                )
        except ValueError:
            pass

    body_chunks: list[bytes] = []
    total_bytes = 0
    max_bytes = settings.max_request_body_bytes

    async for chunk in request.stream():
        total_bytes += len(chunk)
        if total_bytes > max_bytes:
            body_resp = json.dumps({
                "type": "https://tools.ietf.org/html/rfc7231#section-6.5.11",
                "title": "Payload Too Large",
                "status": 413,
                "detail": f"Request body size exceeds maximum limit of {max_bytes} bytes",
                "request_id": request_id,
            }).encode("utf-8")
            return Response(
                content=body_resp,
                status_code=413,
                media_type="application/problem+json",
                headers={
                    "X-Request-ID": request_id,
                    **(
                        {"X-WAF-Decision": "BLOCK", "X-WAF-Block-Reason": "BODY_TOO_LARGE"}
                        if getattr(settings, "expose_debug_headers", False)
                        else {}
                    ),
                },
            )
        body_chunks.append(chunk)

    body_bytes = b"".join(body_chunks)
    query_str = str(request.url.query) if request.url.query else None
    path_norm = f"/{path}" if not path.startswith("/") else path

    # 2. Resolve active runtime WAF Mode from the RAM TTL cache inline; only
    # a cache miss pays a thread hop (which opens SQLite). See _get_cached_waf_mode.
    active_waf_mode = _get_cached_waf_mode(db_bind, settings)
    if active_waf_mode is None:
        active_waf_mode = await anyio.to_thread.run_sync(_resolve_active_waf_mode, db_bind, settings)
    if resolved_target.waf_mode_override and active_waf_mode != "OFF":
        active_waf_mode = resolved_target.waf_mode_override

    # A-39: WAF_MODE=OFF bypasses AI/Rule/Schema/BOLA/DLP/RateLimit inspection & SecurityEvent logging.
    if active_waf_mode == "OFF":
        response, _upstream_ms, response_size = await proxy_service.forward(
            request=request,
            path=path,
            request_id=request_id,
            body_bytes=body_bytes,
            target_base_url=effective_target_url,
            skip_ssrf_recheck=resolved_target.is_env_default,
            resolved_client_ip=client_ip,
        )
        latency_ms = round((time.perf_counter() - req_start) * 1000.0, 3)
        if getattr(settings, "expose_debug_headers", False):
            response.headers["X-WAF-Mode"] = "OFF"
            response.headers["X-WAF-Decision"] = "ALLOW"
            response.headers["X-WAF-Target"] = effective_target_slug
        _off_traffic_kwargs = {
            "request_id": request_id,
            "client_ip": client_ip,
            "user_agent": user_agent,
            "method": request.method,
            "url": str(request.url),
            "path": path_norm,
            "headers": req_headers_dict,
            "query_params": query_str,
            "body_bytes": body_bytes,
            "response_status": response.status_code,
            "response_time_ms": latency_ms,
            "response_size": response_size,
            "target_slug": effective_target_slug,
        }
        _schedule_background_logs(
            background_tasks,
            settings,
            db_bind,
            traffic_kwargs=_off_traffic_kwargs,
        )
        return response

    # 3. Extract session_id unconditionally & apply Sliding Window Rate Limiting
    session_id = None
    auth_header = request.headers.get("authorization", "")
    if auth_header.lower().startswith("bearer "):
        bearer_token = auth_header[7:].strip()
        if bearer_token:
            session_id = hashlib.sha256(bearer_token.encode("utf-8")).hexdigest()[:16]
    if not session_id:
        # Wave 7 S-02: hash cookie session ids like Bearer tokens so raw
        # 8 KB rotating cookies are never kept as tracking keys.
        raw_cookie = request.cookies.get("session_id") or request.cookies.get("token")
        if raw_cookie:
            session_id = hashlib.sha256(raw_cookie.encode("utf-8")).hexdigest()[:16]

    rate_limit_result = None
    pending_rate_limit_kwargs: dict[str, Any] | None = None
    if active_waf_mode != "OFF" and settings.rate_limit_enabled:
        rate_limit_result = rate_limiter.check_rate_limit(
            client_ip=client_ip,
            path=path_norm,
            session_id=session_id,
            user_agent=user_agent,
            target_slug=effective_target_slug,
        )

        if rate_limit_result.is_limited:
            if active_waf_mode in ("MONITOR_ONLY", "MONITOR"):
                pending_rate_limit_kwargs = {
                    "request_id": request_id,
                    "client_ip": client_ip,
                    "scope": rate_limit_result.scope,
                    "current_count": rate_limit_result.current_count,
                    "limit": rate_limit_result.limit,
                    "retry_after": rate_limit_result.retry_after,
                    "action": "MONITOR",
                    "target_slug": effective_target_slug,
                }
            else:
                is_html = _is_browser_html_request(request)
                debug_exposed = bool(getattr(settings, "expose_debug_headers", False))
                rate_limit_detail = (
                    f"Rate limit quota exceeded for scope '{rate_limit_result.scope}' "
                    f"({rate_limit_result.current_count}/{rate_limit_result.limit} requests per "
                    f"{int(rate_limit_result.window_seconds)}s). Please retry after {rate_limit_result.retry_after} seconds."
                )
                if is_html:
                    rate_limit_body = _render_waf_block_html(
                        status_code=429,
                        title="Too Many Requests: Rate Limit Exceeded",
                        attack_type="RATE_LIMIT_EXCEEDED",
                        risk_score=75.0 if debug_exposed else 0.0,
                        matched_rules=[f"scope:{rate_limit_result.scope}"] if debug_exposed else [],
                        request_id=request_id,
                        reason=rate_limit_detail if debug_exposed else f"Rate limit exceeded. Retry after {rate_limit_result.retry_after}s.",
                        path_display=path_norm,
                    )
                else:
                    rl_payload: dict[str, Any] = {
                        "type": "https://api.bookie.local/errors/rate-limit-exceeded",
                        "title": "Too Many Requests: Rate Limit Exceeded",
                        "status": 429,
                        "blocked": True,
                        "error": "RATE_LIMIT_EXCEEDED",
                        "message": "Rate limit exceeded. Temporary access restricted by [SHIELD] WAF.",
                        "request_id": request_id,
                        "retry_after": rate_limit_result.retry_after,
                    }
                    if debug_exposed:
                        rl_payload.update({
                            "detail": rate_limit_detail,
                            "instance": f"/api/proxy/{path}",
                            "client_ip": client_ip,
                            "scope": rate_limit_result.scope,
                            "limit": rate_limit_result.limit,
                            "current_count": rate_limit_result.current_count,
                            "window_seconds": rate_limit_result.window_seconds,
                        })
                    rate_limit_body = json.dumps(rl_payload).encode("utf-8")

                elapsed_ms = round((time.perf_counter() - req_start) * 1000.0, 3)
                _schedule_background_logs(
                    background_tasks,
                    settings,
                    db_bind,
                    rate_limit_kwargs={
                        "request_id": request_id,
                        "client_ip": client_ip,
                        "scope": rate_limit_result.scope,
                        "current_count": rate_limit_result.current_count,
                        "limit": rate_limit_result.limit,
                        "retry_after": rate_limit_result.retry_after,
                        "action": "RATE_LIMIT",
                        "target_slug": effective_target_slug,
                    },
                    traffic_kwargs={
                        "request_id": request_id,
                        "client_ip": client_ip,
                        "user_agent": user_agent,
                        "method": request.method,
                        "url": str(request.url),
                        "path": path_norm,
                        "headers": req_headers_dict,
                        "query_params": query_str,
                        "body_bytes": body_bytes,
                        "response_status": 429,
                        "response_time_ms": elapsed_ms,
                        "response_size": len(rate_limit_body),
                        "target_slug": effective_target_slug,
                    },
                )

                rl_headers = {
                    "Retry-After": str(rate_limit_result.retry_after),
                    "X-RateLimit-Limit": str(rate_limit_result.limit),
                    "X-RateLimit-Remaining": "0",
                    "X-RateLimit-Reset": str(int(time.time()) + int(rate_limit_result.retry_after)),
                    "X-Request-ID": request_id,
                }
                if getattr(settings, "expose_debug_headers", False):
                    rl_headers.update({
                        "X-WAF-Action": "RATE_LIMIT",
                        "X-WAF-Decision": "RATE_LIMIT",
                        "X-WAF-Risk-Score": "75.0",
                        "X-WAF-Mode": active_waf_mode,
                    })
                return Response(
                    content=rate_limit_body,
                    status_code=429,
                    media_type="text/html; charset=utf-8" if is_html else "application/json",
                    headers=rl_headers,
                )

    # 4-5. Offload synchronous CPU-bound WAF inspection onto worker thread (PERF-PBL6-001)
    (
        api_protocol,
        extracted_api,
        detection_result,
        rule_failed,
        schema_violations,
        strict_schema_blocked,
        ml_result,
        ml_is_available,
        ml_score,
        anomaly_result,
        anomaly_score,
    ) = await anyio.to_thread.run_sync(
        _run_security_inspection,
        path_norm,
        request.method,
        query_str,
        req_headers_dict,
        body_bytes,
        active_waf_mode,
        rule_engine,
        schema_validator,
        ml_detector,
        anomaly_detector,
        settings,
        request_id,
        effective_schema_enabled,
    )

    has_penalty_violations = any(v.is_penalty for v in schema_violations)
    if schema_violations and has_penalty_violations:
        violation_details = [v.to_dict() for v in schema_violations if v.is_penalty]
        logger.warning(f"Positive security violations [{request_id}]: {violation_details}")
        if strict_schema_blocked:
            body_resp = json.dumps({
                "type": "https://api.bookie.local/errors/schema-validation-failed",
                "title": "Positive Security Model: Schema Validation Failed",
                "status": 400,
                "detail": "Request payload violated target OpenAPI schema contract.",
                "instance": f"/api/proxy/{path}",
                "blocked": True,
                "violations": violation_details,
                "request_id": request_id,
            }).encode("utf-8")

            elapsed_ms = round((time.perf_counter() - req_start) * 1000.0, 3)
            schema_body_meta = (
                sanitize_request_body_snippet(body_bytes, content_type=request.headers.get("content-type"))
                if body_bytes
                else None
            )
            schema_details_extra: dict[str, Any] = {
                "decision": "BLOCK",
                "reason": "Request payload violated OpenAPI schema contract (schema_strict_mode active)",
                "api_protocol": api_protocol.value,
                "schema_violations": violation_details,
                "target_slug": effective_target_slug,
            }
            if schema_body_meta is not None:
                schema_details_extra.update(schema_body_meta)
            _schedule_background_logs(
                background_tasks,
                settings,
                db_bind,
                rate_limit_kwargs=pending_rate_limit_kwargs,
                detection_kwargs={
                    "request_id": request_id,
                    "client_ip": client_ip,
                    "detection_result": detection_result,
                    "action": "BLOCKED",
                    "risk_score": 100.0,
                    "ml_score": None,
                    "anomaly_score": None,
                    "details_extra": schema_details_extra,
                    "attack_type_override": "SCHEMA_VIOLATION",
                    "target_slug": effective_target_slug,
                },
                traffic_kwargs={
                    "request_id": request_id,
                    "client_ip": client_ip,
                    "user_agent": user_agent,
                    "method": request.method,
                    "url": str(request.url),
                    "path": path_norm,
                    "headers": req_headers_dict,
                    "query_params": query_str,
                    "body_bytes": body_bytes,
                    "response_status": 400,
                    "response_time_ms": elapsed_ms,
                    "response_size": len(body_resp),
                    "target_slug": effective_target_slug,
                },
            )

            schema_headers = {"X-Request-ID": request_id}
            if getattr(settings, "expose_debug_headers", False):
                schema_headers.update({
                    "X-WAF-Action": "BLOCKED",
                    "X-WAF-Decision": "BLOCK",
                    "X-WAF-Risk-Score": "100.0",
                    "X-WAF-Mode": active_waf_mode,
                    "X-WAF-Schema-Violation": str(len(schema_violations)),
                })
            return Response(
                content=body_resp,
                status_code=400,
                media_type="application/json",
                headers=schema_headers,
            )

    # 6. Phase 7: Stateful BOLA/IDOR Check + Weighted Risk Score (Rule 40% + Supervised ML 35% + Anomaly 25%)
    if (
        active_waf_mode != "OFF"
        and settings.ablation_mode not in ("ml_only", "anomaly_only")
    ):
        bola_res = _bola_detector.inspect(
            client_ip=client_ip,
            path=path_norm,
            method=request.method,
            session_id=session_id,
            target_slug=effective_target_slug,
        )
        if bola_res.is_bola and bola_res.rule_match is not None:
            detection_result.matches.append(bola_res.rule_match)
            detection_result.is_attack = True
            detection_result.total_matches = len(detection_result.matches)
            detection_result.rule_risk_score = RuleScorer.calculate_score(detection_result.matches)
            detection_result.highest_severity = RuleScorer.get_highest_severity(detection_result.matches)
            detection_result.attack_families = RuleScorer.get_attack_families(detection_result.matches)

    rule_score = detection_result.rule_risk_score if detection_result else 0.0
    risk_breakdown = risk_engine.calculate_weighted_score(
        rule_score=rule_score,
        ml_score=ml_score,
        rf_score=ml_score,
        anomaly_score=anomaly_score,
        ablation_mode=settings.ablation_mode,
    )

    if settings.ml_enabled and not ml_is_available:
        logger.warning(
            f"ML model unavailable for request [{request_id}]. Applying fail-safe risk penalty: +{settings.ml_unavailable_risk_penalty}"
        )
        risk_breakdown.weighted_score = min(
            100.0,
            round(risk_breakdown.weighted_score + float(settings.ml_unavailable_risk_penalty), 2),
        )

    if rule_failed:
        # Fail-CLOSED (SEC-PBL6-003): a rule-engine exception must never leave
        # the request on the ALLOW path. Force the weighted score to at least
        # the block threshold so the policy decision below is BLOCK, and make
        # sure a SecurityEvent is recorded (see record_security_event below).
        fail_closed_floor = float(settings.risk_block_threshold)
        logger.warning(
            f"Rule engine inspection failed for request [{request_id}]. Applying fail-closed override: "
            f"forcing risk score to >= {fail_closed_floor} (was {risk_breakdown.weighted_score})"
        )
        risk_breakdown.weighted_score = max(risk_breakdown.weighted_score, fail_closed_floor)

    has_penalty_violations = any(v.is_penalty for v in schema_violations)
    if effective_schema_enabled and has_penalty_violations:
        logger.info(
            f"Applying Positive Security risk penalty: +{settings.schema_violation_penalty} to request [{request_id}]"
        )
        risk_breakdown.weighted_score = min(
            100.0,
            round(risk_breakdown.weighted_score + float(settings.schema_violation_penalty), 2),
        )

    if extracted_api.is_protocol_anomaly:
        logger.warning(
            f"Protocol anomaly flagged on [{api_protocol.value}]: {extracted_api.protocol_alert} for request [{request_id}]"
        )
        risk_breakdown.weighted_score = max(risk_breakdown.weighted_score, 88.0)

    # 7. Phase 7: Evaluate Multi-Threshold Policy Decision
    decision = decision_engine.evaluate(
        risk_breakdown=risk_breakdown,
        waf_mode=active_waf_mode,
    )

    # 8. Prepare security event record payload if attacks or elevated risk observed
    has_penalty_violations = any(v.is_penalty for v in schema_violations)
    protocol_attack_label = (
        "GRAPHQL_DOS"
        if api_protocol == ApiProtocol.GRAPHQL
        else "XXE_INJECTION"
        if api_protocol == ApiProtocol.SOAP_XML
        else "PROTOCOL_ANOMALY"
    ) if extracted_api.is_protocol_anomaly else None
    detection_kwargs: dict[str, Any] | None = None
    dlp_kwargs: dict[str, Any] | None = None
    record_security_event = (
        (detection_result and (detection_result.is_attack or decision.action != PolicyAction.ALLOW))
        or bool(effective_schema_enabled and has_penalty_violations)
        or rule_failed
    )
    if record_security_event:
        action_label = (
            "BLOCKED"
            if decision.is_blocked
            else (
                "MONITOR"
                if active_waf_mode in ("MONITOR_ONLY", "MONITOR") or decision.action == PolicyAction.MONITOR
                else decision.action.value
            )
        )
        override_type = None
        if not detection_result or not detection_result.is_attack:
            if rule_failed:
                override_type = "RULE_ENGINE_FAILURE"
            elif protocol_attack_label is not None:
                override_type = protocol_attack_label
            elif effective_schema_enabled and has_penalty_violations:
                override_type = "SCHEMA_VIOLATION"
            elif not ml_is_available:
                override_type = "ML_UNAVAILABLE"

        body_meta = (
            sanitize_request_body_snippet(body_bytes, content_type=request.headers.get("content-type"))
            if body_bytes
            else None
        )
        details_extra_payload: dict[str, Any] = {
            "decision": decision.action.value,
            "reason": decision.reason,
            "rule_engine_failed": rule_failed,
            "rule_engine_failure_reason": (
                "Rule engine inspection raised an exception; fail-closed override forced "
                "risk score to the block threshold."
                if rule_failed
                else None
            ),
            "api_protocol": api_protocol.value,
            "protocol_alert": extracted_api.protocol_alert,
            "is_protocol_anomaly": extracted_api.is_protocol_anomaly,
            "schema_violations": [v.to_dict() for v in schema_violations] if schema_violations else [],
            "breakdown": risk_breakdown.to_dict(),
            "ml_inference": (
                ml_result.to_dict()
                if (ml_result and ml_result.model_loaded)
                else (
                    {"status": "disabled"}
                    if not settings.ml_enabled
                    else {
                        "status": "unavailable",
                        "fail_safe_penalty": settings.ml_unavailable_risk_penalty,
                    }
                )
            ),
            "anomaly_inference": (
                anomaly_result.to_dict() if (anomaly_result and anomaly_result.model_loaded) else None
            ),
            "ml_available": ml_is_available,
            "target_slug": effective_target_slug,
            "target_url": effective_target_url,
        }
        if body_meta is not None:
            details_extra_payload.update(body_meta)

        detection_kwargs = {
            "request_id": request_id,
            "client_ip": client_ip,
            "detection_result": detection_result,
            "action": action_label,
            "risk_score": decision.risk_score,
            "ml_score": risk_breakdown.ml_score,
            "anomaly_score": risk_breakdown.anomaly_score,
            "details_extra": details_extra_payload,
            "attack_type_override": override_type,
            "target_slug": effective_target_slug,
        }

    # 9. Enforcement: Block with 403 Forbidden, rate limit with 429, or forward to upstream
    if decision.is_blocked:
        if detection_result.attack_families:
            primary_family = detection_result.attack_families[0].value
        elif protocol_attack_label is not None:
            primary_family = protocol_attack_label
        elif anomaly_result and anomaly_result.is_anomaly:
            primary_family = "ANOMALY_ZERO_DAY"
        elif ml_result and ml_result.is_attack:
            primary_family = ml_result.attack_type
        else:
            primary_family = "UNKNOWN"
        response, response_size = build_block_response(
            request,
            settings=settings,
            request_id=request_id,
            path=path,
            path_norm=path_norm,
            primary_family=primary_family,
            matched_rules=[m.rule_id for m in detection_result.matches],
            decision_action=decision.action.value,
            decision_risk_score=decision.risk_score,
            decision_reason=decision.reason,
            rule_score=rule_score,
            active_waf_mode=active_waf_mode,
            api_protocol=api_protocol,
            ml_result=ml_result,
            anomaly_result=anomaly_result,
            breakdown_dict=risk_breakdown.to_dict(),
        )
        latency_ms = round((time.perf_counter() - req_start) * 1000.0, 3)
    elif decision.is_rate_limited:
        # A-39: Do not re-call rate_limiter.check_rate_limit() (prevents double-count and rate_limit_enabled=False mutation).
        scope = rate_limit_result.scope if rate_limit_result else rate_limiter.resolve_scope(path_norm)
        quota_limit = (
            rate_limit_result.limit
            if rate_limit_result
            else rate_limiter.sensitive_limits.get(scope, rate_limiter.default_limit)
        )
        quota_current = rate_limit_result.current_count if rate_limit_result else 1
        retry_after_sec = (
            rate_limit_result.retry_after
            if (rate_limit_result and rate_limit_result.retry_after)
            else 60
        )
        response, response_size = build_risk_rate_limit_response(
            request,
            settings=settings,
            request_id=request_id,
            path=path,
            path_norm=path_norm,
            client_ip=client_ip,
            scope=scope,
            quota_limit=quota_limit,
            quota_current=quota_current,
            retry_after_sec=retry_after_sec,
            risk_score=decision.risk_score,
            active_waf_mode=active_waf_mode,
            api_protocol=api_protocol,
        )
        latency_ms = round((time.perf_counter() - req_start) * 1000.0, 3)
    else:
        # Forward request to upstream target
        response, _upstream_ms, response_size = await proxy_service.forward(
            request=request,
            path=path,
            request_id=request_id,
            body_bytes=body_bytes,
            target_base_url=effective_target_url,
            skip_ssrf_recheck=resolved_target.is_env_default,
            resolved_client_ip=client_ip,
        )
        # Outbound Response DLP Guard (OWASP API3:2023 Excessive Data Exposure)
        debug_exposed = bool(getattr(settings, "expose_debug_headers", False))
        _resp_body = response.body
        _resp_ct = response.headers.get("content-type")
        _resp_status = response.status_code
        if (
            active_waf_mode != "OFF"
            and _resp_body
            and 200 <= _resp_status < 300
            and _response_dlp.looks_like_json(_resp_body, _resp_ct)
        ):
            dlp_res = await anyio.to_thread.run_sync(
                _response_dlp.inspect_and_redact,
                _resp_body,
                _resp_ct,
                _resp_status,
                active_waf_mode,
            )
            if dlp_res.has_leak:
                if dlp_res.redacted and dlp_res.redacted_bytes is not None:
                    preserved_headers = [
                        (k, v)
                        for k, v in response.headers.raw
                        if k.decode("latin-1").lower() != "content-length"
                    ]
                    response = Response(
                        content=dlp_res.redacted_bytes,
                        status_code=response.status_code,
                    )
                    for hk_bytes, hv_bytes in preserved_headers:
                        response.headers.append(
                            hk_bytes.decode("latin-1"),
                            hv_bytes.decode("latin-1"),
                        )
                    if debug_exposed:
                        response.headers["X-WAF-DLP-Redacted"] = "true"
                        response.headers["X-WAF-DLP-Findings"] = str(dlp_res.finding_count)
                    response_size = len(dlp_res.redacted_bytes)
                elif debug_exposed:
                    response.headers["X-WAF-DLP-Alert"] = "MONITOR"

                dlp_action = "BLOCKED" if dlp_res.redacted else "MONITOR"
                dlp_event_kwargs = {
                    "request_id": request_id,
                    "client_ip": client_ip,
                    "detection_result": None if detection_kwargs is not None else detection_result,
                    "action": dlp_action,
                    "risk_score": 88.0,
                    "ml_score": risk_breakdown.ml_score,
                    "anomaly_score": risk_breakdown.anomaly_score,
                    "details_extra": {
                        "decision": "DLP_REDACT" if dlp_res.redacted else "MONITOR",
                        "reason": (
                            f"Outbound Response DLP intercepted {dlp_res.finding_count} leaked "
                            f"credential/secret field(s): {', '.join(dlp_res.leaked_fields[:5])}"
                        ),
                        "api_protocol": api_protocol.value,
                        "dlp_leaked_fields": dlp_res.leaked_fields,
                        "dlp_redacted": dlp_res.redacted,
                        "target_slug": effective_target_slug,
                    },
                    "attack_type_override": AttackType.EXCESSIVE_DATA_EXPOSURE.value,
                    "target_slug": effective_target_slug,
                }
                if detection_kwargs is None:
                    detection_kwargs = dlp_event_kwargs
                else:
                    dlp_kwargs = dlp_event_kwargs

        latency_ms = round((time.perf_counter() - req_start) * 1000.0, 3)
        if rate_limit_result:
            response.headers["X-RateLimit-Limit"] = str(rate_limit_result.limit)
            response.headers["X-RateLimit-Remaining"] = str(rate_limit_result.remaining)
            response.headers["X-RateLimit-Reset"] = str(int(time.time()) + int(rate_limit_result.retry_after))
        _attach_debug_waf_headers(
            response.headers,
            settings=settings,
            action_label=decision.action.value,
            decision_action=decision.action.value,
            risk_score=decision.risk_score,
            rule_score=rule_score,
            active_waf_mode=active_waf_mode,
            api_protocol=api_protocol,
            ml_result=ml_result,
            anomaly_result=anomaly_result,
        )
        if (
            getattr(settings, "expose_debug_headers", False)
            and any(v.violation_type == "UNDOCUMENTED_ROUTE" for v in schema_violations)
        ):
            response.headers["X-WAF-Schema-Notice"] = "UNDOCUMENTED_ROUTE"

    if getattr(settings, "expose_debug_headers", False):
        response.headers["X-WAF-Target"] = effective_target_slug

    # 10. Offload SQLite persistence into non-blocking queue writer (PERF-PBL6-001)
    _traffic_kwargs = {
        "request_id": request_id,
        "client_ip": client_ip,
        "user_agent": user_agent,
        "method": request.method,
        "url": str(request.url),
        "path": path_norm,
        "headers": req_headers_dict,
        "query_params": query_str,
        "body_bytes": body_bytes,
        "response_status": response.status_code,
        "response_time_ms": latency_ms,
        "response_size": response_size,
        "target_slug": effective_target_slug,
    }
    _schedule_background_logs(
        background_tasks,
        settings,
        db_bind,
        detection_kwargs=detection_kwargs,
        dlp_kwargs=dlp_kwargs,
        rate_limit_kwargs=pending_rate_limit_kwargs,
        traffic_kwargs=_traffic_kwargs,
    )

    return response


_STATIC_PASSTHROUGH_PATHS = (
    "/static/{asset_path:path}",
    "/media/{asset_path:path}",
    "/_next/static/{asset_path:path}",
    "/assets/{asset_path:path}",
    "/favicon.ico",
    "/robots.txt",
    "/manifest.json",
    "/service-worker.js",
)


async def _static_asset_passthrough(
    request: Request,
    background_tasks: BackgroundTasks,
    asset_path: str = "",
) -> Response:
    """Forward static/PWA assets with rule inspection, rate limiting, and traffic logging (#20)."""
    req_start = time.perf_counter()
    settings = get_settings()
    request_id = getattr(request.state, "request_id", None) or resolve_request_id(
        request.headers.get("x-request-id")
    )
    client_ip = resolve_client_ip(request, settings.trusted_proxy_ips)
    user_agent = request.headers.get("user-agent")
    req_headers_dict = dict(request.headers)
    path_norm = request.url.path or "/"
    query_str = str(request.url.query) if request.url.query else None
    db_bind = engine

    def _static_traffic(status_code: int, resp_size: int, slug: str) -> dict[str, Any]:
        return {
            "request_id": request_id,
            "client_ip": client_ip,
            "user_agent": user_agent,
            "method": request.method,
            "url": str(request.url),
            "path": path_norm,
            "headers": req_headers_dict,
            "query_params": query_str,
            "body_bytes": b"",
            "response_status": status_code,
            "response_time_ms": round((time.perf_counter() - req_start) * 1000.0, 3),
            "response_size": resp_size,
            "target_slug": slug,
        }

    raw_path = f"{path_norm} {asset_path}".lower()
    if ".." in raw_path or "%2e" in raw_path or "\\" in raw_path or "%5c" in raw_path:
        trav_body = json.dumps({"error": "INVALID_ASSET_PATH", "detail": "Path traversal tokens forbidden."}).encode("utf-8")
        _schedule_background_logs(
            background_tasks,
            settings,
            db_bind,
            traffic_kwargs=_static_traffic(400, len(trav_body), "default"),
        )
        return Response(
            content=trav_body,
            status_code=400,
            media_type="application/json",
            headers={"X-Request-ID": request_id},
        )

    proxy_service = get_proxy_service(request=request, settings=settings)
    static_snap = get_cached_target_snapshot(db_bind)
    if static_snap is None:
        static_snap = await anyio.to_thread.run_sync(load_target_snapshot_sync, db_bind)
    static_target, static_err_code, static_err_msg = resolve_target_from_snapshot(
        static_snap, settings, host_header=request.headers.get("host")
    )
    if static_target is None:
        err_status = static_err_code or 503
        err_body = json.dumps({
            "error": "TARGET_DISABLED" if static_err_code == 503 else "UNKNOWN_TARGET",
            "detail": static_err_msg,
            "request_id": request_id,
        }).encode("utf-8")
        _schedule_background_logs(
            background_tasks,
            settings,
            db_bind,
            traffic_kwargs=_static_traffic(err_status, len(err_body), "default"),
        )
        return Response(
            content=err_body,
            status_code=err_status,
            media_type="application/json",
            headers={"X-Request-ID": request_id},
        )
    active_mode = _get_cached_waf_mode(db_bind, settings)
    if active_mode is None:
        active_mode = await anyio.to_thread.run_sync(_resolve_active_waf_mode, db_bind, settings)
    if static_target.waf_mode_override and active_mode != "OFF":
        active_mode = static_target.waf_mode_override

    static_rl_monitor = False
    pending_rl_kwargs: dict[str, Any] | None = None
    if settings.rate_limit_enabled and active_mode != "OFF":
        rl = get_rate_limiter(settings=settings).check_rate_limit(
            client_ip=client_ip,
            path=path_norm,
            custom_limit=max(120, settings.rate_limit_per_minute * 3),
            user_agent=user_agent,
            target_slug=static_target.slug,
        )
        if rl.is_limited:
            if active_mode in ("MONITOR_ONLY", "MONITOR"):
                static_rl_monitor = True
                pending_rl_kwargs = {
                    "request_id": request_id,
                    "client_ip": client_ip,
                    "scope": rl.scope,
                    "current_count": getattr(rl, "current_count", getattr(rl, "limit", 0)),
                    "limit": rl.limit,
                    "retry_after": rl.retry_after,
                    "action": "MONITOR",
                    "target_slug": static_target.slug,
                }
            else:
                rl_body = json.dumps({"error": "RATE_LIMIT_EXCEEDED", "retry_after": rl.retry_after}).encode("utf-8")
                _schedule_background_logs(
                    background_tasks,
                    settings,
                    db_bind,
                    rate_limit_kwargs={
                        "request_id": request_id,
                        "client_ip": client_ip,
                        "scope": rl.scope,
                        "current_count": getattr(rl, "current_count", getattr(rl, "limit", 0)),
                        "limit": rl.limit,
                        "retry_after": rl.retry_after,
                        "action": "RATE_LIMIT",
                        "target_slug": static_target.slug,
                    },
                    traffic_kwargs=_static_traffic(429, len(rl_body), static_target.slug),
                )
                return Response(
                    content=rl_body,
                    status_code=429,
                    media_type="application/json",
                    headers={"Retry-After": str(rl.retry_after), "X-Request-ID": request_id},
                )

    static_detection: DetectionResult | None = None
    static_rule_failed = False
    static_detection_kwargs: dict[str, Any] | None = None
    if active_mode != "OFF" and settings.ablation_mode not in ("ml_only", "anomaly_only"):
        try:
            static_detection = await anyio.to_thread.run_sync(
                lambda: get_rule_engine().inspect_request(
                    path=path_norm,
                    query_params=query_str,
                    headers=req_headers_dict,
                )
            )
        except Exception as sec_err:
            static_rule_failed = True
            logger.error(f"Static rule inspection failed for request [{request_id}]: {sec_err}")

        if static_rule_failed or (static_detection is not None and static_detection.is_attack):
            rule_score = static_detection.rule_risk_score if static_detection else 0.0
            eff_score = max(rule_score, float(settings.risk_block_threshold) if static_rule_failed else 0.0)
            should_block = (active_mode not in ("MONITOR_ONLY", "MONITOR")) and (
                static_rule_failed or eff_score >= settings.risk_block_threshold or rule_score >= 85.0
            )
            action_label = "BLOCKED" if should_block else "MONITOR"
            primary_family = (
                static_detection.attack_families[0].value
                if (static_detection and static_detection.attack_families)
                else ("RULE_ENGINE_FAILURE" if static_rule_failed else "UNKNOWN")
            )
            static_detection_kwargs = {
                "request_id": request_id,
                "client_ip": client_ip,
                "detection_result": static_detection or DetectionResult(),
                "action": action_label,
                "risk_score": eff_score,
                "ml_score": None,
                "anomaly_score": None,
                "details_extra": {
                    "decision": "BLOCK" if should_block else "MONITOR",
                    "reason": (
                        "Rule engine inspection raised an exception on static route; fail-closed."
                        if static_rule_failed
                        else "Rule match detected on static asset request."
                    ),
                    "rule_engine_failed": static_rule_failed,
                    "target_slug": static_target.slug,
                },
                "attack_type_override": "RULE_ENGINE_FAILURE" if static_rule_failed else None,
                "target_slug": static_target.slug,
            }
            if should_block:
                block_resp, block_size = build_block_response(
                    request,
                    settings=settings,
                    request_id=request_id,
                    path=path_norm.lstrip("/"),
                    path_norm=path_norm,
                    primary_family=primary_family,
                    matched_rules=[m.rule_id for m in (static_detection.matches if static_detection else [])],
                    decision_action="BLOCK",
                    decision_risk_score=eff_score,
                    decision_reason=static_detection_kwargs["details_extra"]["reason"],
                    rule_score=rule_score,
                    active_waf_mode=active_mode,
                    api_protocol=ApiProtocol.GENERIC_WEB,
                    ml_result=None,
                    anomaly_result=None,
                    breakdown_dict={"rule_score": rule_score, "weighted_score": eff_score},
                )
                _schedule_background_logs(
                    background_tasks,
                    settings,
                    db_bind,
                    detection_kwargs=static_detection_kwargs,
                    rate_limit_kwargs=pending_rl_kwargs,
                    traffic_kwargs=_static_traffic(403, block_size, static_target.slug),
                )
                return block_resp

    target_path = path_norm.lstrip("/")
    response, _, resp_size = await proxy_service.forward(
        request=request,
        path=target_path,
        request_id=request_id,
        body_bytes=b"",
        target_base_url=static_target.base_url,
        skip_ssrf_recheck=static_target.is_env_default,
        resolved_client_ip=client_ip,
    )
    if static_rl_monitor and getattr(settings, "expose_debug_headers", False):
        response.headers["X-WAF-Action"] = "MONITOR"
    _schedule_background_logs(
        background_tasks,
        settings,
        db_bind,
        detection_kwargs=static_detection_kwargs,
        rate_limit_kwargs=pending_rl_kwargs,
        traffic_kwargs=_static_traffic(response.status_code, resp_size, static_target.slug),
    )
    return response


for _static_route in _STATIC_PASSTHROUGH_PATHS:
    router.add_api_route(
        _static_route,
        _static_asset_passthrough,
        methods=["GET", "HEAD"],
        include_in_schema=False,
    )


@router.api_route(
    "/bookie",
    methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"],
    include_in_schema=False,
)
@router.api_route(
    "/bookie/",
    methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"],
    include_in_schema=False,
)
async def _transparent_bookie_home(
    request: Request,
    background_tasks: BackgroundTasks,
) -> Response:
    """Serve Bookie Bookstore homepage transparently through WAF inspection."""
    return await proxy_endpoint(path="", request=request, background_tasks=background_tasks)

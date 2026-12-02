import hashlib
import html
import json
import logging
import threading
import time
from typing import Any

import anyio
from fastapi import APIRouter, BackgroundTasks, Depends, Request, Response
from sqlalchemy import event
from sqlalchemy.orm import sessionmaker

from app.core.config import Settings, get_settings
from app.core.request_id import resolve_request_id
from app.db.models import WafConfigModel
from app.db.session import SessionLocal, engine
from app.security.anomaly import AnomalyDetector, get_anomaly_detector
from app.security.bola_detector import BOLADetector
from app.security.decision import DecisionEngine, PolicyAction
from app.security.engine import RuleEngine
from app.security.ml_detector import MLDetector, extract_26_from_http, normalize_http_for_ml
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
from app.services.security import SecurityEventService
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


def invalidate_waf_mode_cache() -> None:
    """Clears cached runtime WAF mode across all DB engine bindings."""
    with _WAF_MODE_LOCK:
        _WAF_MODE_CACHE.clear()


@event.listens_for(WafConfigModel, "after_insert")
@event.listens_for(WafConfigModel, "after_update")
@event.listens_for(WafConfigModel, "after_delete")
def _auto_invalidate_waf_mode_cache(_mapper: Any, _connection: Any, target: Any) -> None:
    """Automatically invalidates RAM cache whenever WafConfigModel('waf_mode') mutates."""
    if getattr(target, "key", None) == "waf_mode":
        invalidate_waf_mode_cache()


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

        db_mode: str | None = None
        try:
            with SessionLocal() as db:
                cfg = db.query(WafConfigModel).filter(WafConfigModel.key == "waf_mode").first()
                if cfg and cfg.value:
                    db_mode = cfg.value
        except Exception:
            pass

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
    # 1. Multi-Protocol Web API Sniffer & Protocol-Specific Decapsulation (LOGIC-PBL6-002)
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
    payload_content = extracted_api.canonical_payload or path_norm

    # 2. Deterministic Signature Rule Engine (including decapsulated payload)
    detection_result = DetectionResult()
    rule_failed = False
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
    if settings.schema_validation_enabled:
        content_type = req_headers.get("content-type")
        schema_violations = schema_validator.validate_request(
            method=method,
            path=path_norm,
            query_params=query_str,
            body_bytes=body_bytes,
            content_type=content_type,
            policy=getattr(settings, "schema_enforcement_policy", "route_tiered"),
        )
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

    # 4. Single-pass 26-D feature extraction shared across ML and Anomaly detectors (SCI-PBL6-001)
    try:
        raw_decoded = body_bytes.decode("utf-8", errors="replace") if body_bytes else None
        if api_protocol == ApiProtocol.SOAP_XML and not extracted_api.is_protocol_anomaly:
            extracted_text = str(extracted_api.metadata.get("extracted_text") or "").strip()
            ml_body: str | None = extracted_text if extracted_text else raw_decoded
        else:
            ml_body = raw_decoded
    except Exception:
        ml_body = None

    feature_vector_26: list[float] | None = None
    if settings.ml_enabled:
        used_predict_http = False
        if callable(getattr(ml_detector, "predict_http", None)):
            try:
                ml_out = ml_detector.predict_http(
                    path=path_norm,
                    query_params=query_str,
                    body=ml_body,
                )
                if isinstance(ml_out, tuple) and len(ml_out) == 2:
                    ml_result, feature_vector_26 = ml_out
                    used_predict_http = True
            except (TypeError, ValueError):
                used_predict_http = False

        if not used_predict_http:
            try:
                norm_path, norm_query, norm_body = normalize_http_for_ml(
                    path=path_norm,
                    query_params=query_str,
                    body=ml_body,
                )
                feature_vector_26 = extract_26_from_http(
                    path=norm_path,
                    query_params=norm_query,
                    body=norm_body,
                ).tolist()
            except Exception:
                feature_vector_26 = None
            ml_result = ml_detector.predict(payload_content, feature_vector=feature_vector_26)

        ml_is_available = bool(ml_result.model_loaded and ml_detector.ml_available)
        ml_score = ml_result.risk_score if ml_is_available else None
    else:
        ml_result = None
        ml_is_available = True
        ml_score = None
        if settings.anomaly_enabled:
            try:
                norm_path, norm_query, norm_body = normalize_http_for_ml(
                    path=path_norm,
                    query_params=query_str,
                    body=ml_body,
                )
                feature_vector_26 = extract_26_from_http(
                    path=norm_path,
                    query_params=norm_query,
                    body=norm_body,
                ).tolist()
            except Exception:
                feature_vector_26 = None

    if settings.anomaly_enabled:
        anomaly_result = anomaly_detector.predict(payload_content, feature_vector=feature_vector_26)
        anomaly_score = anomaly_result.anomaly_score if anomaly_result.model_loaded else None
    else:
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


# Leader-Follower Group Commit prevents SQLite WAL lock contention under C=50 concurrency
_QUEUE_LOCK = threading.Lock()
_DB_WRITE_LOCK = threading.Lock()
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
_SESSION_FACTORY_CACHE: dict[int, sessionmaker] = {}


def _persist_background_logs(
    bind: Any,
    detection_kwargs: dict[str, Any] | None = None,
    dlp_kwargs: dict[str, Any] | None = None,
    rate_limit_kwargs: dict[str, Any] | None = None,
    traffic_kwargs: dict[str, Any] | None = None,
) -> None:
    """Persists SecurityEvent and RequestLog via Leader-Follower Group Commit off the response path."""
    bind_key = id(bind)
    done_event = threading.Event()
    if detection_kwargs is not None and dlp_kwargs is not None:
        det_payload: Any = [detection_kwargs, dlp_kwargs]
    else:
        det_payload = detection_kwargs or dlp_kwargs
    with _QUEUE_LOCK:
        # Keep 5-tuple item shape in _PENDING_WRITES so direct queue test callers remain compatible.
        _PENDING_WRITES.setdefault(bind_key, []).append(
            (bind, det_payload, rate_limit_kwargs, traffic_kwargs, done_event)
        )

    def _write_det(bg_db: Any, payload: Any) -> None:
        if payload is None:
            return
        items = payload if isinstance(payload, list) else [payload]
        for det_kw in items:
            if det_kw is not None:
                SecurityEventService.record_detection(db=bg_db, commit=False, **det_kw)

    while not done_event.is_set():
        if _DB_WRITE_LOCK.acquire(blocking=False):
            try:
                while True:
                    with _QUEUE_LOCK:
                        batch = _PENDING_WRITES.pop(bind_key, [])
                    if not batch:
                        break
                    session_factory = _SESSION_FACTORY_CACHE.get(bind_key)
                    if session_factory is None:
                        session_factory = sessionmaker(autocommit=False, autoflush=False, bind=bind)
                        _SESSION_FACTORY_CACHE[bind_key] = session_factory
                    with session_factory() as bg_db:
                        try:
                            for _b, d_payload, rl_kw, tr_kw, _ev in batch:
                                if rl_kw is not None:
                                    SecurityEventService.record_rate_limit(
                                        db=bg_db, commit=False, **rl_kw
                                    )
                                _write_det(bg_db, d_payload)
                                if tr_kw is not None:
                                    TrafficService.record_traffic(
                                        db=bg_db, commit=False, **tr_kw
                                    )
                            bg_db.commit()
                        except Exception as err:
                            bg_db.rollback()
                            logger.warning(
                                f"Batch commit failed (batch={len(batch)}), retrying per item: {err}"
                            )
                            for _b, d_payload, rl_kw, tr_kw, _ev in batch:
                                try:
                                    if rl_kw is not None:
                                        SecurityEventService.record_rate_limit(
                                            db=bg_db, commit=False, **rl_kw
                                        )
                                    _write_det(bg_db, d_payload)
                                    if tr_kw is not None:
                                        TrafficService.record_traffic(
                                            db=bg_db, commit=False, **tr_kw
                                        )
                                    bg_db.commit()
                                except Exception as item_err:
                                    bg_db.rollback()
                                    logger.error(f"Per-item background log persistence error: {item_err}")
                        finally:
                            for _b, _d, _r, _t, ev in batch:
                                ev.set()
            finally:
                _DB_WRITE_LOCK.release()
        else:
            done_event.wait(timeout=0.005)


def get_schema_validator() -> SchemaValidator:
    """Dependency injecting the OpenAPI schema validator instance."""
    return _schema_validator


def get_bola_detector() -> BOLADetector:
    """Dependency injecting the stateful BOLA/IDOR detector instance."""
    return _bola_detector


def get_response_dlp() -> ResponseDLPGuard:
    """Dependency injecting the outbound response DLP guard instance."""
    return _response_dlp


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
    with _rate_limiter._lock:
        if _rate_limiter.default_limit != cfg.rate_limit_per_minute:
            _rate_limiter.default_limit = cfg.rate_limit_per_minute
    return _rate_limiter


def _attach_debug_waf_headers(
    headers: Any,
    *,
    settings: Settings,
    action_label: str,
    decision_action: str,
    risk_score: float,
    rule_score: float,
    active_waf_mode: str,
    api_protocol: ApiProtocol,
    ml_result: Any = None,
    anomaly_result: Any = None,
) -> None:
    """Attach internal WAF telemetry headers only when expose_debug_headers=True."""
    if not getattr(settings, "expose_debug_headers", False):
        return
    headers["X-WAF-Action"] = action_label
    headers["X-WAF-Decision"] = decision_action
    headers["X-WAF-Risk-Score"] = str(risk_score)
    headers["X-WAF-Rule-Score"] = str(round(rule_score, 2))
    headers["X-WAF-Mode"] = active_waf_mode
    headers["X-WAF-API-Protocol"] = api_protocol.value
    if ml_result and ml_result.model_loaded:
        headers["X-WAF-ML-Score"] = str(ml_result.risk_score)
        headers["X-WAF-ML-Type"] = ml_result.attack_type
        headers["X-WAF-ML-Latency"] = f"{ml_result.latency_ms}ms"
    if anomaly_result and anomaly_result.model_loaded:
        headers["X-WAF-Anomaly-Score"] = str(anomaly_result.anomaly_score)
        headers["X-WAF-Anomaly-Latency"] = f"{anomaly_result.latency_ms}ms"


def get_ml_detector() -> MLDetector:
    """Dependency injecting the machine learning inference service instance."""
    return _ml_detector


def get_anomaly_detector_dep() -> AnomalyDetector:
    """Dependency injecting the anomaly detection service instance."""
    return _anomaly_detector


def _is_browser_html_request(request: Request) -> bool:
    """Return True only for direct browser page navigations expecting HTML (never API/XHR/curl)."""
    if request.url.path.startswith("/api/"):
        return False
    if request.headers.get("x-requested-with", "").lower() == "xmlhttprequest":
        return False
    accept = request.headers.get("accept", "").lower()
    return "text/html" in accept and "application/json" not in accept


def _render_waf_block_html(
    *,
    status_code: int,
    title: str,
    attack_type: str,
    risk_score: float,
    matched_rules: list[str],
    request_id: str,
    reason: str,
    path_display: str,
) -> bytes:
    """Render a self-contained dark-themed [SHIELD] WAF HTML block page with escaped fields."""
    safe_title = html.escape(title)
    safe_attack = html.escape(attack_type or "THREAT")
    safe_rules = html.escape(", ".join(matched_rules) if matched_rules else "AI / Behavioral Policy")
    safe_req_id = html.escape(request_id or "N/A")
    safe_reason = html.escape(reason or "Request blocked by Web Application Firewall policy.")
    safe_path = html.escape(path_display or "/")
    badge_label = "HTTP 429 TOO MANY REQUESTS" if status_code == 429 else "HTTP 403 FORBIDDEN"

    page = f"""<!DOCTYPE html>
<html lang="vi">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>{badge_label} - [SHIELD] WAF</title>
  <style>
    :root {{
      --bg: #070b14;
      --card: #0f172a;
      --border: rgba(248, 113, 113, 0.35);
      --text: #f1f5f9;
      --muted: #94a3b8;
      --danger: #f87171;
      --danger-bg: rgba(239, 68, 68, 0.14);
      --accent: #38bdf8;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      min-height: 100vh;
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 24px;
      background: radial-gradient(circle at top, #1e1b4b 0%, var(--bg) 55%);
      color: var(--text);
      font-family: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
    }}
    .card {{
      width: 100%;
      max-width: 720px;
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 16px;
      padding: 28px 32px;
      box-shadow: 0 24px 60px rgba(0, 0, 0, 0.55);
    }}
    .badge {{
      display: inline-flex;
      align-items: center;
      gap: 8px;
      padding: 6px 12px;
      border-radius: 999px;
      background: var(--danger-bg);
      border: 1px solid var(--border);
      color: var(--danger);
      font-size: 12px;
      font-weight: 700;
      letter-spacing: 0.05em;
    }}
    h1 {{
      margin: 16px 0 6px;
      font-size: 24px;
      line-height: 1.3;
    }}
    .subtitle {{
      margin: 0 0 22px;
      color: var(--muted);
      font-size: 14px;
    }}
    .grid {{
      display: grid;
      grid-template-columns: repeat(2, minmax(0, 1fr));
      gap: 12px;
      margin-bottom: 18px;
    }}
    @media (max-width: 600px) {{
      .grid {{ grid-template-columns: 1fr; }}
    }}
    .item {{
      background: rgba(15, 23, 42, 0.7);
      border: 1px solid rgba(148, 163, 184, 0.16);
      border-radius: 10px;
      padding: 12px 14px;
    }}
    .item.full {{ grid-column: 1 / -1; }}
    .label {{
      font-size: 11px;
      text-transform: uppercase;
      letter-spacing: 0.06em;
      color: var(--muted);
      margin-bottom: 4px;
    }}
    .value {{
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 13px;
      color: var(--text);
      word-break: break-word;
    }}
    .value.danger {{ color: var(--danger); font-weight: 700; }}
    .actions {{
      display: flex;
      flex-wrap: wrap;
      gap: 12px;
      margin-top: 22px;
    }}
    .btn {{
      display: inline-flex;
      align-items: center;
      justify-content: center;
      padding: 10px 18px;
      border-radius: 10px;
      font-size: 14px;
      font-weight: 600;
      text-decoration: none;
      cursor: pointer;
      border: 1px solid rgba(148, 163, 184, 0.25);
      background: rgba(30, 41, 59, 0.85);
      color: var(--text);
    }}
    .btn-primary {{
      background: #dc2626;
      border-color: #ef4444;
      color: #fff;
    }}
  </style>
</head>
<body>
  <main class="card">
    <span class="badge">🛡️ {badge_label}</span>
    <h1>Yêu cầu đã bị chặn bởi [SHIELD] WAF</h1>
    <p class="subtitle">{safe_title} — Access blocked by Web API Security Platform.</p>
    <section class="grid">
      <div class="item">
        <div class="label">Attack Type</div>
        <div class="value danger">{safe_attack}</div>
      </div>
      <div class="item">
        <div class="label">Risk Score</div>
        <div class="value danger">{risk_score:.1f} / 100</div>
      </div>
      <div class="item">
        <div class="label">Matched Rules</div>
        <div class="value">{safe_rules}</div>
      </div>
      <div class="item">
        <div class="label">Request ID</div>
        <div class="value">{safe_req_id}</div>
      </div>
      <div class="item full">
        <div class="label">Blocked Path</div>
        <div class="value">{safe_path}</div>
      </div>
      <div class="item full">
        <div class="label">Reason</div>
        <div class="value">{safe_reason}</div>
      </div>
    </section>
    <div class="actions">
      <button type="button" class="btn btn-primary" onclick="if (history.length > 1) {{ history.back(); }} else {{ window.location.href = '/'; }}">← Quay lại Bookie</button>
      <a class="btn" href="/">Trang chủ Bookie</a>
    </div>
  </main>
</body>
</html>"""
    return page.encode("utf-8")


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
    client_ip = request.client.host if request.client else "127.0.0.1"
    user_agent = request.headers.get("user-agent")
    req_headers_dict = dict(request.headers)
    db_bind = engine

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

    # 2. Check active runtime WAF Mode via RAM TTL cache off event loop (PERF-PBL6-001)
    active_waf_mode = await anyio.to_thread.run_sync(_resolve_active_waf_mode, db_bind, settings)

    # 3. Extract session_id unconditionally & apply Sliding Window Rate Limiting
    session_id = None
    auth_header = request.headers.get("authorization", "")
    if auth_header.lower().startswith("bearer "):
        bearer_token = auth_header[7:].strip()
        if bearer_token:
            session_id = hashlib.sha256(bearer_token.encode("utf-8")).hexdigest()[:16]
    if not session_id:
        session_id = request.cookies.get("session_id") or request.cookies.get("token")

    rate_limit_result = None
    pending_rate_limit_kwargs: dict[str, Any] | None = None
    if active_waf_mode != "OFF" and settings.rate_limit_enabled:
        rate_limit_result = rate_limiter.check_rate_limit(
            client_ip=client_ip,
            path=path_norm,
            session_id=session_id,
            user_agent=user_agent,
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
                background_tasks.add_task(
                    _persist_background_logs,
                    db_bind,
                    rate_limit_kwargs={
                        "request_id": request_id,
                        "client_ip": client_ip,
                        "scope": rate_limit_result.scope,
                        "current_count": rate_limit_result.current_count,
                        "limit": rate_limit_result.limit,
                        "retry_after": rate_limit_result.retry_after,
                        "action": "RATE_LIMIT",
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
                    },
                )

                rl_headers = {
                    "Retry-After": str(rate_limit_result.retry_after),
                    "X-RateLimit-Limit": str(rate_limit_result.limit),
                    "X-RateLimit-Remaining": "0",
                    "X-RateLimit-Reset": str(rate_limit_result.retry_after),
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
            background_tasks.add_task(
                _persist_background_logs,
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
                    "details_extra": {
                        "decision": "BLOCK",
                        "reason": "Request payload violated OpenAPI schema contract (schema_strict_mode active)",
                        "api_protocol": api_protocol.value,
                        "schema_violations": violation_details,
                    },
                    "attack_type_override": "SCHEMA_VIOLATION",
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
        logger.warning(
            f"Rule engine inspection failed for request [{request_id}]. Applying fail-closed risk penalty: +25.0"
        )
        risk_breakdown.weighted_score = min(
            100.0,
            round(risk_breakdown.weighted_score + 25.0, 2),
        )

    has_penalty_violations = any(v.is_penalty for v in schema_violations)
    if settings.schema_validation_enabled and has_penalty_violations:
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
    detection_kwargs: dict[str, Any] | None = None
    dlp_kwargs: dict[str, Any] | None = None
    record_security_event = (
        (detection_result and (detection_result.is_attack or decision.action != PolicyAction.ALLOW))
        or bool(settings.schema_validation_enabled and has_penalty_violations)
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
            if settings.schema_validation_enabled and has_penalty_violations:
                override_type = "SCHEMA_VIOLATION"
            elif not ml_is_available:
                override_type = "ML_UNAVAILABLE"

        detection_kwargs = {
            "request_id": request_id,
            "client_ip": client_ip,
            "detection_result": detection_result,
            "action": action_label,
            "risk_score": decision.risk_score,
            "ml_score": risk_breakdown.ml_score,
            "anomaly_score": risk_breakdown.anomaly_score,
            "details_extra": {
                "decision": decision.action.value,
                "reason": decision.reason,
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
            },
            "attack_type_override": override_type,
        }

    # 9. Enforcement: Block with 403 Forbidden, rate limit with 429, or forward to upstream
    if decision.is_blocked:
        if detection_result.attack_families:
            primary_family = detection_result.attack_families[0].value
        elif anomaly_result and anomaly_result.is_anomaly:
            primary_family = "ANOMALY_ZERO_DAY"
        elif ml_result and ml_result.is_attack:
            primary_family = ml_result.attack_type
        else:
            primary_family = "UNKNOWN"
        is_html = _is_browser_html_request(request)
        if is_html:
            block_content = _render_waf_block_html(
                status_code=403,
                title="Forbidden by Web Application Firewall",
                attack_type=primary_family if getattr(settings, "expose_debug_headers", False) else "SECURITY_POLICY",
                risk_score=decision.risk_score if getattr(settings, "expose_debug_headers", False) else 0.0,
                matched_rules=[m.rule_id for m in detection_result.matches] if getattr(settings, "expose_debug_headers", False) else [],
                request_id=request_id,
                reason=decision.reason if getattr(settings, "expose_debug_headers", False) else "Request blocked by Web Application Firewall policy.",
                path_display=path_norm,
            )
        else:
            block_payload: dict[str, Any] = {
                "type": "https://api.bookie.local/errors/waf-forbidden",
                "title": "Forbidden by Web Application Firewall",
                "blocked": True,
                "status": 403,
                "error": "WAF_ACCESS_DENIED",
                "message": "Access blocked by [SHIELD] Web API Security Platform (WAF).",
                "request_id": request_id,
            }
            if getattr(settings, "expose_debug_headers", False):
                block_payload.update({
                    "detail": decision.reason,
                    "instance": f"/api/proxy/{path}",
                    "decision": decision.action.value,
                    "action": "BLOCKED",
                    "attack_type": primary_family,
                    "risk_score": decision.risk_score,
                    "threat_score": decision.risk_score,
                    "matched_rules": [m.rule_id for m in detection_result.matches],
                    "breakdown": risk_breakdown.to_dict(),
                    "reason": decision.reason,
                })
            block_content = json.dumps(block_payload).encode("utf-8")

        block_headers: dict[str, str] = {"X-Request-ID": request_id}
        _attach_debug_waf_headers(
            block_headers,
            settings=settings,
            action_label="BLOCKED",
            decision_action=decision.action.value,
            risk_score=decision.risk_score,
            rule_score=rule_score,
            active_waf_mode=active_waf_mode,
            api_protocol=api_protocol,
            ml_result=ml_result,
            anomaly_result=anomaly_result,
        )

        response = Response(
            content=block_content,
            status_code=403,
            media_type="text/html; charset=utf-8" if is_html else "application/json",
            headers=block_headers,
        )
        latency_ms = round((time.perf_counter() - req_start) * 1000.0, 3)
        response_size = len(block_content)
    elif decision.is_rate_limited:
        risk_rl_result = rate_limiter.check_rate_limit(
            client_ip=client_ip,
            path=path_norm,
            session_id=session_id,
            user_agent=user_agent,
            risk_penalty=True,
        )
        retry_after_sec = risk_rl_result.retry_after if risk_rl_result.is_limited else 60
        quota_limit = risk_rl_result.limit
        quota_current = risk_rl_result.current_count
        is_html = _is_browser_html_request(request)
        debug_exposed = bool(getattr(settings, "expose_debug_headers", False))
        rate_limit_detail = (
            f"Request throttled due to elevated risk score ({decision.risk_score:.1f}). "
            f"Quota restricted for scope '{risk_rl_result.scope}'. Please retry after {retry_after_sec} seconds."
        )
        if is_html:
            rate_limit_body = _render_waf_block_html(
                status_code=429,
                title="Too Many Requests: Elevated Risk Throttled",
                attack_type="RATE_LIMIT_THROTTLED",
                risk_score=decision.risk_score if debug_exposed else 0.0,
                matched_rules=[f"scope:{risk_rl_result.scope}"] if debug_exposed else [],
                request_id=request_id,
                reason=rate_limit_detail if debug_exposed else f"Request throttled. Please retry after {retry_after_sec}s.",
                path_display=path_norm,
            )
        else:
            risk_rl_payload: dict[str, Any] = {
                "type": "https://api.bookie.local/errors/risk-rate-limit-exceeded",
                "title": "Too Many Requests: Elevated Risk Throttled",
                "status": 429,
                "blocked": True,
                "error": "RISK_RATE_LIMIT_EXCEEDED",
                "message": "Elevated risk traffic throttled by [SHIELD] Multi-Tier Policy Engine.",
                "request_id": request_id,
                "retry_after": retry_after_sec,
            }
            if debug_exposed:
                risk_rl_payload.update({
                    "detail": rate_limit_detail,
                    "instance": f"/api/proxy/{path}",
                    "client_ip": client_ip,
                    "scope": risk_rl_result.scope,
                    "limit": quota_limit,
                    "current_count": quota_current,
                    "risk_score": decision.risk_score,
                })
            rate_limit_body = json.dumps(risk_rl_payload).encode("utf-8")

        risk_rl_headers = {
            "Retry-After": str(retry_after_sec),
            "X-RateLimit-Limit": str(quota_limit),
            "X-RateLimit-Remaining": "0",
            "X-RateLimit-Reset": str(retry_after_sec),
            "X-Request-ID": request_id,
        }
        if getattr(settings, "expose_debug_headers", False):
            risk_rl_headers.update({
                "X-WAF-Action": "RATE_LIMIT",
                "X-WAF-Decision": "RATE_LIMIT",
                "X-WAF-Risk-Score": str(decision.risk_score),
                "X-WAF-Mode": active_waf_mode,
                "X-WAF-API-Protocol": api_protocol.value,
            })
        response = Response(
            content=rate_limit_body,
            status_code=429,
            media_type="text/html; charset=utf-8" if is_html else "application/json",
            headers=risk_rl_headers,
        )
        latency_ms = round((time.perf_counter() - req_start) * 1000.0, 3)
        response_size = len(rate_limit_body)
    else:
        # Forward request to upstream target
        response, _upstream_ms, response_size = await proxy_service.forward(
            request=request,
            path=path,
            request_id=request_id,
            body_bytes=body_bytes,
        )
        # Outbound Response DLP Guard (OWASP API3:2023 Excessive Data Exposure)
        debug_exposed = bool(getattr(settings, "expose_debug_headers", False))
        if active_waf_mode != "OFF":
            dlp_res = await anyio.to_thread.run_sync(
                _response_dlp.inspect_and_redact,
                response.body,
                response.headers.get("content-type"),
                response.status_code,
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
                    },
                    "attack_type_override": AttackType.EXCESSIVE_DATA_EXPOSURE.value,
                }
                if detection_kwargs is None:
                    detection_kwargs = dlp_event_kwargs
                else:
                    dlp_kwargs = dlp_event_kwargs

        latency_ms = round((time.perf_counter() - req_start) * 1000.0, 3)
        if rate_limit_result:
            response.headers["X-RateLimit-Limit"] = str(rate_limit_result.limit)
            response.headers["X-RateLimit-Remaining"] = str(rate_limit_result.remaining)
            response.headers["X-RateLimit-Reset"] = str(rate_limit_result.retry_after)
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

    # 10. Offload SQLite persistence into FastAPI BackgroundTasks (PERF-PBL6-001)
    background_tasks.add_task(
        _persist_background_logs,
        db_bind,
        detection_kwargs=detection_kwargs,
        dlp_kwargs=dlp_kwargs,
        rate_limit_kwargs=pending_rate_limit_kwargs,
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
            "response_status": response.status_code,
            "response_time_ms": latency_ms,
            "response_size": response_size,
        },
    )

    return response


_STATIC_PASSTHROUGH_PATHS = (
    "/static/{asset_path:path}",
    "/media/{asset_path:path}",
    "/favicon.ico",
    "/robots.txt",
    "/manifest.json",
    "/service-worker.js",
)


async def _static_asset_passthrough(request: Request, asset_path: str = "") -> Response:
    """Forward static/PWA assets with path-traversal rejection and rate limiting."""
    raw_path = f"{request.url.path} {asset_path}".lower()
    if ".." in raw_path or "%2e" in raw_path or "\\" in raw_path or "%5c" in raw_path:
        return Response(
            content=json.dumps({"error": "INVALID_ASSET_PATH", "detail": "Path traversal tokens forbidden."}),
            status_code=400,
            media_type="application/json",
        )

    settings = get_settings()
    request_id = getattr(request.state, "request_id", None) or resolve_request_id(
        request.headers.get("x-request-id")
    )
    if settings.rate_limit_enabled and (await anyio.to_thread.run_sync(_resolve_active_waf_mode, engine, settings)) != "OFF":
        client_ip = request.client.host if request.client else "127.0.0.1"
        rl = get_rate_limiter(settings=settings).check_rate_limit(
            client_ip=client_ip,
            path=request.url.path,
            custom_limit=max(120, settings.rate_limit_per_minute * 3),
            user_agent=request.headers.get("user-agent"),
        )
        if rl.is_limited:
            return Response(
                content=json.dumps({"error": "RATE_LIMIT_EXCEEDED", "retry_after": rl.retry_after}),
                status_code=429,
                media_type="application/json",
                headers={"Retry-After": str(rl.retry_after), "X-Request-ID": request_id},
            )

    proxy_service = get_proxy_service(request=request, settings=settings)
    target_path = request.url.path.lstrip("/")
    response, _, _ = await proxy_service.forward(
        request=request,
        path=target_path,
        request_id=request_id,
        body_bytes=b"",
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

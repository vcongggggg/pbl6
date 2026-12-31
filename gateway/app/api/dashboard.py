import asyncio
import datetime
import json
import time
from typing import Any, Literal

import anyio
from fastapi import APIRouter, Body, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import case, func, or_
from sqlalchemy.orm import Session

from app.api.deps import require_admin
from app.core.config import Settings, get_settings
from app.db.models import AuditLog, RequestLog, SecurityEvent, UpstreamTarget, WafConfigModel
from app.db.session import get_db
from app.services.targets import (
    get_targets_cache_version,
    invalidate_targets_cache,
    validate_match_host,
    validate_target_base_url,
    validate_target_slug,
    validate_waf_mode_override,
)
from app.services.upstream_health import probe_upstream_health

router = APIRouter(
    prefix="/dashboard",
    tags=["Dashboard"],
    dependencies=[Depends(require_admin)],
)

# shortcut: process-local upstream probe cache; avoids probing upstream on every 2s poll, replace with shared store if horizontally scaled
_UPSTREAM_HEALTH_CACHE: dict[tuple[str, bool], tuple[float, str, float]] = {}
_UPSTREAM_HEALTH_TTL_SEC = 5.0
_LAST_DASHBOARD_TARGETS_VER = -1


def _utc_iso(ts: datetime.datetime | None) -> str:
    """Serialize naive UTC timestamps explicitly with 'Z' so browser JS converts to local timezone."""
    if ts is None:
        return ""
    raw = ts.isoformat()
    return raw if raw.endswith("Z") or "+" in raw else f"{raw}Z"


async def check_target_upstream(
    request: Request,
    target_url: str,
    *,
    skip_ssrf_recheck: bool | None = None,
) -> tuple[str, float]:
    """Helper to ping target upstream for latency and status with short TTL caching."""
    global _LAST_DASHBOARD_TARGETS_VER
    cur_ver = get_targets_cache_version()
    if cur_ver != _LAST_DASHBOARD_TARGETS_VER:
        _UPSTREAM_HEALTH_CACHE.clear()
        _LAST_DASHBOARD_TARGETS_VER = cur_ver

    cache_key = (target_url, bool(skip_ssrf_recheck))
    is_test = get_settings().app_env == "test"
    if not is_test:
        cached = _UPSTREAM_HEALTH_CACHE.get(cache_key)
        if cached is not None and (time.monotonic() - cached[0]) < _UPSTREAM_HEALTH_TTL_SEC:
            return (cached[1], cached[2])

    probe = await probe_upstream_health(
        request,
        target_url,
        timeout=2.0,
        skip_ssrf_recheck=skip_ssrf_recheck,
    )
    latency = round(probe.latency_ms, 1)
    if not probe.reachable:
        status_label = "unreachable"
    elif probe.upstream_status is not None and probe.upstream_status < 500:
        status_label = "ok"
    else:
        status_label = "degraded"

    if not is_test:
        _UPSTREAM_HEALTH_CACHE[cache_key] = (time.monotonic(), status_label, latency)
    return (status_label, latency)


def _normalize_target_filter(target: str | None) -> str | None:
    if not target:
        return None
    cleaned = target.strip().lower()
    if not cleaned or cleaned == "all":
        return None
    return cleaned


def _apply_target_col_filter(query: Any, col: Any, target_norm: str | None) -> Any:
    if target_norm is None:
        return query
    if target_norm == "default":
        return query.filter(or_(col == "default", col.is_(None)))
    return query.filter(col == target_norm)


def _compute_dashboard_stats_sync(
    db: Session,
    settings: Settings,
    target: str | None = None,
) -> dict[str, Any]:
    """Executes blocking SQLite telemetry aggregations off the asyncio event loop (A-06)."""
    target_norm = _normalize_target_filter(target)

    req_base = _apply_target_col_filter(db.query(RequestLog), RequestLog.target_slug, target_norm)
    total_requests = req_base.count()

    ev_agg_query = _apply_target_col_filter(
        db.query(
            func.count(SecurityEvent.id),
            func.avg(SecurityEvent.rule_score),
            func.avg(SecurityEvent.risk_score),
            func.sum(case((SecurityEvent.action.in_(["BLOCK", "BLOCKED"]), 1), else_=0)),
            func.sum(case((SecurityEvent.action.in_(["RATE_LIMIT", "RATE_LIMITED"]), 1), else_=0)),
            func.sum(case((SecurityEvent.action.in_(["MONITOR", "DETECTED"]), 1), else_=0)),
        ),
        SecurityEvent.target_slug,
        target_norm,
    )
    event_agg = ev_agg_query.one()

    attacks_detected = int(event_agg[0] or 0)
    attack_request_ids = _apply_target_col_filter(
        db.query(SecurityEvent.request_id), SecurityEvent.target_slug, target_norm
    ).distinct()
    safe_requests = (
        _apply_target_col_filter(
            db.query(func.count(RequestLog.id)), RequestLog.target_slug, target_norm
        )
        .filter(~RequestLog.request_id.in_(attack_request_ids))
        .scalar()
        or 0
    )

    safe_request_rate = (
        round((safe_requests / total_requests) * 100, 1) if total_requests > 0 else 100.0
    )

    avg_threat_score = float(event_agg[1] or 0.0)
    avg_risk_score = float(event_agg[2] or 0.0)

    blocked_count = int(event_agg[3] or 0)
    rate_limited_count = int(event_agg[4] or 0)
    monitored_count = int(event_agg[5] or 0)

    attack_counts = (
        _apply_target_col_filter(
            db.query(SecurityEvent.attack_type, func.count(SecurityEvent.id)),
            SecurityEvent.target_slug,
            target_norm,
        )
        .group_by(SecurityEvent.attack_type)
        .all()
    )
    family_counts = {str(k): int(v) for k, v in attack_counts}

    now = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
    cutoff_60s = now - datetime.timedelta(seconds=60)
    req_count_60s = (
        _apply_target_col_filter(
            db.query(func.count(RequestLog.id)), RequestLog.target_slug, target_norm
        )
        .filter(RequestLog.timestamp >= cutoff_60s)
        .scalar()
        or 0
    )
    current_rps = round(req_count_60s / 60.0, 2)

    active_waf_mode = settings.waf_mode
    try:
        cfg = db.query(WafConfigModel).filter(WafConfigModel.key == "waf_mode").first()
        if cfg and cfg.value:
            active_waf_mode = cfg.value
    except Exception:
        pass

    resolved_target_url = settings.target_api_url
    resolved_target_slug = "default"
    resolved_target_enabled = True
    resolved_target_known = True
    resolved_target_is_env_default = True
    target_waf_mode_override: str | None = None
    try:
        if target_norm:
            t_row = db.query(UpstreamTarget).filter(UpstreamTarget.slug == target_norm).first()
            if t_row:
                resolved_target_url = t_row.base_url
                resolved_target_slug = t_row.slug
                resolved_target_enabled = bool(t_row.enabled)
                resolved_target_is_env_default = False
                target_waf_mode_override = t_row.waf_mode_override
            elif target_norm != "default":
                resolved_target_url = ""
                resolved_target_slug = target_norm
                resolved_target_enabled = False
                resolved_target_known = False
                resolved_target_is_env_default = False
        else:
            def_row = (
                db.query(UpstreamTarget)
                .filter(UpstreamTarget.enabled.is_(True), UpstreamTarget.is_default.is_(True))
                .first()
            )
            if def_row:
                resolved_target_url = def_row.base_url
                resolved_target_slug = def_row.slug
                resolved_target_is_env_default = False
                target_waf_mode_override = def_row.waf_mode_override
    except Exception:
        pass

    return {
        "total_requests": total_requests,
        "attacks_detected": attacks_detected,
        "safe_requests": safe_requests,
        "safe_request_rate": safe_request_rate,
        "avg_threat_score": round(float(avg_threat_score), 1),
        "avg_risk_score": round(float(avg_risk_score), 1),
        "blocked_count": blocked_count,
        "rate_limited_count": rate_limited_count,
        "monitored_count": monitored_count,
        "family_counts": family_counts,
        "target_url": resolved_target_url,
        "target_slug": resolved_target_slug,
        "target_enabled": resolved_target_enabled,
        "target_known": resolved_target_known,
        "target_is_env_default": resolved_target_is_env_default,
        "waf_mode": active_waf_mode,
        "target_waf_mode_override": target_waf_mode_override,
        "current_rps": current_rps,
        "active_phase": "Phase 2 & Phase 7/8 (Rule + ML + Rate Limiting Active)",
    }


@router.get("/stats", summary="Get aggregated dashboard metrics")
async def get_dashboard_stats(
    request: Request,
    target: str | None = Query(default=None),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    """Computes genuine real-time telemetry metrics and security KPIs directly from SQLite tables (NIST SP 800-137 & ISO/IEC 27004)."""
    stats_sync = await anyio.to_thread.run_sync(
        _compute_dashboard_stats_sync, db, settings, target
    )

    is_target_known = bool(stats_sync.pop("target_known", True))
    is_target_enabled = bool(stats_sync.pop("target_enabled", True))
    is_env_default = bool(stats_sync.pop("target_is_env_default", False))
    if not is_target_known:
        stats_sync["target_status"] = "unknown"
        stats_sync["target_latency_ms"] = 0.0
        return stats_sync
    if not is_target_enabled:
        stats_sync["target_status"] = "disabled"
        stats_sync["target_latency_ms"] = 0.0
        return stats_sync

    # Ping resolved target upstream asynchronously
    probe_url = str(stats_sync.get("target_url") or settings.target_api_url).rstrip("/")
    target_status, target_latency_ms = await check_target_upstream(
        request, probe_url, skip_ssrf_recheck=is_env_default
    )

    stats_sync["target_status"] = target_status
    stats_sync["target_latency_ms"] = target_latency_ms
    return stats_sync


@router.get("/events", summary="Get paginated security events")
def get_dashboard_events(
    db: Session = Depends(get_db),
    page: int = Query(1, ge=1),
    limit: int = Query(10, ge=1, le=100),
    severity: str | None = None,
    attack_type: str | None = None,
    q: str | None = None,
    target: str | None = None,
) -> dict[str, Any]:
    """Returns genuine security detection incidents with filtering and pagination."""
    target_norm = _normalize_target_filter(target)
    query = _apply_target_col_filter(
        db.query(SecurityEvent), SecurityEvent.target_slug, target_norm
    )

    if severity and severity.upper() != "ALL":
        query = query.filter(SecurityEvent.severity == severity.upper())

    if attack_type and attack_type.upper() != "ALL":
        query = query.filter(SecurityEvent.attack_type == attack_type.upper())

    if q and q.strip():
        search_term = f"%{q.strip()}%"
        query = query.filter(
            (SecurityEvent.client_ip.ilike(search_term))
            | (SecurityEvent.request_id.ilike(search_term))
        )

    total = query.count()
    events = (
        query.order_by(SecurityEvent.timestamp.desc())
        .offset((page - 1) * limit)
        .limit(limit)
        .all()
    )

    req_ids = list({ev.request_id for ev in events if ev.request_id})
    req_meta_by_id: dict[str, tuple[str | None, str | None]] = {}
    if req_ids:
        req_rows = (
            db.query(
                RequestLog.request_id,
                RequestLog.method,
                RequestLog.path,
                RequestLog.query_params,
                RequestLog.url,
            )
            .filter(RequestLog.request_id.in_(req_ids))
            .all()
        )
        for r_id, r_method, r_path, r_query, r_url in req_rows:
            base = (r_path or r_url or "").strip()
            q_str = (r_query or "").strip()
            display_url = f"{base}?{q_str}" if (base and q_str and "?" not in base) else (base or None)
            req_meta_by_id.setdefault(str(r_id), (r_method, display_url))

    items = []
    for ev in events:
        details_obj = {}
        if ev.details:
            try:
                details_obj = json.loads(ev.details)
            except Exception:
                details_obj = {"raw": ev.details}

        # Extract primary rule match info or map a meaningful non-rule guard identifier
        _FALLBACK_RULE_META = {
            "EXCESSIVE_DATA_EXPOSURE": ("DLP-RESP", "response"),
            "BOLA_IDOR": ("BOLA-GUARD", "path"),
            "RATE_LIMIT_EXCEEDED": ("RATE-LIMIT", "rate_limit"),
            "SCHEMA_VIOLATION": ("SCHEMA-GUARD", "schema"),
            "ANOMALY_ZERO_DAY": ("ML-IF", "request"),
            "SUSPICIOUS_ANOMALY": ("ML-IF", "request"),
            "ML_PREDICTED_ATTACK": ("ML-XGB", "request"),
        }
        default_rule_id, default_location = _FALLBACK_RULE_META.get(
            ev.attack_type, ("WAF-POLICY", "request")
        )
        rule_id = default_rule_id
        location = default_location
        rule_name = ev.attack_type
        evidence_snippet = ""

        rule_matches = details_obj.get("rule_matches") or details_obj.get("matches") or []
        if rule_matches and isinstance(rule_matches, list):
            first_match = rule_matches[0]
            rule_id = first_match.get("rule_id") or default_rule_id
            location = first_match.get("location") or default_location
            rule_name = first_match.get("name") or first_match.get("description", ev.attack_type)
            evidence_snippet = first_match.get("evidence") or first_match.get("raw_input", "")

        req_method, req_url = req_meta_by_id.get(ev.request_id, (None, None))
        items.append({
            "event_id": ev.event_id,
            "request_id": ev.request_id,
            "timestamp": _utc_iso(ev.timestamp),
            "client_ip": ev.client_ip,
            "attack_type": ev.attack_type,
            "severity": ev.severity,
            "action": ev.action,
            "risk_score": ev.risk_score or 0.0,
            "rule_score": ev.rule_score or 0.0,
            "ml_score": ev.ml_score,
            "anomaly_score": ev.anomaly_score,
            "rule_id": rule_id,
            "rule_name": rule_name,
            "location": location,
            "evidence": evidence_snippet,
            "request_method": req_method,
            "request_url": req_url,
            "target_slug": ev.target_slug or "default",
            "details": details_obj,
        })

    return {
        "items": items,
        "total": total,
        "page": page,
        "limit": limit,
    }


@router.get("/timeline", summary="Get timeline traffic vs attacks data")
def get_dashboard_timeline(
    db: Session = Depends(get_db),
    minutes: int = Query(30, ge=5, le=1440),
    target: str | None = None,
) -> list[dict[str, Any]]:
    """Gathers real-time request and attack volumes grouped into time buckets."""
    target_norm = _normalize_target_filter(target)
    now = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
    cutoff = now - datetime.timedelta(minutes=minutes)

    # Fetch request counts grouped by minute (using YYYY-MM-DD HH:MM to maintain chronological sort across midnight)
    req_rows = (
        _apply_target_col_filter(
            db.query(
                func.strftime("%Y-%m-%d %H:%M", RequestLog.timestamp).label("minute"),
                func.count(RequestLog.id).label("cnt"),
            ),
            RequestLog.target_slug,
            target_norm,
        )
        .filter(RequestLog.timestamp >= cutoff)
        .group_by("minute")
        .order_by("minute")
        .all()
    )
    req_dict = {str(r.minute): int(r.cnt) for r in req_rows}

    # Fetch attack counts grouped by minute
    sec_rows = (
        _apply_target_col_filter(
            db.query(
                func.strftime("%Y-%m-%d %H:%M", SecurityEvent.timestamp).label("minute"),
                func.count(SecurityEvent.id).label("cnt"),
            ),
            SecurityEvent.target_slug,
            target_norm,
        )
        .filter(SecurityEvent.timestamp >= cutoff)
        .group_by("minute")
        .order_by("minute")
        .all()
    )
    sec_dict = {str(r.minute): int(r.cnt) for r in sec_rows}

    # If no data in the time window, return an empty list; otherwise zero-fill 1-minute buckets continuously.
    all_keys = sorted(set(list(req_dict.keys()) + list(sec_dict.keys())))
    if not all_keys:
        return []

    first_dt = datetime.datetime.strptime(all_keys[0], "%Y-%m-%d %H:%M")
    last_dt = datetime.datetime.strptime(all_keys[-1], "%Y-%m-%d %H:%M")
    now_min = now.replace(second=0, microsecond=0)
    cutoff_min = cutoff.replace(second=0, microsecond=0)
    start_dt = max(
        cutoff_min,
        min(first_dt, now_min - datetime.timedelta(minutes=min(minutes - 1, 14))),
    )
    end_dt = max(now_min, last_dt)

    timeline = []
    cur_dt = start_dt
    while cur_dt <= end_dt:
        k = cur_dt.strftime("%Y-%m-%d %H:%M")
        total = req_dict.get(k, 0)
        attacks = sec_dict.get(k, 0)
        benign = max(0, total - attacks)
        timeline.append({
            "time": cur_dt.strftime("%H:%M"),
            "bucket": k,
            "total_traffic": total,
            "benign_traffic": benign,
            "attacks": attacks,
        })
        cur_dt += datetime.timedelta(minutes=1)

    return timeline


_CORE_DISTRIBUTION_SPECS: list[tuple[str, str, str]] = [
    ("SQL_INJECTION", "SQL Injection", "#3b82f6"),
    ("XSS", "XSS", "#f43f5e"),
    ("PATH_TRAVERSAL", "Path Traversal", "#10b981"),
    ("COMMAND_INJECTION", "Command Injection", "#f59e0b"),
]
_DYNAMIC_DISTRIBUTION_COLORS: tuple[str, ...] = (
    "#8b5cf6",
    "#06b6d4",
    "#ec4899",
    "#6366f1",
    "#14b8a6",
    "#f97316",
    "#84cc16",
    "#eab308",
)


@router.get("/distribution", summary="Get attack family distribution")
def get_dashboard_distribution(
    db: Session = Depends(get_db),
    target: str | None = None,
) -> list[dict[str, Any]]:
    """Calculates percentage distribution dynamically across all recorded attack types."""
    target_norm = _normalize_target_filter(target)
    rows = (
        _apply_target_col_filter(
            db.query(SecurityEvent.attack_type, func.count(SecurityEvent.id)),
            SecurityEvent.target_slug,
            target_norm,
        )
        .group_by(SecurityEvent.attack_type)
        .all()
    )

    total_attacks = sum(int(v) for _, v in rows)
    counts = {str(k): int(v) for k, v in rows if k}
    core_keys = {k for k, _, _ in _CORE_DISTRIBUTION_SPECS}

    result: list[dict[str, Any]] = []
    for key, label, color in _CORE_DISTRIBUTION_SPECS:
        cnt = counts.get(key, 0)
        pct = round((cnt / total_attacks) * 100, 1) if total_attacks > 0 else 0.0
        result.append({
            "name": label,
            "key": key,
            "count": cnt,
            "percentage": pct,
            "color": color,
        })

    extra_items = sorted(
        ((k, v) for k, v in counts.items() if k not in core_keys and v > 0),
        key=lambda item: (-item[1], item[0]),
    )
    for idx, (key, cnt) in enumerate(extra_items):
        label = key.replace("_", " ").title()
        color = _DYNAMIC_DISTRIBUTION_COLORS[idx % len(_DYNAMIC_DISTRIBUTION_COLORS)]
        pct = round((cnt / total_attacks) * 100, 1) if total_attacks > 0 else 0.0
        result.append({
            "name": label,
            "key": key,
            "count": cnt,
            "percentage": pct,
            "color": color,
        })

    return result


@router.post("/reset-demo", summary="Reset lab demonstration records")
def reset_demo_data(db: Session = Depends(get_db)) -> dict[str, str]:
    """Cleans test records from SQLite database to prepare for a fresh presentation."""
    from app.api.proxy import flush_background_logs, invalidate_waf_mode_cache
    from app.db.models import AuditLog

    # Flush the background SQLite writer FIRST: queued-but-unwritten
    # SecurityEvent/RequestLog rows landing after the DELETE below would
    # otherwise resurrect rows in the supposedly clean demo.
    flush_background_logs(timeout=2.0)

    prev_events = db.query(func.count(SecurityEvent.id)).scalar() or 0
    prev_requests = db.query(func.count(RequestLog.id)).scalar() or 0
    db.query(SecurityEvent).delete()
    db.query(RequestLog).delete()
    db.add(
        AuditLog(
            actor="admin",
            action="RESET_DEMO",
            key="demo_data",
            old_value=f"events={prev_events},requests={prev_requests}",
            new_value="events=0,requests=0",
        )
    )
    db.commit()
    invalidate_waf_mode_cache()
    invalidate_targets_cache()
    return {
        "status": "ok",
        "message": "Security events and request logs reset successfully for clean demonstration.",
    }


class ToggleWafModeRequest(BaseModel):
    mode: str | None = Field(
        default=None,
        description="Optional explicit mode: MONITOR_ONLY, ACTIVE_BLOCKING, or OFF. Omit to toggle.",
    )
    waf_mode: str | None = Field(
        default=None,
        description="Backward-compatible alias for mode.",
    )


@router.post("/toggle-waf-mode", summary="Toggle or set WAF mode between MONITOR_ONLY and ACTIVE_BLOCKING")
def toggle_waf_mode_endpoint(
    payload: ToggleWafModeRequest | None = Body(default=None),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    """Toggles or explicitly sets runtime WAF operational mode (MONITOR_ONLY / ACTIVE_BLOCKING / OFF)."""
    from app.api.proxy import invalidate_waf_mode_cache
    from app.db.models import AuditLog

    cfg = db.query(WafConfigModel).filter(WafConfigModel.key == "waf_mode").first()
    current_mode = cfg.value if (cfg and cfg.value) else settings.waf_mode

    requested_raw = None
    if payload is not None:
        requested_raw = payload.mode or payload.waf_mode

    if requested_raw:
        normalized = requested_raw.strip().upper()
        if normalized == "ACTIVE_BLOCK":
            normalized = "ACTIVE_BLOCKING"
        if normalized not in ("MONITOR_ONLY", "ACTIVE_BLOCKING", "OFF"):
            raise HTTPException(
                status_code=422,
                detail=f"Invalid waf_mode '{requested_raw}'. Expected MONITOR_ONLY, ACTIVE_BLOCKING, or OFF.",
            )
        new_mode = normalized
    else:
        new_mode = "ACTIVE_BLOCKING" if current_mode == "MONITOR_ONLY" else "MONITOR_ONLY"

    if cfg:
        cfg.value = new_mode
    else:
        cfg = WafConfigModel(key="waf_mode", value=new_mode)
        db.add(cfg)
    db.add(
        AuditLog(
            actor="admin",
            action="TOGGLE_WAF_MODE",
            key="waf_mode",
            old_value=current_mode,
            new_value=new_mode,
        )
    )
    db.commit()
    invalidate_waf_mode_cache()

    return {
        "status": "success",
        "waf_mode": new_mode,
        "message": f"Chế độ WAF đã chuyển sang [{new_mode}] thành công!",
    }




@router.get("/sessions", summary="Get aggregated attack sessions correlated by kill chain")
def get_attack_sessions(
    db: Session = Depends(get_db),
    page: int = Query(1, ge=1),
    limit: int = Query(10, ge=1, le=50),
    client_ip: str | None = None,
    stage: str | None = None,
    target: str | None = None,
) -> dict[str, Any]:
    """Returns aggregated attack sessions correlated across time windows and kill-chain stages (Master Plan B4)."""
    target_norm = _normalize_target_filter(target)
    base_query = _apply_target_col_filter(
        db.query(SecurityEvent).filter(SecurityEvent.session_id.isnot(None)),
        SecurityEvent.target_slug,
        target_norm,
    )

    if client_ip and client_ip.strip():
        base_query = base_query.filter(SecurityEvent.client_ip == client_ip.strip())

    if stage and stage.strip() and stage.upper() != "ALL":
        base_query = base_query.filter(SecurityEvent.kill_chain_stage == stage.strip().upper())

    # Get distinct session IDs ordered by latest activity
    session_rows = (
        base_query.with_entities(
            SecurityEvent.session_id,
            SecurityEvent.client_ip,
            func.min(SecurityEvent.timestamp).label("start_time"),
            func.max(SecurityEvent.timestamp).label("end_time"),
            func.count(SecurityEvent.id).label("total_events"),
            func.max(SecurityEvent.risk_score).label("max_risk"),
        )
        .group_by(SecurityEvent.session_id, SecurityEvent.client_ip)
        .order_by(func.max(SecurityEvent.timestamp).desc())
        .offset((page - 1) * limit)
        .limit(limit)
        .all()
    )

    total_sessions_count = (
        base_query.with_entities(SecurityEvent.session_id)
        .distinct()
        .count()
    )

    # Batch-fetch matching session events (summary columns only; omit multi-KB details JSON)
    session_ids = [row.session_id for row in session_rows if row.session_id]
    events_query = (
        db.query(
            SecurityEvent.session_id,
            SecurityEvent.event_id,
            SecurityEvent.request_id,
            SecurityEvent.timestamp,
            SecurityEvent.attack_type,
            SecurityEvent.severity,
            SecurityEvent.action,
            SecurityEvent.risk_score,
            SecurityEvent.kill_chain_stage,
        )
        .filter(SecurityEvent.session_id.in_(session_ids))
    )
    if client_ip and client_ip.strip():
        events_query = events_query.filter(SecurityEvent.client_ip == client_ip.strip())
    if stage and stage.strip() and stage.upper() != "ALL":
        events_query = events_query.filter(SecurityEvent.kill_chain_stage == stage.strip().upper())
    events_query = _apply_target_col_filter(
        events_query, SecurityEvent.target_slug, target_norm
    )

    all_events = (
        events_query.order_by(SecurityEvent.timestamp.asc()).all()
    ) if session_ids else []

    events_by_session: dict[str, list[Any]] = {}
    for ev in all_events:
        if ev.session_id:
            events_by_session.setdefault(ev.session_id, []).append(ev)

    max_session_events = 50
    items = []
    for row in session_rows:
        sess_id = row.session_id
        sess_events = events_by_session.get(sess_id, [])

        stages_seen = []
        attack_types_seen = set()
        has_blocked = False

        for ev in sess_events:
            stage_name = ev.kill_chain_stage or "EXPLOITATION"
            if stage_name not in stages_seen:
                stages_seen.append(stage_name)
            attack_types_seen.add(ev.attack_type)
            if ev.action in ("BLOCK", "BLOCKED"):
                has_blocked = True

        event_summaries = [
            {
                "event_id": ev.event_id,
                "request_id": ev.request_id,
                "timestamp": _utc_iso(ev.timestamp),
                "attack_type": ev.attack_type,
                "severity": ev.severity,
                "action": ev.action,
                "risk_score": ev.risk_score if ev.risk_score is not None else 0.0,
                "kill_chain_stage": ev.kill_chain_stage or "EXPLOITATION",
            }
            for ev in sess_events[-max_session_events:]
        ]

        duration_sec = 0.0
        if row.start_time and row.end_time:
            duration_sec = max(0.0, (row.end_time - row.start_time).total_seconds())

        items.append({
            "session_id": sess_id,
            "client_ip": row.client_ip,
            "start_time": _utc_iso(row.start_time) or None,
            "end_time": _utc_iso(row.end_time) or None,
            "duration_seconds": round(duration_sec, 1),
            "total_events": row.total_events,
            "max_risk_score": row.max_risk or 0.0,
            "kill_chain_stages": stages_seen,
            "attack_types": sorted(list(attack_types_seen)),
            "has_blocked": has_blocked,
            "events": event_summaries,
        })

    return {
        "total": total_sessions_count,
        "page": page,
        "limit": limit,
        "items": items,
    }


class ManageTargetRequest(BaseModel):
    action: Literal[
        "create",
        "update",
        "delete",
        "set_default",
        "clear_default",
        "toggle_enabled",
    ]
    slug: str = Field(..., min_length=1, max_length=64)
    name: str | None = Field(default=None, max_length=120)
    base_url: str | None = Field(default=None, max_length=512)
    match_host: str | None = Field(default=None, max_length=255)
    enabled: bool | None = None
    is_default: bool | None = None
    waf_mode_override: str | None = Field(default=None, max_length=32)
    schema_validation_enabled: bool | None = None


def _load_targets_overview_sync(db: Session, settings: Settings) -> list[dict[str, Any]]:
    rows = db.query(UpstreamTarget).order_by(UpstreamTarget.id.asc()).all()
    req_counts_raw = (
        db.query(
            func.coalesce(RequestLog.target_slug, "default"),
            func.count(RequestLog.id),
        )
        .group_by(func.coalesce(RequestLog.target_slug, "default"))
        .all()
    )
    req_counts = {str(k): int(v) for k, v in req_counts_raw}

    ev_counts_raw = (
        db.query(
            func.coalesce(SecurityEvent.target_slug, "default"),
            func.count(SecurityEvent.id),
        )
        .group_by(func.coalesce(SecurityEvent.target_slug, "default"))
        .all()
    )
    ev_counts = {str(k): int(v) for k, v in ev_counts_raw}

    has_db_default = any(r.enabled and r.is_default for r in rows)
    has_default_slug = any(r.slug == "default" for r in rows)

    items: list[dict[str, Any]] = []
    if not has_default_slug:
        items.append({
            "slug": "default",
            "name": "Primary Upstream (.env)",
            "base_url": settings.target_api_url.rstrip("/"),
            "match_host": None,
            "enabled": True,
            "is_default": not has_db_default,
            "waf_mode_override": None,
            "schema_validation_enabled": settings.schema_validation_enabled,
            "source": "env",
            "proxy_path": "/t/default",
            "total_requests": req_counts.get("default", 0),
            "attacks_detected": ev_counts.get("default", 0),
        })

    for r in rows:
        items.append({
            "slug": r.slug,
            "name": r.name,
            "base_url": r.base_url,
            "match_host": r.match_host,
            "enabled": bool(r.enabled),
            "is_default": bool(r.is_default),
            "waf_mode_override": r.waf_mode_override,
            "schema_validation_enabled": (
                settings.schema_validation_enabled
                if r.schema_validation_enabled is None
                else bool(r.schema_validation_enabled)
            ),
            "source": "db",
            "proxy_path": f"/t/{r.slug}",
            "total_requests": req_counts.get(r.slug, 0),
            "attacks_detected": ev_counts.get(r.slug, 0),
        })
    return items


@router.get("/targets", summary="List all protected upstream URLs and health status")
async def get_dashboard_targets(
    request: Request,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    """Returns all registered upstream targets with live reachability, latency, and telemetry counts."""
    items = await anyio.to_thread.run_sync(_load_targets_overview_sync, db, settings)

    async def _enrich_health(item: dict[str, Any]) -> dict[str, Any]:
        if not item.get("enabled", True):
            return {**item, "status": "disabled", "latency_ms": 0.0}
        status_label, latency_ms = await check_target_upstream(
            request,
            str(item["base_url"]).rstrip("/"),
            skip_ssrf_recheck=(item.get("source") == "env"),
        )
        return {**item, "status": status_label, "latency_ms": latency_ms}

    enriched = await asyncio.gather(*(_enrich_health(it) for it in items))
    return {"items": list(enriched), "total": len(enriched)}


@router.post("/targets", summary="Create, update, toggle, or delete protected upstream URLs")
def manage_dashboard_targets(
    payload: ManageTargetRequest,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    """Manages multi-target reverse proxy entries directly from the SOC Dashboard."""
    try:
        slug = validate_target_slug(payload.slug)
    except ValueError as err:
        raise HTTPException(status_code=422, detail=str(err)) from err

    act = payload.action
    existing = db.query(UpstreamTarget).filter(UpstreamTarget.slug == slug).first()

    if act == "clear_default":
        db.query(UpstreamTarget).filter(UpstreamTarget.is_default.is_(True)).update(
            {UpstreamTarget.is_default: False}, synchronize_session=False
        )
        db.add(
            AuditLog(
                actor="admin",
                action="CLEAR_DEFAULT_TARGET",
                key="default_target",
                old_value=slug,
                new_value="env:default",
            )
        )
        db.commit()
        invalidate_targets_cache()
        return {"status": "success", "slug": "default", "message": "Reverted primary target to .env default."}

    if act == "set_default":
        if slug == "default" and existing is None:
            db.query(UpstreamTarget).filter(UpstreamTarget.is_default.is_(True)).update(
                {UpstreamTarget.is_default: False}, synchronize_session=False
            )
            db.add(
                AuditLog(
                    actor="admin",
                    action="SET_DEFAULT_TARGET",
                    key="default_target",
                    old_value="custom",
                    new_value="env:default",
                )
            )
            db.commit()
            invalidate_targets_cache()
            return {"status": "success", "slug": "default", "message": "Primary target set to .env default."}
        if existing is None:
            raise HTTPException(status_code=404, detail=f"Target '{slug}' not found.")
        db.query(UpstreamTarget).filter(UpstreamTarget.slug != slug).update(
            {UpstreamTarget.is_default: False}, synchronize_session=False
        )
        existing.is_default = True
        existing.enabled = True
        db.add(
            AuditLog(
                actor="admin",
                action="SET_DEFAULT_TARGET",
                key="default_target",
                old_value=None,
                new_value=f"{slug} -> {existing.base_url}",
            )
        )
        db.commit()
        invalidate_targets_cache()
        return {
            "status": "success",
            "slug": slug,
            "message": f"Target '{slug}' is now the primary protected upstream.",
        }

    if act == "delete":
        if existing is None:
            if slug == "default":
                raise HTTPException(status_code=400, detail="Built-in .env default target cannot be deleted.")
            raise HTTPException(status_code=404, detail=f"Target '{slug}' not found.")
        old_url = existing.base_url
        db.delete(existing)
        db.add(
            AuditLog(
                actor="admin",
                action="DELETE_TARGET",
                key=f"target:{slug}",
                old_value=old_url,
                new_value=None,
            )
        )
        db.commit()
        invalidate_targets_cache()
        return {"status": "success", "slug": slug, "message": f"Removed target '{slug}'."}

    if act == "toggle_enabled":
        if existing is None:
            if slug == "default":
                raise HTTPException(status_code=400, detail="Built-in .env default target cannot be disabled.")
            raise HTTPException(status_code=404, detail=f"Target '{slug}' not found.")
        new_enabled = (not existing.enabled) if payload.enabled is None else bool(payload.enabled)
        existing.enabled = new_enabled
        if not new_enabled and existing.is_default:
            existing.is_default = False
        db.add(
            AuditLog(
                actor="admin",
                action="TOGGLE_TARGET",
                key=f"target:{slug}",
                old_value=str(not new_enabled),
                new_value=str(new_enabled),
            )
        )
        db.commit()
        invalidate_targets_cache()
        return {
            "status": "success",
            "slug": slug,
            "enabled": new_enabled,
            "message": f"Target '{slug}' {'enabled' if new_enabled else 'disabled'}.",
        }

    # create or update
    if act == "create" and slug == "default":
        raise HTTPException(
            status_code=422,
            detail="Slug 'default' is reserved for the built-in .env target.",
        )
    if act == "update" and existing is None:
        raise HTTPException(status_code=404, detail=f"Target '{slug}' not found.")

    try:
        clean_url = (
            validate_target_base_url(
                payload.base_url or "",
                gateway_port=settings.app_port,
                allowed_internal_hosts=settings.allowed_internal_target_hosts,
            )
            if (act == "create" or payload.base_url is not None)
            else existing.base_url
        )
        clean_host = validate_match_host(payload.match_host)
        clean_mode = validate_waf_mode_override(payload.waf_mode_override)
    except ValueError as err:
        raise HTTPException(status_code=422, detail=str(err)) from err

    if clean_host:
        conflict_host = (
            db.query(UpstreamTarget)
            .filter(UpstreamTarget.match_host == clean_host, UpstreamTarget.slug != slug)
            .first()
        )
        if conflict_host is not None:
            raise HTTPException(
                status_code=409,
                detail=f"Host '{clean_host}' is already assigned to target '{conflict_host.slug}'.",
            )

    if act == "create":
        if existing is not None:
            raise HTTPException(status_code=409, detail=f"Target slug '{slug}' already exists.")
        make_default = bool(payload.is_default)
        make_enabled = True if payload.enabled is None else bool(payload.enabled)
        if make_default:
            make_enabled = True
            db.query(UpstreamTarget).filter(UpstreamTarget.is_default.is_(True)).update(
                {UpstreamTarget.is_default: False}, synchronize_session=False
            )
        new_row = UpstreamTarget(
            slug=slug,
            name=(payload.name or slug).strip() or slug,
            base_url=clean_url,
            match_host=clean_host,
            enabled=make_enabled,
            is_default=make_default,
            waf_mode_override=clean_mode,
            schema_validation_enabled=(
                None
                if payload.schema_validation_enabled is None
                else bool(payload.schema_validation_enabled)
            ),
        )
        db.add(new_row)
        db.add(
            AuditLog(
                actor="admin",
                action="CREATE_TARGET",
                key=f"target:{slug}",
                old_value=None,
                new_value=clean_url,
            )
        )
        db.commit()
        invalidate_targets_cache()
        return {
            "status": "success",
            "slug": slug,
            "proxy_path": f"/t/{slug}",
            "message": f"Added protected target '{slug}' ({clean_url}).",
        }

    # act == "update"
    assert existing is not None
    old_summary = f"{existing.base_url} (mode={existing.waf_mode_override})"
    if payload.name is not None and payload.name.strip():
        existing.name = payload.name.strip()
    if payload.base_url is not None:
        existing.base_url = clean_url
    if payload.match_host is not None:
        existing.match_host = clean_host
    if payload.waf_mode_override is not None:
        existing.waf_mode_override = clean_mode
    if payload.schema_validation_enabled is not None:
        existing.schema_validation_enabled = bool(payload.schema_validation_enabled)
    if payload.enabled is not None:
        existing.enabled = bool(payload.enabled)
        if not existing.enabled:
            existing.is_default = False
    if payload.is_default is not None:
        if payload.is_default:
            db.query(UpstreamTarget).filter(UpstreamTarget.slug != slug).update(
                {UpstreamTarget.is_default: False}, synchronize_session=False
            )
            existing.is_default = True
            existing.enabled = True
        else:
            existing.is_default = False

    db.add(
        AuditLog(
            actor="admin",
            action="UPDATE_TARGET",
            key=f"target:{slug}",
            old_value=old_summary,
            new_value=f"{existing.base_url} (mode={existing.waf_mode_override})",
        )
    )
    db.commit()
    invalidate_targets_cache()
    return {
        "status": "success",
        "slug": slug,
        "message": f"Updated protected target '{slug}'.",
    }

import datetime
import json
import time
from typing import Any

import anyio
from fastapi import APIRouter, Body, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import case, func
from sqlalchemy.orm import Session

from app.api.deps import require_admin
from app.core.config import Settings, get_settings
from app.db.models import RequestLog, SecurityEvent, WafConfigModel
from app.db.session import get_db
from app.services.upstream_health import probe_upstream_health

router = APIRouter(
    prefix="/dashboard",
    tags=["Dashboard"],
    dependencies=[Depends(require_admin)],
)

# shortcut: process-local upstream probe cache; avoids probing upstream on every 2s poll, replace with shared store if horizontally scaled
_UPSTREAM_HEALTH_CACHE: dict[str, tuple[float, str, float]] = {}
_UPSTREAM_HEALTH_TTL_SEC = 5.0


def _utc_iso(ts: datetime.datetime | None) -> str:
    """Serialize naive UTC timestamps explicitly with 'Z' so browser JS converts to local timezone."""
    if ts is None:
        return ""
    raw = ts.isoformat()
    return raw if raw.endswith("Z") or "+" in raw else f"{raw}Z"


async def check_target_upstream(request: Request, target_url: str) -> tuple[str, float]:
    """Helper to ping target upstream for latency and status with short TTL caching."""
    is_test = get_settings().app_env == "test"
    if not is_test:
        cached = _UPSTREAM_HEALTH_CACHE.get(target_url)
        if cached is not None and (time.monotonic() - cached[0]) < _UPSTREAM_HEALTH_TTL_SEC:
            return (cached[1], cached[2])

    probe = await probe_upstream_health(request, target_url, timeout=2.0)
    latency = round(probe.latency_ms, 1)
    if not probe.reachable:
        status_label = "unreachable"
    elif probe.upstream_status is not None and probe.upstream_status < 500:
        status_label = "ok"
    else:
        status_label = "degraded"

    if not is_test:
        _UPSTREAM_HEALTH_CACHE[target_url] = (time.monotonic(), status_label, latency)
    return (status_label, latency)


def _compute_dashboard_stats_sync(db: Session, settings: Settings) -> dict[str, Any]:
    """Executes blocking SQLite telemetry aggregations off the asyncio event loop (A-06)."""
    total_requests = db.query(RequestLog).count()

    event_agg = db.query(
        func.count(SecurityEvent.id),
        func.avg(SecurityEvent.rule_score),
        func.avg(SecurityEvent.risk_score),
        func.sum(case((SecurityEvent.action.in_(["BLOCK", "BLOCKED"]), 1), else_=0)),
        func.sum(case((SecurityEvent.action.in_(["RATE_LIMIT", "RATE_LIMITED"]), 1), else_=0)),
        func.sum(case((SecurityEvent.action.in_(["MONITOR", "DETECTED"]), 1), else_=0)),
    ).one()

    attacks_detected = int(event_agg[0] or 0)
    attack_request_ids = db.query(SecurityEvent.request_id).distinct()
    safe_requests = (
        db.query(func.count(RequestLog.id))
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
        db.query(SecurityEvent.attack_type, func.count(SecurityEvent.id))
        .group_by(SecurityEvent.attack_type)
        .all()
    )
    family_counts = {str(k): int(v) for k, v in attack_counts}

    now = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
    cutoff_60s = now - datetime.timedelta(seconds=60)
    req_count_60s = db.query(func.count(RequestLog.id)).filter(RequestLog.timestamp >= cutoff_60s).scalar() or 0
    current_rps = round(req_count_60s / 60.0, 2)

    active_waf_mode = settings.waf_mode
    try:
        cfg = db.query(WafConfigModel).filter(WafConfigModel.key == "waf_mode").first()
        if cfg and cfg.value:
            active_waf_mode = cfg.value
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
        "target_url": settings.target_api_url,
        "waf_mode": active_waf_mode,
        "current_rps": current_rps,
        "active_phase": "Phase 2 & Phase 7/8 (Rule + ML + Rate Limiting Active)",
    }


@router.get("/stats", summary="Get aggregated dashboard metrics")
async def get_dashboard_stats(
    request: Request,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    """Computes genuine real-time telemetry metrics and security KPIs directly from SQLite tables (NIST SP 800-137 & ISO/IEC 27004)."""
    stats_sync = await anyio.to_thread.run_sync(_compute_dashboard_stats_sync, db, settings)

    # Ping target upstream asynchronously
    target_status, target_latency_ms = await check_target_upstream(
        request, settings.target_api_url.rstrip("/")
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
) -> dict[str, Any]:
    """Returns genuine security detection incidents with filtering and pagination."""
    query = db.query(SecurityEvent)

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

    items = []
    for ev in events:
        details_obj = {}
        if ev.details:
            try:
                details_obj = json.loads(ev.details)
            except Exception:
                details_obj = {"raw": ev.details}

        # Extract primary rule match info if available
        rule_id = "UNKNOWN"
        location = "PAYLOAD"
        rule_name = ev.attack_type
        evidence_snippet = ""

        rule_matches = details_obj.get("rule_matches") or details_obj.get("matches") or []
        if rule_matches and isinstance(rule_matches, list):
            first_match = rule_matches[0]
            rule_id = first_match.get("rule_id", "UNKNOWN")
            location = first_match.get("location", "PAYLOAD")
            rule_name = first_match.get("name") or first_match.get("description", ev.attack_type)
            evidence_snippet = first_match.get("evidence") or first_match.get("raw_input", "")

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
) -> list[dict[str, Any]]:
    """Gathers real-time request and attack volumes grouped into time buckets."""
    now = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
    cutoff = now - datetime.timedelta(minutes=minutes)

    # Fetch request counts grouped by minute (using YYYY-MM-DD HH:MM to maintain chronological sort across midnight)
    req_rows = (
        db.query(
            func.strftime("%Y-%m-%d %H:%M", RequestLog.timestamp).label("minute"),
            func.count(RequestLog.id).label("cnt"),
        )
        .filter(RequestLog.timestamp >= cutoff)
        .group_by("minute")
        .order_by("minute")
        .all()
    )
    req_dict = {str(r.minute): int(r.cnt) for r in req_rows}

    # Fetch attack counts grouped by minute
    sec_rows = (
        db.query(
            func.strftime("%Y-%m-%d %H:%M", SecurityEvent.timestamp).label("minute"),
            func.count(SecurityEvent.id).label("cnt"),
        )
        .filter(SecurityEvent.timestamp >= cutoff)
        .group_by("minute")
        .order_by("minute")
        .all()
    )
    sec_dict = {str(r.minute): int(r.cnt) for r in sec_rows}

    # If no data in the time window, return an empty list
    all_keys = sorted(set(list(req_dict.keys()) + list(sec_dict.keys())))
    if not all_keys:
        return []

    timeline = []
    for k in all_keys:
        total = req_dict.get(k, 0)
        attacks = sec_dict.get(k, 0)
        benign = max(0, total - attacks)
        time_part = k.split(" ")[1] if " " in k else k
        timeline.append({
            "time": time_part,
            "bucket": k,
            "total_traffic": total,
            "benign_traffic": benign,
            "attacks": attacks,
        })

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
) -> list[dict[str, Any]]:
    """Calculates percentage distribution dynamically across all recorded attack types."""
    rows = (
        db.query(SecurityEvent.attack_type, func.count(SecurityEvent.id))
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
) -> dict[str, Any]:
    """Returns aggregated attack sessions correlated across time windows and kill-chain stages (Master Plan B4)."""
    base_query = db.query(SecurityEvent).filter(SecurityEvent.session_id.isnot(None))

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

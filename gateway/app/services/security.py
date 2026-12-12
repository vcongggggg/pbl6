import datetime
import hashlib
import json
import logging
import uuid
from typing import Any

from sqlalchemy.orm import Session

from app.db.models import SecurityEvent
from app.security.models import DetectionResult

logger = logging.getLogger("waf.gateway.security_service")


def derive_session_id(client_ip: str, timestamp: datetime.datetime | None = None) -> str:
    """Derives a deterministic 15-minute attack session ID based on client IP (Master Plan B4)."""
    ts = timestamp or datetime.datetime.now(datetime.timezone.utc)
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=datetime.timezone.utc)
    window_slot = int(ts.timestamp() // 900)  # 15 minutes = 900s
    digest = hashlib.sha256(f"{client_ip}:{window_slot}".encode()).hexdigest()[:12]
    return f"sess_{digest}"


def map_to_kill_chain_stage(
    attack_type: str,
    matched_rules: list[str] | None = None,
    details_extra: dict[str, Any] | None = None,
) -> str:
    """Maps attack characteristics to Cyber Kill Chain stages (Master Plan B4)."""
    at = attack_type.upper()
    rules_text = " ".join(matched_rules or []).upper()

    if "EVASION" in at or "OBFUSCAT" in rules_text or "BYPASS" in rules_text:
        return "EVASION"
    if "RECON" in at or "PROBE" in at or "SCHEMA_VIOLATION" in at or "SCAN" in rules_text:
        return "RECONNAISSANCE"
    if any(k in at for k in ["SQLI", "SQL_INJECTION", "NOSQL", "XSS", "CMD", "COMMAND_INJECTION", "RCE"]):
        return "EXPLOITATION"
    if any(k in at for k in ["BOLA", "IDOR", "MASS_ASSIGNMENT", "AUTH", "BRUTE_FORCE", "RATE_LIMIT", "PRIVILEGE"]):
        return "PRIVILEGE_ABUSE"
    if any(k in at for k in ["TRAVERSAL", "LFI", "SSRF", "DATA_EXPOSURE", "EXCESSIVE_DATA", "DOWNLOAD", "EXFILTRATION"]):
        return "EXFILTRATION"

    return "EXPLOITATION"


class SecurityEventService:
    """Service responsible for persisting detected security incidents into SQLite."""

    @staticmethod
    def record_detection(
        db: Session,
        request_id: str,
        client_ip: str,
        detection_result: DetectionResult | None = None,
        timestamp: datetime.datetime | None = None,
        action: str = "DETECTED",
        risk_score: float | None = None,
        ml_score: float | None = None,
        anomaly_score: float | None = None,
        behavior_score: float | None = None,
        details_extra: dict[str, Any] | None = None,
        attack_type_override: str | None = None,
        target_slug: str | None = "default",
        commit: bool = True,
    ) -> SecurityEvent | None:
        """Persists security event record if an attack signature was matched or risk detected."""
        detection_result = detection_result or DetectionResult()
        is_rule_attack = bool(detection_result.is_attack and detection_result.matches)
        is_elevated_risk = (
            action in ("BLOCKED", "MONITOR", "RATE_LIMIT")
            or (risk_score is not None and risk_score >= 50.0)
            or (anomaly_score is not None and anomaly_score >= 60.0)
            or (ml_score is not None and ml_score >= 60.0)
            or (attack_type_override is not None)
        )
        if not is_rule_attack and not is_elevated_risk:
            return None

        if timestamp is None:
            timestamp = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)

        event_id = uuid.uuid4().hex

        effective_risk_score = (
            risk_score
            if risk_score is not None
            else detection_result.rule_risk_score
        )

        # Determine dominant attack type & severity
        if attack_type_override:
            primary_attack = attack_type_override
        elif detection_result.attack_families:
            primary_attack = detection_result.attack_families[0].value
        elif anomaly_score is not None and anomaly_score >= 60.0:
            primary_attack = "ANOMALY_ZERO_DAY"
        elif ml_score is not None and ml_score >= 60.0:
            primary_attack = "ML_PREDICTED_ATTACK"
        else:
            primary_attack = "SUSPICIOUS_ANOMALY"

        if detection_result.highest_severity:
            primary_severity = detection_result.highest_severity.value
        elif effective_risk_score >= 80.0:
            primary_severity = "CRITICAL"
        elif effective_risk_score >= 65.0:
            primary_severity = "HIGH"
        elif effective_risk_score >= 50.0:
            primary_severity = "MEDIUM"
        else:
            primary_severity = "LOW"

        # Build explainable details payload
        details_dict: dict[str, Any] = {
            "total_matches": detection_result.total_matches,
            "attack_families": [f.value for f in detection_result.attack_families],
            "highest_severity": primary_severity,
            "rule_risk_score": detection_result.rule_risk_score,
            "weighted_risk_score": effective_risk_score,
            "execution_time_ms": detection_result.execution_time_ms,
            "matches": [
                {
                    "rule_id": m.rule_id,
                    "attack_type": m.attack_type.value,
                    "severity": m.severity.value,
                    "confidence": m.confidence,
                    "description": m.description,
                    "location": m.location.value,
                    "location_key": m.location_key,
                    "evidence": m.evidence,
                }
                for m in (detection_result.matches or [])
            ],
        }

        if details_extra:
            details_dict.update(details_extra)

        session_id = derive_session_id(client_ip, timestamp)
        matched_rules = [m.rule_id for m in (detection_result.matches or [])] if detection_result else []
        kill_chain_stage = map_to_kill_chain_stage(primary_attack, matched_rules, details_extra)
        raw_proto = (details_extra or {}).get("api_protocol") or (details_extra or {}).get("protocol")
        api_protocol_val = str(raw_proto).upper()[:32] if raw_proto else None

        event_record = SecurityEvent(
            event_id=event_id,
            request_id=request_id,
            timestamp=timestamp,
            client_ip=client_ip,
            attack_type=primary_attack,
            severity=primary_severity,
            action=action,
            risk_score=effective_risk_score,
            rule_score=detection_result.rule_risk_score,
            ml_score=ml_score,
            anomaly_score=anomaly_score,
            behavior_score=behavior_score,
            details=json.dumps(details_dict),
            session_id=session_id,
            kill_chain_stage=kill_chain_stage,
            api_protocol=api_protocol_val,
            target_slug=target_slug or "default",
        )

        try:
            db.add(event_record)
            if commit:
                db.commit()
                db.refresh(event_record)
            logger.info(
                f"Security event recorded [{event_id}] for request [{request_id}]: "
                f"type={primary_attack} score={detection_result.rule_risk_score}"
            )
            return event_record
        except Exception as err:
            if commit:
                db.rollback()
            logger.error(
                f"Failed to persist security event for request [{request_id}]: {err}"
            )
            return None

    @staticmethod
    def record_rate_limit(
        db: Session,
        request_id: str,
        client_ip: str,
        scope: str,
        current_count: int,
        limit: int,
        retry_after: int,
        timestamp: datetime.datetime | None = None,
        action: str = "RATE_LIMIT",
        severity: str = "HIGH",
        risk_score: float = 75.0,
        details_extra: dict[str, Any] | None = None,
        target_slug: str | None = "default",
        commit: bool = True,
    ) -> SecurityEvent | None:
        """Persists a rate limit violation event into the database."""
        if timestamp is None:
            timestamp = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)

        event_id = uuid.uuid4().hex
        details_dict: dict[str, Any] = {
            "scope": scope,
            "current_count": current_count,
            "limit": limit,
            "retry_after": retry_after,
            "policy": "SLIDING_WINDOW_RATE_LIMIT",
            "reason": f"IP exceeded sliding window rate limit for scope '{scope}' ({current_count}/{limit})",
        }
        if details_extra:
            details_dict.update(details_extra)

        raw_proto = (details_extra or {}).get("api_protocol") or (details_extra or {}).get("protocol")
        api_protocol_val = str(raw_proto).upper()[:32] if raw_proto else "REST"

        event_record = SecurityEvent(
            event_id=event_id,
            request_id=request_id,
            timestamp=timestamp,
            client_ip=client_ip,
            attack_type="RATE_LIMIT_EXCEEDED",
            severity=severity,
            action=action,
            risk_score=risk_score,
            rule_score=0.0,
            ml_score=None,
            anomaly_score=None,
            behavior_score=risk_score,
            details=json.dumps(details_dict),
            session_id=derive_session_id(client_ip, timestamp),
            kill_chain_stage=map_to_kill_chain_stage("RATE_LIMIT_EXCEEDED"),
            api_protocol=api_protocol_val,
            target_slug=target_slug or "default",
        )

        try:
            db.add(event_record)
            if commit:
                db.commit()
                db.refresh(event_record)
            logger.info(
                f"Rate limit event recorded [{event_id}] for request [{request_id}]: "
                f"IP={client_ip} scope={scope} count={current_count}/{limit}"
            )
            return event_record
        except Exception as err:
            if commit:
                db.rollback()
            logger.error(
                f"Failed to persist rate limit event for request [{request_id}]: {err}"
            )
            return None

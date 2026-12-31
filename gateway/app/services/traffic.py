import datetime
import hashlib
import json
import logging

from sqlalchemy.orm import Session

from app.db.models import RequestLog

logger = logging.getLogger("waf.gateway.traffic")

# Sensitive header keys to redact in stored metadata
SENSITIVE_HEADERS = {
    "authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "admin-api-key",
    "proxy-authorization",
    "x-auth-token",
}


def sanitize_headers(headers: dict[str, str] | list[tuple[str, str]]) -> str:
    """Filter and redact sensitive request headers, returning a safe JSON string."""
    header_dict = dict(headers) if isinstance(headers, list) else headers
    safe_dict: dict[str, str] = {}

    for key, value in header_dict.items():
        lower_key = key.lower()
        if lower_key in SENSITIVE_HEADERS:
            safe_dict[key] = "[REDACTED]"
        else:
            safe_dict[key] = value

    return json.dumps(safe_dict)


class TrafficService:
    """Service responsible for persisting request & response traffic metadata."""

    @staticmethod
    def record_traffic(
        db: Session,
        request_id: str,
        client_ip: str,
        method: str,
        url: str,
        path: str,
        headers: dict[str, str],
        query_params: str | None,
        body_bytes: bytes,
        response_status: int | None,
        response_time_ms: float | None,
        response_size: int | None,
        user_agent: str | None = None,
        timestamp: datetime.datetime | None = None,
        target_slug: str | None = "default",
        commit: bool = True,
        body_hash: str | None = None,
    ) -> RequestLog:
        """Create and persist a traffic record into SQLite."""
        if timestamp is None:
            timestamp = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)

        safe_headers_json = sanitize_headers(headers)
        resolved_body_hash = (
            body_hash
            if body_hash is not None
            else (hashlib.sha256(body_bytes).hexdigest() if body_bytes else None)
        )

        log_entry = RequestLog(
            request_id=request_id,
            timestamp=timestamp,
            client_ip=client_ip,
            user_agent=user_agent,
            method=method,
            url=url,
            path=path,
            headers=safe_headers_json,
            query_params=query_params,
            body_hash=resolved_body_hash,
            response_status=response_status,
            response_time_ms=response_time_ms,
            response_size=response_size,
            target_slug=target_slug or "default",
        )

        try:
            db.add(log_entry)
            if commit:
                db.commit()
                db.refresh(log_entry)
            return log_entry
        except Exception as e:
            if commit:
                db.rollback()
            logger.error(f"Failed to persist traffic log [{request_id}]: {e}")
            raise

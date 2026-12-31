import hashlib
import json
import logging
from functools import lru_cache
from typing import Annotated, Any, Literal

from pydantic import model_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

logger = logging.getLogger("waf.gateway.config")

# Reject empty keys and the retired historical default literal without storing it in plaintext.
_LEGACY_DEFAULT_ADMIN_KEY_SHA256 = "06be8f2846f47416508dfcd5a1939678fd43ec9dfa6a3a8849524a0ebaa12464"


class Settings(BaseSettings):
    """Centralized Application Configuration"""

    # Environment
    app_name: str = "Web API Security Platform Gateway"
    app_env: Literal["development", "test", "production"] = "development"
    app_host: str = "0.0.0.0"
    app_port: int = 8000
    log_level: str = "INFO"

    # Security (fail-closed: must be injected explicitly via ADMIN_API_KEY env var)
    admin_api_key: str = ""
    cors_origins: Annotated[list[str], NoDecode] = [
        "http://localhost:3000",
        "http://127.0.0.1:3000",
    ]

    # Database
    database_url: str = "sqlite:///./data/waf_security.db"

    # Target Web API (In-house Bookie / Vulnerable API)
    target_api_url: str = "http://vulnerable-api:5000"
    allowed_internal_target_hosts: Annotated[list[str], NoDecode] = []
    # Reverse-proxy peers (e.g. Docker host NAT gateway for cloudflared) allowed to supply CF-Connecting-IP / X-Forwarded-For.
    trusted_proxy_ips: Annotated[list[str], NoDecode] = []

    # Proxy Timeouts (in seconds)
    proxy_timeout_connect: float = 5.0
    proxy_timeout_read: float = 30.0
    proxy_timeout_write: float = 10.0
    proxy_timeout_pool: float = 5.0

    # Traffic Logging & Buffer Limits
    max_request_body_bytes: int = 1048576  # Max request body size: 1MB (SEC-PBL6-002)
    max_response_body_bytes: int = 10485760  # Max upstream response body size: 10MB (A-38)
    max_sqlite_log_rows: int = 50000  # Periodic retention cap for RequestLog/SecurityEvent (A-38)

    # WAF Controls (Baseline flags for future phases)
    waf_mode: Literal["OFF", "MONITOR_ONLY", "ACTIVE_BLOCKING", "HYBRID"] = "MONITOR_ONLY"
    expose_debug_headers: bool = False
    ml_enabled: bool = True
    anomaly_enabled: bool = True
    rate_limit_enabled: bool = True

    # ML Fail-Safe & Resilience (Master Plan A3)
    ml_unavailable_risk_penalty: float = 15.0

    # Positive Security Model (Master Plan B1 & Phase D3 Route-Tiered Policy):
    # Default policy is "route_tiered": OpenAPI routes are strictly verified (types, enums,
    # invalid JSON, method not allowed), sensitive endpoints strictly block additionalProperties,
    # standard pagination parameters are telemetry-only, and undocumented routes receive
    # X-WAF-Schema-Notice: UNDOCUMENTED_ROUTE without penalty.
    schema_validation_enabled: bool = True
    schema_enforcement_policy: Literal["off", "route_tiered", "strict_all"] = "route_tiered"
    schema_strict_mode: bool = False
    schema_violation_penalty: float = 25.0

    # Ablation Study Controls (Master Plan B3)
    ablation_mode: Literal["hybrid", "rules_only", "ml_only", "anomaly_only"] = "hybrid"

    # Risk & Rate Limit Thresholds (Baseline parameters)
    rate_limit_per_minute: int = 60
    risk_block_threshold: int = 80
    risk_rate_limit_threshold: int = 60

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    @model_validator(mode="before")
    @classmethod
    def parse_cors_origins(cls, data: Any) -> Any:
        if isinstance(data, dict):
            for field_name in ("cors_origins", "allowed_internal_target_hosts", "trusted_proxy_ips"):
                val = data.get(field_name)
                if isinstance(val, str):
                    stripped = val.strip()
                    if not stripped:
                        data.pop(field_name, None)
                        continue
                    if stripped.startswith("["):
                        try:
                            parsed = json.loads(stripped)
                            if isinstance(parsed, list):
                                data[field_name] = [
                                    str(o).strip() for o in parsed if str(o).strip()
                                ]
                                continue
                        except json.JSONDecodeError:
                            pass
                    data[field_name] = [o.strip() for o in stripped.split(",") if o.strip()]
        return data

    @model_validator(mode="after")
    def validate_security_settings(self) -> "Settings":
        key = (self.admin_api_key or "").strip()
        if not key or hashlib.sha256(key.encode("utf-8")).hexdigest() == _LEGACY_DEFAULT_ADMIN_KEY_SHA256:
            raise ValueError(
                "ADMIN_API_KEY is missing or set to the retired default key; set a strong random secret in environment/.env."
            )
        if self.app_env == "production":
            if "*" in self.cors_origins:
                raise ValueError("In production mode, CORS origins must not include wildcard '*'.")
        elif "*" in self.cors_origins:
            logger.warning(
                "CORS WARNING: Wildcard origin '*' is configured in %s environment.",
                self.app_env,
            )
        return self


@lru_cache
def get_settings() -> Settings:
    """Provide cached settings instance for dependency injection."""
    return Settings()

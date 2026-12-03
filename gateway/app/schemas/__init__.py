"""Pydantic Schemas for Request/Response serialization"""

from app.schemas.health import HealthResponse, TargetHealthResponse

__all__ = [
    "HealthResponse",
    "TargetHealthResponse",
]

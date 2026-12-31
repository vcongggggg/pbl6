"""Stateful OWASP API1:2023 Broken Object Level Authorization (BOLA / IDOR) Detector.

Tracks distinct object identifiers accessed per client/session across REST resource
templates (e.g., /orders/{id}, /users/{id}, /invoices/{id}) using a bounded thread-safe
LRU sliding window. Detects horizontal/sequential ID enumeration bursts and sentinel probes
without locking to any specific backend application schema.
"""

from __future__ import annotations

import re
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass

from app.security.models import AttackType, InspectionLocation, RuleMatch, Severity

_INT_SEGMENT_RE = re.compile(r"^-?\d+$")
_UUID_SEGMENT_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    re.IGNORECASE,
)
_SKIP_COLLECTION_NAMES = {"api", "v1", "v2", "v3", "proxy", "public", "static", "page"}
_PUBLIC_CATALOG_COLLECTIONS = {
    "books",
    "categories",
    "products",
    "items",
    "cart",
    "wishlist",
    "rate",
    "authors",
    "publishers",
}


@dataclass(frozen=True, slots=True)
class BOLADetectionResult:
    """Result of stateful BOLA / IDOR object-ID access analysis."""

    is_bola: bool = False
    resource_template: str | None = None
    object_id: str | None = None
    distinct_ids_in_window: int = 0
    reason: str = ""
    rule_match: RuleMatch | None = None


def extract_resource_object_id(path: str) -> tuple[str, str] | None:
    """Extracts (normalized_resource_template, object_id) from a REST path if present.

    Wave 7A #5: every numeric/UUID segment (outside public-catalog collections)
    is templated to ``{id}`` and all segments are lowercased, so nested paths
    (``/api/v1/users/1/orders/101``) and case variants (``/Orders/2``) share one
    bucket. ``object_id`` is the LAST id segment -- unless any numeric segment
    is a sentinel (``<= 0``), in which case that sentinel is returned so the
    probe is caught even when it is not the last segment.
    """
    if not path:
        return None
    segments = [seg for seg in path.strip("/").split("/") if seg]
    if len(segments) < 2:
        return None

    templated = [seg.lower() for seg in segments]
    ids: list[str] = []
    sentinel_id: str | None = None
    for idx in range(1, len(segments)):
        seg = segments[idx]
        prev = segments[idx - 1].lower()
        if prev in _SKIP_COLLECTION_NAMES:
            continue
        if not (_INT_SEGMENT_RE.match(seg) or _UUID_SEGMENT_RE.match(seg)):
            continue
        # IDs under a public catalog collection (e.g. /books/123) are not tracked.
        if any(s.lower() in _PUBLIC_CATALOG_COLLECTIONS for s in segments[:idx]):
            continue
        templated[idx] = "{id}"
        ids.append(seg)
        if sentinel_id is None and _INT_SEGMENT_RE.match(seg):
            try:
                if int(seg) <= 0:
                    sentinel_id = seg
            except ValueError:
                pass
    if not ids:
        return None
    return "/" + "/".join(templated), sentinel_id if sentinel_id is not None else ids[-1]


class BOLADetector:
    """Bounded LRU sliding-window BOLA/IDOR enumeration and sentinel detector."""

    def __init__(
        self,
        window_seconds: float = 60.0,
        enumeration_threshold: int = 10,
        max_keys: int = 10000,
    ) -> None:
        self.window_seconds = window_seconds
        self.enumeration_threshold = enumeration_threshold
        self.max_keys = max_keys
        self._lock = threading.Lock()
        self._history: OrderedDict[tuple[str, str], OrderedDict[str, float]] = OrderedDict()
        # Tier-1 IP-level sliding window catches cookie/session rotation bypasses
        # while allowing multiple legitimate users behind the same NAT.
        self._ip_history: OrderedDict[tuple[str, str], OrderedDict[str, float]] = OrderedDict()

    def reset(self) -> None:
        """Clears in-memory tracking state (used in isolated unit tests)."""
        with self._lock:
            self._history.clear()
            self._ip_history.clear()

    def _record_window(
        self,
        store: OrderedDict[tuple[str, str], OrderedDict[str, float]],
        key: tuple[str, str],
        object_id: str,
        now: float,
        cutoff: float,
    ) -> int:
        bucket = store.get(key)
        if bucket is None:
            if len(store) >= self.max_keys:
                store.popitem(last=False)
            bucket = OrderedDict()
            store[key] = bucket
        else:
            store.move_to_end(key)

        while bucket:
            first_ts = next(iter(bucket.values()))
            if first_ts >= cutoff:
                break
            bucket.popitem(last=False)

        if object_id in bucket:
            bucket.move_to_end(object_id)
        bucket[object_id] = now
        return len(bucket)

    def inspect(
        self,
        client_ip: str,
        path: str,
        method: str = "GET",
        session_id: str | None = None,
        target_slug: str = "default",
    ) -> BOLADetectionResult:
        """Evaluates an incoming REST object access for BOLA/IDOR anomalies scoped per target_slug."""
        extracted = extract_resource_object_id(path)
        if extracted is None:
            return BOLADetectionResult()

        resource_template, object_id = extracted
        target_ns = (target_slug or "default").strip().lower() or "default"

        # 1. Immediate sentinel/negative object ID probe detection (e.g. /orders/0, /orders/-1)
        if _INT_SEGMENT_RE.match(object_id):
            try:
                numeric_id = int(object_id)
                if numeric_id <= 0:
                    reason = (
                        f"BOLA/IDOR sentinel object probe ({object_id}) on '{resource_template}'"
                    )
                    return BOLADetectionResult(
                        is_bola=True,
                        resource_template=resource_template,
                        object_id=object_id,
                        distinct_ids_in_window=1,
                        reason=reason,
                        rule_match=RuleMatch(
                            rule_id="BOLA-001",
                            attack_type=AttackType.BOLA_IDOR,
                            severity=Severity.CRITICAL,
                            confidence=0.96,
                            description=reason,
                            location=InspectionLocation.PATH,
                            location_key="object_id",
                            matched_pattern="sentinel_object_id_probe",
                            evidence=f"{method.upper()} {path}",
                            normalized_sample=path[:100],
                        ),
                    )
            except ValueError:
                pass

        # 2. Sliding-window distinct object ID enumeration tracking (session + IP tier, scoped per target)
        ip_key = client_ip or "unknown"
        actor = f"{target_ns}::{ip_key}:{session_id or 'anon'}"
        bucket_key = (actor, resource_template)
        ip_bucket_key = (f"{target_ns}::{ip_key}", resource_template)
        now = time.monotonic()
        cutoff = now - self.window_seconds

        with self._lock:
            actor_distinct = self._record_window(self._history, bucket_key, object_id, now, cutoff)
            ip_distinct = self._record_window(self._ip_history, ip_bucket_key, object_id, now, cutoff)

        ip_threshold = max(self.enumeration_threshold * 2, self.enumeration_threshold + 2)

        if actor_distinct >= self.enumeration_threshold or ip_distinct >= ip_threshold:
            triggered_count = actor_distinct if actor_distinct >= self.enumeration_threshold else ip_distinct
            reason = (
                f"Horizontal BOLA/IDOR enumeration detected: {triggered_count} distinct object IDs "
                f"accessed on '{resource_template}' within {int(self.window_seconds)}s"
            )
            return BOLADetectionResult(
                is_bola=True,
                resource_template=resource_template,
                object_id=object_id,
                distinct_ids_in_window=triggered_count,
                reason=reason,
                rule_match=RuleMatch(
                    rule_id="BOLA-002",
                    attack_type=AttackType.BOLA_IDOR,
                    severity=Severity.CRITICAL,
                    confidence=0.97,
                    description=reason,
                    location=InspectionLocation.PATH,
                    location_key="object_id",
                    matched_pattern="horizontal_id_enumeration",
                    evidence=f"{method.upper()} {path} (distinct_ids={triggered_count})",
                    normalized_sample=path[:100],
                ),
            )

        return BOLADetectionResult(
            is_bola=False,
            resource_template=resource_template,
            object_id=object_id,
            distinct_ids_in_window=actor_distinct,
        )

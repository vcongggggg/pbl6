"""Outbound Response Data Loss Prevention (DLP) Guard (OWASP API3:2023 Excessive Data Exposure).

Inspects JSON responses from upstream APIs (bounded <= 512 KB) to detect and redact
leaked password hashes, raw credential fields, private keys, and server secrets before
they leave the Reverse Proxy Gateway.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any

REDACTED_PLACEHOLDER = "[REDACTED_BY_WAF_DLP]"

_SENSITIVE_RESPONSE_KEYS = {
    "password",
    "password_hash",
    "hashed_password",
    "secret_key",
    "private_key",
    "aws_secret_access_key",
    "client_secret",
    "ssn",
    "credit_card_number",
}

# Fix4 #15: token-ish keys are matched by substring (case-insensitive),
# not exact equality — the exact-match set above had no token entries,
# so internal_secret_token / api_key / access_token sailed through
# while password_hash was redacted.
_TOKEN_KEY_SUBSTRINGS = ("token", "api_key", "access_token", "secret")


def _is_sensitive_key(key_lower: str) -> bool:
    """True for exact sensitive keys and any token/secret-ish key name."""
    if key_lower in _SENSITIVE_RESPONSE_KEYS:
        return True
    return any(sub in key_lower for sub in _TOKEN_KEY_SUBSTRINGS)

_HASH_OR_SECRET_VALUE_RE = re.compile(
    r"(?:^pbkdf2_sha256\$|^\$2[aby]\$\d{2}\$|^\$argon2(?:i|d|id)\$|^scrypt:|"
    r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----)",
    re.IGNORECASE,
)


@dataclass(slots=True)
class DLPInspectionResult:
    """Outcome of outbound response DLP inspection and optional field redaction."""

    has_leak: bool = False
    redacted: bool = False
    finding_count: int = 0
    leaked_fields: list[str] = field(default_factory=list)
    redacted_bytes: bytes | None = None
    # Fix4 #19: True when the response could NOT be fully inspected
    # (over the size cap or past the depth cap). The body passes through
    # unredacted, but has_leak is True so the caller logs a MONITOR DLP
    # alert instead of recording a clean result.
    uninspectable: bool = False
    uninspectable_reason: str | None = None


class ResponseDLPGuard:
    """Scans JSON API responses for sensitive credential/secret exposure."""

    MAX_INSPECT_BYTES: int = 524288  # 512 KB cap to protect gateway latency

    @staticmethod
    def looks_like_json(body_bytes: bytes | None, content_type: str | None) -> bool:
        if not body_bytes:
            return False
        ct_lower = (content_type or "").lower()
        stripped = body_bytes.lstrip()
        return (
            "json" in ct_lower
            or stripped.startswith((b"{", b"["))
            or stripped.lstrip(b"\xef\xbb\xbf").lstrip().startswith((b"{", b"["))
        )

    def inspect_and_redact(
        self,
        body_bytes: bytes | None,
        content_type: str | None,
        status_code: int,
        active_waf_mode: str = "ACTIVE_BLOCKING",
    ) -> DLPInspectionResult:
        if not body_bytes or not (200 <= status_code < 300):
            return DLPInspectionResult()
        if len(body_bytes) > self.MAX_INSPECT_BYTES:
            # Fix4 #19: fail-CLOSED on the size cap. A body too large to
            # inspect must not be reported clean — flag it uninspectable
            # (has_leak=True, unredacted) so the caller logs a MONITOR
            # DLP alert. The 512 KB cap itself is unchanged.
            return self._uninspectable_result(
                f"response body {len(body_bytes)} bytes exceeds "
                f"{self.MAX_INSPECT_BYTES} byte inspect cap"
            )

        if not self.looks_like_json(body_bytes, content_type):
            return DLPInspectionResult()

        try:
            payload = json.loads(body_bytes.decode("utf-8", errors="replace"))
        except Exception:
            # Fix5 #17: fail closed when a JSON-typed or JSON-like body cannot be parsed
            # (e.g. BOM prefix or corrupted JSON), mirroring the size and depth caps.
            return self._uninspectable_result("response body could not be parsed as valid JSON")

        leaked_fields: list[str] = []
        should_redact = (active_waf_mode or "").upper() not in ("OFF", "MONITOR_ONLY", "MONITOR")

        # Fix4 #19: track whether the walk hit the depth cap — content
        # below it is never inspected, so a clean-looking walk is not
        # proof of no leak.
        depth_cap_hit: list[bool] = [False]
        mutated = self._walk_and_scrub(
            node=payload,
            path="response",
            leaked_fields=leaked_fields,
            redact=should_redact,
            depth=0,
            depth_cap_hit=depth_cap_hit,
        )

        if depth_cap_hit[0] and not leaked_fields:
            return self._uninspectable_result(
                "response JSON nesting exceeds depth cap (24); "
                "content below the cap was not inspected"
            )

        if not leaked_fields:
            return DLPInspectionResult()

        redacted_bytes: bytes | None = None
        if should_redact:
            redacted_bytes = json.dumps(mutated, ensure_ascii=False).encode("utf-8")

        result = DLPInspectionResult(
            has_leak=True,
            redacted=should_redact,
            finding_count=len(leaked_fields),
            leaked_fields=leaked_fields[:16],
            redacted_bytes=redacted_bytes,
        )
        if depth_cap_hit[0]:
            # Leaks were found (and redacted) in the inspected prefix,
            # but content below the depth cap was never inspected.
            result.uninspectable = True
            result.uninspectable_reason = (
                "response JSON nesting exceeds depth cap (24); "
                "content below the cap was not inspected"
            )
            result.leaked_fields.append(
                f"response.uninspectable: {result.uninspectable_reason}"
            )
            result.finding_count = len(result.leaked_fields)
        return result

    @staticmethod
    def _uninspectable_result(reason: str) -> DLPInspectionResult:
        """Builds the fail-closed result for a response that could not be inspected.

        ``has_leak=True`` with ``redacted=False`` is what the proxy caller
        turns into a MONITOR DLP alert (see app/api/proxy.py: the
        ``has_leak`` branch logs a SecurityEvent with action MONITOR and
        decision MONITOR, and the reason carries the marker in
        ``leaked_fields``). The body itself passes through unredacted —
        the guard cannot know what is inside it.
        """
        return DLPInspectionResult(
            has_leak=True,
            redacted=False,
            finding_count=1,
            leaked_fields=[f"response.uninspectable: {reason}"],
            redacted_bytes=None,
            uninspectable=True,
            uninspectable_reason=reason,
        )

    def _walk_and_scrub(
        self,
        node: Any,
        path: str,
        leaked_fields: list[str],
        redact: bool,
        depth: int,
        depth_cap_hit: list[bool] | None = None,
    ) -> Any:
        if depth > 24:
            # Fix4 #19: record that content below the cap was never
            # inspected instead of silently treating it as clean.
            if depth_cap_hit is not None:
                depth_cap_hit[0] = True
            return node

        if isinstance(node, dict):
            out: dict[str, Any] = {}
            for k, v in node.items():
                key_str = str(k)
                key_lower = key_str.lower()
                field_path = f"{path}.{key_str}"
                if _is_sensitive_key(key_lower) and v not in (None, "", REDACTED_PLACEHOLDER):
                    leaked_fields.append(field_path)
                    out[k] = REDACTED_PLACEHOLDER if redact else v
                else:
                    out[k] = self._walk_and_scrub(v, field_path, leaked_fields, redact, depth + 1, depth_cap_hit)
            return out

        if isinstance(node, list):
            return [
                self._walk_and_scrub(item, f"{path}[{idx}]", leaked_fields, redact, depth + 1, depth_cap_hit)
                for idx, item in enumerate(node)
            ]

        if isinstance(node, str) and node != REDACTED_PLACEHOLDER:
            if _HASH_OR_SECRET_VALUE_RE.search(node):
                leaked_fields.append(path)
                return REDACTED_PLACEHOLDER if redact else node

        return node

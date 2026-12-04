import json
import logging
import re
import time
from typing import Any
from urllib.parse import parse_qs

from app.security.models import (
    DetectionResult,
    InspectionLocation,
    RuleMatch,
)
from app.security.normalizer import InputNormalizer
from app.security.rules import BaseRule, get_all_rules
from app.security.scoring import RuleScorer

logger = logging.getLogger("waf.gateway.security.engine")

_JSON_SHORT_ESCAPE_RE = re.compile(r'\\(["\\/bfnrt])')
_JSON_SHORT_ESCAPE_MAP: dict[str, str] = {
    '"': '"',
    "\\": "\\",
    "/": "/",
    "b": "\b",
    "f": "\f",
    "n": "\n",
    "r": "\r",
    "t": "\t",
}


class _JsonTraversalLimitError(ValueError):
    """Raised when recursive JSON inspection exceeds depth or node caps."""


def _unescape_json_short_escapes(text: str) -> str:
    """Decodes JSON short escape sequences (\\t, \\n, \\/, \\\", etc.) for fallback scans."""
    if "\\" not in text:
        return text
    return _JSON_SHORT_ESCAPE_RE.sub(lambda m: _JSON_SHORT_ESCAPE_MAP[m.group(1)], text)

# Headers that are safe and meaningful to inspect for attack patterns
INSPECTABLE_HEADERS = {
    "user-agent",
    "referer",
    "origin",
    "accept",
    "cookie",
    "x-forwarded-for",
    "x-real-ip",
    "x-requested-with",
}


class RuleEngine:
    """Core deterministic signature-based detection engine."""

    def __init__(self, rules: list[BaseRule] | None = None) -> None:
        self.rules: list[BaseRule] = rules if rules is not None else get_all_rules()

    def inspect_request(
        self,
        path: str,
        query_params: str | dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
        body_bytes: bytes | None = None,
        canonical_payload: str | None = None,
    ) -> DetectionResult:
        """Inspects all relevant HTTP components of a request and aggregates matches."""
        start_time = time.perf_counter()
        matches: list[RuleMatch] = []
        seen_keys: set[tuple[str, InspectionLocation, str | None]] = set()

        def add_match(match: RuleMatch | None):
            if match is not None:
                dedup_key = (match.rule_id, match.location, match.location_key)
                if dedup_key not in seen_keys:
                    seen_keys.add(dedup_key)
                    matches.append(match)

        # 1. Inspect URI Path
        if path:
            self._inspect_text(
                text=path,
                location=InspectionLocation.PATH,
                location_key="path",
                on_match=add_match,
            )

        # 2. Inspect Query Parameters
        if query_params:
            if isinstance(query_params, str):
                self._inspect_text(
                    text=query_params,
                    location=InspectionLocation.QUERY,
                    location_key="raw_query",
                    on_match=add_match,
                )
                try:
                    parsed = parse_qs(query_params, keep_blank_values=True)
                    for qk, qvals in parsed.items():
                        self._inspect_text(
                            text=qk,
                            location=InspectionLocation.QUERY,
                            location_key=f"key:{qk}",
                            on_match=add_match,
                        )
                        for qv in qvals:
                            self._inspect_text(
                                text=qv,
                                location=InspectionLocation.QUERY,
                                location_key=qk,
                                on_match=add_match,
                            )
                except ValueError:
                    # Exceeded max_num_fields or malformed query encoding; raw_query was already inspected
                    pass
            elif isinstance(query_params, dict):
                for qk, qv in query_params.items():
                    self._inspect_text(
                        text=str(qk),
                        location=InspectionLocation.QUERY,
                        location_key=f"key:{qk}",
                        on_match=add_match,
                    )
                    self._inspect_text(
                        text=str(qv),
                        location=InspectionLocation.QUERY,
                        location_key=str(qk),
                        on_match=add_match,
                    )

        # 3. Inspect Safe Headers
        if headers:
            for hk, hv in headers.items():
                lower_hk = hk.lower()
                if lower_hk in INSPECTABLE_HEADERS or lower_hk.startswith("x-custom"):
                    self._inspect_text(
                        text=str(hv),
                        location=InspectionLocation.HEADER,
                        location_key=hk,
                        on_match=add_match,
                    )

        # 4. Inspect Request Body
        if body_bytes:
            self._inspect_body(body_bytes=body_bytes, on_match=add_match)

        # 5. Inspect Decapsulated Multi-Protocol Canonical Payload (LOGIC-PBL6-002)
        if canonical_payload:
            self._inspect_text(
                text=canonical_payload,
                location=InspectionLocation.BODY,
                location_key="protocol_payload",
                on_match=add_match,
            )

        duration_ms = (time.perf_counter() - start_time) * 1000.0
        is_attack = len(matches) > 0
        rule_risk_score = RuleScorer.calculate_score(matches)
        highest_severity = RuleScorer.get_highest_severity(matches)
        attack_families = RuleScorer.get_attack_families(matches)

        return DetectionResult(
            is_attack=is_attack,
            matches=matches,
            total_matches=len(matches),
            attack_families=attack_families,
            highest_severity=highest_severity,
            rule_risk_score=rule_risk_score,
            execution_time_ms=round(duration_ms, 3),
        )

    def _inspect_text(
        self,
        text: str,
        location: InspectionLocation,
        location_key: str | None,
        on_match: Any,
    ) -> None:
        """Evaluates rules on both raw bounded text and canonicalized representation.

        If text exceeds 16KB (e.g. large JSON leaf string, query param, or raw text),
        applies sliding window (16384 window, 512 overlap) so no payload is truncated (SEC-PBL6-002).
        """
        if not text:
            return

        window_size = 16384
        overlap = 512
        step = window_size - overlap

        if len(text) <= window_size:
            chunks = [(text, location_key)]
        else:
            chunks = [
                (text[offset : offset + window_size], f"{location_key or ''}_offset_{offset}".strip("_"))
                for offset in range(0, len(text), step)
            ]

        for chunk_text, chunk_loc_key in chunks:
            raw_sample, canonical = InputNormalizer.get_canonical_representations(chunk_text)

            # Evaluate all rules on canonical representation
            for rule in self.rules:
                match = rule.evaluate(
                    input_text=canonical,
                    location=location,
                    location_key=chunk_loc_key,
                )
                if match:
                    on_match(match)
                elif raw_sample != canonical:
                    # Fallback to evaluate on raw representation
                    raw_match = rule.evaluate(
                        input_text=raw_sample,
                        location=location,
                        location_key=chunk_loc_key,
                    )
                    if raw_match:
                        on_match(raw_match)

    def _inspect_body(self, body_bytes: bytes, on_match: Any) -> None:
        """Parses and inspects request body (JSON, form, or raw text) safely."""
        if not body_bytes:
            return

        # SEC-PBL6-002: decode with errors="replace" so non-UTF-8 prefix cannot bypass inspection
        text = body_bytes.decode("utf-8", errors="replace")

        # Attempt full JSON traversal with depth and node caps (object_pairs_hook preserves duplicate keys)
        stripped_text = text.lstrip()
        is_json_candidate = stripped_text.startswith(("{", "["))
        parsed_data: Any = None
        json_parsed = False
        if is_json_candidate:
            try:
                parsed_data = json.loads(text, object_pairs_hook=list)
                json_parsed = True
            except (json.JSONDecodeError, ValueError, RecursionError):
                # Invalid JSON or C/Python parser depth overflow; fall through to raw body inspection
                pass

        if json_parsed:
            try:
                self._inspect_json_recursive(
                    data=parsed_data,
                    on_match=on_match,
                    prefix="body",
                    depth=0,
                    max_depth=32,
                    node_budget=[1000],
                )
                return
            except _JsonTraversalLimitError as cap_err:
                logger.warning("JSON traversal cap triggered (%s); falling back to sliding-window body scan", cap_err)

        self._inspect_text(
            text=text,
            location=InspectionLocation.BODY,
            location_key="raw_body",
            on_match=on_match,
        )
        if is_json_candidate:
            unescaped_text = _unescape_json_short_escapes(text)
            if unescaped_text != text:
                self._inspect_text(
                    text=unescaped_text,
                    location=InspectionLocation.BODY,
                    location_key="raw_body",
                    on_match=on_match,
                )

        # Inspect URL-encoded form parameters (application/x-www-form-urlencoded) so + and %XX decode per field
        if "=" in text and not is_json_candidate:
            try:
                parsed_form = parse_qs(text, keep_blank_values=True, max_num_fields=1000)
                for fk, fvals in parsed_form.items():
                    self._inspect_text(
                        text=fk,
                        location=InspectionLocation.BODY,
                        location_key=f"form_key:{fk}",
                        on_match=on_match,
                    )
                    for fv in fvals:
                        self._inspect_text(
                            text=fv,
                            location=InspectionLocation.BODY,
                            location_key=fk,
                            on_match=on_match,
                        )
            except ValueError as form_err:
                logger.warning("Form body parsing skipped due to limit/format error: %s", form_err)

    def _inspect_json_recursive(
        self,
        data: Any,
        on_match: Any,
        prefix: str,
        depth: int = 0,
        max_depth: int = 32,
        node_budget: list[int] | None = None,
    ) -> None:
        """Recursively inspects keys and string values in nested JSON with depth and node caps."""
        if depth > max_depth:
            raise _JsonTraversalLimitError(f"JSON nesting depth exceeded maximum threshold ({max_depth})")
        if node_budget is not None:
            if node_budget[0] <= 0:
                raise _JsonTraversalLimitError("JSON node inspection cap exceeded")
            node_budget[0] -= 1

        if isinstance(data, dict):
            pairs = list(data.items())
        elif isinstance(data, list) and data and all(isinstance(el, tuple) and len(el) == 2 for el in data):
            pairs = data
        else:
            pairs = None

        if pairs is not None:
            for k, v in pairs:
                k_str = str(k)
                self._inspect_text(
                    text=k_str,
                    location=InspectionLocation.BODY,
                    location_key=f"{prefix}.key({k_str})",
                    on_match=on_match,
                )
                self._inspect_json_recursive(
                    data=v,
                    on_match=on_match,
                    prefix=f"{prefix}.{k_str}",
                    depth=depth + 1,
                    max_depth=max_depth,
                    node_budget=node_budget,
                )
        elif isinstance(data, list):
            for i, item in enumerate(data):
                if isinstance(item, (str, dict, list)):
                    self._inspect_json_recursive(
                        data=item,
                        on_match=on_match,
                        prefix=f"{prefix}[{i}]",
                        depth=depth + 1,
                        max_depth=max_depth,
                        node_budget=node_budget,
                    )
        elif isinstance(data, str):
            self._inspect_text(
                text=data,
                location=InspectionLocation.BODY,
                location_key=prefix,
                on_match=on_match,
            )
            if data.lstrip().startswith(("{", "[")):
                try:
                    nested = json.loads(data, object_pairs_hook=list)
                except (json.JSONDecodeError, ValueError, RecursionError):
                    nested = None
                if nested is not None:
                    self._inspect_json_recursive(
                        data=nested,
                        on_match=on_match,
                        prefix=prefix,
                        depth=depth + 1,
                        max_depth=max_depth,
                        node_budget=node_budget,
                    )

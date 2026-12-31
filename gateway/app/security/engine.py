import dataclasses
import json
import logging
import re
import time
from email import policy
from email.parser import BytesParser
from typing import Any
from urllib.parse import parse_qs

from app.security.models import (
    DetectionResult,
    InspectionLocation,
    RuleMatch,
)
from app.security.normalizer import InputNormalizer
from app.security.rules import BaseRule, get_all_rules
from app.security.rules.ssrf import ssrf_request_dns_budget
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


def _json_key_value_text(value: Any) -> str:
    """Encodes a JSON value as a compact literal for key inspection.

    Only MASS-001 inspects a JSON key with the ``"key=<literal>"`` form
    (see _inspect_json_recursive, fix3 R1); every other rule sees the
    bare key name, so a value can no longer false-positive a rule at its
    key location. The literal lets MASS-001 judge the value:
    ``is_admin=true``, ``role="admin"``, ``permissions=[...]``.
    Scalars keep their JSON literal form (strings quoted, true/false/null
    bare) so the string ``"true"`` stays distinguishable from the boolean
    ``true`` and the string ``"null"`` from JSON ``null``. Containers are
    reduced to an emptiness sentinel (``[]``/``[...]``, ``{}``/``{...}``)
    — bounded even for huge arrays — because only emptiness matters at
    key level; the elements themselves are still inspected recursively.
    """
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, bool) or value is None or isinstance(value, (int, float)):
        return json.dumps(value)
    if isinstance(value, list):
        return "[...]" if value else "[]"
    if isinstance(value, dict):
        return "{...}" if value else "{}"
    return "?"


# Staff-only dashboard role endpoint (vulnerable-api/books/views/dashboard.py:
# dashboard_user_set_role — @staff_member_required + @require_POST + the
# auth.change_user permission). The engine has no HTTP method and the rules
# receive no path, so the exemption lives here in add_match: MASS-001/002
# matches are dropped ONLY for this exact path. The endpoint itself still
# enforces staff + change_user, and @require_POST means a GET cannot change
# a role; the exemption never applies to any other path — notably NOT to
# the intentionally-vulnerable /api/v1/vulnerable/users/profile/update/.
_STAFF_ROLE_PATH_RE = re.compile(r"^/dashboard/users/[0-9]+/role/?$")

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


_MULTIPART_BOUNDARY_RE = re.compile(
    r"multipart/form-data\s*;\s*boundary=\"([^\"]+)\""
    r"|multipart/form-data\s*;\s*boundary=([^;\s]+)",
    re.IGNORECASE,
)


def _parse_multipart_fields(
    body_bytes: bytes, content_type: str | None, text: str
) -> list[tuple[str, list[str]]] | None:
    """Parses a multipart/form-data body into (field name, [values]) pairs.

    Fix4 #2: the boundary comes from Content-Type when available, else
    the body's first line (``--<boundary>``). Returns None when the body
    is not multipart — the caller then falls back to the urlencoded
    parser. File parts (with a filename) are skipped: their content is
    already covered by the raw-body scan, and only plain form fields
    carry MASS-style keys. Any parse failure also returns None so a
    malformed body degrades to the pre-existing raw scan, never an
    exception.
    """
    boundary: str | None = None
    if content_type:
        m = _MULTIPART_BOUNDARY_RE.search(content_type)
        if m:
            boundary = m.group(1) or m.group(2)
    if boundary is None:
        first_line = text.split("\n", 1)[0].strip()
        if first_line.startswith("--") and len(first_line) > 2:
            boundary = first_line[2:].strip()
    if not boundary or '"' in boundary or len(boundary) > 200:
        return None
    try:
        envelope = (
            f'Content-Type: multipart/form-data; boundary="{boundary}"\r\n'
            "MIME-Version: 1.0\r\n\r\n"
        ).encode("utf-8") + body_bytes
        msg = BytesParser(policy=policy.default).parsebytes(envelope)
    except Exception:
        return None
    if not msg.is_multipart():
        return None
    try:
        parts = list(msg.iter_parts())
    except Exception:
        return None
    fields: list[tuple[str, list[str]]] = []
    for part in parts:
        if part.get_content_disposition() != "form-data":
            continue
        name = part.get_param("name", header="content-disposition")
        if not name:
            continue
        if part.get_param("filename", header="content-disposition"):
            continue
        payload = part.get_payload(decode=True)
        if payload is None:
            continue
        value = payload.decode("utf-8", errors="replace")
        for fk, fvals in fields:
            if fk == name:
                fvals.append(value)
                break
        else:
            fields.append((name, [value]))
    return fields


class RuleEngine:
    """Core deterministic signature-based detection engine."""

    def __init__(self, rules: list[BaseRule] | None = None, enable_scan_cache: bool = True) -> None:
        self.rules: list[BaseRule] = rules if rules is not None else get_all_rules()
        # Per-pass scan memo (see _evaluate_rule). Disable only for
        # equivalence testing against the unmemoized path.
        self.enable_scan_cache = enable_scan_cache

    # Cache key: (rule identity, location, scanned text, location_key or None).
    # location_key is folded in ONLY for location_key_sensitive rules; every
    # other rule's outcome is a pure function of (input_text, location), so
    # reusing its result across locations is exact. The cached match is
    # copied with the caller's location_key on a hit, so ALL matches are
    # still recorded at each location and RuleScorer totals are unchanged.
    # NOTE: this memoizes the SCANNING work, not the match counting — it does
    # NOT skip per-field scans when decoded == raw (that would change scores).
    _ScanCacheKey = tuple[int, object, str, str | None]
    _ScanCache = dict[_ScanCacheKey, RuleMatch | None]

    def _evaluate_rule(
        self,
        rule: BaseRule,
        text: str,
        location: InspectionLocation,
        location_key: str | None,
        scan_cache: _ScanCache | None,
    ) -> RuleMatch | None:
        """Evaluates one rule, reusing a memoized result for identical scans."""
        if scan_cache is None:
            return rule.evaluate(input_text=text, location=location, location_key=location_key)
        cache_key: RuleEngine._ScanCacheKey = (
            id(rule),
            location,
            text,
            # Duck-typed rules (no BaseRule parent) default to insensitive.
            location_key if getattr(rule, "location_key_sensitive", False) else None,
        )
        if cache_key in scan_cache:
            cached = scan_cache[cache_key]
            if cached is None:
                return None
            return dataclasses.replace(cached, location=location, location_key=location_key)
        result = rule.evaluate(input_text=text, location=location, location_key=location_key)
        scan_cache[cache_key] = result
        return result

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
        # One memo per inspect pass: identical (rule, text) scans at different
        # locations cost one regex run; the cache is pass-local (never shared
        # across requests/threads) and dropped when the pass returns.
        scan_cache: RuleEngine._ScanCache | None = {} if self.enable_scan_cache else None

        def add_match(match: RuleMatch | None):
            if match is not None:
                # Finding #3 (ponytail trial audit): the staff-only dashboard
                # role endpoint legitimately posts role=Admin/Staff, which
                # MASS-001/002 would otherwise block with a 403. Drop those
                # two rules' matches ONLY on that exact path; every other
                # path keeps full MASS protection.
                if match.rule_id in ("MASS-001", "MASS-002") and isinstance(path, str) and _STAFF_ROLE_PATH_RE.match(path):
                    return
                dedup_key = (match.rule_id, match.location, match.location_key)
                if dedup_key not in seen_keys:
                    seen_keys.add(dedup_key)
                    matches.append(match)

        with ssrf_request_dns_budget():
            # 1. Inspect URI Path
            if path:
                self._inspect_text(
                    text=path,
                    location=InspectionLocation.PATH,
                    location_key="path",
                    on_match=add_match,
                    scan_cache=scan_cache,
                )

            # 2. Inspect Query Parameters
            if query_params:
                if isinstance(query_params, str):
                    self._inspect_text(
                        text=query_params,
                        location=InspectionLocation.QUERY,
                        location_key="raw_query",
                        on_match=add_match,
                        scan_cache=scan_cache,
                    )
                    try:
                        parsed = parse_qs(query_params, keep_blank_values=True)
                        for qk, qvals in parsed.items():
                            self._inspect_text(
                                text=qk,
                                location=InspectionLocation.QUERY,
                                location_key=f"key:{qk}",
                                on_match=add_match,
                                scan_cache=scan_cache,
                            )
                            for qv in qvals:
                                self._inspect_text(
                                    text=qv,
                                    location=InspectionLocation.QUERY,
                                    location_key=qk,
                                    on_match=add_match,
                                    scan_cache=scan_cache,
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
                            scan_cache=scan_cache,
                        )
                        self._inspect_text(
                            text=str(qv),
                            location=InspectionLocation.QUERY,
                            location_key=str(qk),
                            on_match=add_match,
                            scan_cache=scan_cache,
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
                            scan_cache=scan_cache,
                        )

            # 4. Inspect Request Body
            if body_bytes:
                content_type = None
                if headers:
                    for hk, hv in headers.items():
                        if hk.lower() == "content-type":
                            content_type = str(hv)
                            break
                self._inspect_body(
                    body_bytes=body_bytes,
                    on_match=add_match,
                    scan_cache=scan_cache,
                    content_type=content_type,
                )

            # 5. Inspect Decapsulated Multi-Protocol Canonical Payload (LOGIC-PBL6-002)
            if canonical_payload:
                self._inspect_text(
                    text=canonical_payload,
                    location=InspectionLocation.BODY,
                    location_key="protocol_payload",
                    on_match=add_match,
                    scan_cache=scan_cache,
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
        scan_cache: _ScanCache | None = None,
        only_rule_ids: frozenset[str] | set[str] | None = None,
    ) -> None:
        """Evaluates rules on both raw bounded text and canonicalized representation.

        If text exceeds 16KB (e.g. large JSON leaf string, query param, or raw text),
        applies sliding window (16384 window, 512 overlap) so no payload is truncated (SEC-PBL6-002).

        ``only_rule_ids`` restricts the evaluation to the named rules (used
        by the JSON key inspection so only MASS-001 sees the ``key=<literal>``
        form — see _inspect_json_recursive, fix3 R1).
        """
        if not text:
            return

        window_size = 16384
        overlap = 512
        step = window_size - overlap

        if len(text) <= window_size:
            chunks = [(text, location_key)]
        else:
            # Reuse identical location_key across overlapping windows so seen_keys
            # deduplicates a payload spanning the 512-byte overlap boundary (#4).
            chunks = [
                (text[offset : offset + window_size], location_key)
                for offset in range(0, len(text), step)
            ]

        for chunk_text, chunk_loc_key in chunks:
            raw_sample, canonical = InputNormalizer.get_canonical_representations(chunk_text)

            # Evaluate all rules on canonical representation
            for rule in self.rules:
                if only_rule_ids is not None and rule.rule_id not in only_rule_ids:
                    continue
                match = self._evaluate_rule(
                    rule, canonical, location, chunk_loc_key, scan_cache
                )
                if match:
                    on_match(match)
                elif raw_sample != canonical:
                    # Fallback to evaluate on raw representation
                    raw_match = self._evaluate_rule(
                        rule, raw_sample, location, chunk_loc_key, scan_cache
                    )
                    if raw_match:
                        on_match(raw_match)

    def _inspect_body(
        self,
        body_bytes: bytes,
        on_match: Any,
        scan_cache: _ScanCache | None = None,
        content_type: str | None = None,
    ) -> None:
        """Parses and inspects request body (JSON, form, or raw text) safely."""
        if not body_bytes:
            return

        # SEC-PBL6-002: decode with errors="replace" so non-UTF-8 prefix cannot bypass inspection
        text = body_bytes.decode("utf-8", errors="replace")

        # Attempt full JSON traversal with depth and node caps (object_pairs_hook preserves duplicate keys)
        json_text = text.lstrip("\ufeff \t\r\n")
        is_json_candidate = json_text.startswith(("{", "["))
        parsed_data: Any = None
        json_parsed = False
        if is_json_candidate:
            try:
                parsed_data = json.loads(json_text, object_pairs_hook=list)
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
                    scan_cache=scan_cache,
                )
                return
            except _JsonTraversalLimitError as cap_err:
                logger.warning("JSON traversal cap triggered (%s); falling back to sliding-window body scan", cap_err)

        self._inspect_text(
            text=text,
            location=InspectionLocation.BODY,
            location_key="raw_body",
            on_match=on_match,
            scan_cache=scan_cache,
        )
        if is_json_candidate:
            unescaped_text = _unescape_json_short_escapes(text)
            if unescaped_text != text:
                self._inspect_text(
                    text=unescaped_text,
                    location=InspectionLocation.BODY,
                    location_key="raw_body",
                    on_match=on_match,
                    scan_cache=scan_cache,
                )

        # Fix4 #2: multipart/form-data field inspection. A multipart body
        # has no "&" separators, so the urlencoded parser below never sees
        # its field names, and the raw MASS regex needs "key=value" text
        # multipart never contains — is_admin/role sailed through with
        # score 0.0 while the same values urlencoded scored 96.2. Parse
        # the boundary (Content-Type first, else the body's first line)
        # with the stdlib email parser and inspect each field exactly
        # like a form field (bare key at form_key:, value at the key).
        # The raw scan above already ran, so this only adds the field
        # structure the raw scan cannot see. NOT scoped as "rely on
        # schema validation": the rule engine itself must catch it.
        multipart_fields = _parse_multipart_fields(body_bytes, content_type, text)
        if multipart_fields is not None:
            for fk, fvals in multipart_fields:
                self._inspect_text(
                    text=fk,
                    location=InspectionLocation.BODY,
                    location_key=f"form_key:{fk}",
                    on_match=on_match,
                    scan_cache=scan_cache,
                )
                for fv in fvals:
                    self._inspect_text(
                        text=fv,
                        location=InspectionLocation.BODY,
                        location_key=fk,
                        on_match=on_match,
                        scan_cache=scan_cache,
                    )
            return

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
                        scan_cache=scan_cache,
                    )
                    for fv in fvals:
                        self._inspect_text(
                            text=fv,
                            location=InspectionLocation.BODY,
                            location_key=fk,
                            on_match=on_match,
                            scan_cache=scan_cache,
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
        scan_cache: _ScanCache | None = None,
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
                # Fix3 R1: the shared key inspection must see the BARE key
                # name only. Feeding "key=<literal>" to all 28 rules caused
                # SQLI-001 false positives on benign keys ("yes or no" ->
                # `or no="yes"`) and a +4.0 RuleScorer shift, because the
                # value was scanned twice (once inside the key text, once as
                # its own leaf). Only MASS-001 judges the value at key level
                # (trial-audit #4: {"is_admin": false} must not match), so
                # only it gets the "key=<literal>" form, via a second
                # _inspect_text call restricted to that rule.
                key_location = f"{prefix}.key({k_str})"
                self._inspect_text(
                    text=k_str,
                    location=InspectionLocation.BODY,
                    location_key=key_location,
                    on_match=on_match,
                    scan_cache=scan_cache,
                )
                self._inspect_text(
                    text=f"{k_str}={_json_key_value_text(v)}",
                    location=InspectionLocation.BODY,
                    location_key=key_location,
                    on_match=on_match,
                    scan_cache=scan_cache,
                    only_rule_ids={"MASS-001"},
                )
                self._inspect_json_recursive(
                    data=v,
                    on_match=on_match,
                    prefix=f"{prefix}.{k_str}",
                    depth=depth + 1,
                    max_depth=max_depth,
                    node_budget=node_budget,
                    scan_cache=scan_cache,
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
                        scan_cache=scan_cache,
                    )
        elif isinstance(data, str):
            self._inspect_text(
                text=data,
                location=InspectionLocation.BODY,
                location_key=prefix,
                on_match=on_match,
                scan_cache=scan_cache,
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
                        scan_cache=scan_cache,
                    )

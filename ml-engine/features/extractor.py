"""Unified 17-Dimensional Feature Vector Pipeline & Normalizer.

This module implements Task 3.4 (Issue #17) for the WAF ML Defense Engine.
It unifies:
- Task 3.1: Morphological and statistical payload features (12 features)
- Task 3.2: Attack keyword frequencies and regex pattern matches (5 canonical features)
into an exact 17-dimensional feature vector (numpy.ndarray) compatible with
Random Forest and Isolation Forest classifiers.

Optionally, it integrates Task 3.3 (23 HTTP context features) for extended
multimodal requests (40 dimensions total).

It also provides:
- FeatureNormalizer (empirical default bounds or trainable Min-Max scaling)
- High-throughput batch feature extraction (< 0.05ms/sample)
- Composite payload aggregation from HTTP request components (path, query, body)

Academic & Industry Foundation:
- [Ref 08] Torrano-Gimenez et al. (Wiley SCN 2015): 17-dimensional unified vector model.
- [Ref 10] M. Hasan et al. (IEEE Access 2023): Systematic feature tokenization for SQLi.
- [Ref 09] MDPI Electronics 2025: Lightweight feature extraction for real-time inline WAF.
"""

from __future__ import annotations

import json
import math
import re
from dataclasses import asdict, dataclass
from typing import Any, Mapping

import numpy as np

from .canonicalizer import (
    _sanitize_jsonable,
    canonicalize_payload,
    get_encoding_layer_depth,
)
from .http_context import (
    HTTP_CONTEXT_FEATURE_NAMES,
    extract_http_context_features,
)
from .keywords import (
    count_cmd_injection_patterns,
    count_cmd_keywords,
    extract_keyword_features,
)
from .payload import (
    calculate_entropy,
    extract_payload_features,
)

CANONICAL_FEATURE_NAMES: list[str] = [
    "length",
    "entropy",
    "count_single_quote",
    "count_double_quote",
    "count_less_than",
    "count_greater_than",
    "count_semicolon",
    "count_hyphen",
    "count_slash",
    "count_backslash",
    "count_parenthesis",
    "special_char_ratio",
    "sql_keyword_count",
    "xss_keyword_count",
    "sqli_regex_matches",
    "xss_regex_matches",
    "path_traversal_matches",
]

CANONICAL_FEATURE_NAMES_V2: list[str] = CANONICAL_FEATURE_NAMES + [
    "cmd_keyword_count",
    "cmd_regex_matches",
    "encoding_layer_depth",
    "sql_comment_and_func_score",
    "param_value_entropy_ratio",
    "numeric_anomaly_flag",
    "natural_text_ratio",
    "safe_structured_ratio",
    "protocol_complexity_score",
    "ssrf_regex_matches",
]

EXTENDED_FEATURE_NAMES: list[str] = CANONICAL_FEATURE_NAMES + HTTP_CONTEXT_FEATURE_NAMES


# -----------------------------------------------------------------------------
# COMPOSITE PAYLOAD RESOLVER
# -----------------------------------------------------------------------------

def _to_utf8_text(value: Any) -> str:
    """Safely decodes bytes/bytearray to UTF-8 text instead of str(bytes) -> \"b'...'\"."""
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    if isinstance(value, (bytes, bytearray)):
        return value.decode("utf-8", errors="replace")
    # Ponytail #12: NaN / +/-inf floats must not become the literal tokens
    # "nan" / "inf" (pandas CSV rows carry NaN; live requests never do, so
    # the token would be a train/serve skew vector). Finite numbers keep
    # their digits via str(value) below.
    if isinstance(value, float) and not math.isfinite(value):
        return ""
    return str(value)


def _serialize_structured_body(val: Any) -> str:
    """Serializes structured body payloads (dict or list) into JSON text."""
    try:
        # Ponytail #12: allow_nan=False + the sanitizer from canonicalizer —
        # a NaN float in a CSV row used to serialize as the literal token NaN.
        return json.dumps(_sanitize_jsonable(val), allow_nan=False)
    except Exception:
        return str(val)


def resolve_payload_text(
    payload_or_request: Any = None,
    path: str | None = None,
    query_params: Any = None,
    body: Any = None,
) -> str:
    """Extracts or resolves a unified string payload from diverse request representations.

    Supports:
    - Raw string / bytes payload directly
    - Dictionary or mapping representing an HTTP request (keys: 'path', 'query_params', 'body')
    - Explicit component kwargs
    """
    if payload_or_request is None:
        parts: list[str] = []
        if path:
            parts.append(_to_utf8_text(path))
        # Ponytail #12: a bare numeric scalar is payload text too (its
        # digits); NaN/inf collapse to "" via _to_utf8_text. The scalar check
        # comes FIRST: `if query_params:` is truthy for 12345 but neither
        # the str/bytes nor the Mapping branch matches it, so a trailing
        # elif would never fire for truthy scalars.
        if isinstance(query_params, (bool, int, float)):
            parts.append(_to_utf8_text(query_params))
        elif query_params:
            if isinstance(query_params, (str, bytes, bytearray)):
                parts.append(_to_utf8_text(query_params))
            elif isinstance(query_params, Mapping):
                parts.append("&".join(f"{k}={_to_utf8_text(v)}" for k, v in query_params.items()))
        if isinstance(body, (bool, int, float)):
            # Ponytail #12: same scalar handling as query_params above.
            parts.append(_to_utf8_text(body))
        elif body:
            if isinstance(body, (str, bytes, bytearray)):
                parts.append(_to_utf8_text(body))
            elif isinstance(body, (Mapping, list)):
                parts.append(_serialize_structured_body(body))
        return " ".join(parts).strip()

    if isinstance(payload_or_request, str):
        return payload_or_request
    if isinstance(payload_or_request, (bytes, bytearray)):
        return payload_or_request.decode("utf-8", errors="replace")

    if isinstance(payload_or_request, Mapping):
        # Extract components from dict
        req_path = _to_utf8_text(payload_or_request.get("path", "") or path or "")
        # Ponytail #12: explicit None checks (not `or`) so a scalar 0 is not
        # silently replaced by the kwarg/default, and a NaN reaches the
        # scalar branch below instead of being dropped.
        req_q = payload_or_request.get("query_params")
        if req_q is None:
            req_q = query_params
        req_b = payload_or_request.get("body")
        if req_b is None:
            req_b = body

        q_str = ""
        if isinstance(req_q, (str, bytes, bytearray)):
            q_str = _to_utf8_text(req_q)
        elif isinstance(req_q, Mapping):
            q_str = "&".join(f"{k}={_to_utf8_text(v)}" for k, v in req_q.items())
        elif isinstance(req_q, (bool, int, float)):
            q_str = _to_utf8_text(req_q)

        b_str = ""
        if isinstance(req_b, (str, bytes, bytearray)):
            b_str = _to_utf8_text(req_b)
        elif isinstance(req_b, (Mapping, list)):
            b_str = _serialize_structured_body(req_b)
        elif isinstance(req_b, (bool, int, float)):
            b_str = _to_utf8_text(req_b)

        parts = [p for p in [req_path, q_str, b_str] if p]
        return " ".join(parts).strip()

    return str(payload_or_request)


# -----------------------------------------------------------------------------
# HELPER EXTRACTION FUNCTIONS FOR V2 EXTENDED DIMENSIONS (f18-f27)
# -----------------------------------------------------------------------------

# SSRF regex patterns — mirror of gateway/app/security/rules/ssrf.py — keep in sync.
# SSRF-001..004 compiled with the same flags (re.IGNORECASE | re.DOTALL).
# Used only by calc_ssrf_regex_matches (f27); gateway code is never imported
# into ml-engine.
_SSRF_PATTERN_DANGEROUS_SCHEME = re.compile(
    r"\b(?:file|gopher|dict|ldap|ldaps|tftp|netdoc|jar|php)://[^\s'\"<>]+",
    re.IGNORECASE | re.DOTALL,
)
_SSRF_PATTERN_IMDS = re.compile(
    r"(?:https?://)?(?:169\.254\.169\.254|100\.100\.100\.200|"
    r"metadata\.google\.internal|metadata\.azure\.com|\[?fd00:ec2::254\]?)(?:[:/?#&\s]|$)",
    re.IGNORECASE | re.DOTALL,
)
_SSRF_PATTERN_PRIVATE_URL = re.compile(
    r"\bhttps?://(?:localhost|127\.\d{1,3}\.\d{1,3}\.\d{1,3}|0\.0\.0\.0|"
    r"\[::1?\]|\[0:0:0:0:0:0:0:1\]|"
    r"10\.\d{1,3}\.\d{1,3}\.\d{1,3}|"
    r"192\.168\.\d{1,3}\.\d{1,3}|"
    r"172\.(?:1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3})(?:[:/?#&\s]|$)",
    re.IGNORECASE | re.DOTALL,
)
_SSRF_PATTERN_OBFUSCATED_IP = re.compile(
    r"\bhttps?://(?:0x7f[0-9a-f]{6}|2130706433|0177\.[0-7.]+|"
    r"2852039166|0xa9fea9fe)(?:[:/?#&\s]|$)",
    re.IGNORECASE | re.DOTALL,
)
_SSRF_PATTERNS: tuple[re.Pattern[str], ...] = (
    _SSRF_PATTERN_DANGEROUS_SCHEME,
    _SSRF_PATTERN_IMDS,
    _SSRF_PATTERN_PRIVATE_URL,
    _SSRF_PATTERN_OBFUSCATED_IP,
)


def calc_ssrf_regex_matches(text: str) -> float:
    """Total match count of the SSRF-001..004 rule patterns on canonical text.

    Mirrors gateway/app/security/rules/ssrf.py (same pattern strings and
    flags). Returns a float count, like the other *_regex_matches features.
    Callers must pass canonical text WITHOUT header tokens.
    """
    if not text:
        return 0.0
    return float(sum(len(p.findall(text)) for p in _SSRF_PATTERNS))

# Ponytail #1 (ReDoS): block-comment span capped at 128 chars (see
# keywords.py: the unrolled-loop form was measured slower than the old
# unbounded pattern on unterminated '/* ' input, so a bounded lazy span
# is used here as well).
_SQL_SPECIAL_PATTERN = re.compile(
    r"(/\*[\s\S]{0,128}?\*/|--|\b(?:char|concat|sleep|benchmark|hex|unhex|load_file|md5|sha1|ord|ascii)\s*\(|0x[0-9a-fA-F]{4,})",
    re.IGNORECASE,
)
_NUMERIC_ANOMALY_REGEX = re.compile(
    r"(\b\d+\s*=\s*\d+\b|['\"][a-zA-Z0-9]+['\"]\s*=\s*['\"][a-zA-Z0-9]+['\"]|\b\d+\s*>\s*\d+\b|\b\d+\s*/\s*0\b|\btrue\s*=\s*true\b)",
    re.IGNORECASE,
)
_ALPHA_SPACE_REGEX = re.compile(r"[a-zA-Z ]")
_SAFE_STRUCTURED_REGEX = re.compile(r"[a-zA-Z0-9_=&./:-]")


def calc_sql_comment_and_func_score(text: str) -> float:
    if not text:
        return 0.0
    return float(len(_SQL_SPECIAL_PATTERN.findall(text)))


def calc_param_value_entropy_ratio(text: str) -> float:
    if not text:
        return 0.0
    vals: list[str] = []
    if "=" in text:
        for part in text.split("&"):
            if "=" in part:
                vals.append(part.split("=", 1)[1])
    if not vals:
        vals = text.split()
    if not vals:
        return 0.0
    max_ent = max(calculate_entropy(v) for v in vals)
    return float(min(1.0, max_ent / 8.0))


def check_numeric_anomaly(text: str) -> float:
    if not text:
        return 0.0
    return 1.0 if bool(_NUMERIC_ANOMALY_REGEX.search(text)) else 0.0


def calc_natural_text_ratio(text: str) -> float:
    if not text:
        return 0.0
    n_matches = len(_ALPHA_SPACE_REGEX.findall(text))
    return float(n_matches / max(1, len(text)))


def calc_safe_structured_ratio(text: str) -> float:
    if not text:
        return 0.0
    n_matches = len(_SAFE_STRUCTURED_REGEX.findall(text))
    return float(n_matches / max(1, len(text)))


def calc_protocol_complexity_score(text: str) -> float:
    if not text:
        return 0.0
    delimiters = text.count("{") + text.count("[") + text.count("<") + text.count("&") + text.count("=")
    return float(min(20.0, float(delimiters)))


# -----------------------------------------------------------------------------
# FEATURE CONTAINER
# -----------------------------------------------------------------------------

@dataclass(frozen=True)
class CanonicalFeatureVector:
    """Immutable container holding the canonical 17-dimensional feature vector."""

    length: float
    entropy: float
    count_single_quote: float
    count_double_quote: float
    count_less_than: float
    count_greater_than: float
    count_semicolon: float
    count_hyphen: float
    count_slash: float
    count_backslash: float
    count_parenthesis: float
    special_char_ratio: float
    sql_keyword_count: float
    xss_keyword_count: float
    sqli_regex_matches: float
    xss_regex_matches: float
    path_traversal_matches: float

    def to_dict(self) -> dict[str, float]:
        """Serializes features into a dictionary keyed by CANONICAL_FEATURE_NAMES."""
        return asdict(self)

    def to_list(self) -> list[float]:
        """Returns the 17 features as an ordered Python float list."""
        return [getattr(self, name) for name in CANONICAL_FEATURE_NAMES]

    def to_numpy(self, dtype: np.dtype = np.float32) -> np.ndarray:
        """Converts features to a 1D NumPy array of shape (17,)."""
        return np.array(self.to_list(), dtype=dtype)


@dataclass(frozen=True)
class CanonicalFeatureVectorV2:
    """Immutable container holding the canonical 27-dimensional feature vector."""

    length: float
    entropy: float
    count_single_quote: float
    count_double_quote: float
    count_less_than: float
    count_greater_than: float
    count_semicolon: float
    count_hyphen: float
    count_slash: float
    count_backslash: float
    count_parenthesis: float
    special_char_ratio: float
    sql_keyword_count: float
    xss_keyword_count: float
    sqli_regex_matches: float
    xss_regex_matches: float
    path_traversal_matches: float
    cmd_keyword_count: float
    cmd_regex_matches: float
    encoding_layer_depth: float
    sql_comment_and_func_score: float
    param_value_entropy_ratio: float
    numeric_anomaly_flag: float
    natural_text_ratio: float
    safe_structured_ratio: float
    protocol_complexity_score: float
    ssrf_regex_matches: float

    def to_dict(self) -> dict[str, float]:
        """Serializes features into a dictionary keyed by CANONICAL_FEATURE_NAMES_V2."""
        return asdict(self)

    def to_list(self) -> list[float]:
        """Returns the 27 features as an ordered Python float list."""
        return [getattr(self, name) for name in CANONICAL_FEATURE_NAMES_V2]

    def to_numpy(self, dtype: np.dtype = np.float32) -> np.ndarray:
        """Converts features to a 1D NumPy array of shape (27,)."""
        return np.array(self.to_list(), dtype=dtype)


# -----------------------------------------------------------------------------
# MIN-MAX FEATURE NORMALIZER
# -----------------------------------------------------------------------------

# Empirical maximum upper bounds for the 17 canonical features (derived from Web security baselines)
EMPIRICAL_MAX_BOUNDS: np.ndarray = np.array(
    [
        2048.0,  # length
        8.0,     # entropy (Shannon entropy max for 256 byte distribution is 8.0)
        50.0,    # count_single_quote
        50.0,    # count_double_quote
        50.0,    # count_less_than
        50.0,    # count_greater_than
        50.0,    # count_semicolon
        50.0,    # count_hyphen
        50.0,    # count_slash
        50.0,    # count_backslash
        50.0,    # count_parenthesis
        1.0,     # special_char_ratio (already bounded in [0, 1])
        20.0,    # sql_keyword_count
        20.0,    # xss_keyword_count
        10.0,    # sqli_regex_matches
        10.0,    # xss_regex_matches
        10.0,    # path_traversal_matches
    ],
    dtype=np.float32,
)

EMPIRICAL_MIN_BOUNDS: np.ndarray = np.zeros(17, dtype=np.float32)

# Empirical maximum upper bounds for the 23 HTTP context features
HTTP_EMPIRICAL_MAX_BOUNDS: np.ndarray = np.array(
    [
        1.0,      # method_is_get
        1.0,      # method_is_post
        1.0,      # method_is_put
        1.0,      # method_is_delete
        1.0,      # method_is_patch
        1.0,      # method_is_other
        2048.0,   # path_length
        20.0,     # path_depth
        2048.0,   # query_length
        50.0,     # query_param_count
        10.0,     # query_to_path_ratio
        65536.0,  # body_length
        1.0,      # content_type_is_json
        1.0,      # content_type_is_form
        1.0,      # content_type_is_multipart
        1.0,      # content_type_is_xml
        1.0,      # content_type_is_missing
        50.0,     # header_count
        1.0,      # has_authorization
        1.0,      # has_cookie
        512.0,    # user_agent_length
        1.0,      # is_suspicious_user_agent
        1.0,      # content_length_mismatch
    ],
    dtype=np.float32,
)

HTTP_EMPIRICAL_MIN_BOUNDS: np.ndarray = np.zeros(23, dtype=np.float32)

EXTENDED_EMPIRICAL_MAX_BOUNDS: np.ndarray = np.concatenate(
    [EMPIRICAL_MAX_BOUNDS, HTTP_EMPIRICAL_MAX_BOUNDS]
)
EXTENDED_EMPIRICAL_MIN_BOUNDS: np.ndarray = np.zeros(40, dtype=np.float32)

# Empirical maximum upper bounds for the 10 extra v2 features (indices 17-26
# of the 27-D vector), in CANONICAL_FEATURE_NAMES_V2 order. Bounds mirror the
# 17-D conventions (counts 20.0, regex-match counts 10.0, ratios/flags 1.0)
# and the calculators' own caps (encoding_layer_depth <= MAX_CANONICAL_DEPTH
# = 3, protocol_complexity_score capped at 20.0).
V2_EXTRA_EMPIRICAL_MAX_BOUNDS: np.ndarray = np.array(
    [
        20.0,  # cmd_keyword_count
        10.0,  # cmd_regex_matches
        3.0,   # encoding_layer_depth
        10.0,  # sql_comment_and_func_score
        1.0,   # param_value_entropy_ratio (already bounded in [0, 1])
        1.0,   # numeric_anomaly_flag (0/1)
        1.0,   # natural_text_ratio (already bounded in [0, 1])
        1.0,   # safe_structured_ratio (already bounded in [0, 1])
        20.0,  # protocol_complexity_score
        10.0,  # ssrf_regex_matches
    ],
    dtype=np.float32,
)
V2_EMPIRICAL_MAX_BOUNDS: np.ndarray = np.concatenate(
    [EMPIRICAL_MAX_BOUNDS, V2_EXTRA_EMPIRICAL_MAX_BOUNDS]
)
V2_EMPIRICAL_MIN_BOUNDS: np.ndarray = np.zeros(27, dtype=np.float32)


class FeatureNormalizer:
    """Min-Max normalizer for 17-, 27- or 40-dimensional feature vectors.

    Can operate in:
    1. Default empirical mode: Uses standardized domain upper bounds.
       Automatically adapts to 17-dim canonical, 27-dim v2 or 40-dim
       extended vectors.
    2. Fitted mode: Learns min and max vectors from training data matrix X.
    """

    def __init__(
        self,
        min_bounds: np.ndarray | None = None,
        max_bounds: np.ndarray | None = None,
        clip: bool = True,
    ) -> None:
        self.clip = clip
        self.min_bounds = (
            min_bounds.copy().astype(np.float32)
            if min_bounds is not None
            else EMPIRICAL_MIN_BOUNDS.copy()
        )
        self.max_bounds = (
            max_bounds.copy().astype(np.float32)
            if max_bounds is not None
            else EMPIRICAL_MAX_BOUNDS.copy()
        )
        # Prevent division by zero
        diff = self.max_bounds - self.min_bounds
        diff[diff == 0.0] = 1.0
        self.scale_range = diff

    def fit(self, X: np.ndarray) -> FeatureNormalizer:
        """Fits normalizer bounds from data matrix X (shape: [N, 17], [N, 27] or [N, 40])."""
        arr = np.asarray(X, dtype=np.float32)
        if arr.ndim == 1:
            arr = arr.reshape(1, -1)
        self.min_bounds = np.min(arr, axis=0)
        self.max_bounds = np.max(arr, axis=0)
        diff = self.max_bounds - self.min_bounds
        diff[diff == 0.0] = 1.0
        self.scale_range = diff
        return self

    def _has_default_bounds(self) -> bool:
        """True when the bounds are still the default 17-D empirical ones."""
        return (
            self.min_bounds.shape == EMPIRICAL_MIN_BOUNDS.shape
            and self.max_bounds.shape == EMPIRICAL_MAX_BOUNDS.shape
            and bool(np.array_equal(self.min_bounds, EMPIRICAL_MIN_BOUNDS))
            and bool(np.array_equal(self.max_bounds, EMPIRICAL_MAX_BOUNDS))
        )

    def transform(self, X: np.ndarray) -> np.ndarray:
        """Applies Min-Max scaling to input array X.

        Accepts 17-D, 27-D and 40-D vectors. A default-constructed
        normalizer (17-D empirical bounds) adapts to 27-D / 40-D inputs
        using the matching empirical bounds (V2 / extended). A fitted
        normalizer, or one built with explicit bounds, requires the input
        dimension to match its bounds and raises a clear ValueError
        otherwise instead of a raw NumPy broadcast error.
        """
        arr = np.asarray(X, dtype=np.float32)
        if arr.ndim == 0:
            raise ValueError(
                "FeatureNormalizer: cannot transform a 0-D scalar; "
                "pass a 17-D, 27-D or 40-D vector (or a batch of them)."
            )
        dim = arr.shape[-1]
        if dim == len(self.min_bounds):
            scaled = (arr - self.min_bounds) / self.scale_range
        elif dim in (27, 40) and self._has_default_bounds():
            if dim == 27:
                min_b = V2_EMPIRICAL_MIN_BOUNDS
                max_b = V2_EMPIRICAL_MAX_BOUNDS
            else:
                min_b = EXTENDED_EMPIRICAL_MIN_BOUNDS
                max_b = EXTENDED_EMPIRICAL_MAX_BOUNDS
            scale = max_b - min_b
            scale[scale == 0.0] = 1.0
            scaled = (arr - min_b) / scale
        else:
            raise ValueError(
                "FeatureNormalizer: cannot transform "
                f"{dim}-D input with {len(self.min_bounds)}-D bounds "
                f"(min_bounds shape {tuple(self.min_bounds.shape)}). "
                f"Fit the normalizer on {dim}-D data (fit / fit_transform) "
                "or construct it with matching min/max bounds."
            )

        if self.clip:
            scaled = np.clip(scaled, 0.0, 1.0)
        return scaled

    def fit_transform(self, X: np.ndarray) -> np.ndarray:
        """Fits on X and returns transformed X."""
        return self.fit(X).transform(X)


# -----------------------------------------------------------------------------
# MAIN PIPELINE EXTRACTOR
# -----------------------------------------------------------------------------

class FeatureExtractorPipeline:
    """Production unified feature vector pipeline for WAF Machine Learning."""

    def __init__(
        self,
        normalizer: FeatureNormalizer | None = None,
        normalize_by_default: bool = False,
    ) -> None:
        self.normalizer = normalizer or FeatureNormalizer()
        self.normalize_by_default = normalize_by_default

    def extract_canonical_features(
        self,
        sample: Any = None,
        path: str | None = None,
        query_params: Any = None,
        body: Any = None,
    ) -> CanonicalFeatureVector:
        """Extracts the exact 17 canonical features as a CanonicalFeatureVector."""
        text = resolve_payload_text(sample, path=path, query_params=query_params, body=body)

        morph = extract_payload_features(text)
        kw = extract_keyword_features(text)

        return CanonicalFeatureVector(
            length=morph.length,
            entropy=morph.entropy,
            count_single_quote=morph.count_single_quote,
            count_double_quote=morph.count_double_quote,
            count_less_than=morph.count_less_than,
            count_greater_than=morph.count_greater_than,
            count_semicolon=morph.count_semicolon,
            count_hyphen=morph.count_hyphen,
            count_slash=morph.count_slash,
            count_backslash=morph.count_backslash,
            count_parenthesis=morph.count_parenthesis,
            special_char_ratio=morph.special_char_ratio,
            sql_keyword_count=kw.sql_keyword_count,
            xss_keyword_count=kw.xss_keyword_count,
            sqli_regex_matches=kw.sqli_regex_matches,
            xss_regex_matches=kw.xss_regex_matches,
            path_traversal_matches=kw.path_traversal_matches,
        )

    def extract_vector(
        self,
        sample: Any = None,
        normalize: bool | None = None,
        include_http_context: bool = False,
        path: str | None = None,
        query_params: Any = None,
        body: Any = None,
        method: str = "GET",
        headers: Any = None,
        user_agent: str | None = None,
    ) -> np.ndarray:
        """Extracts a 1D NumPy array feature vector.

        Args:
            sample: Raw payload string or request mapping.
            normalize: If True, applies Min-Max scaling to canonical features.
            include_http_context: If True, appends 23 HTTP context features (40-dim).

        Returns:
            np.ndarray of shape (17,) or (40,).
        """
        canonical = self.extract_canonical_features(
            sample, path=path, query_params=query_params, body=body
        )
        vec = canonical.to_numpy(dtype=np.float32)

        should_normalize = (
            normalize if normalize is not None else self.normalize_by_default
        )

        if not include_http_context:
            if should_normalize:
                vec = self.normalizer.transform(vec)
            return vec

        # Extract HTTP context features
        if isinstance(sample, Mapping):
            http_feat = extract_http_context_features(
                method=sample.get("method", method),
                path=sample.get("path", path or "/"),
                query_params=sample.get("query_params", query_params),
                headers=sample.get("headers", headers),
                body=sample.get("body", body),
                user_agent=sample.get("user_agent", user_agent),
            )
        else:
            http_feat = extract_http_context_features(
                method=method,
                path=path or "/",
                query_params=query_params,
                headers=headers,
                body=body,
                user_agent=user_agent,
            )

        http_vec = np.array(http_feat.to_list(), dtype=np.float32)
        raw_extended = np.concatenate([vec, http_vec])

        if should_normalize:
            return self.normalizer.transform(raw_extended)
        return raw_extended

    def extract_batch(
        self,
        samples: list[Any],
        normalize: bool | None = None,
        include_http_context: bool = False,
    ) -> np.ndarray:
        """Batch-extracts feature matrix for a list of samples.

        Returns:
            np.ndarray of shape (N, 17) or (N, 40).
        """
        vectors = [
            self.extract_vector(
                sample,
                normalize=normalize,
                include_http_context=include_http_context,
            )
            for sample in samples
        ]
        if not vectors:
            dim = 40 if include_http_context else 17
            return np.empty((0, dim), dtype=np.float32)
        return np.vstack(vectors)

    def extract_canonical_features_v2(
        self,
        sample: Any = None,
        path: str | None = None,
        query_params: Any = None,
        body: Any = None,
    ) -> CanonicalFeatureVectorV2:
        """Extracts the exact 27 canonical features as a CanonicalFeatureVectorV2."""
        raw_text = resolve_payload_text(sample, path=path, query_params=query_params, body=body)
        canonical = canonicalize_payload(raw_text)

        morph = extract_payload_features(canonical)
        kw = extract_keyword_features(canonical)

        cmd_kw = float(count_cmd_keywords(canonical))
        cmd_pat = float(count_cmd_injection_patterns(canonical))
        enc_depth = float(get_encoding_layer_depth(raw_text))
        sql_special = calc_sql_comment_and_func_score(canonical)
        param_ent = calc_param_value_entropy_ratio(canonical)
        num_anomaly = check_numeric_anomaly(canonical)
        nat_ratio = calc_natural_text_ratio(canonical)
        safe_ratio = calc_safe_structured_ratio(canonical)
        proto_score = calc_protocol_complexity_score(canonical)
        # f27: computed on the canonical payload, which never contains header tokens here.
        ssrf_matches = calc_ssrf_regex_matches(canonical)

        return CanonicalFeatureVectorV2(
            length=morph.length,
            entropy=morph.entropy,
            count_single_quote=morph.count_single_quote,
            count_double_quote=morph.count_double_quote,
            count_less_than=morph.count_less_than,
            count_greater_than=morph.count_greater_than,
            count_semicolon=morph.count_semicolon,
            count_hyphen=morph.count_hyphen,
            count_slash=morph.count_slash,
            count_backslash=morph.count_backslash,
            count_parenthesis=morph.count_parenthesis,
            special_char_ratio=morph.special_char_ratio,
            sql_keyword_count=kw.sql_keyword_count,
            xss_keyword_count=kw.xss_keyword_count,
            sqli_regex_matches=kw.sqli_regex_matches,
            xss_regex_matches=kw.xss_regex_matches,
            path_traversal_matches=kw.path_traversal_matches,
            cmd_keyword_count=cmd_kw,
            cmd_regex_matches=cmd_pat,
            encoding_layer_depth=enc_depth,
            sql_comment_and_func_score=sql_special,
            param_value_entropy_ratio=param_ent,
            numeric_anomaly_flag=num_anomaly,
            natural_text_ratio=nat_ratio,
            safe_structured_ratio=safe_ratio,
            protocol_complexity_score=proto_score,
            ssrf_regex_matches=ssrf_matches,
        )

    def extract_27_vector(
        self,
        sample: Any = None,
        normalize: bool = False,
        path: str | None = None,
        query_params: Any = None,
        body: Any = None,
        **kwargs: Any,
    ) -> np.ndarray:
        """Extracts a 1D NumPy array of 27 features."""
        if normalize:
            raise ValueError("normalize=True is unsupported for 27-D feature vectors")
        feat = self.extract_canonical_features_v2(sample, path=path, query_params=query_params, body=body)
        return feat.to_numpy(dtype=np.float32)

    def extract_batch_27_vectors(self, samples: list[Any]) -> np.ndarray:
        """Batch-extracts 27-dimensional feature matrix for a list of samples (N, 27)."""
        vectors = [self.extract_27_vector(s) for s in samples]
        if not vectors:
            return np.empty((0, 27), dtype=np.float32)
        return np.vstack(vectors)


# Global default instance for direct top-level access
_DEFAULT_PIPELINE = FeatureExtractorPipeline()


def extract_17_features(sample: Any = None, **kwargs: Any) -> CanonicalFeatureVector:
    """Convenience function returning the canonical 17-dimensional dataclass."""
    return _DEFAULT_PIPELINE.extract_canonical_features(sample, **kwargs)


def extract_17_vector(sample: Any = None, normalize: bool = False, **kwargs: Any) -> np.ndarray:
    """Convenience function returning a 1D NumPy array of 17 features."""
    return _DEFAULT_PIPELINE.extract_vector(sample, normalize=normalize, **kwargs)


def extract_batch_vectors(
    samples: list[Any],
    normalize: bool = False,
    include_http_context: bool = False,
) -> np.ndarray:
    """Convenience function for high-throughput batch extraction."""
    return _DEFAULT_PIPELINE.extract_batch(
        samples, normalize=normalize, include_http_context=include_http_context
    )


def extract_27_features(sample: Any = None, **kwargs: Any) -> CanonicalFeatureVectorV2:
    """Convenience function returning the canonical 27-dimensional dataclass."""
    return _DEFAULT_PIPELINE.extract_canonical_features_v2(sample, **kwargs)


def extract_27_vector(sample: Any = None, **kwargs: Any) -> np.ndarray:
    """Convenience function returning a 1D NumPy array of 27 features."""
    return _DEFAULT_PIPELINE.extract_27_vector(sample, **kwargs)


def extract_27_from_http(
    path: Any = None,
    query_params: Any = None,
    body: Any = None,
    headers: Mapping[str, str] | None = None,
    normalize: bool = False,
) -> np.ndarray:
    """Authoritative 27-D feature extraction function ensuring Zero Training-Serving Skew.

    Conforms to:
    - SCI-PBL6-001: Mathematical equivalence between training batch and serving single-request vectors.
    - Computes encoding_layer_depth strictly on raw unnormalized composite HTTP text.
    - Computes the remaining 26 features on the normalized canonical payload.
    - Headers are NEVER part of the 27-D vector: the ``headers`` parameter
      is accepted for signature compatibility only and is ignored. Appending
      cookie/user-agent/referer tokens used to inflate 26 features (e.g. a
      Referer/UA moved encoding_layer_depth 0 -> 3 and length 20 -> 91)
      while f27 was deliberately computed without them, so any caller wiring
      real request headers got a skewed vector. No serving or training
      caller passes headers today; if one ever does, the vector is
      identical to the no-header call.
    """
    if normalize:
        raise ValueError("normalize=True is unsupported for 27-D feature vectors")

    if isinstance(path, Mapping):
        sample_dict = path
        req_path = _to_utf8_text(sample_dict.get("path", "") or "")
        req_query = sample_dict.get("query_params") if query_params is None else query_params
        req_body = sample_dict.get("body") if body is None else body
        # Wave 7A #2 (Zero Skew, no retrain): NEVER auto-read
        # sample_dict.get("headers"). pd.read_csv() yields that column as str
        # or NaN (float) and MLDetector.predict_http never passes headers, so
        # reading it here crashed on CSV rows and skewed 10/27 features.
        # Ponytail fix4 #18: explicit `headers` are likewise ignored for
        # feature computation (see docstring) — headers are never part of
        # the 27-D vector, so the kwarg is kept for signature compatibility
        # only and `req_headers` is never read below.
        req_headers = headers
    else:
        req_path = _to_utf8_text(path) if path is not None else ""
        req_query = query_params
        req_body = body
        req_headers = headers

    if isinstance(req_query, (bytes, bytearray)):
        req_query = req_query.decode("utf-8", errors="replace")
    if isinstance(req_body, (bytes, bytearray)):
        req_body = req_body.decode("utf-8", errors="replace")

    raw_text = resolve_payload_text(path=req_path, query_params=req_query, body=req_body)
    # Ponytail fix4 #18: headers are NEVER part of the 27-D vector (see
    # docstring). `req_headers` is deliberately not read here — not even for
    # f27 — so all 27 features are computed on the no-header text, exactly
    # as training does. The `headers` argument is accepted for signature
    # compatibility only (older callers/tests may still pass it).
    _ = req_headers
    canonical = canonicalize_payload(raw_text)

    morph = extract_payload_features(canonical)
    kw = extract_keyword_features(canonical)

    cmd_kw = float(count_cmd_keywords(canonical))
    cmd_pat = float(count_cmd_injection_patterns(canonical))
    enc_depth = float(get_encoding_layer_depth(raw_text))
    sql_special = calc_sql_comment_and_func_score(canonical)
    param_ent = calc_param_value_entropy_ratio(canonical)
    num_anomaly = check_numeric_anomaly(canonical)
    nat_ratio = calc_natural_text_ratio(canonical)
    safe_ratio = calc_safe_structured_ratio(canonical)
    proto_score = calc_protocol_complexity_score(canonical)
    ssrf_matches = calc_ssrf_regex_matches(canonical)

    feat = CanonicalFeatureVectorV2(
        length=morph.length,
        entropy=morph.entropy,
        count_single_quote=morph.count_single_quote,
        count_double_quote=morph.count_double_quote,
        count_less_than=morph.count_less_than,
        count_greater_than=morph.count_greater_than,
        count_semicolon=morph.count_semicolon,
        count_hyphen=morph.count_hyphen,
        count_slash=morph.count_slash,
        count_backslash=morph.count_backslash,
        count_parenthesis=morph.count_parenthesis,
        special_char_ratio=morph.special_char_ratio,
        sql_keyword_count=kw.sql_keyword_count,
        xss_keyword_count=kw.xss_keyword_count,
        sqli_regex_matches=kw.sqli_regex_matches,
        xss_regex_matches=kw.xss_regex_matches,
        path_traversal_matches=kw.path_traversal_matches,
        cmd_keyword_count=cmd_kw,
        cmd_regex_matches=cmd_pat,
        encoding_layer_depth=enc_depth,
        sql_comment_and_func_score=sql_special,
        param_value_entropy_ratio=param_ent,
        numeric_anomaly_flag=num_anomaly,
        natural_text_ratio=nat_ratio,
        safe_structured_ratio=safe_ratio,
        protocol_complexity_score=proto_score,
        ssrf_regex_matches=ssrf_matches,
    )
    return feat.to_numpy(dtype=np.float32)


def extract_batch_27_vectors(samples: list[Any]) -> np.ndarray:
    """Convenience function for high-throughput batch extraction (27 features)."""
    vectors = [extract_27_from_http(s) for s in samples]
    if not vectors:
        return np.empty((0, 27), dtype=np.float32)
    return np.vstack(vectors)

"""Fix4 regression tests for ml-engine extractor findings #18 and #26.

#18: explicit headers used to inflate 26 of 27 features (encoding_layer_depth
     0 -> 3, length 20 -> 91) while f27 deliberately excluded them. Headers are
     now never part of the 27-D vector: the same request with and without
     explicit headers must produce IDENTICAL vectors.
#26: FeatureNormalizer.transform crashed with a raw NumPy broadcast error on
     27-D vectors ("operands could not be broadcast together with shapes
     (1,27) (17,)") because the default bounds are 17-D and only 40-D had a
     special case. Default normalizers now use 27-D empirical bounds; a
     genuinely mismatched (fitted) normalizer raises a clear ValueError.
"""

from __future__ import annotations

import sys
from pathlib import Path

import numpy as np
import pytest

# Ensure ml-engine is on sys.path
TEST_DIR = Path(__file__).resolve().parent
ML_ENGINE_DIR = TEST_DIR.parent
if str(ML_ENGINE_DIR) not in sys.path:
    sys.path.insert(0, str(ML_ENGINE_DIR))

from features.extractor import (  # noqa: E402
    CANONICAL_FEATURE_NAMES_V2,
    V2_EMPIRICAL_MAX_BOUNDS,
    FeatureNormalizer,
    extract_27_from_http,
)

# -----------------------------------------------------------------------------
# #18: explicit headers must not change any of the 27 features
# -----------------------------------------------------------------------------

# The exact audit repro: a Referer pointing at the cloud metadata endpoint
# plus a triple-encoded XSS token in the User-Agent.
AUDIT_HEADERS = {
    "Referer": "http://169.254.169.254/latest/meta-data/",
    "User-Agent": "x%2525253cscript",
    "Cookie": "session=abc123",
}


def _idx(name: str) -> int:
    return CANONICAL_FEATURE_NAMES_V2.index(name)


def test_explicit_headers_do_not_change_vector_audit_repro() -> None:
    """Audit repro: headers that used to move enc_depth 0->3, length 20->91."""
    base_kwargs = {"path": "/api/books", "query_params": "q=hello", "body": None}
    vec_plain = extract_27_from_http(**base_kwargs)
    vec_headers = extract_27_from_http(**base_kwargs, headers=AUDIT_HEADERS)

    np.testing.assert_array_equal(vec_headers, vec_plain)
    # The audit's headline numbers, pinned (base text "/api/books?q=hello"
    # is 18 chars with 2 slashes; headers used to push length to ~91,
    # encoding_layer_depth to 3 and slashes to 8).
    assert vec_plain[_idx("encoding_layer_depth")] == 0.0
    assert vec_plain[_idx("length")] == 18.0
    assert vec_plain[_idx("count_slash")] == 2.0
    assert vec_plain[_idx("ssrf_regex_matches")] == 0.0


@pytest.mark.parametrize(
    "headers",
    [
        {"Referer": "http://169.254.169.254/latest/meta-data/"},
        {"User-Agent": "x%2525253cscript"},
        {"Cookie": "session=abc123"},
        {"Referer": "http://localhost:3000/home"},
        {"User-Agent": "sqlmap/1.7"},
    ],
)
def test_each_explicit_header_alone_is_ignored(headers: dict) -> None:
    vec_plain = extract_27_from_http(path="/api/v1/books", query_params="q=test", body=None)
    vec_headers = extract_27_from_http(
        path="/api/v1/books", query_params="q=test", body=None, headers=headers
    )
    np.testing.assert_array_equal(vec_headers, vec_plain)


def test_headers_ignored_for_attack_payload_too() -> None:
    """Headers must not inflate features even when the payload itself is an attack."""
    vec_plain = extract_27_from_http(
        path="/api/search", query_params={"q": "admin' OR 1=1--"}, body=None
    )
    vec_headers = extract_27_from_http(
        path="/api/search",
        query_params={"q": "admin' OR 1=1--"},
        body=None,
        headers=AUDIT_HEADERS,
    )
    np.testing.assert_array_equal(vec_headers, vec_plain)
    assert vec_plain[_idx("sqli_regex_matches")] > 0.0


def test_dict_sample_headers_key_still_ignored() -> None:
    sample = {"path": "/api/v1/books", "query_params": "q=test", "body": None}
    vec_plain = extract_27_from_http(sample)
    vec_headers = extract_27_from_http({**sample, "headers": AUDIT_HEADERS})
    np.testing.assert_array_equal(vec_headers, vec_plain)


# -----------------------------------------------------------------------------
# #26: FeatureNormalizer.transform on 27-D vectors
# -----------------------------------------------------------------------------


def test_transform_27d_single_vector_no_broadcast_error() -> None:
    """The audit crash: (1,27) vs (17,) broadcast error on a default normalizer."""
    normalizer = FeatureNormalizer()
    vec27 = extract_27_from_http(path="/api/search", query_params="q=hello")
    assert vec27.shape == (27,)

    scaled = normalizer.transform(vec27)
    assert scaled.shape == (27,)
    assert np.all(np.isfinite(scaled))
    assert np.all(scaled >= 0.0) and np.all(scaled <= 1.0)
    # First 17 features keep the exact 17-D empirical scaling
    # ("/api/search?q=hello" is 19 chars; 19 / 2048).
    assert float(scaled[_idx("length")]) == pytest.approx(19.0 / 2048.0)


def test_transform_27d_batch() -> None:
    normalizer = FeatureNormalizer()
    vecs = np.stack(
        [
            extract_27_from_http(path="/api/a", query_params="q=1"),
            extract_27_from_http(path="/api/b", query_params="q=' OR 1=1--"),
        ]
    )
    assert vecs.shape == (2, 27)
    scaled = normalizer.transform(vecs)
    assert scaled.shape == (2, 27)
    assert np.all(scaled >= 0.0) and np.all(scaled <= 1.0)


def test_transform_27d_uses_v2_bounds() -> None:
    """encoding_layer_depth 3.0 (max) scales to 1.0; a 27-D max vector to all 1.0."""
    normalizer = FeatureNormalizer()
    scaled_max = normalizer.transform(V2_EMPIRICAL_MAX_BOUNDS.copy())
    np.testing.assert_array_equal(scaled_max, np.ones(27, dtype=np.float32))

    vec = np.zeros(27, dtype=np.float32)
    vec[_idx("encoding_layer_depth")] = 3.0
    assert float(normalizer.transform(vec)[_idx("encoding_layer_depth")]) == 1.0
    vec[_idx("encoding_layer_depth")] = 1.5
    assert float(normalizer.transform(vec)[_idx("encoding_layer_depth")]) == pytest.approx(0.5)


def test_transform_17d_and_40d_still_work() -> None:
    """No regression: the pre-existing 17-D and 40-D paths are unchanged."""
    normalizer = FeatureNormalizer()
    vec17 = np.full(17, 1024.0, dtype=np.float32)
    vec17[1] = 4.0
    scaled17 = normalizer.transform(vec17)
    assert scaled17.shape == (17,)
    assert float(scaled17[0]) == pytest.approx(0.5)
    assert float(scaled17[1]) == pytest.approx(0.5)

    vec40 = np.zeros(40, dtype=np.float32)
    scaled40 = normalizer.transform(vec40)
    assert scaled40.shape == (40,)
    assert np.all(scaled40 == 0.0)


def test_fit_on_27d_then_transform_27d() -> None:
    normalizer = FeatureNormalizer()
    X = np.stack(
        [
            extract_27_from_http(path="/api/a", query_params="q=1"),
            extract_27_from_http(path="/api/b", query_params="q=' OR 1=1--"),
        ]
    )
    scaled = normalizer.fit_transform(X)
    assert scaled.shape == (2, 27)
    assert np.all(scaled >= 0.0) and np.all(scaled <= 1.0)


def test_fitted_17d_normalizer_rejects_27d_with_clear_error() -> None:
    """A genuinely mismatched normalizer must fail loudly, not with a raw broadcast error."""
    normalizer = FeatureNormalizer()
    X17 = np.array([[10.0, 1.0] + [0.0] * 15, [100.0, 5.0] + [10.0] * 15], dtype=np.float32)
    normalizer.fit(X17)
    vec27 = extract_27_from_http(path="/api/search", query_params="q=hello")

    with pytest.raises(ValueError, match="27-D input with 17-D bounds"):
        normalizer.transform(vec27)
    with pytest.raises(ValueError, match="Fit the normalizer on 27-D data"):
        normalizer.transform(vec27.reshape(1, 27))

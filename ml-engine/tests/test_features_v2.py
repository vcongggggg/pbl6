import sys
from pathlib import Path

import numpy as np

TEST_DIR = Path(__file__).resolve().parent
ML_ENGINE_DIR = TEST_DIR.parent
if str(ML_ENGINE_DIR) not in sys.path:
    sys.path.insert(0, str(ML_ENGINE_DIR))

from features.canonicalizer import (  # noqa: E402
    canonicalize_http_request,
    canonicalize_payload,
    get_encoding_layer_depth,
)
from features.extractor import (  # noqa: E402
    CANONICAL_FEATURE_NAMES,
    CANONICAL_FEATURE_NAMES_V2,
    extract_17_vector,
    extract_27_features,
    extract_27_from_http,
    extract_27_vector,
    extract_batch_27_vectors,
)


def test_canonicalize_payload_normalizations():
    # URL percent decoding + HTML unescape + zero-width strip + whitespace
    raw = "%3Cscr%20ipt%3Ealert%281%29%3C%2Fscript%3E"
    canon = canonicalize_payload(raw)
    assert "<scr ipt>alert(1)</script>" in canon

    zero_width = "<scr\u200bipt>alert(1)</script>"
    assert canonicalize_payload(zero_width) == "<script>alert(1)</script>"

    encoding_depth = get_encoding_layer_depth("%253Cscript%253E")
    assert encoding_depth >= 2


def test_canonicalize_http_request():
    canon = canonicalize_http_request(
        path="/api/v1/search",
        query_params={"q": "admin' OR 1=1--"},
        body={"comment": "<script>alert(1)</script>"},
        headers={"user-agent": "Mozilla/5.0", "cookie": "session=xyz"},
    )
    assert "/api/v1/search" in canon
    assert "admin' OR 1=1--" in canon
    assert "<script>alert(1)</script>" in canon


def test_27_feature_extraction_dimension_and_consistency():
    assert len(CANONICAL_FEATURE_NAMES) == 17
    assert len(CANONICAL_FEATURE_NAMES_V2) == 27

    # Test 17-D backward compatibility
    v17 = extract_17_vector("SELECT * FROM users WHERE id=1")
    assert v17.shape == (17,)
    assert isinstance(v17, np.ndarray)

    # Test 27-D vector
    v27 = extract_27_vector("SELECT * FROM users WHERE id=1")
    assert v27.shape == (27,)
    assert isinstance(v27, np.ndarray)

    feat_v2 = extract_27_features("SELECT * FROM users WHERE id=1")
    assert len(feat_v2.to_list()) == 27
    assert len(feat_v2.to_dict()) == 27
    assert feat_v2.sql_keyword_count >= 2

    # Test command injection features (f18, f19)
    cmd_v2 = extract_27_features("; whoami && id")
    assert cmd_v2.cmd_keyword_count >= 2
    assert cmd_v2.cmd_regex_matches >= 1

    # Test batch extraction
    samples = ["SELECT * FROM users", "<script>alert(1)</script>", "GET /index.html"]
    batch = extract_batch_27_vectors(samples)
    assert batch.shape == (3, 27)


def test_training_serving_skew_zero():
    """Verifies SCI-PBL6-001: exact zero feature skew between training and serving."""
    row = {
        "path": "/api/v1/users",
        "query_params": "id=%27%20OR%201=1--",
        "body": '{"user": "admin"}',
    }
    v_train = extract_batch_27_vectors([row])[0]
    v_serve = extract_27_from_http(
        path=row["path"],
        query_params=row["query_params"],
        body=row["body"],
    )
    assert np.array_equal(v_train, v_serve)
    assert v_train.shape == (27,)
    # Verify encoding_layer_depth at index 19 detected decoding
    assert v_train[19] >= 1.0


# -----------------------------------------------------------------------------
# SSRF REGRESSION TESTS (27-D: ssrf_regex_matches at index 26)
# -----------------------------------------------------------------------------
# The new feature counts matches of the 4 gateway SSRF rules (SSRF-001..004,
# gateway/app/security/rules/ssrf.py) on the canonical payload text WITHOUT
# header tokens. canonicalize_payload URL-decodes up to 3 layers first, so
# percent-encoded SSRF URLs match too.

SSRF_FEATURE_INDEX = 26


def _ssrf_count(vec: np.ndarray) -> float:
    return float(vec[SSRF_FEATURE_INDEX])


def test_ssrf_regex_matches_feature_position():
    assert CANONICAL_FEATURE_NAMES_V2[26] == "ssrf_regex_matches"
    assert len(CANONICAL_FEATURE_NAMES_V2) == 27

    vec = extract_27_vector("GET /api/books?q=hello")
    assert vec.shape == (27,)

    feat = extract_27_features("GET /api/books?q=hello")
    assert len(feat.to_list()) == 27
    assert len(feat.to_dict()) == 27
    assert feat.to_dict()["ssrf_regex_matches"] == 0.0
    assert feat.ssrf_regex_matches == 0.0


def test_ssrf_regex_matches_raw_payloads():
    # SSRF-001: dangerous non-HTTP scheme (gopher)
    vec = extract_27_from_http(
        path="/api/books",
        query_params="source_url=gopher://127.0.0.1:6379/_CONFIG GET *",
    )
    assert _ssrf_count(vec) >= 1

    # SSRF-002: cloud instance metadata service (IMDS)
    vec = extract_27_from_http(
        path="/api/fetch",
        query_params="url=http://169.254.169.254/latest/meta-data/",
    )
    assert _ssrf_count(vec) >= 1

    # SSRF-003: internal loopback URL
    vec = extract_27_from_http(
        path="/api/fetch",
        query_params="url=http://127.0.0.1:8080/admin",
    )
    assert _ssrf_count(vec) >= 1

    # SSRF-004: hex-obfuscated loopback (0x7f000001 == 127.0.0.1)
    vec = extract_27_from_http(
        path="/api/fetch",
        query_params="url=http://0x7f000001/admin",
    )
    assert _ssrf_count(vec) >= 1


def test_ssrf_regex_matches_encoded_payloads():
    # canonicalize_payload URL-decodes (up to 3 layers, MAX_CANONICAL_DEPTH)
    # BEFORE the SSRF regexes run, so a percent-encoded SSRF URL must still
    # count -- encoding must not hide the signal from the feature.
    vec = extract_27_from_http(
        path="/api/fetch",
        query_params="url=http%3A%2F%2F169.254.169.254%2Flatest%2Fmeta-data%2F",
    )
    assert _ssrf_count(vec) >= 1

    vec = extract_27_from_http(
        path="/api/books",
        query_params="source_url=gopher%3A%2F%2F127.0.0.1%3A6379%2F_CONFIG",
    )
    assert _ssrf_count(vec) >= 1


def test_ssrf_regex_matches_benign_and_header_exclusion():
    vec = extract_27_from_http(path="/api/books", query_params="q=hello")
    assert _ssrf_count(vec) == 0

    vec = extract_27_from_http(
        path="/api/books",
        query_params="url=https://example.com/api/books",
    )
    assert _ssrf_count(vec) == 0

    # Headers are NEVER counted: a loopback Referer must not raise the
    # feature (ssrf_regex_matches is computed on canonical payload text
    # without header tokens, even when the caller passes headers explicitly).
    vec = extract_27_from_http(
        path="/api/books",
        query_params="q=hello",
        headers={"Referer": "http://localhost:3000/home"},
    )
    assert _ssrf_count(vec) == 0


def test_ssrf_regex_matches_train_serve_parity():
    sample = {
        "path": "/api/fetch",
        "query_params": "url=http://169.254.169.254/latest/meta-data/",
        "body": None,
    }
    v_train = extract_batch_27_vectors([sample])[0]
    v_serve = extract_27_from_http(sample)
    assert np.array_equal(v_train, v_serve)
    assert v_train.shape == (27,)
    assert _ssrf_count(v_train) >= 1

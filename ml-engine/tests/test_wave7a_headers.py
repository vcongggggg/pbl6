"""Wave 7A #2 regression tests: CSV `headers` (str / NaN) must not crash
extract_26_from_http, and Zero Train-Serve Skew for headers is preserved:
sample-dict headers are never auto-read; only an explicit Mapping `headers`
argument is inspected (keeps A-13 behaviour in test_wave2_v2_pipeline).
"""

from __future__ import annotations

import csv
import math
import sys
from pathlib import Path

import numpy as np
import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
ML_ENGINE_DIR = REPO_ROOT / "ml-engine"
GATEWAY_DIR = REPO_ROOT / "gateway"

for _p in (str(ML_ENGINE_DIR), str(GATEWAY_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from features.canonicalizer import canonicalize_http_request  # noqa: E402
from features.extractor import extract_26_from_http, extract_batch_26_vectors  # noqa: E402

BASE_SAMPLE = {
    "path": "/api/v1/books",
    "query_params": "q=test",
    "body": "SELECT * FROM users WHERE id=1",
}


def test_csv_style_str_headers_do_not_crash_and_are_ignored():
    sample = {**BASE_SAMPLE, "headers": '{"host": "x", "user-agent": "sqlmap/1.7"}'}
    vec = extract_26_from_http(sample)
    assert vec.shape == (26,)
    assert np.all(np.isfinite(vec))
    # Identical to the same sample with no headers key at all (Zero Skew).
    vec_no_headers = extract_26_from_http({k: v for k, v in sample.items() if k != "headers"})
    np.testing.assert_array_equal(vec, vec_no_headers)


def test_csv_style_nan_headers_do_not_crash():
    sample = {**BASE_SAMPLE, "headers": float("nan")}
    vec = extract_26_from_http(sample)
    assert vec.shape == (26,)
    assert np.all(np.isfinite(vec))
    vec_no_headers = extract_26_from_http({k: v for k, v in sample.items() if k != "headers"})
    np.testing.assert_array_equal(vec, vec_no_headers)


def test_explicit_mapping_headers_still_affect_vector_a13_compat():
    vec_no_hdr = extract_26_from_http(path="/api/v1/books", query_params="q=test", body=None)
    vec_with_hdr = extract_26_from_http(
        path="/api/v1/books",
        query_params="q=test",
        body=None,
        headers={"User-Agent": "sqlmap/1.7"},
    )
    assert vec_with_hdr[0] > vec_no_hdr[0]  # length increases with User-Agent header


def test_explicit_non_mapping_headers_are_ignored_not_crash():
    vec_plain = extract_26_from_http(path="/api/v1/books", query_params="q=test", body=None)
    vec_str = extract_26_from_http(
        path="/api/v1/books", query_params="q=test", body=None,
        headers='{"host": "x"}',  # type: ignore[arg-type]
    )
    np.testing.assert_array_equal(vec_str, vec_plain)
    vec_nan = extract_26_from_http(
        path="/api/v1/books", query_params="q=test", body=None,
        headers=float("nan"),  # type: ignore[arg-type]
    )
    np.testing.assert_array_equal(vec_nan, vec_plain)


def test_batch_with_csv_style_headers():
    samples = [
        {**BASE_SAMPLE, "headers": '{"host": "x"}'},
        {**BASE_SAMPLE, "headers": float("nan")},
        {**BASE_SAMPLE},
    ]
    batch = extract_batch_26_vectors(samples)
    assert batch.shape == (3, 26)
    assert np.all(np.isfinite(batch))
    np.testing.assert_array_equal(batch[0], batch[2])
    np.testing.assert_array_equal(batch[1], batch[2])


def test_real_benchmark_csv_row():
    csv_path = REPO_ROOT / "data" / "benchmark_1000_diverse.csv"
    if not csv_path.exists():
        pytest.skip("data/benchmark_1000_diverse.csv not present in worktree")
    with csv_path.open(newline="", encoding="utf-8") as f:
        row = next(csv.DictReader(f))
    assert isinstance(row.get("headers"), str)  # as pd.read_csv would deliver it
    vec = extract_26_from_http(row)
    assert vec.shape == (26,)
    assert np.all(np.isfinite(vec))
    assert not math.isnan(float(vec[0]))


def test_canonicalizer_header_guard():
    assert canonicalize_http_request(path="/x", headers='{"host": "x"}') == "/x"  # type: ignore[arg-type]
    assert canonicalize_http_request(path="/x", headers=float("nan")) == "/x"  # type: ignore[arg-type]
    assert "user-agent:sqlmap" in canonicalize_http_request(
        path="/x", headers={"User-Agent": "sqlmap"}
    )

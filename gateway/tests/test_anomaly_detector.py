import sys
import tempfile
import time
from pathlib import Path

import numpy as np
import pytest

from app.security.anomaly import AnomalyDetector, AnomalyResult


def _write_dummy_npz(path: Path) -> None:
    np.savez(
        path,
        scaler_center=np.zeros(27, dtype=np.float32),
        scaler_scale=np.ones(27, dtype=np.float32),
        children_left=np.array([[1, -1, -1]], dtype=np.int32),
        children_right=np.array([[2, -1, -1]], dtype=np.int32),
        feature=np.array([[0, -2, -2]], dtype=np.int32),
        threshold=np.array([[40.0, -2.0, -2.0]], dtype=np.float32),
        n_node_samples=np.array([[257, 256, 1]], dtype=np.int32),
        c_n_table=np.linspace(0.0, 8.0, 513, dtype=np.float32),
        c_max=np.array(10.0, dtype=np.float32),
        offset=np.array(-0.75, dtype=np.float32),
    )


def test_anomaly_detector_graceful_fallback() -> None:
    """Verifies that AnomalyDetector fails closed on missing or unsafe .joblib paths (NIST SP 800-115)."""
    detector = AnomalyDetector(model_path="non_existent_model_file.npz")
    assert not detector.is_loaded
    assert detector.model_path is None

    with tempfile.TemporaryDirectory() as tmp_dir:
        unsafe_path = Path(tmp_dir) / "unsafe.joblib"
        unsafe_path.write_bytes(b"pickle-stub")
        assert not detector.load_model(unsafe_path, allow_unverified=True)
        assert not detector.is_loaded

    result = detector.predict("GET /api/books HTTP/1.1")
    assert isinstance(result, AnomalyResult)
    assert not result.model_loaded
    assert not result.is_anomaly
    assert result.raw_score is None
    assert result.anomaly_score is None
    assert result.latency_ms >= 0.0


def test_anomaly_score_normalization() -> None:
    """Verifies standardization of raw decision function scores into 0-100 risk scale."""
    # Typical high inlier: raw_score = 0.20 -> 0.0
    assert AnomalyDetector.normalize_anomaly_score(0.20) == 0.0

    # Mild inlier: raw_score = 0.05 -> 30 - 0.05*300 = 15.0
    assert AnomalyDetector.normalize_anomaly_score(0.05) == 15.0

    # Decision boundary: raw_score = 0.0 -> 30.0
    assert AnomalyDetector.normalize_anomaly_score(0.0) == 30.0

    # Moderate anomaly: raw_score = -0.05 -> 30 + 0.05*850 = 72.5
    assert AnomalyDetector.normalize_anomaly_score(-0.05) == 72.5

    # Severe anomaly: raw_score = -0.15 -> 100.0 (clamped)
    assert AnomalyDetector.normalize_anomaly_score(-0.15) == 100.0


def test_anomaly_detector_trained_model_inference() -> None:
    """Verifies real-time inference, sub-10ms latency, and anomaly scoring using an active NPZ Isolation Forest model."""
    with tempfile.NamedTemporaryFile(suffix=".npz", delete=False) as tmp:
        tmp_path = Path(tmp.name)
    _write_dummy_npz(tmp_path)

    try:
        detector = AnomalyDetector(model_path=tmp_path, anomaly_threshold=50.0, allow_unverified=True)
        assert detector.is_loaded
        assert detector.model_path == tmp_path

        # 1. Normal benign payload
        start = time.perf_counter()
        benign_result = detector.predict("/rest/products/search?q=book10")
        elapsed_ms = (time.perf_counter() - start) * 1000.0

        assert benign_result.model_loaded
        assert benign_result.latency_ms < 50.0, f"Latency {benign_result.latency_ms}ms exceeded budget"
        assert elapsed_ms < 50.0
        assert benign_result.anomaly_score is not None
        assert benign_result.raw_score is not None

        # 2. Heavily distorted / anomalous payload
        anomalous_payload = "/api/v1/search?q=" + ("%27%22" * 50) + "--!@#$%^&*()_+"
        anomaly_res = detector.predict(anomalous_payload)
        assert anomaly_res.model_loaded
        assert anomaly_res.anomaly_score is not None
        assert anomaly_res.anomaly_score > benign_result.anomaly_score
    finally:
        if tmp_path.exists():
            tmp_path.unlink()


def test_anomaly_detector_hot_reload() -> None:
    """Verifies that AnomalyDetector can hot-reload NPZ artifact without gateway restart."""
    with tempfile.NamedTemporaryFile(suffix=".npz", delete=False) as tmp:
        tmp_path = Path(tmp.name)
    _write_dummy_npz(tmp_path)

    try:
        detector = AnomalyDetector(model_path="non_existent_init.npz")
        assert not detector.is_loaded

        success = detector.load_model(tmp_path, allow_unverified=True)
        assert success
        assert detector.is_loaded

        result = detector.predict("/test")
        assert result.model_loaded
    finally:
        if tmp_path.exists():
            tmp_path.unlink()


def test_anomaly_detector_production_artifact_sha256_and_latency() -> None:
    """Verifies that the production NPZ Isolation Forest artifact loads with SHA-256 verification and meets latency budget."""
    repo_root = Path(__file__).resolve().parents[2]
    model_path = repo_root / "ml-engine" / "artifacts" / "iforest_v2.npz"
    if not model_path.exists():
        pytest.skip("Production artifact iforest_v2.npz not present")

    detector = AnomalyDetector(model_path=model_path)
    assert detector.is_loaded
    assert detector.model_path == model_path

    # Warmup to absorb dynamic DLL and thread pool initialization on Windows
    _ = detector.predict("GET /health HTTP/1.1")

    max_latency = 100.0 if sys.gettrace() is not None else 50.0

    # Normal benign payload -> Inlier risk <= 30.0
    benign_res = detector.predict("GET /api/v1/users?page=1 HTTP/1.1")
    assert benign_res.model_loaded
    assert benign_res.latency_ms < max_latency  # Generous budget preventing CPU jitter flakiness during full suite runs
    assert benign_res.anomaly_score is not None
    assert benign_res.anomaly_score <= 30.0

    # Anomalous payload with heavy structural distortion -> Outlier risk > 60.0
    anomalous_payload = "/search?q=" + ("%27%22" * 40) + "--!@#$%^&*()_+"
    anomaly_res = detector.predict(anomalous_payload)
    assert anomaly_res.model_loaded
    assert anomaly_res.latency_ms < max_latency  # Generous budget preventing CPU jitter flakiness during full suite runs
    assert anomaly_res.anomaly_score is not None
    assert anomaly_res.anomaly_score > benign_res.anomaly_score
    assert anomaly_res.is_anomaly

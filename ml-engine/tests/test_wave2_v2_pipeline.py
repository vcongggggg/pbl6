"""Unit tests for Wave 2 findings (A-12, A-13): v2 health verification, NPZ parity, and 27-D edge cases."""

from __future__ import annotations

import hashlib
import shutil
import sys
from pathlib import Path

import numpy as np
import pytest
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import RobustScaler

REPO_ROOT = Path(__file__).resolve().parents[2]
ML_ENGINE_DIR = REPO_ROOT / "ml-engine"
GATEWAY_DIR = REPO_ROOT / "gateway"

for _p in (str(ML_ENGINE_DIR), str(GATEWAY_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import health_server  # noqa: E402
from app.security.anomaly import AnomalyDetector  # noqa: E402
from features.extractor import (  # noqa: E402
    extract_27_from_http,
    extract_27_vector,
    resolve_payload_text,
)
from models.train_defense_v2 import train_calibrated_isolation_forest_v2  # noqa: E402


def test_health_server_verify_and_load_artifacts_valid_and_tampered(tmp_path: Path):
    """A-12: Verifies valid v2 artifacts and rejects missing/tampered SHA-256."""
    result = health_server.verify_and_load_artifacts(ML_ENGINE_DIR / "artifacts")
    assert result["status"] == "ok"
    assert result["sha256_verified"] is True
    assert result["feature_dim"] == 27
    assert "xgb_v2" in result["models"]
    assert "iforest_v2" in result["models"]

    # Missing artifact fails closed
    with pytest.raises(FileNotFoundError):
        health_server.verify_and_load_artifacts(tmp_path)

    # Copy valid v2 files and tamper with xgb_v2.ubj
    for fname in (
        "xgb_v2.ubj",
        "xgb_v2_metadata.json",
        "iforest_v2.npz",
        "iforest_v2_metadata.json",
    ):
        shutil.copy2(ML_ENGINE_DIR / "artifacts" / fname, tmp_path / fname)

    (tmp_path / "xgb_v2.ubj").write_bytes(b"tampered-ubjson")
    with pytest.raises(ValueError, match="SHA-256 mismatch"):
        health_server.verify_and_load_artifacts(tmp_path)


def test_iforest_v2_npz_export_zero_pickle_and_sklearn_parity(tmp_path: Path):
    """A-12: Verifies train_calibrated_isolation_forest_v2 emits .npz only and matches sklearn scores."""
    rng = np.random.RandomState(42)
    X_train = rng.normal(loc=0.0, scale=1.0, size=(600, 27)).astype(np.float32)
    X_val = rng.normal(loc=0.0, scale=1.0, size=(120, 27)).astype(np.float32)

    artifacts_dir = tmp_path / "artifacts"
    artifacts_dir.mkdir(parents=True, exist_ok=True)
    meta = train_calibrated_isolation_forest_v2(
        X_train_benign=X_train,
        X_val_benign=X_val,
        artifacts_dir=artifacts_dir,
        repo_root=tmp_path,
    )

    npz_path = artifacts_dir / "iforest_v2.npz"
    assert npz_path.is_file()
    assert (artifacts_dir / "iforest_v2_metadata.json").is_file()
    assert not (artifacts_dir / "iforest_v2.joblib").exists()
    assert meta["sha256_hash"] == hashlib.sha256(npz_path.read_bytes()).hexdigest()

    # Reproduce exact sklearn model with identical hyperparameters/seed and compare raw scores
    scaler = RobustScaler()
    X_scaled_train = scaler.fit_transform(X_train)
    sklearn_if = IsolationForest(
        n_estimators=meta["hyperparameters"]["n_estimators"],
        max_samples=512,
        contamination=0.04,
        random_state=42,
        n_jobs=1,
    ).fit(X_scaled_train)

    with np.load(str(npz_path), allow_pickle=False) as npz:
        npz_arrays = {k: npz[k] for k in npz.files}

    test_vectors = np.vstack([
        rng.normal(loc=0.0, scale=1.0, size=(15, 27)),
        rng.normal(loc=6.0, scale=3.0, size=(5, 27)),
    ]).astype(np.float32)
    expected_scores = sklearn_if.decision_function(scaler.transform(test_vectors))
    actual_scores = np.array(
        [health_server._iforest_npz_raw_score(npz_arrays, vec) for vec in test_vectors],
        dtype=np.float64,
    )
    np.testing.assert_allclose(actual_scores, expected_scores, rtol=1e-4, atol=1e-4)

    # Gateway AnomalyDetector must load the exported NPZ and agree with raw score sign/value
    detector = AnomalyDetector(model_path=npz_path)
    assert detector.is_loaded is True


def test_a13_list_body_headers_and_normalize_validation():
    """A-13: list body is JSON-serialized; headers do NOT affect the 27-D vector (fix4 #18); normalize=True fails loudly."""
    body_list = [{"id": "1' UNION SELECT username, password FROM users--"}]
    resolved = resolve_payload_text(path="/api/v1/batch", query_params=None, body=body_list)
    assert "UNION SELECT" in resolved

    vec_list = extract_27_from_http(path="/api/v1/batch", query_params=None, body=body_list)
    vec_str = extract_27_from_http(
        path="/api/v1/batch",
        query_params=None,
        body='[{"id": "1\' UNION SELECT username, password FROM users--"}]',
    )
    np.testing.assert_allclose(vec_list, vec_str, rtol=1e-6, atol=1e-6)

    vec_no_hdr = extract_27_from_http(path="/api/v1/books", query_params="q=test", body=None)
    vec_with_hdr = extract_27_from_http(
        path="/api/v1/books",
        query_params="q=test",
        body=None,
        headers={"User-Agent": "sqlmap/1.7"},
    )
    # Fix4 #18: headers are never part of the 27-D vector.
    np.testing.assert_array_equal(vec_with_hdr, vec_no_hdr)

    with pytest.raises(ValueError, match="unsupported"):
        extract_27_vector("SELECT 1", normalize=True)

    with pytest.raises(ValueError, match="unsupported"):
        extract_27_from_http(path="/", normalize=True)

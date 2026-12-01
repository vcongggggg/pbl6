import json
import tempfile
from pathlib import Path

import numpy as np
import pytest
import respx
from fastapi import status
from fastapi.testclient import TestClient
from httpx import Response

from app.api.proxy import get_anomaly_detector
from app.db.models import SecurityEvent, WafConfigModel
from app.db.session import SessionLocal


def _write_dummy_npz(path: Path) -> None:
    np.savez(
        path,
        scaler_center=np.zeros(26, dtype=np.float32),
        scaler_scale=np.ones(26, dtype=np.float32),
        children_left=np.array([[1, -1, -1]], dtype=np.int32),
        children_right=np.array([[2, -1, -1]], dtype=np.int32),
        feature=np.array([[0, -2, -2]], dtype=np.int32),
        threshold=np.array([[40.0, -2.0, -2.0]], dtype=np.float32),
        n_node_samples=np.array([[257, 256, 1]], dtype=np.int32),
        c_n_table=np.linspace(0.0, 8.0, 513, dtype=np.float32),
        c_max=np.array(10.0, dtype=np.float32),
        offset=np.array(-0.75, dtype=np.float32),
    )


@respx.mock
def test_anomaly_proxy_graceful_fallback_without_model(client: TestClient):
    """Verifies that when Anomaly model is not loaded, Gateway proxies seamlessly

    without throwing exceptions or attaching Anomaly telemetry headers (NIST SP 800-115).
    """
    detector = get_anomaly_detector()
    detector.unload()

    # Upstream mock
    respx.get("http://vulnerable-api:5000/rest/products/search?q=orange").mock(
        return_value=Response(200, json={"items": ["orange"]})
    )

    response = client.get("/api/proxy/rest/products/search?q=orange")
    assert response.status_code == status.HTTP_200_OK
    assert "X-WAF-Action" in response.headers
    assert "X-WAF-Decision" in response.headers
    assert "X-WAF-Anomaly-Score" not in response.headers


@respx.mock
def test_anomaly_proxy_integration_with_active_model(client: TestClient):
    """Verifies that with active Zero-Pickle NPZ Isolation Forest model in RAM, Gateway incorporates anomaly_score

    into RiskEngine, attaches X-WAF-Anomaly headers, and records anomaly_score in SQLite.
    """
    with tempfile.TemporaryDirectory() as tmp_dir:
        model_path = Path(tmp_dir) / "active_iforest.npz"
        _write_dummy_npz(model_path)

        detector = get_anomaly_detector()
        loaded = detector.load_model(model_path, allow_unverified=True)
        assert loaded is True

        try:
            # Ensure ACTIVE_BLOCKING mode
            with SessionLocal() as db:
                cfg = db.query(WafConfigModel).filter(WafConfigModel.key == "waf_mode").first()
                if not cfg:
                    cfg = WafConfigModel(key="waf_mode", value="ACTIVE_BLOCKING")
                    db.add(cfg)
                else:
                    cfg.value = "ACTIVE_BLOCKING"
                db.commit()

            # 2. Send normal traffic -> should forward with telemetry headers
            respx.get("http://vulnerable-api:5000/rest/products/search?q=apple").mock(
                return_value=Response(200, json={"items": ["apple"]})
            )

            resp_benign = client.get("/api/proxy/rest/products/search?q=apple")
            assert resp_benign.status_code == status.HTTP_200_OK
            assert "X-WAF-Anomaly-Score" in resp_benign.headers
            assert "X-WAF-Anomaly-Latency" in resp_benign.headers
            assert resp_benign.headers["X-WAF-Anomaly-Latency"].endswith("ms")

            # 3. Send attack traffic -> blocked with 403, headers attached, anomaly_score logged to SQLite
            respx.get(
                "http://vulnerable-api:5000/rest/products/search?q=%27%20UNION%20SELECT%20null%2Cnull--"
            ).mock(return_value=Response(200, json={"data": []}))

            resp_attack = client.get(
                "/api/proxy/rest/products/search?q=%27%20UNION%20SELECT%20null%2Cnull--"
            )
            assert resp_attack.status_code == status.HTTP_403_FORBIDDEN
            assert "X-WAF-Anomaly-Score" in resp_attack.headers
            assert "X-WAF-Anomaly-Latency" in resp_attack.headers

            # Verify SQLite event has anomaly_score populated
            req_id = resp_attack.headers["X-Request-ID"]
            with SessionLocal() as db:
                event = db.query(SecurityEvent).filter(SecurityEvent.request_id == req_id).first()
                assert event is not None
                assert event.anomaly_score is not None
                assert event.anomaly_score >= 0.0

                details = json.loads(event.details)
                assert "anomaly_inference" in details
                assert details["anomaly_inference"]["model_loaded"] is True
                assert details["breakdown"]["anomaly_score"] is not None
        finally:
            detector.unload()


@respx.mock
def test_anomaly_proxy_production_artifact_integration(client: TestClient):
    """Verifies that the production iforest_v2.npz artifact operates seamlessly

    within the live reverse proxy pipeline, attaching headers and logging anomaly scores.
    """
    repo_root = Path(__file__).resolve().parents[2]
    model_path = repo_root / "ml-engine" / "artifacts" / "iforest_v2.npz"
    if not model_path.exists():
        pytest.skip("Production artifact iforest_v2.npz not present")

    detector = get_anomaly_detector()
    loaded = detector.load_model(model_path)
    assert loaded is True
    assert detector.is_loaded

    try:
        # Ensure ACTIVE_BLOCKING mode
        with SessionLocal() as db:
            cfg = db.query(WafConfigModel).filter(WafConfigModel.key == "waf_mode").first()
            if not cfg:
                cfg = WafConfigModel(key="waf_mode", value="ACTIVE_BLOCKING")
                db.add(cfg)
            else:
                cfg.value = "ACTIVE_BLOCKING"
            db.commit()

        # 1. Normal benign request
        respx.get("http://vulnerable-api:5000/api/v1/users?page=1").mock(
            return_value=Response(200, json={"users": ["alice", "bob"]})
        )

        resp_benign = client.get("/api/proxy/api/v1/users?page=1")
        assert resp_benign.status_code == status.HTTP_200_OK
        assert "X-WAF-Anomaly-Score" in resp_benign.headers
        assert float(resp_benign.headers["X-WAF-Anomaly-Score"]) < 60.0
        assert "X-WAF-Anomaly-Latency" in resp_benign.headers

        # 2. Critical obfuscated attack request triggering active blocking
        attack_query = ("%27%22" * 40) + "--UNION%20SELECT%20null,null--"
        respx.get(
            "http://vulnerable-api:5000/rest/products/search"
        ).mock(return_value=Response(200, json={"items": []}))

        resp_attack = client.get(
            f"/api/proxy/rest/products/search?q={attack_query}"
        )
        assert resp_attack.status_code == status.HTTP_403_FORBIDDEN
        assert "X-WAF-Anomaly-Score" in resp_attack.headers
        anomaly_score_header = float(resp_attack.headers["X-WAF-Anomaly-Score"])
        assert anomaly_score_header > 60.0

        # 3. Verify SQLite persistence of anomaly_score
        req_id = resp_attack.headers["X-Request-ID"]
        with SessionLocal() as db:
            event = db.query(SecurityEvent).filter(SecurityEvent.request_id == req_id).first()
            assert event is not None
            assert event.anomaly_score is not None
            assert event.anomaly_score == anomaly_score_header
            assert event.action == "BLOCKED"
    finally:
        detector.unload()

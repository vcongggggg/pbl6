# Giao Kèo Tích Hợp ML (ML Integration Contract)

Tài liệu này mô tả giao diện kỹ thuật thống nhất giữa **FastAPI WAF Gateway** (`gateway/`) và **ML Engine** (`ml-engine/`), đảm bảo đồng nhất 100% đặc trưng giữa huấn luyện và phục vụ thực tế (Zero Training-Serving Skew).

---

## 1. Pipeline Trích Xuất Đặc Trưng Hợp Nhất 27 Chiều (Unified 27-D Feature Extractor)

Module dùng chung duy nhất đặt tại `ml-engine/features/extractor.py` (`extract_27_from_http`), kết hợp `ml-engine/features/canonicalizer.py`:

* **Đặc trưng mã hóa thô (`encoding_layer_depth`):** Tính trực tiếp trên chuỗi HTTP gốc (`path`, `query_params`, `body`) **trước** chuẩn hóa để bảo toàn tín hiệu obfuscation đa tầng (Double URL encoding, HTML entities). Lưu ý: Cả huấn luyện trên CSV và phục vụ tại `MLDetector.predict_http` đều không trộn header vào chuỗi thô để giữ sai lệch đặc trưng `0/27`.
* **26 đặc trưng còn lại:** Tính trên chuỗi chuẩn hóa canonical (`canonicalize_payload`), gồm 3 nhóm:
  1. **Payload Morphology (`payload.py`):** Độ dài, Shannon entropy, số lần xuất hiện dấu nháy đơn `'`, nháy kép `"`, `<`, `>`, `;`, `--`, `/`, `\`, ngoặc `()`, ký tự chữ số, tỷ lệ ký tự đặc biệt.
  2. **Keyword & Pattern Frequencies (`keywords.py`):** Tần suất từ khóa và mẫu biểu thức cho SQLi, XSS, Path Traversal, Command Injection, cộng thêm **`ssrf_regex_matches`** (SSRF-001..004) cho lớp SSRF.
  3. **HTTP Context & Protocol Cues (`extractor.py`):** Độ sâu cấu trúc request và mật độ bất thường của ngữ cảnh HTTP.

---

## 2. Hai Trụ Cột Mô Hình Zero-Pickle & Kiểm Chứng Toàn Vẹn SHA-256

Toàn bộ artifact được nạp qua `gateway/app/security/integrity.py` với kiểm chứng hash **SHA-256 fail-closed** trước khi giải mã (từ chối định dạng pickle/joblib để triệt tiêu lỗ hổng CWE-502):

1. **Supervised Classifier — Cost-Sensitive XGBoost (`xgb_v2.ubj` + `xgb_v2_metadata.json`):**
   * Chuyển đổi cây quyết định sang **bảng tra NumPy (LUT) không rẽ nhánh**, nạp thẳng từ UBJSON.
   * Với JSON/Form request nhiều trường, áp dụng **Per-Parameter Max-Pooling** để tránh pha loãng tín hiệu tấn công nằm trong một tham số con.
   * Trả về nhãn đa lớp (`BENIGN`, `COMMAND_INJECTION`, `PATH_TRAVERSAL`, `SQL_INJECTION`, `XSS`, `SSRF`), độ tin cậy và điểm `ml_score` trên thang `0.0 – 100.0`.
2. **Anomaly Detector — Calibrated Isolation Forest (`iforest_v2.npz` + `iforest_v2_metadata.json`):**
   * Lưu dưới dạng mảng cây NumPy thuần (`np.load(..., allow_pickle=False)`).
   * Điểm bất thường thô được hiệu chuẩn theo phân vị thực nghiệm (`p_low`, `p_high`) sang thang chuẩn hóa `anomaly_score` từ `0.0 – 100.0` phục vụ phát hiện tấn công Zero-Day (`ANOMALY_ZERO_DAY`).

---

## 3. Tích Hợp Risk Scoring & Decision Engine

`gateway/app/security/risk_engine.py` và `gateway/app/security/decision.py` tổng hợp điểm nguy cơ cuối cùng trên thang `0.0 – 100.0`:

$$\text{R}_{\text{hybrid}} = \text{clamp}\left(w'_{\text{rule}} \cdot S_{\text{rule}} + w'_{\text{ml}} \cdot S_{\text{ml}} + w'_{\text{anomaly}} \cdot S_{\text{anomaly}},\ 0,\ 100\right)$$

* **Trọng số mặc định:** $w_{\text{rule}} = 0.40$, $w_{\text{ml}} = 0.35$, $w_{\text{anomaly}} = 0.25$ (tự động chuẩn hóa lại khi một trụ cột bị tắt hoặc bật chế độ ablation `rules_only` / `ml_only` / `anomaly_only`; nếu ML không khả dụng sẽ cộng `ml_unavailable_risk_penalty = 15.0`).
* **Ngưỡng quyết định mặc định (`DecisionEngine`):**
  * `< 30.0`: `ALLOW` (cho qua)
  * `30.0 – < 60.0`: `MONITOR` (cho qua và ghi nhận `SecurityEvent`)
  * `60.0 – < 80.0`: `RATE_LIMIT` (`HTTP 429`)
  * `>= 80.0`: `BLOCK` (`HTTP 403`)
* **Ghi đè độ tin cậy cao & Dual-AI Consensus:** Chặn ngay khi $S_{\text{rule}} \ge 85.0$, hoặc $S_{\text{ml}} \ge 93.0$, hoặc khi cả hai mô hình AI đồng thuận ($S_{\text{ml}} \ge 75.0$ và $S_{\text{anomaly}} \ge 70.0$).

---

## 4. Kết Quả Kiểm Định Mô Hình & Sidecar Sức Khỏe

* **Sidecar Health Check (`ml-engine/health_server.py` tại `127.0.0.1:8001`):** Kiểm tra toàn vẹn SHA-256 của cả hai artifact và chạy smoke test vector 27-D trước khi báo container Gateway sẵn sàng nhận traffic.
* **Hiệu năng đo kiểm cuối cùng:**
  * **Hybrid F1-Score:** **`99.05%`** (Rules Only: `69.81%`, ML Only: `98.41%`), Operational FPR: **`0.00%`** ($N = 1{,}715$ benign).
  * **Zero-Leakage Disjoint:** `0 overlaps / 49,231 rows`.
  * **Độ trễ Inline AI Engine trung bình:** **`1.403 ms`** (E2E HTTP 2-hop: **`3.792 ms`**).

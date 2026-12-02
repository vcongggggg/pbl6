# ML Engine Component (Phòng Thủ WAF)

Thư mục `ml-engine/` cung cấp pipeline trích xuất đặc trưng hợp nhất 26 chiều (Zero Training-Serving Skew), script huấn luyện, đánh giá và health sidecar cho hệ thống phòng thủ Machine Learning của WAF Gateway.

## Cấu trúc thư mục
```text
ml-engine/
├── artifacts/                  # Model v2 Zero-Pickle (xgb_v2.ubj, iforest_v2.npz) & metadata SHA-256
├── benchmarks/                 # Script benchmark độc lập (vd: evaluate_csic2010.py)
├── data/
│   ├── raw/
│   ├── processed/
│   └── evaluation/
├── features/
│   ├── canonicalizer.py        # Chuẩn hóa canonical request/payload hợp nhất
│   ├── payload.py              # Đặc trưng hình thái & entropy payload
│   ├── keywords.py             # Tần suất từ khóa tấn công đa họ
│   ├── http_context.py         # Ngữ cảnh HTTP & hành vi
│   └── extractor.py            # Unified 26-D Feature Extractor (Training & Serving)
├── models/
│   ├── train_defense_v2.py     # Huấn luyện XGBoost v2 (UBJSON) & Isolation Forest v2 (NPZ)
│   ├── evaluate.py             # Đánh giá chỉ số & ma trận nhầm lẫn
│   └── evaluate_anomaly.py     # Hiệu chuẩn ngưỡng phân vị Isolation Forest
├── notebooks/                  # Notebooks thực nghiệm huấn luyện & đánh giá
├── tests/                      # Unit test suite cho ml-engine (`pytest ml-engine/tests/`)
├── health_server.py            # Sidecar `/health` (127.0.0.1:8001, kiểm tra SHA-256 + 26-D smoke)
├── Dockerfile
└── requirements.txt            # Core runtime (`numpy`, `xgboost`) + training/eval deps
```

## Kiến trúc v2 (Zero-Pickle & Fail-Closed)
- **Supervised Model:** Cost-Sensitive XGBoost lưu dạng UBJSON (`artifacts/xgb_v2.ubj`, metadata `xgb_v2_metadata.json`).
- **Anomaly Model:** Calibrated Isolation Forest lưu dạng pure-NumPy NPZ (`artifacts/iforest_v2.npz`, metadata `iforest_v2_metadata.json`, nạp với `allow_pickle=False`).
- **Integrity:** Toàn bộ artifact được kiểm chứng hash SHA-256 từ metadata trước khi nạp vào Gateway hoặc Sidecar.

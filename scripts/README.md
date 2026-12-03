# Development, Benchmark & Automation Scripts

Thư mục `scripts/` chứa các script kiểm định chất lượng, dựng dữ liệu, đo hiệu năng, kiểm chứng Docker Compose và sinh tài liệu đồ án.

## Nhóm script chính
- **Quality Gates & Audit:**
  - `verify_quality_gates.py`: Kiểm tra các ngưỡng bắt buộc (latency E2E, inline AI, operational FPR, matrix đối chiếu).
  - `generate_reconciliation_matrix.py`: Sinh/kiểm tra (`--check`) bảng đối chiếu `docs/reports/THESIS_ARTIFACT_RECONCILIATION_MATRIX.md`.
  - `verify_docker_compose.py`: Kiểm tra cấu hình 4 service Docker Compose và artifact Zero-Pickle.
- **Benchmarks, Profiling & Dataset:**
  - `build_defense_dataset_v2.py`, `curate_and_deduplicate_dataset.py`, `preprocess_and_split.py`: Chuẩn bị dataset phi rò rỉ.
  - `run_ablation_study.py`, `run_gateway_profiling.py`, `evaluate_fp_recall_tradeoff.py`, `reproduce_all_benchmarks.py`: Đo hiệu năng inline/E2E, FP/Recall và tái lập benchmark.
  - `demo_rehearsal.py`, `run_live_demo_rehearsal.py`, `seed_demo_traffic.py`: Diễn tập demo & seed dữ liệu mẫu.
- **Sinh tài liệu Word/Slide:** Xem [scripts/docs_gen/README.md](docs_gen/README.md).

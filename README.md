# Web API Security Platform & Autonomous Red Teaming (PBL6 — An Toàn Thông Tin)

> **Đề tài:** Phát hiện và ngăn chặn tấn công Web API thông minh bằng Machine Learning kết hợp Thao trường An ninh Đối kháng (Distributed Cyber Range).
> **Kiến trúc hiện tại:** **Blue Team Hybrid** — High-Concurrency Async Reverse Proxy WAF + Multi-Protocol Sniffer (REST / GraphQL / SOAP / JSON-RPC) + Route-Tiered OpenAPI Schema Validator + 28 Hardened Rules + 5 OWASP API Guards + Champion XGBoost (Zero-Pickle UBJSON, Per-Parameter Max-Pooling) + Calibrated Isolation Forest (Zero-Pickle NPZ) + Dual-AI Consensus + Real-time SOC Command Center.

---

## 1. Tổng Quan Dự Án (Project Overview)

**Web API Security Platform** là giải pháp an ninh mạng toàn diện bảo vệ các dịch vụ Web API thông qua kiến trúc **Reverse Proxy WAF Gateway** kết hợp đa tầng phòng thủ (Defense-in-Depth), được triển khai theo mô hình **Thao trường Đối kháng Phân tán (Distributed Cyber Range)** giữa 2 máy tính vật lý qua mạng cục bộ (LAN):

* **MÁY 1: BLUE TEAM (DEFENDER — Phụ trách: Ngô Văn Công — Blue Team):**
  * **High-Concurrency Async WAF Gateway (FastAPI):** Lắng nghe trên `0.0.0.0:8000`, offload tác vụ kiểm tra CPU-bound ra worker thread (`anyio.to_thread.run_sync`), cache cấu hình `waf_mode` trên RAM TTL, ghi log SQLite WAL không chặn qua single-writer worker queue (đạt >= 150 RPS ở C=50).
  * **Multi-Protocol Sniffer & Decapsulation:** Tự động nhận diện và bóc tách payload đa giao thức (`REST`, `GraphQL`, `SOAP/XML`, `JSON-RPC 2.0`), phát hiện GraphQL Deep Nesting DoS và XML XXE trên cả query và body.
  * **Positive Security Model (`SchemaValidator`):** Kiểm chứng hợp đồng OpenAPI 3.0 (HTTP method, path parameter types, query params, `Content-Type`, JSON body schema & `additionalProperties`).
  * **Deterministic Rule Engine:** 28 hardened signatures chuẩn hóa bằng `InputNormalizer` với sliding-window chống bypass tràn bộ đệm (SQLi, XSS, Path Traversal, Command Injection).
  * **Machine Learning Engine (Zero-Pickle + Fail-Closed SHA-256):**
    * Unified 27-D Feature Extractor dùng chung 100% giữa Training và Serving (Zero Training-Serving Skew).
    * **Champion Cost-Sensitive XGBoost (`xgb_v2.ubj`):** Phân loại đa lớp siêu nhanh (< 2.5ms tổng pipeline AI).
    * **Calibrated Isolation Forest (`iforest_v2.npz`):** Phát hiện bất thường Zero-Day đã hiệu chuẩn phân vị thực nghiệm.
  * **Hybrid Risk & Multi-Tier Decision Engine:** Hợp nhất 3 tầng trọng số (`Rule 40% + Supervised ML 35% + Anomaly 25%`) ra quyết định `ALLOW` / `MONITOR` / `RATE_LIMIT 429` / `BLOCK 403`, kết hợp Sliding Window Rate Limiter và bảng `AuditLog` kiểm toán quản trị.
  * **Bookie Bookstore Target API (`vulnerable-api`):** Ứng dụng Web API mục tiêu tự xây dựng (Django, Port 5000), tích hợp 8 kịch bản lỗ hổng chuẩn OWASP Web & API Top 10 (SQLi, XSS, Path Traversal, Command Injection, BOLA/IDOR, SSRF, Mass Assignment, Excessive Data Exposure) kèm đặc tả OpenAPI 3.0 phục vụ AI trinh sát.
  * **SOC Command Center Dashboard (Next.js 14):** 100% số liệu thật từ backend (real 60s RPS, Attack Session Kill-Chain Correlation, 27-Feature Payload Evidence Drawer) và quản trị **Multi-Target WAF** qua `/t/<slug>` hoặc `Host` header (lưu ý: tiền tố `/t/*` là reserved gateway namespace dùng riêng cho định tuyến multi-target).
* **MÁY 2: RED TEAM (ATTACKER — Phụ trách: Nguyễn Công Minh — Red Team):**
  * **AI Attack Planner Agent (`attack-lab/agent/`):** Tác nhân AI tự động trinh sát OpenAPI (`recon.py`), lập kế hoạch chuỗi tấn công (`planner.py`) và mô phỏng môi trường học tăng cường (`environment/`) qua mạng LAN sang Máy 1.

---

## 2. Ranh Giới Trách Nhiệm Nhóm 2 Thành Viên

```text
┌────────────────────────────────────────────────────────────────────────────────────┐
│              PHÂN CÔNG TRÁCH NHIỆM: CYBER RANGE 2 MÁY ĐỐI KHÁNG (PBL6)             │
├────────────────────────────────────────┬───────────────────────────────────────────┤
│ THÀNH VIÊN A: Ngô Văn Công (Blue Team) │ THÀNH VIÊN B: Nguyễn Công Minh (Red Team) │
│ Vai trò: Tech Lead / Blue Team (Phòng) │ Vai trò: Red Team Lead (Tấn) & AI Eng     │
│ Vị trí: MÁY 1 (Target API, WAF, SOC UI)│ Vị trí: MÁY 2 (AI Attack Planner Agent)   │
├────────────────────────────────────────┼───────────────────────────────────────────┤
│ • Bookie Bookstore Target API (Port 5k)│ • Feature Engineering (27-D Unified)      │
│ • High-Concurrency Async WAF Gateway   │ • Zero-Leakage Multi-Source Dataset       │
│ • Rule Engine + Multi-Protocol Sniffer │ • Champion XGBoost (UBJSON)               │
│ • OpenAPI Schema Validator & Normalizer│ • Calibrated Isolation Forest (NPZ)       │
│ • Hybrid Risk + Rate Limiter + AuditLog│ • AI Attack Planner & Recon Agent         │
│ • Real-time SOC Dashboard UI (Next 14) │ • Adaptive Evasion & Kill-Chain RL        │
│ • Docker Hardening & CI/CD Pipeline    │ • Đánh giá thực nghiệm & Báo cáo đồ án    │
└────────────────────────────────────────┴───────────────────────────────────────────┘
```

---

## 3. Cấu Trúc Thư Mục Repository (Repository Structure)

```text
pbl6/
├── gateway/              # FastAPI WAF Gateway (Async Reverse Proxy, Rule, ML Zero-Pickle, SQLite WAL)
│   ├── app/
│   │   ├── api/          # Route handlers (Health, Proxy, Dashboard REST APIs)
│   │   ├── core/         # Config, logging, request ID, standardized errors
│   │   ├── db/           # SQLAlchemy session (WAL + busy_timeout), models (RequestLog, SecurityEvent, AuditLog)
│   │   ├── security/     # Normalizer, Rule Engine, Protocol Detector, Schema Validator, ML/Anomaly, Risk/Decision
│   │   └── services/     # Reverse proxy client, Traffic & Security event persistence, Seeder
│   └── tests/            # Unit & Integration test suite
├── vulnerable-api/       # Bookie Bookstore Target Web API (Django, Port 5000)
│   ├── bookstore/        # Cấu hình Django, settings, urls
│   ├── books/            # Nghiệp vụ & api_vulnerable.py (8 lỗ hổng OWASP + OpenAPI 3.0)
│   └── Dockerfile
├── dashboard/            # Next.js 14 SOC Command Center (Port 3000)
│   ├── src/              # App router, KPI Cards, Attack Distribution Chart, Threat Timeline, Events Drawer, Payload Evidence Drawer
│   └── Dockerfile
├── ml-engine/            # AI/ML Pipeline (Unified 27-D Features, XGBoost UBJSON, IForest NPZ, Sidecar Health :8001)
├── attack-lab/           # Offensive AI (agent/recon.py, agent/planner.py, 74-D/36-A Dueling Double-DQN)
├── scripts/              # Dataset builders, profiling suite (run_gateway_profiling.py), quality gates
├── tests/unit/           # Cross-module unit tests
├── docs/                 # Tài liệu kiến trúc, đặc tả API/Dashboard, báo cáo hiệu năng & đánh giá khoa học
├── docker-compose.yml    # Triển khai 4 container hardened (vulnerable-api, ml-engine, gateway, dashboard)
└── README.md
```

---

## 4. Khởi Chạy Hệ Thống

### A. Khởi chạy bằng Docker Compose (Khuyến nghị)
```bash
# Bắt buộc sao chép .env.example -> .env và điền ADMIN_API_KEY, DASHBOARD_ADMIN_USER, DASHBOARD_ADMIN_PASS
# (gateway và dashboard fail-closed nếu thiếu các biến bắt buộc; SECRET_KEY và DEMO_ADMIN_PASSWORD là tùy chọn)
# Biến danh sách ALLOWED_INTERNAL_TARGET_HOSTS và CORS_ORIGINS chấp nhận định dạng:
# CSV ("a,b"), JSON array ('["a","b"]'), hoặc để rỗng ("" / unset) = dùng mặc định hệ thống.
cp .env.example .env
docker compose up --build -d
```
* **WAF Gateway:** [http://localhost:8000](http://localhost:8000)
* **SOC Dashboard:** [http://localhost:3000](http://localhost:3000)
* **ML Engine Health Sidecar:** [http://127.0.0.1:8001/health](http://127.0.0.1:8001/health) (cô lập loopback, xác thực SHA-256 + 27-D smoke check)
* **Bookie Bookstore Target API:** [http://127.0.0.1:5000](http://127.0.0.1:5000) (chỉ lắng nghe loopback để tránh vượt qua WAF; tài khoản demo sử dụng `DEMO_ADMIN_PASSWORD` từ runtime env hoặc tự sinh ngẫu nhiên mỗi lần khởi động)
* **Lưu ý cấu hình Compose (`#5`, `#12`, `#13`, `#14`):**
  * **Trusted Proxy & Rate Limit (`#12`):** Docker Compose ghim subnet `172.28.0.0/16` cho `pbl6-network` và mặc định `TRUSTED_PROXY_IPS=172.28.0.0/16` trên `vulnerable-api`. Nếu chạy **ngoài Compose** mà chưa cấu hình `TRUSTED_PROXY_IPS`, mọi request ẩn danh qua Gateway sẽ dùng chung IP proxy cho tới khi đặt đúng dải IP/CIDR.
  * **Cô lập mạng chống RCE/SSRF Pivot (`#13`):** `vulnerable-api` chứa sẵn lỗ hổng demo (RCE `/api/v1/vulnerable/admin/ping/`, SSRF). Bắt buộc chạy demo trên phân đoạn mạng cô lập, không để dịch vụ nhạy cảm trên host/LAN cùng lúc (xem thêm `docs/HUONG_DAN_BLUE_TEAM.md`).
  * **Bookie AI Chatbot (`#14`):** Bật `docker compose --profile chatbot up` để tự khởi chạy container `ollama`, tự động kéo model `qwen2.5:3b` qua `ollama-init` và tự định tuyến `vulnerable-api` (`OLLAMA_BASE_URL=auto`) tới `http://ollama:11434`; khi chạy `docker compose up` không kèm `--profile chatbot`, hệ thống tự fallback về Ollama trên host (`http://host.docker.internal:11434`) và trả thông báo offline nếu không có.
  * **WAF Debug Headers (`#5`):** `EXPOSE_DEBUG_HEADERS` mặc định là `false` ở Compose bảo vệ (không lộ header `X-WAF-*` ra LAN); khi cần chạy Red Team DQN live nhận điểm WAF (`#6`), bật tay `EXPOSE_DEBUG_HEADERS=true` trong `.env`.

### B. Vận hành Thao trường Đối kháng 2 Máy (Cyber Range qua LAN)
1. **Máy 1 (Blue Team):** Khởi chạy Gateway và Dashboard. Xác định IP mạng LAN (ví dụ `192.168.1.15`).
2. **Máy 2 (Red Team):** Chạy tác nhân trinh sát và lập kế hoạch tấn công:
   ```bash
   python attack-lab/agent/recon.py --target http://192.168.1.15:8000
   ```
3. **Quan sát trực tiếp:** Mở SOC Dashboard trên Máy 1 (`http://localhost:3000`) xem chuỗi tấn công Kill Chain theo thời gian thực.

---

## 5. Kiểm Thử, Lint & Đo Hiệu Năng

```bash
# 1. Kiểm tra Linter toàn bộ codebase Python (0 errors)
ruff check gateway/ ml-engine/ attack-lab/ tests/ scripts/

# 2. Chạy toàn bộ bộ test tự động (Gateway + Unit + ML Engine + Attack Lab + Target API)
NO_PROXY=127.0.0.1,localhost,::1 no_proxy=127.0.0.1,localhost,::1 python -m pytest gateway/tests/ tests/unit/ ml-engine/tests/
NO_PROXY=127.0.0.1,localhost,::1 no_proxy=127.0.0.1,localhost,::1 python -m pytest attack-lab/tests/
cd vulnerable-api && python manage.py check && python manage.py makemigrations --check --dry-run && python manage.py test

# 3. Kiểm tra Lint, Typecheck, Build & Unit Test Frontend Next.js
cd dashboard && npm run lint && npx tsc --noEmit && npm run build && npm test

# 4. Kiểm tra Quality Gates, Docker Compose & Reconciliation Matrix
docker compose config -q && python scripts/verify_quality_gates.py

# 5. Chạy đo hiệu năng thực tế Blue Team Hybrid (In-Process ASGI >= 150 RPS @ C=50)
python scripts/run_gateway_profiling.py --in-process
```

---

## 6. Kết Quả Thực Nghiệm Hệ Thống Hoàn Chỉnh

Số liệu kiểm chứng cuối cùng của kiến trúc phòng thủ Hybrid + Red Team Dueling Double-DQN (được đối chiếu tự động 100% với artifact thực nghiệm):

| Hạng mục đánh giá | Kết quả đạt được |
| :--- | :--- |
| **Hybrid Defense Ablation** (`Rules Only` / `ML Only` / `Hybrid`) | F1-Score: `69.81%` / `97.50%` / **`98.86%`** (`0.00%` FPR) |
| **Operational False Positive Rate** ($N = 1{,}715$ benign) | **`0.00%`** (`0.0%` B1000 Strict Schema OFF & ON) |
| **Zero-Leakage Train/Val/Test Disjoint Check** | **`0 overlaps / 47,372 rows`** |
| **Độ trễ Inline AI Engine / 2-Hop HTTP E2E** ($N = 3{,}000$) | Inline mean: **`0.716 ms`** · E2E mean: **`3.792 ms`** (`p50: 3.571 ms`, `p95: 5.329 ms`, `p99: 6.007 ms`) |
| **Thông lượng đồng thời** (`C=50` Benign Passthrough) | **`340.14 RPS`** |
| **CSIC 2010 Zero-Shot** (FPR / Precision) | **`0.07%` / `99.62%`** (`Group A Recall Op T=80: 100.00% (221/221)`) |
| **CSIC `/tienda1` OpenAPI Schema** (`Group B` / `Overall`) | **`66.54%` / `71.47%`** |
| **Đấu đối kháng Live-HTTP** (`Familiar` / `Expanded Strange` / `Blind Vault`) | Chặn Hybrid: **`100.0%` (`45/45`)** / **`100.00%` (`114/114`)** / **`86.67%` (`26/30`)** |
| **Dueling Double-DQN Training** (`800 episodes`) | Giảm thử mù Stage 3: **`42.31%`** |

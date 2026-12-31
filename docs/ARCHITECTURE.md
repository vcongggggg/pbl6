# Kiến Trúc Hệ Thống (System Architecture) — PBL6
## Mô Hình Thao Trường An Ninh Phân Tán (Distributed Cyber Range: Red Team vs Blue Team)

---

## 1. Tổng Quan Kiến Trúc

Dự án **Web API Security Platform & Autonomous Red Teaming** triển khai mô hình **Thao trường An ninh Đối kháng Phân tán (Distributed Cyber Range)** trên **2 máy tính độc lập** kết nối qua mạng cục bộ (LAN):

* **MÁY 1 (Blue Team — Phòng thủ — Phụ trách: Ngô Văn Công):** Cụm 4 container Docker bảo vệ API gồm FastAPI AI-WAF Reverse Proxy (`gateway 127.0.0.1:8000`, public qua Cloudflare Tunnel `*.vcong.ggff.net` với Multi-Target routing), ML Health Sidecar (`ml-engine :8001`), Target Web API tự xây dựng (`vulnerable-api :5000`), và Next.js SOC Command Center (`dashboard 127.0.0.1:${DASHBOARD_PORT:-3000}`, máy lab dùng `3001`, qua BFF Fail-Closed).
* **MÁY 2 (Red Team — Tấn công — Phụ trách: Nguyễn Công Minh):** Hệ thống kiểm thử xâm nhập tự động gồm `APIReconAgent` (OpenAPI & Multi-Page Crawler), `OpenAPIPayloadSynthesizer` (`payload_variants` mặc định `3`), `feedback.py` (tự vá lỗi `400/422` + CSRF form thật), **Dueling Double-DQN** (74-D state / 36-action PyTorch nội bộ kèm NPZ pure-NumPy fallback), `EvasionEngine`, `chain.py` (post-exploitation token chaining / SQLi probe / CMD deep probe), `LogicExploitEngine`, Blind/OOB Verifier (HTTP & DNS), và Web Console (`:8080` / proxy `:8081`).

```mermaid
graph LR
    subgraph Machine2["MÁY 2: RED TEAM (ATTACKER)"]
        Recon["OpenAPI Recon & Crawler"]
        Synth["Payload Synthesizer (12 Họ OWASP)"]
        DQN["Dueling Double-DQN (74-D / 36-A)\n+ Semantic Evasion Engine"]
        Runner["CLI Runner & Web Console (:8080/:8081)\n+ Blind/OOB (HTTP & DNS)"]
        Recon --> Synth --> DQN --> Runner
    end

    subgraph LAN["MẠNG CỤC BỘ (LAN)"]
        LAN_Traffic["HTTP / REST / GraphQL / SOAP / JSON-RPC\nTarget: http://&lt;BLUE_IP&gt;:8000/api/proxy/..."]
    end

    subgraph Machine1["MÁY 1: BLUE TEAM (DEFENDER — 4 Docker Containers)"]
        subgraph Gateway["pbl6-gateway (FastAPI :8000)"]
            Sniffer["Multi-Protocol Sniffer\n& OpenAPI Schema Validator"]
            Normalizer["ReDoS-Safe Input Normalizer\n(URL/HTML/Unicode/Comment)"]
            Rules["29 Hardened Rules + 5 OWASP API Guards\n(BOLA, SSRF DNS-Cache, NoSQLi, MassAssign, DLP)"]
            Feat27["Unified 27-D Feature Extractor\n(Zero Training-Serving Skew)"]
            XGB["Cost-Sensitive XGBoost (UBJSON LUT)"]
            IF["Calibrated Isolation Forest (NPZ)"]
            Decision["Hybrid Risk & Decision Engine\n(0.40 Rule + 0.35 ML + 0.25 Anomaly)\n+ Sliding Window Rate Limiter"]
            Sniffer --> Normalizer --> Rules --> Decision
            Sniffer --> Feat27 --> XGB & IF --> Decision
        end

        Sidecar["pbl6-ml-engine (Sidecar 127.0.0.1:8001)\nSHA-256 Fail-Closed + 27-D Smoke Check"]
        Target["pbl6-vulnerable-api (Bookie :5000)\n8 OWASP Top 10 API Scenarios"]
        DB[("SQLite WAL\nNamed Volume gateway-data")]
        Dashboard["pbl6-dashboard (Next.js 14 :3000)\nFail-Closed Basic Auth + Origin CSRF BFF"]

        Decision -->|ALLOW / MONITOR| Target
        Decision -->|Queue Non-Blocking| DB
        Dashboard <-->|BFF X-API-Key| Gateway
        Sidecar -.->|Verify Artifacts| XGB & IF
    end

    Runner -->|LAN Requests| LAN_Traffic
    LAN_Traffic --> Sniffer
    Decision -->|403 BLOCK / 429 RATE_LIMIT| LAN_Traffic
```

---

## 2. Ranh Giới Và Trách Nhiệm Từng Thành Phần

### 2.1. `vulnerable-api/` (Bookie Bookstore Target Web API — Port 5000)
* Ứng dụng Django REST mục tiêu tự xây dựng, lắng nghe trên loopback `127.0.0.1:5000` (chỉ nhận lưu lượng đi qua Gateway để tránh đi vòng WAF).
* Cài cắm 8 kịch bản lỗ hổng OWASP Web & API Top 10:
  1. `POST /api/v1/vulnerable/auth/login/` — SQL Injection Auth Bypass & Brute Force.
  2. `GET /api/v1/vulnerable/books/search/?q=...` — SQL Injection UNION-based Search.
  3. `GET & POST /api/v1/vulnerable/reviews/` — Stored & Reflected XSS.
  4. `GET /api/v1/vulnerable/files/download/?file=...` — Path Traversal / LFI.
  5. `POST /api/v1/vulnerable/admin/ping/` — Command Injection (RCE).
  6. `GET & PUT & PATCH /api/v1/vulnerable/orders/<int:order_id>/` — BOLA / IDOR (OWASP API1:2023).
  7. `GET & POST /api/v1/vulnerable/books/fetch-cover/?url=...` — SSRF (OWASP API7:2023).
  8. `POST & PUT /api/v1/vulnerable/users/profile/update/` — Mass Assignment (OWASP API6:2023).
* **Kèm theo:** `GET /api/v1/vulnerable/users/list/` (Excessive Data Exposure — OWASP API3:2023) và `GET /api/v1/vulnerable/openapi.json` phục vụ trinh sát tự động.

### 2.2. `gateway/` & `ml-engine/` (AI-WAF Gateway — Port 8000 & ML Health Sidecar — Port 8001)
1. **Xác thực & Giới hạn biên:** Bắt buộc `ADMIN_API_KEY` (fail-closed nếu thiếu), giới hạn request body `1 MB` và upstream response `10 MB` (miễn `HEAD`).
2. **Multi-Protocol Sniffer & OpenAPI Validator (`SchemaValidator`):** Tự động bóc tách `REST`, `GraphQL`, `SOAP/XML` (kèm UTF-8 BOM + XXE guard), `JSON-RPC 2.0`; kiểm tra hợp đồng OpenAPI theo chính sách `route_tiered`.
3. **Input Normalizer & Rule Engine + API Guards:** Chuẩn hóa đệ quy URL/HTML/Unicode/comment tuyến tính chống ReDoS trên cửa sổ trượt 16 KB (`overlap=512`), đối sánh **29 Hardened Rules** và **5 OWASP API Guards** (`BOLADetector` đa tầng/case-insensitive, `SSRF` kèm negative DNS cache 15s & budget 3 lookup/request, `NoSQLi`, `Mass Assignment`, `ResponseDLPInspector`).
4. **Unified 27-D AI Pipeline (Zero-Pickle & Fail-Closed SHA-256):**
   * **Feature Extractor 27-D:** Trích `encoding_layer_depth` trên HTTP thô (`path`, `query_params`, `body`) và 26 đặc trưng còn lại trên canonical text, đảm bảo đồng nhất 100% giữa training và serving.
   * **Cost-Sensitive XGBoost (`xgb_v2.ubj`):** Suy luận bảng tra NumPy không rẽ nhánh kết hợp Per-Parameter Max-Pooling.
   * **Calibrated Isolation Forest (`iforest_v2.npz`):** Nạp với `allow_pickle=False` phát hiện bất thường Zero-Day theo phân vị thực nghiệm.
5. **Hybrid Risk & Decision Engine:** Hợp nhất điểm `0.40 × Rule + 0.35 × ML + 0.25 × Anomaly` (ngưỡng ép chặn cứng `Rule >= 85 | ML >= 93 | Risk >= 80`) kèm luật Dual-AI Consensus và Sliding Window Rate Limiter (tách scope asset tĩnh `180/min` & passthrough `/_next/static/`, `/assets/`; giải mã IP thật qua `TRUSTED_PROXY_IPS`), ra quyết định `ALLOW` / `MONITOR` / `RATE_LIMIT (429)` / `BLOCK (403)` theo chế độ `OFF` / `MONITOR_ONLY` / `ACTIVE_BLOCKING`.
6. **Non-blocking Persistence & Multi-Target:** Single-writer SQLite WAL worker queue (named volume `gateway-data`), che dữ liệu nhạy cảm mức 2 (`sanitize_body`, tối đa 2 KB, `[REDACTED]`) + pre-hash trước khi enqueue, cắt retention định kỳ (`max_sqlite_log_rows = 50,000`), và định tuyến nhiều mục tiêu (`/t/<slug>` hoặc `Host` header `match_host`).

### 2.3. `dashboard/` (SOC Command Center — `127.0.0.1:${DASHBOARD_PORT:-3000}`)
* Giao diện Next.js 14 gồm 2 chế độ **Live SOC** và **Kill Chain Sessions** + **TargetsModal**, đi qua Server-Side BFF (`/api/gateway/[...path]`) giữ `ADMIN_API_KEY` hoàn toàn ở backend.
* Hiển thị IP nguồn thật (`CF-Connecting-IP`/`X-Forwarded-For`), thời gian 24h, `@target_slug`, badge `ACTION` tường minh trên từng dòng, `Sanitized Request Body` trong Inspector, và biểu đồ 60 phút gom bucket 1 phút liên tục.
* Bảo vệ bằng HTTP Basic Auth (giải mã UTF-8 an toàn), kiểm tra `Origin`/`Host` CSRF (chuẩn hóa cổng mặc định và scheme `http:`/`https:`), cùng các header chống clickjacking (`X-Frame-Options: DENY`, `CSP: frame-ancestors 'none'`, `X-Content-Type-Options: nosniff`).

### 2.4. `attack-lab/` (Autonomous Red Team Agent)
* Trinh sát OpenAPI + Crawler đa trang (stream cap 300 KB, giữ `hidden_fields`/CSRF), sinh `payload_variants=3` cho 12 họ tấn công, tự đọc lỗi `400/422` để vá field (`feedback.py`), dùng **Dueling Double-DQN** (`74-D` state / `36-action`, checkpoint `pentest_dqn_v2.pt` kèm fallback `.npz`) chọn toán tử biến dị né WAF, nối chuỗi hậu khai thác (`chain.py`: token chaining, SQLi `ORDER BY`/DB fingerprint, CMD deep probe), kiểm chứng `confirm_exploitation`, hỗ trợ Blind Time-based, HTTP/DNS OOB, SQLMap daemon và Web Console/Proxy (`:8080/:8081`).

---

## 3. Thành Phần Triển Khai & Kết Quả Thực Nghiệm Cuối Cùng

| Thành phần / Tiêu chí | Vị trí | Kết quả thực nghiệm cuối cùng |
| :--- | :---: | :--- |
| **Hybrid WAF vs Dueling Double-DQN** (In-Process / Live HTTP) | Máy 1 vs Máy 2 | Chặn `100.0% (45/45)` Familiar; `97.37% (111/114)` Expanded Strange; `86.67% (26/30)` Blind Vault v2 |
| **Ablation Study** (`Rules Only` / `ML Only` / `Hybrid`) | Máy 1 (`gateway`) | F1-Score: `69.81%` / `98.41%` / **`99.05%`** (`Recall 98.12%`, `0.00%` FPR) |
| **Operational FPR & Zero-Leakage Disjoint** | Máy 1 (`ml-engine`) | **`0.00%`** Operational FPR ($N = 1{,}715$); **`0 overlaps / 49,231 rows`** |
| **SSRF E4 Evaluation** (Raw + Encoded) | Máy 1 (`gateway`) | Chặn Hybrid & ML SSRF Recall: **`100.0% (80/80)`** |
| **Độ trễ AI Pipeline & 2-Hop HTTP E2E** ($N = 3{,}000$) | Máy 1 (`gateway`) | AI pipeline: **`0.681 ms`** (Full: **`1.057 ms`**) · E2E mean: **`3.792 ms`** (`p95: 5.329 ms`, `p99: 6.007 ms`) |
| **Thông lượng đồng thời** (`C=50` Benign Passthrough) | Máy 1 (`gateway`) | **`306.24 RPS`** |
| **CSIC 2010 Zero-Shot & `/tienda1` Schema** | Máy 1 (`gateway`) | Op `T=80` FPR/Prec: **`0.00% / 100.0%`** (Loose: `1.60% / 93.35%`) · Group A Op `T=80`: **`100.00% (221/221)`** · `/tienda1` Strict Group B/Overall: **`67.24% / 72.07%`** |
| **Curriculum Dueling Double-DQN** (`800 episodes`) | Máy 2 (`attack-lab`) | Giảm thử mù Stage 3: **`42.31%`** · Live-HTTP `:8056` Greedy Bypass: **`25.0%`** |

# API Documentation (Gateway & Target API Interface)

Tài liệu đặc tả các API endpoints hiện hành của **FastAPI WAF Gateway** (`:8000`) và **Bookie Target Web API** (`vulnerable-api :5000`).

---

## 1. Health Endpoints (`gateway/app/api/health.py`)

### 1.1. Gateway Health Check
* **Endpoint:** `GET /health` *(công khai phục vụ Docker healthcheck)*
* **Headers:** Request/Response `X-Request-ID`.
* **Response:** `200 OK`
  ```json
  {
    "status": "ok",
    "app": "Web API Security Platform Gateway",
    "environment": "development",
    "version": "0.1.0"
  }
  ```

### 1.2. Target Connectivity Health Check
* **Endpoint:** `GET /health/target`
* **Mô tả:** Kiểm tra kết nối tới Target API (cache 5 giây để chống khuếch đại request). Chỉ trả về `target_url` và chi tiết `error` gốc khi request mang `X-API-Key` hợp lệ hoặc `EXPOSE_DEBUG_HEADERS=true`; mặc định ẩn chi tiết nội bộ.

---

## 2. Reverse Proxy & WAF Inspection Endpoints (`gateway/app/api/proxy.py`)

* **Default / Host-routed Endpoint:** `/api/proxy/{path:path}` (và root catch-all `/{path:path}`) (`GET`, `POST`, `PUT`, `PATCH`, `DELETE`, `OPTIONS`, `HEAD`)
* **Multi-Target Slug Routing:** `/t/{target_slug}`, `/t/{target_slug}/{path:path}`, `/api/proxy/t/{target_slug}`, `/api/proxy/t/{target_slug}/{path:path}`
  > **Namespace Reserve Warning:** Tiền tố `/t/<slug>` là **reserved namespace của Gateway**. Mọi request đi qua `/t/*` được xử lý như Multi-Target routing (trả `404 UNKNOWN_TARGET` nếu chưa đăng ký hoặc `503 TARGET_DISABLED` nếu đang tắt) thay vì forward `/t/*` xuống upstream. Các API mới cần tránh trùng path gốc `/t/*` hoặc định tuyến qua `match_host` (`Host` header).
* **Xử lý:**
  1. Định tuyến upstream theo thứ tự ưu tiên: `/t/<slug>` -> `Host` header (`match_host`) -> target đánh dấu `is_default` -> `TARGET_API_URL` trong `.env`. Nếu `slug` chưa đăng ký (`404`) hoặc đang disabled (`503`), vẫn ghi `RequestLog` phục vụ truy vết quét slug.
  2. Gắn/giữ `X-Request-ID`, kiểm tra giới hạn body `1 MB`.
  3. Nếu `WAF_MODE=OFF` toàn cục: bỏ qua kiểm tra bảo mật & `SecurityEvent`, vẫn forward sạch (`strip X-API-Key`) và ghi `RequestLog` (per-target override không vượt quyền kill-switch `OFF` toàn cục).
  4. Nếu `MONITOR_ONLY` hoặc `ACTIVE_BLOCKING`: chạy Multi-Protocol Sniffer, OpenAPI `SchemaValidator` (kế thừa cờ toàn cục nếu target để trống), Normalizer + 28 Rules + 5 OWASP API Guards, 27-D ML (`xgb_v2.ubj` + `iforest_v2.npz`), Hybrid Risk & Decision Engine, Sliding Window Rate Limiter (tách bucket độc lập theo từng `target_slug`), và Outbound `ResponseDLPInspector` (stream response cap `10 MB`, miễn `HEAD`).
  5. Header `X-WAF-*` và thông tin nội bộ trong `403`/`429` chỉ được gắn khi `EXPOSE_DEBUG_HEADERS=true`.

---

## 3. Dashboard Admin REST APIs (`gateway/app/api/dashboard.py`)

> **Xác thực bắt buộc:** Toàn bộ endpoint dưới `/api/dashboard/*` (và alias `/dashboard/*`) yêu cầu header `X-API-Key` khớp `ADMIN_API_KEY` (kiểm tra constant-time `secrets.compare_digest`).

### 3.1. `GET /api/dashboard/stats`
Trả về thống kê thực tế từ SQLite (`total_requests`, `attacks_detected`, `blocked_requests`, `safe_requests`, `safe_request_rate`, `avg_threat_score`, `rps_60s`, `waf_mode`, `target_waf_mode_override`, `target_status`, `target_latency_ms`). Hỗ trợ `?target=<slug>` (mọi query DB chạy trên worker thread).

### 3.2. `GET /api/dashboard/targets` & `POST /api/dashboard/targets`
Quản lý Multi-Target Protected Upstreams (`create`, `update`, `delete`, `set_default`, `clear_default`, `toggle_enabled`). Hỗ trợ lọc SSRF + DNS rebinding (từ chối IP nội bộ/loopback/metadata trừ khi nằm trong `ALLOWED_INTERNAL_TARGET_HOSTS`), chuẩn hóa `match_host`, và giới hạn `waf_mode_override` trong `{MONITOR_ONLY, ACTIVE_BLOCKING}`.
* **Định dạng biến môi trường danh sách (`ALLOWED_INTERNAL_TARGET_HOSTS` & `CORS_ORIGINS`):** Hỗ trợ cả chuỗi **CSV** (ví dụ `127.0.0.1:5000,host.docker.internal`), **JSON array** (ví dụ `["127.0.0.1:5000","host.docker.internal"]`), hoặc **rỗng (`""` / không đặt) = dùng mặc định** (`[]` cho allowlist nội bộ; `["http://localhost:3000","http://127.0.0.1:3000"]` cho CORS).

### 3.3. `GET /api/dashboard/events`
* **Query Params:** `page` (`>= 1`), `limit` (`1..100`), `severity` (`ALL`, `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`), `attack_type` (`ALL`, `SQL_INJECTION`, `XSS`, `PATH_TRAVERSAL`, `COMMAND_INJECTION`, `BOLA_IDOR`, `SSRF`, `MASS_ASSIGNMENT`, `EXCESSIVE_DATA_EXPOSURE`, `NOSQL_INJECTION`, `ANOMALY_ZERO_DAY`, `SCHEMA_VIOLATION`, `RATE_LIMIT`), `q`.

### 3.3. `GET /api/dashboard/timeline?minutes=60`
Chuỗi thời gian lưu lượng sạch và tấn công theo từng phút.

### 3.4. `GET /api/dashboard/distribution`
Tổng hợp động số lượng và tỷ lệ % của mọi `attack_type` ghi nhận trong `security_events`.

### 3.5. `GET /api/dashboard/sessions`
* **Query Params:** `limit`, `stage`, `client_ip`.
* **Mô tả:** Tương quan các sự kiện tấn công thành Kill Chain session theo `client_ip`; `events` và `total_events` áp dụng cùng bộ lọc `stage`/`client_ip`.

### 3.6. `POST /api/dashboard/simulate`
* **Body:** `{ "attack_type": "SQLI" | "XSS" | "PATH" | "CMD" | "BENIGN" }`
* Gửi request thử nghiệm thật qua `/api/proxy/...` để kiểm chứng trực tiếp pipeline phòng thủ.

### 3.7. `POST /api/dashboard/toggle-waf-mode`
Chuyển đổi chế độ vận hành giữa `ACTIVE_BLOCKING` và `MONITOR_ONLY`, lưu DB và vô hiệu hóa cache RAM tức thì.

### 3.8. `POST /api/dashboard/reset-demo`
Xóa dữ liệu phiên demo trong `requests` và `security_events` để chuẩn bị cho lượt kiểm thử mới.

---

## 4. Vulnerable Target Web API (`vulnerable-api` — Bookie Bookstore, Port `5000`)

Ứng dụng Django mục tiêu tự xây dựng, cài cắm 8 kịch bản lỗ hổng OWASP Web & API Top 10 phục vụ thao trường đối kháng:

### 4.1. Auth Service (`POST /api/v1/vulnerable/auth/login/`)
* **Lỗ hổng:** **SQL Injection Auth Bypass** & **Brute Force** (`username: admin' OR '1'='1 --`).

### 4.2. Books Search Service (`GET /api/v1/vulnerable/books/search/?q=...`)
* **Lỗ hổng:** **SQL Injection UNION-based Search** (`?q=' UNION SELECT id, username, email, is_superuser FROM auth_user --`).

### 4.3. Reviews Service (`GET & POST /api/v1/vulnerable/reviews/`)
* **Lỗ hổng:** **Stored & Reflected Cross-Site Scripting (XSS)** (`{"comment": "<script>alert('PBL6_XSS_STORED')</script>"}`).

### 4.4. Files Service (`GET /api/v1/vulnerable/files/download/?file=...`)
* **Lỗ hổng:** **Path Traversal / LFI** (`?file=../../../../etc/passwd`).

### 4.5. Admin Ping Tool (`POST /api/v1/vulnerable/admin/ping/`)
* **Lỗ hổng:** **Command Injection (RCE)** (`{"host": "127.0.0.1; whoami"}`, dùng `Popen` timeout 5s chống kẹt vô hạn).

### 4.6. Orders Service (`GET & PUT & PATCH /api/v1/vulnerable/orders/<int:order_id>/`)
* **Lỗ hổng:** **Broken Object Level Authorization (BOLA / IDOR — OWASP API1:2023)** cho phép đọc/cập nhật đơn hàng của người dùng khác.

### 4.7. Book Cover Fetcher (`GET & POST /api/v1/vulnerable/books/fetch-cover/?url=...`)
* **Lỗ hổng:** **Server-Side Request Forgery (SSRF — OWASP API7:2023)**.

### 4.8. User Profile Service (`POST & PUT /api/v1/vulnerable/users/profile/update/`)
* **Lỗ hổng:** **Mass Assignment & Privilege Escalation (OWASP API6:2023)** (`{"user_id": 2, "is_staff": true, "is_superuser": true}`).

### 4.9. Users List Service (`GET /api/v1/vulnerable/users/list/`)
* **Lỗ hổng:** **Excessive Data Exposure (OWASP API3:2023)** (lộ trường nhạy cảm trong JSON response).

### 4.10. OpenAPI 3.0 Reconnaissance Endpoint
* **Endpoint:** `GET /api/v1/vulnerable/openapi.json`
* Cung cấp đặc tả OpenAPI 3.0 chuẩn để `APIReconAgent` tự động trinh sát bề mặt tấn công.

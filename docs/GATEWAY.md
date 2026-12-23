# FastAPI WAF Gateway Specification

Tài liệu đặc tả thiết kế, đường ống phòng thủ đa tầng và các cơ chế bảo mật/hiệu năng của **FastAPI WAF Gateway** (`gateway/`).

---

## 1. Trách Nhiệm & Giới Hạn Biên (Security Boundaries)

1. **Cổng đơn điểm & Multi-Target:** Lắng nghe tại `127.0.0.1:8000` trong Compose (public qua Cloudflare Tunnel `*.vcong.ggff.net`), bảo vệ nhiều upstream qua `/t/<slug>` hoặc `Host` header (`match_host`), mặc định trỏ về `vulnerable-api` (`http://vulnerable-api:5000` cô lập trên Docker bridge / loopback). Hỗ trợ giải mã IP khách thật từ `CF-Connecting-IP` / `X-Forwarded-For` khi nguồn nằm trong `TRUSTED_PROXY_IPS` (`172.28.0.1`).
2. **Fail-Closed Admin Authentication:** Yêu cầu `ADMIN_API_KEY` hợp lệ ngay khi khởi động (`Settings.validate_security_settings`); từ chối key rỗng hoặc key cũ đã loại bỏ. Mọi API quản trị `/api/dashboard/*` kiểm tra `X-API-Key` bằng `secrets.compare_digest`.
3. **Chống Open Proxy & Giới Hạn Kích Thước Payload:**
   * Cố định upstream qua `TARGET_API_URL` (`http://vulnerable-api:5000`).
   * Giới hạn request body tối đa `1 MB` (`1,048,576` bytes -> `413 Payload Too Large`).
   * Giới hạn response body từ upstream tối đa `10 MB` (`10,485,760` bytes -> `502 RESPONSE_TOO_LARGE`, miễn kiểm tra `Content-Length` đối với `HEAD`).
4. **Lọc Headers & Kiểm Soát Debug Telemetry:**
   * Lọc hop-by-hop headers và **gỡ bỏ `X-API-Key`** trước khi chuyển tiếp request sang upstream.
   * Các header chẩn đoán `X-WAF-*`, `X-WAF-DLP-*` và chi tiết `target_url` ở `/health/target` chỉ trả về khi `EXPOSE_DEBUG_HEADERS=true` (hoặc `/health/target` có `X-API-Key` hợp lệ).

---

## 2. Đường Ống Xử Lý Request (Defense-in-Depth Pipeline)

```mermaid
sequenceDiagram
    autonumber
    actor Client as Client / Red Team (LAN)
    participant GW as FastAPI WAF Gateway (:8000)
    participant AI as Rules + 27-D AI + Risk/Rate
    participant DB as SQLite WAL Queue
    participant Target as Bookie Target API (:5000)

    Client->>GW: Request (/api/proxy/...)
    Note over GW: Gắn X-Request-ID, kiểm 1 MB cap,<br/>bypass inspection nếu WAF_MODE=OFF
    GW->>AI: Sniff giao thức (REST/GraphQL/SOAP/JSON-RPC)<br/>+ SchemaValidator + Normalizer + 29 Rules + 5 Guards + XGB/IF
    AI-->>GW: Decision (ALLOW / MONITOR / RATE_LIMIT 429 / BLOCK 403)
    alt BLOCK (403) hoặc RATE_LIMIT (429) ở ACTIVE_BLOCKING
        GW->>DB: Enqueue RequestLog & SecurityEvent (non-blocking)
        GW-->>Client: HTTP 403 / 429 (HTML cho trình duyệt hoặc JSON chuẩn)
    else ALLOW / MONITOR
        GW->>Target: Forward (httpx.AsyncClient stream cap 10 MB)
        Target-->>GW: Upstream Response
        GW->>GW: ResponseDLPInspector kiểm tra rò secret outbound
        GW->>DB: Enqueue RequestLog (+ SecurityEvent DLP nếu phát hiện)
        GW-->>Client: Trả Response + X-Request-ID
    end
```

---

## 3. Các Thành Phần Cốt Lõi

* **Multi-Protocol Sniffer (`protocol_detector.py`):** Nhận diện và bóc tách `REST`, `GraphQL` (chặn Deep Nesting DoS), `SOAP/XML` (strip UTF-8 BOM `\ufeff`, cảnh báo `XXE`, tách text & thuộc tính, chống giả mạo JSON qua `SOAPAction`), và `JSON-RPC 2.0`.
* **Positive Security Model (`schema_validator.py`):** Kiểm chứng đặc tả OpenAPI 3.0 theo chính sách `route_tiered` (HTTP method, path parameter, query param, `Content-Type`, schema JSON và `additionalProperties` ở endpoint nhạy cảm).
* **Deterministic Rule Engine + 5 OWASP API Guards:** 29 rule tất định (`SQLi`, `XSS`, `Path Traversal`, `Command Injection`, `SSRF` kèm negative DNS cache `15s` & ngân sách tối đa `3` DNS lookup/request qua `ssrf_request_dns_budget`, `NoSQLi`, `Mass Assignment`), kết hợp `BOLADetector` (hỗ trợ path nhiều ID lồng nhau, không phân biệt hoa thường, miễn trừ danh mục sách công khai, kết hợp bucket theo session hash + IP) và `ResponseDLPInspector` (phát hiện & redaction dữ liệu nhạy cảm trả về từ upstream).
* **Machine Learning Zero-Pickle (`ml_detector.py`, `anomaly.py`, `integrity.py`):** Nạp `xgb_v2.ubj` + `iforest_v2.npz` qua xác thực SHA-256; chạy off-loop trên AnyIO worker thread; ngưỡng ép chặn `Rule >= 85 | ML >= 93 | Risk >= 80`.
* **Sliding Window Rate Limiter (`rate_limiter.py`):** Khớp chính xác path segment (`/auth`, `/admin`, `/files`, ...), tách riêng scope asset tĩnh (`180 req/min` + passthrough `/_next/static/`, `/_nuxt/`, `/assets/`, `.js/.css/.woff2/...`), băm SHA-256 (`[:16]`) cả Bearer token lẫn cookie `session_id`/`token`, thu dọn record hết hạn trên background thread định kỳ.
* **SQLite WAL Single-Writer Queue & Level-2 Sanitization (`proxy.py`, `security.py`, `traffic.py`):** Thực hiện `sanitize_body()` ngay tại Gateway trước khi ghi DB (che trường nhạy cảm, JWT, số thẻ thành `[REDACTED]`, tối đa `2 KB`, gắn `redacted_fields`/`body_truncated`; DLP chiều trả về không lưu giá trị rò rỉ), pre-hash `body_bytes` trước khi đẩy vào `_PENDING_WRITES`, đọc `waf_mode` không giữ `_WAF_MODE_LOCK` khi truy vấn SQLite (dùng generation counter `_WAF_MODE_GEN`), tự động prune khi vượt `max_sqlite_log_rows = 50,000`, và flush đầy đủ khi shutdown `lifespan`.

---

## 4. Cấu Hình Kết Nối Upstream & Timeout

| Tham số | Giá trị mặc định | Mục đích |
| :--- | :---: | :--- |
| `proxy_timeout_connect` | `5.0s` | Giới hạn bắt tay TCP tới Target API |
| `proxy_timeout_read` | `30.0s` | Giới hạn chờ đọc response từ Target API |
| `proxy_timeout_write` | `10.0s` | Giới hạn gửi request body sang Target API |
| `proxy_timeout_pool` | `5.0s` | Giới hạn chờ lấy kết nối trong pool (`100` max, `20` keepalive) |
| `waf_mode` | `MONITOR_ONLY` *(Docker `.env`: `ACTIVE_BLOCKING`)* | Các chế độ vận hành: `OFF`, `MONITOR_ONLY`, `ACTIVE_BLOCKING` |

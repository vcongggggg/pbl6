# ĐẶC TẢ KỸ THUẬT GIAO DIỆN SECURITY OPERATIONS CENTER (SOC) DASHBOARD

Tài liệu thiết kế kiến trúc, bảo mật BFF và các thành phần giao diện của **Next.js 14 SOC Dashboard** (`dashboard/`).

---

## 1. Nguyên Tắc Thiết Kế & Bảo Mật Biên (Security-by-Design)

1. **Zero Client Secret Exposure (Server-Side BFF):** Trình duyệt **không bao giờ** nhận hoặc gửi trực tiếp `ADMIN_API_KEY`. Toàn bộ gọi API đều đi qua Next.js Route Handler `/api/gateway/[...path]` (`dashboard/src/app/api/gateway/[...path]/route.ts`), nơi chèn `X-API-Key` ở server với `AbortSignal.timeout(10_000)` (`504 Gateway Timeout`).
2. **Fail-Closed Operator Authentication & Anti-Clickjacking:**
   * `dashboard/src/middleware.ts` và BFF kiểm tra `DASHBOARD_ADMIN_USER` / `DASHBOARD_ADMIN_PASS` bằng HTTP Basic Auth (`constantTimeEqual`, giải mã UTF-8 chuẩn via `TextDecoder`), trả HTTP `500` nếu thiếu biến môi trường.
   * Gắn bắt buộc các header `X-Frame-Options: DENY`, `Content-Security-Policy: frame-ancestors 'none'`, `X-Content-Type-Options: nosniff` để chặn clickjacking nút chuyển chế độ WAF.
   * Mọi yêu cầu `POST` qua BFF phải vượt qua `isOriginAllowedForPost` (chỉ chấp nhận `http:`/`https:`, chuẩn hóa cổng `:80`/`:443`, bỏ qua `X-Forwarded-Host` trừ khi cấu hình `BFF_TRUST_X_FORWARDED_HOST=true`) và khớp whitelist endpoint/method chặt chẽ.
3. **Zero Mock Data & Resilience:** 100% chỉ số truy vấn trực tiếp từ SQLite qua Gateway. Polling dùng `AbortController` (bỏ qua tick interval khi request trước đang chạy), giữ dữ liệu cũ kèm error banner và cập nhật đúng trạng thái footer (`ONLINE` chỉ khi `stats !== null && fetchError === null`), kèm `error.tsx` toàn cục và `copyTextSafely()` fallback cho môi trường HTTP LAN.

---

## 2. Kiến Trúc Tích Hợp

```text
┌───────────────────────────────────────────────────────────────────┐
│        Next.js 14 SOC Dashboard (127.0.0.1:${DASHBOARD_PORT:-3000})  │
│   Views: [Live SOC], [Kill Chain Sessions], [TargetsModal]        │
│   Middleware: Basic Auth (UTF-8) + X-Frame-Options: DENY + CSP    │
└───────────────────────────────┬───────────────────────────────────┘
                                │ Same-Origin Polling + Origin Check
┌───────────────────────────────▼───────────────────────────────────┐
│   BFF Proxy: /api/gateway/[...path] (Timeout 10s, Whitelist)      │
│   Injects server-only X-API-Key -> Forward to BACKEND_URL         │
└───────────────────────────────┬───────────────────────────────────┘
                                │ HTTP Internal
┌───────────────────────────────▼───────────────────────────────────┐
│        FastAPI WAF Gateway (:8000 /api/dashboard/*)               │
│   stats | events | timeline | distribution | sessions | targets   │
│   simulate | toggle-waf-mode | reset-demo                         │
└───────────────────────────────────────────────────────────────────┘
```

---

## 3. Phân Khu Giao Diện & Chức Năng Thực Tế

1. **Top Header Bar (`Header.tsx`) & Multi-Target (`TargetsModal.tsx`):**
   * Bộ chọn `All Targets (N)` hoặc lọc từng `slug`, kèm trạng thái Target API (`target_status` & `target_latency_ms`) và badge `Override: ...` nếu target đang có WAF mode riêng.
   * Nút **Targets** mở `TargetsModal`: thêm/bật/tắt/đặt mặc định target (`/t/<slug>` và `match_host`), chỉnh override WAF/OpenAPI Schema và nút **`Copy WAF URL`** (ưu tiên `https://<match_host>/` cho tên miền public).
   * Nút chuyển nhanh chế độ WAF (`ACTIVE_BLOCKING` / `MONITOR_ONLY`) qua `POST /api/dashboard/toggle-waf-mode`.
   * Điều khiển chu kỳ Auto-Refresh (`3s` / `5s` / `Off`), nút **Refresh** (có guard chống kẹt `isRefreshing` khi abort), và nút **Clear Logs** (`POST /api/dashboard/reset-demo`, reset trang về `1`).
2. **4 KPI Summary Cards + Quick Simulator (`page.tsx`):**
   * `Total Traffic` (kèm RPS thời gian thực 60 giây gần nhất), `Attacks Detected` (kèm số `Blocked`), `Max / Avg Threat Score` (thang `0–100`), `Safe Request Rate (%)`.
   * Quick Attack Simulator bắn đòn thật qua `/api/proxy/...`: `SQLi`, `XSS`, `Path Traversal`, `Cmd Injection`, `Benign`.
3. **Biểu Đồ Thời Gian Thực (`components/charts/`):**
   * `ThreatTimelineChart`: Biểu đồ vùng lưu lượng sạch vs tấn công gom theo bucket cố định 1 phút trong 60 phút gần nhất (điền `0` cho bucket rỗng).
   * `AttackDistributionChart`: Biểu đồ tỷ lệ phân bố động theo toàn bộ họ tấn công thực tế trong DB.
4. **Live Security Events Table (`LiveEventsTable.tsx`) & Payload Evidence Drawer (`PayloadEvidenceDrawer.tsx`):**
   * Tìm kiếm theo IP / Request ID / Path; lọc `Severity` (`ALL`, `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`); lọc `Attack Type` đồng bộ chính xác với enum Gateway (`SQL_INJECTION`, `XSS`, `PATH_TRAVERSAL`, `COMMAND_INJECTION`, `BOLA_IDOR`, `SSRF`, `MASS_ASSIGNMENT`, `EXCESSIVE_DATA_EXPOSURE`, `NOSQL_INJECTION`, `ANOMALY_ZERO_DAY`, `SCHEMA_VIOLATION`, `RATE_LIMIT`).
   * Bảng hiển thị giờ 24h (`HH:mm:ss` + ISO tooltip), `@target_slug` tại cột Location, và badge hành động tường minh trên mọi dòng (`BLOCKED 403`, `THROTTLED 429`, `DETECTED`, `MONITOR`).
   * Drawer bên phải gồm 2 tab (`Decision & Evidence`, `27-D Vector`): hiển thị `Sanitized Request Body` (Mức 2 che tại Gateway, tối đa 2 KB, tag `<field> ▸ REDACTED` & `truncated`), điểm đóng góp 3 tầng (`Override: Rule ≥ 85 | ML ≥ 93 | Risk ≥ 80`), `Rule Matches`, `Captured Payload Evidence` và `27-D Vector`.
5. **Kill Chain Sessions View (`page.tsx`):**
   * Tương quan chuỗi tấn công theo từng phiên/IP (`client_ip`, `stage` filter debounced 300 ms), hiển thị tiến trình leo thang và điểm rủi ro tối đa an toàn trước giá trị null (`(s.max_risk_score ?? 0).toFixed(1)`).

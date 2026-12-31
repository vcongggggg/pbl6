# Tóm Tắt Nhanh Để Thuyết Trình & Demo PBL6

Tài liệu rút gọn bằng ngôn ngữ đời thường, khớp với code mới nhất (`Blue Team SOC + Hardening` & `Red Team Wave-3`).

---

## 1. Nói Trong 1 Câu

> Nhóm em xây một **"ông bảo vệ thông minh" (WAF Gateway)** đứng chắn trước Web/API, đi kèm **màn hình giám sát (SOC Dashboard)** cho phe phòng thủ và một **"hacker tự động" (Red Team)** chạy độc lập ở chế độ hộp đen để tự tấn công kiểm chứng xem ông bảo vệ có chặn nổi không.

---

## 2. Hệ Thống Gồm 5 Cục Chính

| Cục | Cổng / Địa chỉ | Nhiệm vụ dễ hiểu |
| :--- | :--- | :--- |
| **1. WAF Gateway** | `127.0.0.1:8000` (qua Cloudflare Tunnel `*.vcong.ggff.net`) | Cổng gác: nhận mọi request, chấm điểm an ninh, che mật khẩu rồi mới cho đi vào web đích. Hỗ trợ **Multi-Target** (1 WAF bọc nhiều web theo tên miền hoặc `/t/<slug>`). |
| **2. Lõi AI (`ml-engine`)** | Nhúng trong RAM Gateway + Sidecar `:8001` | Bộ não chấm điểm gồm **XGBoost 27-D** (phân loại 6 nhóm: Sạch, SQLi, XSS, Path Traversal, CMD, SSRF) và **Isolation Forest** (bắt kiểu đánh lạ / Zero-Day). |
| **3. SOC Dashboard** | `http://127.0.0.1:3001` *(mặc định `:3000`)* | Màn hình chỉ huy Blue Team: xem IP thật, lý do chặn 3 tầng điểm, `Sanitized Request Body` đã che `[REDACTED]`, chuỗi `Kill Chain Sessions`, bật/tắt `ACTIVE_BLOCKING ↔ MONITOR_ONLY` và quản lý `Targets`. |
| **4. Web Đích (Targets)** | `vulnerable-api :5000` + Web thật trên Render (`bookie.vcong.ggff.net`, `lingual.vcong.ggff.net`) | `:5000` khóa nội bộ là bản Bookie cố tình có lỗi để demo lúc mở khiên bị hack (`EXPLOITED`), bật khiên bị chặn (`403`); web Render dùng để chứng minh WAF bọc được web thật. |
| **5. Red Team (`attack-lab`)** | `http://127.0.0.1:8080` (Proxy ghi hình `:8081`) | Chạy tách biệt hoàn toàn (chỉ thấy HTTP status + body, không đọc điểm WAF): tự trinh sát, thử `3` biến thể/case, tự sửa lỗi `400/422` & lấy CSRF token thật, dùng **Dueling-DQN (74-D/36-A)** chọn chiêu biến hình khi bị `403`, và nối chuỗi hậu khai thác (`ORDER BY`, DB fingerprint, token chaining). |

---

## 3. Cách WAF Quyết Định Cho Qua Hay Chặn (30 Giây)

1. **Chặn spam trước (`Rate Limiter`):** Quá `60 req/phút` (hoặc `10 req/phút` ở `/auth`) → trả **`429`**, khỏi tốn công chạy AI. File tĩnh CSS/JS/font (`/_next/static/`, `/assets/`) có hạn mức riêng `180/phút`.
2. **Bóc vỏ ngụy trang (`Normalizer` + `Sniffer`):** Tự tách REST/GraphQL/SOAP/JSON-RPC, giải mã nhiều lớp URL-encode, xóa comment giả `/**/` và ký tự tàng hình.
3. **Chấm điểm 3 tầng song song:**
   - **Tầng 1 — Luật cứng (`40%`):** 29 luật + 5 guard (BOLA, SSRF kèm DNS cache âm 15s, NoSQLi, Mass Assignment, OpenAPI Schema).
   - **Tầng 2 — XGBoost ML (`35%`):** Bắt biến thể đã bị biến hình để né luật.
   - **Tầng 3 — Isolation Forest (`25%`):** Bắt hành vi bất thường chưa gặp.
4. **Ra quyết định:** Tổng điểm `≥ 80`, **hoặc** Rule `≥ 85`, **hoặc** ML `≥ 93` → Chặn **`403 Forbidden`** (khi đang ở `ACTIVE_BLOCKING`) hoặc chỉ ghi cảnh báo (khi ở `MONITOR_ONLY`).
5. **Soi chiều trả về & ghi log sạch:** Kiểm tra response xem có rò dữ liệu nhạy cảm (`DLP`) không; trước khi ghi vào SQLite, Gateway tự che `password`/`token`/JWT/số thẻ thành **`[REDACTED]`** (tối đa 2 KB).

---

## 4. 5 Con Số Chuẩn Để Nhớ (Khớp Ground-Truth)

1. **Ablation Study (1.000 mẫu):** Chỉ dùng Rules đạt **53.62% Recall / 69.81% F1** → lên Hybrid (Rules + XGBoost + IForest) đạt **98.12% Recall / 99.05% F1**, với **0.00% báo nhầm (FPR)**.
2. **Test ngoài tập học (CSIC 2010 — 3.000 mẫu):** Bắt **100.00% (221/221)** nhóm payload tấn công thật với **0.00% FPR / 100.0% Precision** ở ngưỡng vận hành `T=80`.
3. **SSRF E4 (Raw + Encoded):** Chặn **100.0% (80/80)**; Live-HTTP đối kháng đạt **100% (45/45)** nhóm quen thuộc, **97.37% (111/114)** biến thể lạ, **86.67% (26/30)** Blind Vault v2.
4. **Tốc độ & Chịu tải:** Pipeline AI mất trung bình **0.681 ms** (toàn bộ khâu kiểm tra **1.057 ms**; E2E 2-hop **3.792 ms**), chịu tải **306.24 RPS** ở `C=50`.
5. **Sạch dữ liệu & Bảo mật quản trị:** **0 trùng lặp / 49.231 dòng** giữa train/val/test; trình duyệt SOC không giữ `X-API-Key` (đi qua server-side BFF Next.js).

---

## 5. Kịch Bản Demo 5 Bước (~8 Phút)

1. **Mở đầu (1 phút):** Mở SOC (`http://127.0.0.1:3001`), chỉ nút `ACTIVE_BLOCKING`, mở nút `Targets` (đang bọc cả Bookie lab lẫn web Render `*.vcong.ggff.net`), rồi bấm **`Clear Logs`**.
2. **Traffic người dùng thật (1 phút):** Mở `https://bookie.vcong.ggff.net/` lướt xem sách bình thường → quay lại SOC thấy traffic sạch và đúng **IP thật** của máy client (không còn là IP gateway Docker `172.28.0.1`).
3. **Tắt khiên (`MONITOR_ONLY`) để thấy khai thác (2 phút):** Chuyển nút trên SOC sang `MONITOR_ONLY` → mở Red Team (`http://127.0.0.1:8080`) quét `http://127.0.0.1:8000` (Bookie lab) → cột `VERDICT` hiện dòng xanh **`EXPLOITED`** (SQLi login / CMD RCE). Sang SOC thấy sự kiện vẫn được phát hiện với badge **`MONITOR`**.
4. **Bật lại khiên (`ACTIVE_BLOCKING`) & soi bằng chứng (3 phút):** Chuyển lại `ACTIVE_BLOCKING` → bắn lại Red Team → chuyển sang **`BLOCKED` (`403`)** / **`RATE_LIMITED` (`429`)**. Trên SOC bấm **`Inspect`** một dòng `CRITICAL` để chỉ:
   - Phân rã điểm **3 lớp** (`Rule 40% + XGBoost 35% + IForest 25%`).
   - Khối **`Sanitized Request Body`** (`[REDACTED]` mật khẩu/token).
   - Tab **`27-D Vector`** và màn hình **`Kill Chain Sessions`**.
5. **Chốt (1 phút):** Bấm `Export JSON` / `Export MD` trên Red Team hoặc SOC để cho thấy khả năng xuất báo cáo bàn giao.

---

## 6. 3 Câu Thầy Cô Hay Hỏi

- **Tại sao cần cả Rule + XGBoost + Isolation Forest?**
  - Rule nhanh và giải thích rõ nhưng dễ bị né bằng mã hóa/comment (chỉ bắt 53.62%). Thêm XGBoost để bắt biến thể né luật (lên 98.12%) và Isolation Forest để phát hiện mẫu lạ chưa từng có trong dữ liệu huấn luyện.
- **Chạy AI trên từng request có làm chậm web không?**
  - Không: model xuất ở định dạng nhẹ (UBJSON/NPZ) chạy trong RAM, toàn bộ khâu kiểm tra mất ~**1.06 ms** (riêng AI ~**0.68 ms**), nhỏ hơn rất nhiều so với độ trễ mạng 50–200 ms.
- **Red Team tự động khác gì chạy script payload cố định?**
  - Red Team chạy hộp đen tuyệt đối: tự đọc lỗi `400/422` để sửa body hợp lệ, tự lấy CSRF token từ form, dùng Dueling-DQN học tăng cường chọn đột biến khi gặp `403`, và nối chuỗi kiểm chứng hậu khai thác (`ORDER BY`, DB fingerprint, token chaining).

---

## 7. Checklist 2 Phút Trước Khi Bảo Vệ

- [ ] 4 container Docker đang `healthy` (`gateway :8000`, `vulnerable-api :5000`, `ml-engine :8001`, `dashboard :3001`).
- [ ] Nếu demo tên miền `*.vcong.ggff.net`, tiến trình `cloudflared` đang chạy (`protocol: http2`).
- [ ] Nút trên SOC đang gạt về **`ACTIVE_BLOCKING`** (không để nhầm `MONITOR_ONLY`), bấm **`Clear Logs`** cho bảng sạch.
- [ ] Mở sẵn `https://bookie-bookstore.onrender.com/` trước 5 phút để Render Free không bị ngủ (cold start).

---

## Tài Liệu Chi Tiết Liên Quan

- Tổng quan dự án: [README.md](../README.md)
- Hướng dẫn SOC Blue Team: [HUONG_DAN_BLUE_TEAM.md](HUONG_DAN_BLUE_TEAM.md)
- Hướng dẫn Red Team Console: [HUONG_DAN_RED_TEAM.md](HUONG_DAN_RED_TEAM.md)
- Kiến trúc hệ thống: [ARCHITECTURE.md](ARCHITECTURE.md) · [GATEWAY.md](GATEWAY.md) · [DASHBOARD_SPEC.md](DASHBOARD_SPEC.md)
- Bản nộp hội đồng chính thức: [PBL6_Bao_Cao.docx](reports/PBL6_Bao_Cao.docx) · [PBL6_Academic_Defense_Slides.pptx](reports/PBL6_Academic_Defense_Slides.pptx)

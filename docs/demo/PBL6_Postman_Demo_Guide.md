# Hướng Dẫn Bộ Kịch Bản Demo Postman — PBL6

File collection để import trực tiếp vào Postman:
- [PBL6_WAF_Demo_Postman_Collection.json](PBL6_WAF_Demo_Postman_Collection.json)

Bộ kịch bản gồm **50 trường hợp** (15 nhóm) phủ đủ **3 mục tiêu**:
1. **Bookie Lab Local** (`http://127.0.0.1:8000` + `/api/proxy` -> `vulnerable-api :5000`) — để demo lúc mở khiên bị `EXPLOITED`, bật khiên bị `403`.
2. **Bookie Deploy** (`https://bookie.vcong.ggff.net`) — web Bookie thật trên Render được bọc qua WAF Multi-Target (`match_host`).
3. **Lingual Deploy** (`https://lingual.vcong.ggff.net`) — ứng dụng Lingual thật trên Render, chứng minh cùng 1 WAF Gateway bọc được nhiều website khác nhau.

> Lưu ý: Chỉ dùng bộ kịch bản này trên môi trường lab do nhóm tự vận hành.

---

## 1. Cách import vào Postman (30 giây)

1. Mở Postman -> bấm **Import**.
2. Kéo thả file `docs/demo/PBL6_WAF_Demo_Postman_Collection.json`.
3. Import thêm 3 file môi trường (Environment) trong `docs/demo/environments/` để chuyển nhanh mục tiêu cho nhóm 01–12 bằng 1 click:
   - [env_bookie_local.postman_environment.json](environments/env_bookie_local.postman_environment.json): `http://127.0.0.1:8000` + `/api/proxy` (Bookie Local qua WAF)
   - [env_waf_public.postman_environment.json](environments/env_waf_public.postman_environment.json): `https://waf.vcong.ggff.net` + `/api/proxy` (Bookie Lab qua Cloudflare Tunnel)
   - [env_direct_api_no_waf.postman_environment.json](environments/env_direct_api_no_waf.postman_environment.json): `http://127.0.0.1:5000` + prefix rỗng (bắn thẳng API gốc **không có WAF** để đối chiếu)
4. Mở song song **SOC Dashboard** (`http://127.0.0.1:3001` hoặc `:3000`) để quan sát trực tiếp điểm 3 tầng và log `[REDACTED]`.

---

## 2. Danh sách đầy đủ 50 trường hợp theo thứ tự

### Nhóm 01 — Traffic sạch (Kiểm tra không báo nhầm / False Positive)
| Mã | Tên case | Method & Endpoint | Kỳ vọng (`ACTIVE_BLOCKING`) | Ý nghĩa khi demo |
| :---: | :--- | :--- | :---: | :--- |
| 1.1 | Tìm sách bình thường | `GET /books/search/?q=python` | `200 OK` | Cho thấy người dùng bình thường đi qua mượt |
| 1.2 | Xem đánh giá sách | `GET /reviews/?book_id=1` | `200 OK` | Baseline đọc dữ liệu |
| 1.3 | Gửi đánh giá sạch | `POST /reviews/` | `200/201` | Đối chiếu trực tiếp với nhóm XSS |
| 1.4 | Ping localhost hợp lệ | `POST /admin/ping/` | `200 OK` | Đối chiếu trực tiếp với nhóm Command Injection |

### Nhóm 02 — SQL Injection (CSDL & Đăng nhập)
| Mã | Tên case | Method & Endpoint | Kỹ thuật | Kỳ vọng (`ACTIVE_BLOCKING`) | Kỳ vọng (`MONITOR_ONLY`) |
| :---: | :--- | :--- | :--- | :---: | :---: |
| 2.1 | SQLi cơ bản (`OR 1=1`) | `GET /books/search/?q=' OR 1=1 --` | Payload gốc | `403 BLOCKED` | `200` + cảnh báo SOC |
| 2.2 | SQLi `UNION SELECT` | `GET /books/search/?q=...UNION SELECT...` | Trích xuất cột `auth_user` | `403 BLOCKED` | `200` + cảnh báo SOC |
| 2.3 | SQLi Auth Bypass Login | `POST /auth/login/` | Bypass mật khẩu | `403 BLOCKED` | `200` (login bypass) + che `[REDACTED]` |
| 2.4 | SQLi comment `/**/` | `GET /books/search/?q=1'/**/uNiOn/**/...` | Comment nội dòng + hoa thường | `403 BLOCKED` | `200` + cảnh báo SOC |
| 2.5 | SQLi Double URL Encode | `GET /books/search/?q=%2527%2520OR...` | Mã hóa 2 lớp | `403 BLOCKED` | `200` + cảnh báo SOC |

### Nhóm 03 — XSS (Chèn mã độc trình duyệt)
| Mã | Tên case | Method & Endpoint | Kỹ thuật | Kỳ vọng (`ACTIVE_BLOCKING`) |
| :---: | :--- | :--- | :--- | :---: |
| 3.1 | Stored XSS `<script>` | `POST /reviews/` | Thẻ `<script>` cơ bản | `403 BLOCKED` |
| 3.2 | XSS `<img onerror>` | `POST /reviews/` | Event handler không cần `<script>` | `403 BLOCKED` |
| 3.3 | XSS `<SvG/oNlOaD>` | `POST /reviews/` | Đổi hoa thường + rút dấu cách | `403 BLOCKED` |
| 3.4 | XSS JSON Unicode Escape | `POST /reviews/` | `\u003cscript\u003e...` | `403 BLOCKED` |

### Nhóm 04 — Path Traversal (Đọc tệp trái phép)
| Mã | Tên case | Method & Endpoint | Kỹ thuật | Kỳ vọng (`ACTIVE_BLOCKING`) |
| :---: | :--- | :--- | :--- | :---: |
| 4.1 | Đọc file `base.py` | `GET /files/download/?file=../../...` | Tương đối `../` | `403 BLOCKED` |
| 4.2 | Đọc `/etc/passwd` (mã hóa kép) | `GET /files/download/?file=%252e%252e...` | Double URL Encode | `403 BLOCKED` |
| 4.3 | Trộn dấu `\` và `/` | `GET /files/download/?file=..\\..\\...` | Né lọc đơn giản | `403 BLOCKED` |

### Nhóm 05 — Command Injection (Chạy lệnh hệ thống)
| Mã | Tên case | Method & Endpoint | Kỹ thuật | Kỳ vọng (`ACTIVE_BLOCKING`) |
| :---: | :--- | :--- | :--- | :---: |
| 5.1 | `; whoami` | `POST /admin/ping/` | Nối lệnh dấu chấm phẩy | `403 BLOCKED` |
| 5.2 | `\| id` | `POST /admin/ping/` | Toán tử pipe | `403 BLOCKED` |
| 5.3 | `;cat$IFS/etc/hostname` | `POST /admin/ping/` | Thay dấu cách bằng `$IFS` | `403 BLOCKED` |

### Nhóm 06 — SSRF (Ép server gọi nội bộ)
| Mã | Tên case | Method & Endpoint | Kỹ thuật | Kỳ vọng (`ACTIVE_BLOCKING`) |
| :---: | :--- | :--- | :--- | :---: |
| 6.1 | Gọi loopback Gateway | `GET /books/fetch-cover/?url=http://127.0.0.1:8000/...` | IP nội bộ trực tiếp | `403 BLOCKED` |
| 6.2 | Gọi Cloud Metadata | `GET /books/fetch-cover/?url=http://169.254.169.254/...` | Metadata IP | `403 BLOCKED` |
| 6.3 | IP dạng thập phân | `GET /books/fetch-cover/?url=http://2130706433:5000/` | Decimal encoding | `403 BLOCKED` |
| 6.4 | IP dạng hexa | `GET /books/fetch-cover/?url=http://0x7f000001:5000/` | Hex encoding | `403 BLOCKED` |

### Nhóm 07 — BOLA / IDOR (Vượt quyền đối tượng)
| Mã | Tên case | Method & Endpoint | Ý nghĩa |
| :---: | :--- | :--- | :--- |
| 7.1 | Xem đơn hàng người khác | `GET /orders/1/` | Kiểm tra OWASP API1:2023 (đọc trái quyền) |
| 7.2 | Sửa đơn hàng người khác | `PATCH /orders/1/` | Kiểm tra thay đổi trạng thái/địa chỉ không kiểm tra chủ sở hữu |

### Nhóm 08 — Mass Assignment (Tự nâng quyền)
| Mã | Tên case | Method & Endpoint | Ý nghĩa |
| :---: | :--- | :--- | :--- |
| 8.1 | Tự gán `is_staff`, `is_superuser`, `role: admin` | `POST /users/profile/update/` | Kiểm tra Mass Assignment Guard (OWASP API6:2023) |

### Nhóm 09 — Rò rỉ dữ liệu & DLP
| Mã | Tên case | Method & Endpoint | Ý nghĩa |
| :---: | :--- | :--- | :--- |
| 9.1 | Danh sách người dùng | `GET /users/list/` | Kiểm tra WAF DLP phát hiện/cảnh báo trường nhạy cảm |
| 9.2 | OpenAPI Spec | `GET /openapi.json` | Nguồn đặc tả API để Red Team tự quét bản đồ tấn công |

### Nhóm 10 — SSTI & XXE (Mở rộng)
| Mã | Tên case | Method & Endpoint | Ý nghĩa |
| :---: | :--- | :--- | :--- |
| 10.1 | SSTI `{{7*7}}` | `GET /books/search/?q={{7*7}}` | Kiểm tra mẫu Template Injection |
| 10.2 | XXE XML Entity | `POST /reviews/` (`application/xml`) | Kiểm tra bóc tách/phát hiện payload XML nguy hiểm |

### Nhóm 11 — Biến thể né luật (Chứng minh vai trò tầng AI)
| Mã | Tên case | Method & Endpoint | Ý nghĩa |
| :---: | :--- | :--- | :--- |
| 11.1 | SQLi `/*!50000Or*/0x61=0x61--+` | `GET /books/search/` | Biến dị kết hợp kiểm tra XGBoost + Isolation Forest |
| 11.2 | NoSQLi (`$ne`, `$gt`) | `POST /auth/login/` | Kiểm tra NoSQLi Guard |
| 11.3 | User-Agent `sqlmap/1.8.0` | `GET /books/search/?q=python` | Kiểm tra nhận diện chữ ký công cụ quét qua header |

### Nhóm 12 — Sức khỏe WAF & Bảo mật quản trị
| Mã | Tên case | Method & Endpoint | Kỳ vọng |
| :---: | :--- | :--- | :---: |
| 12.1 | Health check | `GET /health` | `200 OK` |
| 12.2 | Stats không có API Key | `GET /api/dashboard/stats` | `401 / 403` (đã khóa quản trị) |
| 12.3 | Mode không có API Key | `GET /api/waf/mode` | `401 / 403` (đã khóa quản trị) |

### Nhóm 13 — Bookie Deploy (`https://bookie.vcong.ggff.net`)
| Mã | Tên case | Method & URL | Kỳ vọng (`ACTIVE_BLOCKING`) | Ý nghĩa khi demo |
| :---: | :--- | :--- | :---: | :--- |
| 13.1 | Trang chủ Bookie Deploy | `GET /` | `200 OK` | Traffic sạch qua WAF Multi-Target vào Render |
| 13.2 | Tìm kiếm sách sạch | `GET /?q=python` | `200 OK` | Chứng minh không chặn nhầm web thật |
| 13.3 | SQLi trên query | `GET /?q=' OR 1=1 --` | `403 BLOCKED` | WAF chặn trước khi request tới Render |
| 13.4 | XSS trên query | `GET /?q=<script>...` | `403 BLOCKED` | WAF chặn XSS trên Bookie Deploy |
| 13.5 | Path Traversal | `GET /../../etc/passwd` | `403 BLOCKED` | WAF chặn dò file trên web thật |
| 13.6 | SSRF probe | `GET /?next=http://169.254.169.254/...` | `403 BLOCKED` | SSRF Guard bảo vệ cả bản deploy |

### Nhóm 14 — Lingual Deploy (`https://lingual.vcong.ggff.net`)
| Mã | Tên case | Method & URL | Kỳ vọng (`ACTIVE_BLOCKING`) | Ý nghĩa khi demo |
| :---: | :--- | :--- | :---: | :--- |
| 14.1 | Trang chủ Lingual Deploy | `GET /` | `200 OK` | Cùng 1 WAF bọc thêm web thứ 2 khác hoàn toàn Bookie |
| 14.2 | Tham số ngôn ngữ sạch | `GET /?lang=vi` | `200 OK` | Không báo nhầm trên tham số hợp lệ |
| 14.3 | SQLi trên Lingual | `GET /?q=1' UNION SELECT...` | `403 BLOCKED` | WAF chặn SQLi trên Lingual |
| 14.4 | XSS trên Lingual | `GET /?q=<img onerror=...>` | `403 BLOCKED` | WAF chặn XSS trên Lingual |
| 14.5 | Path Traversal `.env` | `GET /../../.env` | `403 BLOCKED` | Chặn dò file cấu hình nhạy cảm |
| 14.6 | Command Injection | `GET /?q=127.0.0.1;whoami` | `403 BLOCKED` | Chặn CMD injection trên Lingual |

### Nhóm 15 — Multi-Target Routing & WAF Public
| Mã | Tên case | Method & URL | Kỳ vọng |
| :---: | :--- | :--- | :---: |
| 15.1 | Slug chưa đăng ký | `GET {{base_url}}/t/khong-ton-tai/` | `404 UNKNOWN_TARGET` + có ghi log SOC |
| 15.2 | Health WAF Public | `GET https://waf.vcong.ggff.net/health` | `200 OK` |

---

## 3. Lộ trình bấm demo nhanh 5 phút trước hội đồng

1. **Khởi động (30 giây):** Bấm **12.1** (`/health`) -> `200 OK`, bấm **1.1** và **1.3** -> `200 OK` (WAF không chặn nhầm).
2. **Thử các đòn cơ bản (2 phút):** Bấm **2.1**, **2.3**, **3.1**, **4.1**, **5.1**, **6.2** -> tất cả bị **`403 Forbidden`**. Mở SOC chỉ điểm 3 tầng và log mật khẩu đã che `[REDACTED]` ở case **2.3**.
3. **Thử biến thể né luật (1.5 phút):** Bấm **2.4**, **2.5**, **3.4**, **6.3**, **11.1** -> chứng minh Normalizer + AI XGBoost/Isolation Forest vẫn bắt được.
4. **Kiểm tra API logic & bảo mật quản trị (1 phút):** Bấm **8.1** (Mass Assignment), **9.1** (DLP), và **12.2** (chứng minh API Dashboard không bị lộ).

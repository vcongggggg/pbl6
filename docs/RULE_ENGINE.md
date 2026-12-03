# Đặc Tả Kỹ Thuật Rule Engine & Signature-Based Detection

Tài liệu mô tả kiến trúc, bộ chuẩn hóa chống ReDoS, danh mục **28 Hardened Rules** và các lớp bảo vệ bổ sung (`BOLADetector`, `ResponseDLPInspector`) trong **FastAPI WAF Gateway**.

---

## 1. Mục Đích & Nguyên Lý Hoạt Động

* **Phòng thủ tất định & giải thích được:** Phát hiện các mẫu tấn công Web/API đã biết bằng biểu thức chính quy tiền biên dịch (`re.compile`), chỉ rõ `rule_id`, họ tấn công, mức độ, vị trí (`PATH`, `QUERY`, `HEADER`, `BODY`) và trích xuất bằng chứng an toàn.
* **Tích hợp chế độ linh hoạt:** Điểm `rule_risk_score` ($0.0 - 100.0$) đóng góp trọng số `0.40` vào Hybrid Risk Engine và hỗ trợ ghi đè chặn ngay khi $S_{\text{rule}} \ge 85.0$ ở chế độ `ACTIVE_BLOCKING`, hoặc ghi log giám sát ở chế độ `MONITOR_ONLY` (bỏ qua hoàn toàn khi `WAF_MODE=OFF`).
* **Chống tràn bộ đệm & ReDoS:** Áp dụng cửa sổ trượt `16,384` ký tự với vùng chồng lấn `512` ký tự (`Engine._inspect_text`) để không bỏ sót payload ở cuối body `1 MB`, đồng thời dùng quét tuyến tính và giới hạn độ dài để chống backtracking bậc hai $O(N^2)$.

---

## 2. Quy Trình Chuẩn Hóa Đầu Vào (`gateway/app/security/normalizer.py`)

`InputNormalizer` chuẩn hóa song song giữ cả chuỗi thô (`raw`) và chuỗi chuẩn hóa (`canonical`) nhằm vừa chống lẩn tránh vừa tránh mất dấu hiệu nhận diện:

1. **Giới hạn độ dài:** Tối đa `16,384` ký tự mỗi đoạn quét.
2. **Giải mã lặp có chặn (`max_depth = 3`):** URL percent decoding + HTML entity unescape + Unicode NFKC normalization (chuẩn hóa homoglyph / fullwidth).
3. **Khử ký tự che giấu tuyến tính:** Loại bỏ ký tự điều khiển (`_CTRL_CHARS_RE`), zero-width (`_ZERO_WIDTH_RE`), và xóa comment nội tuyến SQL `/*...*/` bằng vòng lặp `str.find()` tuyến tính $O(N)$ để tránh ReDoS.

---

## 3. Danh Mục 28 Hardened Rules (7 Họ Tấn Công)

| Họ tấn công | Số luật | Mã luật (`rule_id`) | Phạm vi nhận diện chính |
| :--- | :---: | :--- | :--- |
| **`SQL_INJECTION`** | 7 | `SQLI-001` .. `SQLI-007` | Boolean tautology (`OR 1=1`), `UNION SELECT`, đóng nháy + comment, hàm fingerprinting (`sleep`, `version`, `load_file`), stacked queries, `BENCHMARK`/blind timing, `BETWEEN` tautology. |
| **`XSS`** | 4 | `XSS-001` .. `XSS-004` | Thẻ `<script>` (lớp ký tự `[^<>]*` chống ReDoS), event handler HTML (`onerror=`, `onload=`), pseudo-protocol (`javascript:`, `data:text/html`), DOM API (`document.cookie`, `eval`, `iframe`). |
| **`PATH_TRAVERSAL`** | 3 | `PATH-001` .. `PATH-003` | Duyệt ngược thư mục (`../`, `..\`, double-encoding), đường dẫn hệ thống (`/etc/passwd`, `win.ini`), tệp bí mật (`.env`, `.git/config`, `id_rsa`, `web.xml`). |
| **`COMMAND_INJECTION`** | 6 | `CMD-001` .. `CMD-006` | Ký tự nối lệnh vỏ (`;&\|`), subshell/backticks (`$(...)`, `` `...` ``), Windows/PowerShell (`cmd.exe`, `powershell`), pipe/reverse shell (`curl \| bash`, `nc -e`), tham số nguy hiểm và glob/wildcard đường dẫn hệ thống (giới hạn `[^\n;&|`\\]{0,200}` chống ReDoS). |
| **`SSRF`** | 4 | `SSRF-001` .. `SSRF-004` | Địa chỉ loopback (`127.0.0.1`, `localhost`, `[::1]`, IP hex/decimal/octal), cloud metadata (`169.254.169.254`, `metadata.google.internal`), dải mạng nội bộ RFC1918 (`10.x`, `172.16-31.x`, `192.168.x`), và scheme nguy hiểm (`file://`, `gopher://`, `dict://`). *(Kiểm tra cả `key:` và `form_key:`.)* |
| **`NOSQL_INJECTION`** | 2 | `NOSQLI-001` .. `NOSQLI-002` | Toán tử MongoDB (`$ne`, `$gt`, `$regex`, `$where`, ...) trên JSON và `application/x-www-form-urlencoded` (`key:` & `form_key:`). |
| **`MASS_ASSIGNMENT`** | 2 | `MASS-001` .. `MASS-002` | Các trường leo thang đặc quyền (`is_staff`, `is_superuser`, `role`, `permissions`, `wallet_balance`, ...) gửi qua JSON body hoặc form URL-encoded. |

### Lớp Bảo Vệ OWASP API Bổ Sung
* **`BOLADetector` (`bola_detector.py`):** Chuẩn hóa chữ thường toàn bộ segment, thay mọi ID số/UUID (ngoài danh mục công khai `books`, `categories`, `cart`, `authors`, ...) thành `{id}` để phát hiện `BOLA-001` (sentinel `<= 0` kể cả trên path lồng nhau `/users/1/orders/0`) và `BOLA-002` (quét ID ngang theo session hash + bucket IP).
* **`ResponseDLPInspector` (`dlp.py`):** Quét response từ upstream (offload qua `anyio.to_thread.run_sync`), redaction password hashes/secret tokens rò rỉ (`EXCESSIVE_DATA_EXPOSURE`) và luôn ghi nhận `SecurityEvent` độc lập ngay cả khi inbound đã có cảnh báo.

---

## 4. Công Thức Chấm Điểm (`RuleScorer`)

1. **Trọng số mức độ:** `CRITICAL = 90.0`, `HIGH = 70.0`, `MEDIUM = 45.0`, `LOW = 25.0`.
2. **Điểm cơ sở:** $\text{BaseScore} = \max_{m \in \text{Matches}} (\text{Weight}(m.\text{severity}) \times m.\text{confidence})$.
3. **Điểm cộng dồn:** $+4.0$ cho mỗi rule khớp thêm (tối đa $+16.0$) và $+5.0$ nếu xuất hiện nhiều họ tấn công khác nhau trong cùng một request, sau đó chặn biên $[0.0, 100.0]$.

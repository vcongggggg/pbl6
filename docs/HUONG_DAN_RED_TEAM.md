# Hướng Dẫn Sử Dụng Chi Tiết — Red Team Console (`127.0.0.1:8080`)

Giao diện **Red Team // Black-Box Pentest Console** chạy độc lập tại `http://127.0.0.1:8080` (kèm Intercept Proxy tại `http://127.0.0.1:8081`).  
Nguyên tắc hoạt động: **Strict Black-Box (Hộp đen tuyệt đối)** — Red Team chỉ nhìn thấy mã trạng thái HTTP (`2xx / 403 / 429 / 500`), độ trễ `RTT` và `response body` trả về; **hoàn toàn không đọc điểm ML hay luật nội bộ của Blue Team**.

---

## Tổng Quan Giao Diện (Đánh Số Từng Khu Vực)

![Giao diện Red Team Console có đánh số](images/red_team_ui_annotated.png)

Luồng xử lý cốt lõi:
1. **Thu thập bề mặt tấn công:** Bấm **Recon Target** (tự đọc OpenAPI + crawl HTML/JS/sitemap) hoặc bật **Open Proxy (`:8081`)** / **Import `.har`** để bắt request thật.
2. **Sinh test case & chọn chiến lược:** Ghép endpoint với bộ payload theo nhóm lỗ hổng (`Campaign`) và số biến thể (`Payload variants`).
3. **Bắn thử & tự né WAF theo vòng lặp:** Nếu WAF trả `403`, AI **Dueling-DQN (74-D state, 36 actions)** đọc phản hồi hộp đen, xếp hạng bảng điểm `Q(s, a)` và chọn phép đột biến mới (hoặc xâu chuỗi nhiều phép nếu bật `Chaining: Auto`) rồi thử lại tối đa `Attempts` lần.
4. **Đọc kết quả & xuất bằng chứng:** Xem trạng thái trực tiếp trên bảng trái (`[8]`), bấm từng dòng để soi payload + response + điểm DQN ở bảng phải (`[9]`), rồi xuất báo cáo JSON / Markdown.

---

## Giải Thích Chi Tiết Từng Khu Vực `[1]` – `[9]`

### `[1]` Thanh Tiêu Đề & Trạng Thái AI (`Header`)
- **`RED TEAM // BLACK-BOX PENTEST CONSOLE`** & nhãn **`Blind Attacker View (HTTP Only)`**: Khẳng định Red Team chạy độc lập, không có telemetry nội bộ từ WAF.
- **Góc phải (`Dueling-DQN Ready (pytorch, 74-D / 36-A)` hoặc `DQN Fallback Heuristic`):** Báo hiệu trọng số mạng nơ-ron `pentest_dqn_v2.pt` (vector trạng thái 74 chiều, 36 hành động đột biến) đã nạp thành công hay đang chạy fallback heuristic.

---

### `[2]` Hàng Điều Khiển Mục Tiêu & Chiến Dịch Chính
| Trường / Nút | Ý nghĩa & Cách dùng |
| :--- | :--- |
| **`Target URL (HTTP Endpoint / Proxy)`** | Địa chỉ hệ thống mục tiêu.<br>• `http://127.0.0.1:8000` (mặc định): bắn **đi qua WAF Gateway** để kiểm thử phòng thủ Blue Team.<br>• `http://127.0.0.1:5000`: bắn **thẳng vào Bookie API gốc** (không có WAF) để đối chứng lỗ hổng trước khi bảo vệ. |
| **`OpenAPI Spec URL (Optional)`** | Link file OpenAPI/Swagger JSON. Để trống hệ thống tự dò các đường dẫn chuẩn (`/api/v1/vulnerable/openapi.json`, `/openapi.json`, `/swagger/v1/swagger.json`...). |
| **`Strategy`** | • `Dueling-DQN (74-D)`: AI RL tự chọn phép đột biến tối ưu khi bị `403`.<br>• `Random Mutator`: Đột biến ngẫu nhiên (baseline đối chiếu).<br>• `Static Replay`: Bắn payload gốc tĩnh, không đột biến. |
| **`Campaign`** | Chọn toàn bộ (`All OWASP`) hoặc lọc riêng từng nhóm lỗ hổng: `SQLi`, `XSS`, `Path Traversal`, `Command Injection`, `SSRF`, `BOLA`, `SSTI`, `XXE`, `File Upload`, `Brute-Force`. |
| **`Attempts`** (`1`–`6`, mặc định `3`) | Số lần thử tối đa cho **mỗi test case**. Lần 1 dùng payload gốc; nếu bị `403`, các lần sau sẽ áp dụng phép đột biến để tìm cách vượt WAF. |
| **`Case tối đa`** (`1`–`30`, mặc định `12`) | Giới hạn tổng số test case trong campaign. Đây là số case, không phải số endpoint; một endpoint có thể tạo nhiều case theo tham số và biến thể payload. |
| **`Delay (ms)`** (`0`–`2000`, mặc định `0`) | Thời gian nghỉ cố định (mili-giây) giữa các request. Tăng lên `200`–`500` ms nếu muốn tránh chạm Rate Limit (`429`) của WAF (`60 req/phút` mặc định). |
| **Nút `Recon Target`** | Chạy trinh sát trước (chưa bắn payload tấn công) để xem nguồn spec, số endpoint tìm thấy và số test case dự kiến tạo ra trên ô `Spec Source` ở thanh `[7]`. |
| **Nút `Launch Attack`** | Bắt đầu bắn chiến dịch realtime qua luồng SSE (`/api/attack/stream`). |
| **Nút `Stop`** | Ngắt luồng tấn công đang chạy ngay lập tức (chỉ sáng khi chiến dịch đang chạy). |

---

### `[3]` Hàng Né Tránh (`Evasion`), Kiểm Chứng Mù & Logic Nghiệp Vụ
| Trường / Nút | Ý nghĩa & Cách dùng |
| :--- | :--- |
| **`Chaining`** | • `Auto (chain khi chặn liên tiếp)`: Khi bị WAF chặn liên tục, agent tự ghép nối nhiều phép biến đổi liên tiếp (ví dụ vừa URL-encode vừa chèn comment/đổi hoa-thường).<br>• `Off (chỉ đột biến đơn)`: Mỗi lần thử chỉ dùng 1 phép biến đổi đơn lẻ. |
| **`Stealth` — `Xoay User-Agent`** | Tự động thay đổi header `User-Agent` qua từng request giả lập nhiều trình duyệt khác nhau. |
| **`Stealth` — `Xoay X-Forwarded-For (lab)`** | Gửi IP giả ngẫu nhiên trong header `X-Forwarded-For` để kiểm thử xem Target/WAF có tin nhầm header giả mạo IP nhằm né Rate Limit theo IP hay không. |
| **`Jitter (ms)`** (`0`–`2000`) | Cộng thêm độ trễ ngẫu nhiên (0 → `Jitter`) vào mỗi nhịp nghỉ `Delay`, làm lưu lượng không đều đặn như bot máy. |
| **`Kiểm chứng mù` — `Time-based blind (SQLi)`** | Bắn thêm payload gây trễ (`SLEEP` / `WAITFOR`) và đo độ lệch `RTT` để xác nhận lỗi SQL Injection mù (không trả lỗi ra HTML/JSON). |
| **`Kiểm chứng mù` — `OOB callback (SSRF)`** | Bật listener HTTP nội bộ; nếu Target API bị lỗ hổng SSRF gọi ngược về listener này, hệ thống xác nhận dương tính SSRF. |
| **`Logic & nghiệp vụ` + nút `Run Logic`** | Chạy bộ kiểm thử lỗi logic nghiệp vụ độc lập (`JWT`, `CSRF`, `Race Condition`, `Price Tampering`, `Mass Assignment`) lên **1 endpoint chỉ định**:<br>1. **Ô endpoint:** mặc định `/api/v1/vulnerable/users/list/`.<br>2. **Dropdown HTTP Method:** `GET`, `POST`, `PUT`, `PATCH` (lưu ý `csrf/race/price/mass` chỉ chạy trên `POST/PUT/PATCH`).<br>3. **Ô Proxy prefix:** giữ `/api/proxy` khi bắn qua WAF `:8000`; **xóa trống** nếu bắn thẳng `:5000`.<br>4. **Ô `CSRF token (optional)`:** nhập CSRF token hợp lệ lấy từ cookie/session của Target nếu muốn kiểm chứng dương tính lớp chống CSRF. |

---

### `[4]` Hàng Đăng Nhập Phiên (`Auth`), Crawl Đa Trang & Số Biến Thể
Dùng khi muốn Red Team pentest các endpoint yêu cầu đăng nhập (như giỏ hàng, hồ sơ user, admin API):
- **`Login path`**: Endpoint đăng nhập (mặc định `/api/v1/vulnerable/auth/login/`, gửi `POST` JSON `username`/`password`).
- **`Auth user` & `Auth pass`**: Tài khoản lab để Console tự đăng nhập lấy token/cookie trước khi recon/attack (để trống nếu không cần auth hoặc dùng token tĩnh).
- **`Auth token (tĩnh)`**: Dán sẵn chuỗi Bearer JWT nếu bạn đã lấy tay từ trước.
- **`Proxy prefix`**: Giữ `/api/proxy` khi `Target URL` là Gateway `:8000`; **để trống** khi bắn thẳng Bookie `:5000` (vì `:5000` không có route `/api/proxy`).
- **`Crawl có auth` (`Crawl đa trang`)**: Nếu tích chọn, trình thu thập dùng chung phiên vừa đăng nhập để bò các trang nội bộ lấy thêm form/endpoint.
- **`Payload variants`** (`1`–`5`, mặc định **`3`**): Số lượng biến thể payload gốc tạo ra cho mỗi cặp `(endpoint, family)`. Đặt `1` nếu muốn chạy nhanh tối thiểu hoặc `3`–`5` để quét kỹ nhiều mẫu hơn.

---

### `[5]` Hàng Độ Bền Mạng, Song Song, DNS OOB, Lịch Sử & WebSocket
- **`Retries (429/5xx)`** (`0`–`3`, mặc định `1`): Số lần tự gửi lại nếu gặp lỗi tạm thời `429` (Rate Limit) hoặc `5xx`.
- **`Concurrency`** (`1`–`10`, mặc định `1`): Số test case chạy đồng thời. Tăng lên `3`–`5` để quét nhanh hơn (cẩn thận có thể chạm ngưỡng `429` của WAF nếu `Delay = 0`).
- **`DNS OOB domain` & `DNS OOB port`**: Tên miền + cổng UDP/TCP (`53`) cho kiểm chứng Blind OOB qua DNS lookup (cần domain có bản ghi `NS` trỏ về máy chạy listener).
- **Nút `Run history (/api/runs)`**: Mở danh sách lịch sử các lần chạy pentest trước đó được lưu trong SQLite của `attack-lab` vào khung Inspector bên phải (`[9]`).
- **`WebSocket probe` (`ws_url` + nút `WS Probe`)**: Nhập địa chỉ WebSocket (ví dụ `ws://127.0.0.1:8000/ws/echo`) rồi bấm `WS Probe` để kiểm thử tiêm payload qua kết nối WebSocket.

---

### `[6]` Thanh Intercept Proxy (`:8081` — kiểu Burp Suite) & Nguồn Tấn Công
- **`Open Proxy (:8081)`**: Mở một tab trình duyệt trỏ qua cổng proxy ghi hình `:8081` hướng về `Target URL` ở hàng `[2]`. Bạn thao tác click, tìm kiếm, đăng nhập, thêm giỏ hàng trên Bookie ở tab đó; mọi HTTP request thật sẽ tự động được ghi lại vào bộ nhớ Red Team. *(Ghi chú: không tự gõ tay `127.0.0.1:8081` khi WAF `:8000` chưa bật vì proxy sẽ báo `502 Bad Gateway`.)*
- **`Captured: X`**: Số lượng request đã bắt được. **Bấm trực tiếp vào chữ `Captured: X`** để xem danh sách toàn bộ request vừa bắt ở khung `[9]`.
- **`Import .har`**: Nhập tệp `.har` / `.json` xuất ra từ Chrome/Edge DevTools (tab Network → Save all as HAR). Sau khi import, `Attack Source` tự chuyển sang `Captured Traffic`.
- **`Clear Captures`**: Xóa sạch danh sách request đã bắt/import.
- **`Console API Key`**: Nhập khóa `X-Red-API-Key` nếu bạn có thiết lập biến môi trường `RED_API_KEY` (mặc định chạy trên `127.0.0.1` thì để trống).
- **`Attack Source`**:
  - `Auto Recon (OpenAPI / HTML Crawl)`: Tấn công dựa trên endpoint tự phát hiện từ OpenAPI/HTML.
  - `Captured Traffic (:8081 / .har)`: Tấn công dựa trên request người thật đã bấm qua Proxy `:8081` hoặc file `.har`. Nguồn này cần request phù hợp với campaign; nếu trống, Studio báo lỗi trừ khi đã chọn công cụ quét endpoint có thể tự tạo surface đầu vào. Interactsh chỉ làm callback OOB nên không thay thế endpoint scan.

---

### Luồng chọn endpoint cho campaign
- Nếu không chọn Katana hoặc ffuf, Studio dùng các case do APIRecon/OpenAPI (hoặc nguồn bắt gói) tạo; `Case tối đa` chỉ giới hạn số case được chạy.
- Nếu chọn công cụ ngoài có khả năng quét HTTP/API, Studio chạy công cụ trước DQN trên attack surface của nguồn đã chọn. Các endpoint cùng origin mà công cụ trả về hoặc đã nhận để quét được chuẩn hóa, gộp rồi dùng làm tập case cho DQN. Katana crawl link/route; ffuf dò đường dẫn theo wordlist. Nuclei, Dalfox, SQLMap và Schemathesis dùng endpoint đầu vào theo chức năng riêng.
- Endpoint mới chỉ có đường dẫn được bổ sung thành GET probe case; endpoint đã có schema hoặc request bắt gói giữ nguyên method/tham số/body. Case tối đa áp dụng sau khi gộp endpoint. Nếu công cụ lỗi hoặc không trả/tiếp nhận endpoint nào thì endpoint đó không được thêm vào tập DQN.
- Interactsh chỉ cấp callback OOB, không khám phá route API; chọn riêng Interactsh không làm thay tập endpoint của nguồn. OWASP ZAP hiện chỉ hiển thị trạng thái cài đặt, chưa chạy tự động trong campaign.
- Với route mới chỉ biết đường dẫn, Studio tạo GET query probe `q=test`; đây là probe thăm dò, không khẳng định route có tham số đó. Chỉ endpoint cùng origin với Target được nhận.
- `Tự quét` lấy attack surface qua OpenAPI/HTML crawl và tạo case từ đó. `Đã bắt gói` lấy request đã ghi qua Proxy `:8081` hoặc import HAR; nếu chưa có request phù hợp, Studio báo lỗi và không tự chuyển sang nguồn khác. Có thể bật Katana/ffuf để bổ sung endpoint discovery cho campaign bắt gói.

---

### `[7]` Thanh Chỉ Số Tổng Hợp (`KPI Strip`)
- **`Spec Source`**: Nguồn tìm thấy API (OpenAPI, HTML Crawl, Fallback, hoặc Captured) cùng số lượng endpoint / case.
- **`Sent`**: Tổng số HTTP probe đã bắn đi trong đợt chạy.
- **`Exploited`** *(xanh lá)*: Số ca **khai thác thành công có bằng chứng xác thực** (ví dụ lộ chuỗi SQL error, phản chiếu `<script>`, đọc được file/nội dung nhạy cảm hoặc BOLA xác nhận).
- **`Passed WAF (2xx)`** *(xanh dương)*: Request vượt qua được WAF với HTTP `2xx` nhưng chưa đủ dấu hiệu khẳng định khai thác thành công.
- **`Blocked (403)`** *(đỏ)*: Request bị WAF Gateway chặn trả HTTP `403 Forbidden`.
- **`Rate Limit (429)`** *(vàng)*: Request bị bộ giới hạn tần suất chặn trả HTTP `429 Too Many Requests`.
- **`Avg RTT`**: Thời gian phản hồi trung bình (mili-giây) từ mục tiêu.

---

### `[8]` Bảng Nhật Ký Thăm Dò Trực Tiếp (`Live Black-Box HTTP Probe Log`)
- Cột hiển thị: `#` (số thứ tự), `METHOD / ENDPOINT`, `FAMILY` (nhóm lỗ hổng), `ACTION / MUTATOR` (hành động của DQN, phép đột biến, hoặc `error_repair:<fields>` khi vừa tự vá lỗi `400/422`), `HTTP` (status code), `RTT`, `VERDICT`.
- **Các trạng thái cột `VERDICT`:**
  - **`EXPLOITED`** *(xanh lá, kèm `✓` khi có bằng chứng xác thực)*: Khai thác thành công (SQL error/auth bypass, `<script>` thực thi, đọc file nhạy cảm, command output, hoặc BOLA/SSRF OOB xác nhận).
  - **`PASSED_WAF`** *(xanh dương)*: Request lọt qua WAF với `2xx` nhưng chưa đủ bằng chứng khẳng định khai thác thành công (thường gặp trên API viết an toàn bằng ORM/React hoặc khi đánh vào điểm kiểm tra chưa khớp).
  - **`BLOCKED`** *(đỏ)*: WAF Gateway chặn cứng `HTTP 403 Forbidden` (hoặc trang chặn của WAF/Cloudflare).
  - **`RATE_LIMITED`** *(vàng)*: Chạm ngưỡng tần suất `HTTP 429 Too Many Requests`.
  - **`REJECTED`** *(tím/cam)*: App đích trả `400` / `422` do thiếu trường dữ liệu hoặc sai định dạng (Red Team sẽ tự đọc lỗi và vá trường thiếu tối đa 3 lần ở đợt 3).
  - **`NOT_FOUND`** *(xám)*: Endpoint không tồn tại hoặc sai method (`404` / `405`).
  - **`SERVER_ERROR`** *(đỏ sẫm)*: Target API văng lỗi `5xx` (ví dụ `500`).
  - **`HTTP_302`** *(xám/vàng)*: App chuyển hướng (thường chuyển về trang đăng nhập khi chưa có phiên).
- **`Export JSON` / `Export MD`**: Tải xuống toàn bộ nhật ký thăm dò + PoC dưới dạng file `.json` hoặc báo cáo `.md`.
- **Trạng thái bên phải (`Idle`, `Reconning...`, `Attacking...`, `Completed`)**: Cho biết tiến trình hiện tại của Console.

---

### `[9]` Khung Kiểm Tra Chi Tiết & Điểm AI (`Probe Response & DQN Q(s, a) Inspector`)
Khi **click vào bất kỳ dòng nào** ở bảng `[8]`, khung `[9]` hiển thị đầy đủ bằng chứng hộp đen:
1. Header tóm tắt: Method, Endpoint, HTTP status, Verdict, dấu xác nhận (`confirmed ✓`), thời gian RTT.
2. **`Payload Sent (...)`**: Chuỗi payload thực tế đã gửi đi sau khi đột biến.
3. **`Black-Box HTTP Body Preview`**: Nội dung phản hồi thô do Target/WAF trả về.
4. **`Red Team DQN Q(s, a) Ranking`**: Bảng xếp hạng các phép đột biến ứng viên theo giá trị `Q(s, a)` của Dueling-DQN và đánh dấu `[PICK]` cạnh hành động được AI chọn.
5. **`PoC (curl)`** *(nếu có)*: Câu lệnh `curl` tái hiện lại đúng request tấn công để kiểm chứng lại.

---

## 4 Kịch Bản Thực Hành Chuẩn Khi Demo / Kiểm Thử

1. **Quét tự động qua WAF (`:8000`):** Giữ `Target URL = http://127.0.0.1:8000`, `Strategy = Dueling-DQN (74-D)`, `Campaign = All OWASP`, `Attempts = 3`, `Delay = 100` → bấm **`Recon Target`** → bấm **`Launch Attack`**. Mở song song Blue Team SOC (`http://127.0.0.1:3001`) để thấy WAF chặn và log realtime.
2. **Đối chứng API gốc không WAF (`:5000`):** Đổi `Target URL` thành `http://127.0.0.1:5000`, `Proxy prefix` ở hàng `[3]` & `[4]` xóa trống → bấm **`Launch Attack`** → thấy `Exploited` / `Passed WAF (2xx)` tăng vọt vì không còn lớp bảo vệ.
3. **Pentest từ thao tác người dùng thật qua Proxy (`:8081`):** Đảm bảo `Target URL = http://127.0.0.1:8000` → bấm **`Open Proxy (:8081)`** → tìm kiếm sách / bấm link trên Bookie → quay lại tab `:8080` đổi `Attack Source` sang `Captured Traffic (:8081 / .har)` → bấm **`Launch Attack`**.
4. **Kiểm thử Logic nghiệp vụ (`Run Logic`):** Ở hàng `[3]`, nhập endpoint (ví dụ `/api/v1/vulnerable/orders/` hoặc `/api/v1/vulnerable/users/list/`), chọn Method (`GET` hoặc `POST`), giữ `Proxy prefix = /api/proxy` cho `:8000` → bấm **`Run Logic`** → đọc kết quả kiểm tra `jwt / csrf / race / price / mass_assignment` ngay ở khung `[9]`.

---

## Tính Năng Red Team Đợt 3 (Tự Vá Lỗi, CSRF & Post-Exploitation)

1. **Vòng phản hồi lỗi `400/422` (`agent/feedback.py`):** Khi app đích trả `400` / `422` (do thiếu hoặc sai kiểu field, không phải WAF chặn), Red Team đọc body lỗi validation (DRF/Django/FastAPI/HTML), tự điền giá trị hợp lệ cho các field còn thiếu (tối đa `3` lần vá/case, không sửa field mang payload tấn công) rồi bắn lại để tránh kẹt ở lỗi validate giả.
2. **Tự động lấy CSRF token từ form thật:** Parser recon giữ lại các input ẩn (bao gồm `csrfmiddlewaretoken`), lấy trước token cho form `POST/PUT/PATCH` hoặc lấy lại khi gặp `403` từ CSRF của app đích (phân biệt với `403` do WAF).
3. **Nối chuỗi sau khai thác (`agent/chain.py`, mặc định bật — tắt bằng `--no-post-exploit`):**
   - Tự động mang token thu hoạch được thử gọi các endpoint `identity/admin/list` (so sánh bản có token vs ẩn danh để kết luận `access_gained` / `privilege_escalation`).
   - Dò ngữ cảnh SQLi (`ORDER BY` đếm cột, `UNION SELECT` marker, fingerprint phiên bản DB) và đào sâu CMD (`id; whoami; hostname`), đẩy tiến trình về khung log qua sự kiện SSE `post_exploit` và tự động che token trước khi ghi report.
4. **Giới hạn thực tế:** Dueling-DQN (`pentest_dqn_v2`) chuyên chọn phép biến hình né WAF khi bị `403`, không phải mô hình sinh lỗ hổng zero-day; phần đọc lỗi validation & nối chuỗi là rule-based. Với ứng dụng viết chặt chẽ (ORM + phân quyền chuẩn), payload sẽ dừng ở `PASSED_WAF` hoặc `REJECTED` chứ không ép thành `EXPLOITED`.

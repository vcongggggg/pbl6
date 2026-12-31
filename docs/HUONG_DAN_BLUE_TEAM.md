# Hướng Dẫn Sử Dụng Chi Tiết — Blue Team WAF SOC (`127.0.0.1:3001`)

Giao diện **Blue Team WAF SOC** (Next.js BFF Dashboard) là bảng điều hành phòng thủ và giám sát an ninh thời gian thực cho **WAF Gateway (`:8000`)**.  
*(Lưu ý cổng: mặc định hệ thống dùng cổng `3000`, nhưng máy hiện đang chạy dự án khác ở `3000` nên Blue Team SOC đang cấu hình tại `http://127.0.0.1:3001` theo biến `DASHBOARD_PORT=3001` trong [`.env`](../.env); thông tin đăng nhập Basic Auth xem tại `DASHBOARD_ADMIN_USER` và `DASHBOARD_ADMIN_PASS` trong [`.env`](../.env).)*

---

## Phần A — Màn Hình Chính `Live SOC`

![Giao diện Blue Team Live SOC có đánh số](images/blue_team_soc_annotated.png)

### Giải thích chi tiết `[1]` – `[10]`

1. **`[1]` Brand & Tiêu Đề (`Blue Team WAF SOC`):** Nhận diện bảng điều hành phòng thủ Blue Team (tách biệt hoàn toàn khỏi Red Team).
2. **`[2]` Bộ Chọn Multi-Target, Trạng Thái Upstream & Nút `Targets`:**
   - **Dropdown chọn mục tiêu (`All Targets (N)` hoặc từng `slug`):** Lọc telemetry (KPI, bảng sự kiện, 2 biểu đồ, Kill Chain) theo toàn bộ hoặc riêng 1 web đích đang được WAF bảo vệ.
   - **Chấm trạng thái + độ trễ (`XXms` / `Degraded` / `Down`):** Kiểm tra trực tiếp độ sống từ WAF Gateway (`:8000`) tới API đích đang chọn.
   - **Badge `Override: ...`** *(nếu có)*: Hiện khi bạn lọc vào một target có cấu hình chế độ WAF riêng khác với chế độ toàn cục.
   - **Nút `Targets`:** Mở hộp thoại **`TargetsModal`** để thêm, bật/tắt, đặt mặc định, chỉnh chế độ WAF/OpenAPI Schema riêng cho từng target, hoặc bấm **`Copy WAF URL`** (tự ưu tiên link HTTPS theo tên miền `match_host` như `https://bookie.vcong.ggff.net/` nếu đã khai báo; nếu không sẽ dùng link theo slug `http://<host>:8000/t/<slug>`).
3. **`[3]` Nút Chuyển Chế Độ WAF (`ACTIVE_BLOCKING` ↔ `MONITOR_ONLY`):**
   - **`ACTIVE_BLOCKING`** *(viền đỏ)*: Chế độ phòng thủ chủ động — chặn ngay request độc hại với HTTP `403 Forbidden` (hoặc `429` nếu vượt giới hạn tần suất).
   - **`MONITOR_ONLY`** *(viền vàng)*: Chế độ chỉ giám sát — **vẫn chấm điểm và ghi log sự kiện lên SOC**, nhưng cho request đi qua API đích để đối chiếu/debug rule mà không làm gián đoạn dịch vụ.
   - Bấm trực tiếp vào nút này để đảo chế độ tức thì không cần restart container.
4. **`[4]` Nhóm Tần Suất Làm Mới (`3s | 5s | Off`), `Refresh` & `Clear Logs`:**
   - **`3s` / `5s` / `Off`**: Chọn chu kỳ tự động kéo telemetry mới từ WAF Gateway (tự tạm dừng polling khi bạn mở ngăn kéo Inspect để tránh giật màn hình).
   - **`Refresh`**: Ép tải lại ngay toàn bộ chỉ số, bảng log và 2 biểu đồ.
   - **`Clear Logs`**: Xóa toàn bộ log sự kiện trong SQLite của WAF Gateway sau khi hiện hộp thoại xác nhận (dùng khi bắt đầu một kịch bản demo mới cho sạch bảng).
5. **`[5]` Thanh Chỉ Số Tổng Hợp (`KPI Strip`):**
   - **`Traffic: N (X.X rps)`**: Tổng lượng request đi qua WAF Gateway và tốc độ hiện tại (requests/second).
   - **`Attacks: N (403: M)`**: Tổng số sự cố tấn công bị phát hiện và số request đã bị chặn cứng `403`.
   - **`429 Limited: N`**: Số lần kích hoạt giới hạn tần suất (Rate Limiter / chống spam & brute-force; tách riêng hạn mức cao hơn `180 req/phút` & passthrough cho file tĩnh JS/CSS/font như `/_next/static/`, `/assets/` để không chặn nhầm người dùng SPA).
   - **`Safe: XX.X%`**: Tỷ lệ lưu lượng hợp lệ (benign) trên tổng traffic.
   - **`Risk: XX.X/100`**: Điểm rủi ro trung bình của các sự cố gần nhất.
6. **`[6]` Bộ Chuyển Màn Hình (`Live SOC` / `Kill Chain Sessions`):**
   - **`Live SOC`**: Màn hình chính gồm bảng sự kiện thời gian thực và 2 biểu đồ.
   - **`Kill Chain Sessions`**: Gom nhóm sự kiện theo từng phiên tấn công / chuỗi hành vi (Kill Chain) theo từng IP nguồn.
7. **`[7]` Thanh Công Cụ Lọc & Xuất Dữ Liệu Bảng Sự Kiện (`Live Security Events Table`):**
   - **`N incidents`**: Tổng số sự cố khớp bộ lọc hiện tại.
   - **`Search by IP / Request ID...`**: Tìm nhanh theo địa chỉ IP tấn công hoặc mã `#request_id` (tự debounce `300ms`).
   - **`Severity`**: Lọc theo mức độ (`ALL`, `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`).
   - **`Type`**: Lọc theo loại tấn công (`ALL`, `SQLi`, `XSS`, `Path Traversal`, `Cmd Injection`, `SSRF`, `BOLA / IDOR`, `Mass Assignment`, `Data Exposure`, `NoSQL Injection`, `Anomaly / Zero-Day`, `Schema Violation`, `Rate Limit (429)`, `ML Predicted`, `Anomaly`).
   - **`Reset`** *(chỉ hiện khi đang bật bộ lọc)*: Đặt lại toàn bộ bộ lọc về `ALL` và quay về trang `1`.
   - **`Export JSON`**: Tải danh sách sự kiện của trang hiện tại xuống file `security_events_*.json`.
8. **`[8]` Bảng Sự Kiện An Ninh Thời Gian Thực (`Live Security Events Table`):**
   - **`TIME`**: Giờ hệ thống định dạng **24h (`HH:mm:ss`)**, rê chuột vào để xem timestamp ISO đầy đủ.
   - **`CLIENT IP (ORIGIN)`**: Địa chỉ IP nguồn thực tế gửi tấn công (Gateway giải mã từ `CF-Connecting-IP` / `X-Forwarded-For` qua `TRUSTED_PROXY_IPS`, kể cả khi đi qua Cloudflare Tunnel `*.vcong.ggff.net`), tự phân biệt biểu tượng **mạng LAN** (`10.x / 172.16–31.x / 192.168.x`) với **Localhost**, kèm nút **Copy** nhanh.
   - **`REQUEST ID`**: Mã truy vết duy nhất `#xxxxxxxx...` kèm nút **Copy** để đối chiếu.
   - **`ATTACK TYPE`**: Nhãn loại tấn công phát hiện bởi Rule / XGBoost 27-D / OWASP API Guard.
   - **`SEVERITY`**: Mức độ nghiêm trọng (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`).
   - **`LOCATION`**: Hiển thị badge **`@<target_slug>`** *(nếu khác `default`)* kèm vị trí phát hiện trong HTTP request (`query`, `body`, `path`, `header`, `schema`...).
   - **`RULE ID`**: Mã luật hoặc tầng phát hiện kích hoạt (ví dụ `SQLI-001`, `XSS-001`, `ML-XGB`, `ANOMALY-IF`...).
   - **`SCORE`**: Hiển thị **2 tầng điểm**: số vàng ở trên là **Hybrid Risk tổng hợp** (`/100`), dòng nhỏ bên dưới là **Rule Score** thô.
   - **`ACTION`**: Mọi dòng đều có badge quyết định rõ ràng (**`BLOCKED 403`**, **`THROTTLED 429`**, **`DETECTED`**, hoặc **`MONITOR`**) và nút **`Inspect`** (bấm vào dòng hoặc nút `Inspect` để mở ngăn kéo phân tích chi tiết ở Phần B).
   - *(Phân trang `Page X of Y` xuất hiện ở đáy bảng khi có trên 12 sự cố.)*
9. **`[9]` Biểu Đồ Xu Hướng Lưu Lượng (`60m Traffic & Threat`):**
   - Biểu đồ miền 60 phút gom theo **từng bucket 1 phút cố định** (các phút không có traffic được điền `0` để đường luôn liên tục): đường **xanh ngọc (`Benign`)** là lưu lượng sạch, đường **đỏ (`Attacks`)** là số request tấn công. Rê chuột vào điểm trên đồ thị để xem số liệu chính xác từng mốc phút.
10. **`[10]` Biểu Đồ Phân Bổ Nhóm Tấn Công (`Attack Distribution`):**
    - Biểu đồ Donut thống kê tỷ lệ phần trăm từng loại tấn công trên tổng `Total` sự cố đã ghi nhận. Rê chuột vào từng lát cắt để xem số lượng tuyệt đối và tỷ lệ `%`.

*(Thanh chân trang dưới cùng luôn báo tên nền tảng và trạng thái `WAF Gateway: ONLINE (:8000)` / `OFFLINE (:8000)`.)*

---

## Phần B — Ngăn Kéo Soi Chi Tiết Sự Kiện (`WAF Event Inspector`)

Click vào nút **`Inspect`** (hoặc click trực tiếp lên 1 dòng) trong bảng `[8]` để mở ngăn kéo phân tích sâu bên phải (bấm `Esc` hoặc `Close` để đóng):

![Ngăn kéo WAF Event Inspector có đánh số](images/blue_team_inspector_annotated.png)

### Giải thích chi tiết `[1]` – `[6]`

1. **`[1]` Header Ngăn Kéo:** Hiển thị tên `WAF Event Inspector`, thời gian chính xác và `#request_id` đầy đủ.
2. **`[2]` Hai Tab Phân Tích:**
   - **`Decision & Evidence`** *(đang chọn)*: Xem quyết định chặn, đóng góp điểm từng tầng và payload thô bắt được.
   - **`27-D Vector`**: Xem toàn bộ **vector 27 đặc trưng số thực** mà module ML trích xuất trực tiếp từ HTTP request đó trên WAF Gateway (nếu request bị Rule ngắn mạch hoặc Rate Limiter chặn sớm trước tầng ML thì tab này sẽ ghi rõ là sự kiện không cần qua tầng ML).
3. **`[3]` Tóm Tắt Quyết Định (`Decision / Hybrid Risk`) & `Sanitized Request Body` (Mức 2):**
   - Tổng điểm rủi ro (`/100`), badge quyết định (`BLOCKED` / `RATE_LIMIT` / `MONITORED`), câu **lý do kỹ thuật** từ Decision Engine, `Client IP` và `Location • Rule ID`.
   - **`Sanitized Request Body`** *(khi request có body độc hại)*: Hiển thị thân request đã được WAF Gateway **tự động che dữ liệu nhạy cảm ngay trước khi ghi vào DB** (cắt tối đa `2 KB`, gắn badge `truncated` nếu bị cắt và các thẻ `<field> ▸ REDACTED` cho `password`, `token`, `cookie`, JWT, số thẻ...; sự kiện DLP chiều trả về không lưu giá trị rò rỉ thật).
4. **`[4]` Phân Rã Điểm 3 Tầng (`3-Layer Risk Breakdown`):**
   - Minh bạch công thức hợp nhất trọng số mặc định và ngưỡng ép chặn cứng (`Override: Rule >= 85 | ML >= 93 | Risk >= 80`):
     - **Layer 1: Rule Engine (`w=40%`)**: Điểm signature / regex và tên rule khớp.
     - **Layer 2: XGBoost ML (`w=35%`)**: Điểm từ mô hình phân loại 6 lớp 27-D (`BENIGN`, `COMMAND_INJECTION`, `PATH_TRAVERSAL`, `SQL_INJECTION`, `XSS`, `SSRF`) kèm độ tự tin `%`.
     - **Layer 3: Isolation Forest (`w=25%`)**: Điểm phát hiện bất thường Zero-Day (`ANOMALY` / `NORMAL`).
5. **`[5]` Bằng Chứng Payload (`Captured Payload Evidence`):**
   - Hiển thị đoạn payload độc hại đã bị tách ra từ query/body/header kèm nút **`Copy`**.
6. **`[6]` Thanh Thao Tác Đáy (`Export JSON` / `Close`):**
   - **`Export JSON`**: Copy nguyên bản JSON forensic (gồm `event_id`, `request_id`, `breakdown`, `ml_inference`, `anomaly_inference`, `evidence`) vào clipboard.
   - **`Close`**: Đóng ngăn kéo.

---

## Phần C — Màn Hình Chuỗi Tấn Công (`Kill Chain Sessions`)

Chuyển sang tab **`Kill Chain Sessions`** ở góc phải thanh KPI để theo dõi các đợt tấn công được gom nhóm theo chuỗi hành vi theo từng IP nguồn:

![Giao diện Kill Chain Sessions có đánh số](images/blue_team_sessions_annotated.png)

### Giải thích chi tiết `[1]` – `[3]`

1. **`[1]` Bộ Lọc Giai Đoạn Kill Chain:**
   - Lọc các phiên có chứa giai đoạn tương ứng: `Tất cả`, `RECONNAISSANCE` (trinh sát), `EXPLOITATION` (khai thác), `EVASION` (né tránh), `PRIVILEGE ABUSE` (lạm quyền / BOLA), `EXFILTRATION` (rút dữ liệu).
2. **`[2]` Ô Lọc IP Nguồn (`Lọc IP nguồn...`):** Nhập IP để chỉ xem các phiên từ một máy/attacker cụ thể (debounce `300ms`).
3. **`[3]` Danh Sách Phiên Tấn Công (Có Thể Mở Rộng):**
   - Mỗi thẻ hiển thị `client_ip`, thời gian bắt đầu, tổng số sự kiện và thời lượng phiên (`Ns`), các thẻ giai đoạn Kill Chain xuất hiện trong phiên và `Max Risk`.
   - **Click vào thẻ phiên** để xổ chi tiết từng sự kiện theo trình tự thời gian bên trong phiên đó (giờ, stage, loại tấn công, `#request_id`, `Risk`, `BLOCKED` / `THROTTLED`).

---

## Quy Trình Demo Phối Hợp Blue Team + Red Team Chuẩn

1. Mở **Blue Team SOC** (`http://127.0.0.1:3001`) ở nửa màn hình (hoặc tab cạnh bên), kiểm tra **`Upstream` xanh** và nút **`[3]` đang ở `ACTIVE_BLOCKING`**.
2. Nếu bảng đang có dữ liệu cũ từ trước, bấm **`Clear Logs`** để bảng sạch sẽ về `0`.
3. Sang **Red Team Console** (`http://127.0.0.1:8080`) bắn thử qua `http://127.0.0.1:8000` (hoặc tự gõ payload trên Bookie `http://127.0.0.1:8000`): trong vòng `3` giây, bảng Live Events Table, 2 biểu đồ và Kill Chain Sessions tự cập nhật theo thời gian thực.
4. Bấm **`Inspect`** vào một dòng bất kỳ để giải thích cơ chế cộng điểm **3 tầng (Rule 40% + XGBoost 35% + Isolation Forest 25%)** và mở tab **`27-D Vector`** để minh họa 27 đặc trưng AI.
5. Nếu muốn chứng minh sự khác biệt khi tắt chặn chủ động, bấm nút `[3]` chuyển sang **`MONITOR_ONLY`**, bắn lại 1 probe từ Red Team → log vẫn lên SOC nhưng request không còn bị trả `403`, rồi bấm trả lại **`ACTIVE_BLOCKING`**.

---

## Yêu Cầu Bắt Buộc Khi Demo & Cô Lập Mạng (Chống RCE / SSRF Pivot — #13)

`vulnerable-api` cố tình chứa các endpoint mô phỏng lỗ hổng cho Red Team kiểm chứng (bao gồm RCE tại `/api/v1/vulnerable/admin/ping/` và SSRF tại `/api/v1/vulnerable/books/fetch-cover/`). Vì vậy **BẮT BUỘC** tuân thủ các quy tắc runbook sau khi dựng demo:

1. **Chạy trên phân đoạn mạng cô lập:** Chỉ chạy demo trên máy lab riêng hoặc VLAN/Docker bridge cô lập; **tuyệt đối không** để dịch vụ nội bộ nhạy cảm (CSDL sản xuất, admin panel khác, SSH không khóa, SMB/NAS, metadata cloud thật) lắng nghe trên host hoặc LAN trong lúc mở lab.
2. **Không mở trực tiếp `:5000` ra LAN:** Giữ `127.0.0.1:5000:5000` trên `vulnerable-api` (đã khóa trong `docker-compose.yml`) và chỉ nhận traffic đi qua Blue Team Gateway `:8000`.
3. **Hạn chế egress khi không cần OOB:** Khi không chạy kiểm chứng SSRF/OOB, cân nhắc gắn `internal: true` cho mạng nội bộ của `vulnerable-api` để chặn container RCE/SSRF gọi ra ngoài host/Internet.
4. **Demo qua Cloudflare Tunnel (`*.vcong.ggff.net`):** `pbl6-gateway` gắn cổng `127.0.0.1:8000:8000` để không phơi bày cổng raw ra LAN nhưng vẫn giải mã được IP thật của client ngoài Internet qua `TRUSTED_PROXY_IPS` (`172.28.0.1`). Khuyến nghị cấu hình `protocol: http2` trong `~/.cloudflared/config.yml` để tránh đứt kết nối QUIC UDP khi demo.

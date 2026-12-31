# Bộ Câu Hỏi & Trả Lời Vấn Đáp Bảo Vệ Đồ Án — Blue Team & ML/AI (PBL6)

Tài liệu ôn nhanh trước buổi bảo vệ, trình bày theo đúng cấu trúc trả lời miệng: **Câu hỏi → Chốt nhanh 1 câu → 2–4 ý dẫn chứng & số liệu khớp code mới nhất**.

---

## Phần 1 — Kiến Trúc Tổng Quan & Luồng WAF (4 câu)

### Câu 1: Khi một request từ Internet đi qua tên miền công khai (như `bookie.vcong.ggff.net`) vào hệ thống, nó đi qua những chặng nào? Tại sao lại khóa cổng `5000` của API đích về `127.0.0.1`?
**Chốt nhanh:** Request bắt buộc đi từ Internet qua Cloudflare Tunnel vào WAF Gateway (`:8000`) kiểm tra 5 trạm trước khi sang Backend (`:5000`), rồi response quay lại qua WAF kiểm tra DLP mới về tay người dùng.
- **5 trạm bên trong WAF Gateway:** `(1) Rate Limiter (429)` → `(2) Protocol Sniffer & Input Normalizer` → `(3) Tầng 1: 29 luật + BOLA Guard + OpenAPI Schema` → `(4) Tầng 2 & 3: XGBoost 27-D + Isolation Forest` → `(5) Decision Engine (403/ALLOW)` + ghi log nền SQLite WAL.
- **Chiều trả về:** Response `2xx` đi ngược qua **`ResponseDLPGuard`** để kiểm tra và che dữ liệu mật bị rò trước khi gửi ra ngoài.
- **Vì sao khóa `:5000` về `127.0.0.1`:** Để chặn triệt để kịch bản **Direct-to-Origin / WAF Bypass** — không cho attacker kết nối thẳng vào cổng `5000` qua LAN hoặc IP máy chủ mà trốn qua WAF.

### Câu 2: 3 tầng bảo vệ là gì và tại sao bắt buộc phải có cả 3 tầng?
**Chốt nhanh:** 3 tầng là **Rule Engine (`40%`) + XGBoost ML (`35%`) + Isolation Forest (`25%`)**, mỗi tầng vá đúng điểm yếu của hai tầng kia.
- **Tầng 1 (Rule + 5 API Guards):** Bắt nhanh, 0% báo nhầm và giải thích rõ mã luật (`SQLI-001`, `SSRF-005`...) nhưng đứng một mình dễ bị né (Ablation chỉ đạt **53.62% Recall / 69.81% F1**, và Red Team Dueling-DQN vượt qua **93.3%** mẫu khi chỉ bật Rule).
- **Tầng 2 (XGBoost 27-D):** Chuyên trị biến thể biến hình né regex (tăng lên **96.88% Recall / 98.41% F1** khi đứng riêng), nhưng không tự bắt được lỗ hổng logic API (BOLA, Mass Assignment, DLP) và phụ thuộc 6 nhãn đã học.
- **Tầng 3 (Isolation Forest):** Học riêng đặc trưng request sạch để làm lưới an toàn bắt hành vi dị thường / Zero-Day ngoài 6 lớp quen thuộc.
- **Kết quả khi ghép đủ 3 tầng (Hybrid):** Tăng vọt lên **98.12% Recall / 99.05% F1**, **0.00% FPR** (`ablation_results.json`), chặn **100% (45/45)** nhóm DQN quen thuộc và **97.37% (111/114)** nhóm biến thể lạ — chỉ mất **~1.06 ms/request**.

### Câu 3: Giả sử Tầng 1 (Rule) = `0`, Tầng 3 (IForest) = `50`, còn Tầng 2 (XGBoost) = `95`. Điểm tổng trọng số chỉ có `0×0.4 + 95×0.35 + 50×0.25 = 45.75 < 80`. Vậy WAF cho qua hay chặn?
**Chốt nhanh:** WAF **CHẶN NGAY (`403 Forbidden`)** nhờ cơ chế ép chặn (High-Confidence Override) khi `ML ≥ 93`.
- **3 ngưỡng ép chặn cứng trong `DecisionEngine`:** `Hybrid Risk ≥ 80`, **hoặc** `Rule ≥ 85`, **hoặc** `XGBoost ML ≥ 93` (cùng luật đồng thuận `Dual-AI Consensus` khi cả 2 AI cùng báo động).
- **Lưu ý quan trọng:** Riêng **Isolation Forest không được phép tự ép chặn một mình** để tránh chặn nhầm request lạ hợp lệ; nó đóng góp `25%` vào điểm tổng hoặc phối hợp cùng XGBoost.

### Câu 4: WAF có bảo vệ được nhiều trang web cùng lúc không, định tuyến bằng cách nào?
**Chốt nhanh:** Có — Gateway hỗ trợ **Multi-Target** theo tên miền (`Host` header) hoặc tiền tố đường dẫn `/t/<slug>`, quản trị trực tiếp trên hộp thoại `TargetsModal`.
- Mỗi target khai báo `base_url`, `slug`, tùy chọn `match_host` (ví dụ `bookie.vcong.ggff.net`, `lingual.vcong.ggff.net`), bật/tắt OpenAPI Schema và chế độ WAF riêng (`override` `ACTIVE_BLOCKING` / `MONITOR_ONLY`).
- Nút **`Copy WAF URL`** tự ưu tiên trả về link công khai `https://<match_host>/` nếu có `match_host`, còn chạy nội bộ sẽ trả `http://<host>:8000/t/<slug>`.

---

## Phần 2 — Rule Engine, 5 API Guards & OpenAPI Schema (4 câu)

### Câu 5: Bộ 29 luật gồm những luật gì? Sao chuẩn quốc tế OWASP CRS có hơn 100 luật mà nhóm chỉ dùng 29 luật?
**Chốt nhanh:** 29 luật phủ 7 nhóm (`7 SQLi + 6 CMD + 5 SSRF + 4 XSS + 3 Path + 2 NoSQLi + 2 Mass Assignment`); nhóm giữ 29 luật tinh gọn vì đã có AI gánh phần biến thể né luật.
- **Chi tiết 29 luật:** `SQLI-001..007` (kèm AST tính biểu thức số học & obfuscation `1e0UNION`), `CMD-001..006` (kèm wildcard `/???/c?t`, `$IFS`, reverse shell), `SSRF-001..005` (scheme lạ, IMDS, RFC1918, hex/decimal IP, DNS private), `XSS-001..004`, `PATH-001..003`, `NOSQLI-001..002`, `MASS-001..002`.
- **Lý do không bê nguyên 100–200+ luật CRS:** Hơn nửa CRS nhắm vào CMS/stack cũ (PHP, WordPress, ColdFusion) rất dễ **báo nhầm trên API JSON tiếng Việt** và làm chậm xử lý; kiến trúc Hybrid dùng **29 luật chính xác cao + XGBoost/IForest** nên vừa giữ **`0.00%` FPR** (`N=1.715`) vừa chặn **98.12%**, lại dễ cắm thêm module rule mới vào `get_all_rules()` khi cần.

### Câu 6: 5 OWASP API Guards là gì? Có bị cộng trùng với 29 luật không?
**Chốt nhanh:** Không cộng trùng — trong 5 API Guards có **3 guard nằm ngay trong 29 luật** (`SSRF`, `NoSQLi`, `Mass Assignment`), còn **2 guard chạy tách riêng** (`BOLA` theo trạng thái và `DLP` ở chiều response).
- **1. BOLA / IDOR Guard (`BOLADetector`):** Theo dõi lịch sử từng IP/session xem có hành vi quét đổi ID liên tục (`/orders/1`, `/orders/2`, ...) không, tự miễn trừ danh mục công khai.
- **2. Response DLP Guard (`ResponseDLPGuard`):** Quét chiều response trả ra chống lộ thông tin mật.
- **3–5. Mass Assignment (`MASS-001..002`), SSRF (`SSRF-001..005`), NoSQLi (`NOSQLI-001..002`):** Đã tích hợp sẵn trong 29 luật ở chiều request.

### Câu 7: DLP là gì và trong WAF của nhóm nó hoạt động ra sao?
**Chốt nhanh:** **DLP (Data Loss Prevention)** là lớp chống rò rỉ dữ liệu mật ở **chiều response từ server trả ra**, xử lý lỗ hổng OWASP API3 (*Excessive Data Exposure*).
- Chỉ quét response JSON `2xx` (giới hạn `≤ 512 KB` để bảo vệ độ trễ).
- Phát hiện cả theo **tên trường** (`password`, `password_hash`, `secret_key`, `private_key`, `ssn`, `credit_card_number`, và khóa chứa `token`/`api_key`/`access_token`/`secret`) lẫn theo **giá trị thật** (hash `pbkdf2_sha256$`, bcrypt `$2b$`, argon2, `BEGIN PRIVATE KEY`).
- Khi ở `ACTIVE_BLOCKING`, WAF thay toàn bộ giá trị rò rỉ thành **`[REDACTED_BY_WAF_DLP]`** trước khi trả về client, đồng thời ghi sự kiện lên SOC (chỉ ghi tên trường bị rò, không lưu giá trị bí mật).

### Câu 8: Trên tập CSIC 2010 Nhóm B (Parameter Tampering), riêng ML chỉ đạt 8.99%. Hiện WAF phát hiện và chặn kiểu này bằng gì?
**Chốt nhanh:** Nhờ **`OpenAPI Schema Validator`** (mô hình bảo mật dương / whitelist) kết hợp `Mass Assignment` và `BOLA Guard` ở Tầng 1.
- Vì tham số kiểu `book_id=abc` hay thiếu trường bắt buộc không có ký tự tấn công nên Regex và XGBoost không coi là mã độc.
- `SchemaValidator` đối chiếu trực tiếp với hợp đồng **OpenAPI 3.0**: sai route/method, sai kiểu dữ liệu/enum, sai `Content-Type`, hoặc nhồi thêm trường ngoài khai báo (`additionalProperties: false` trên đường dẫn nhạy cảm) → ở `schema_strict_mode` + `ACTIVE_BLOCKING` sẽ **chặn ngắn mạch `403` (`SCHEMA_VIOLATION`)** trước cả khi chạy AI.
- **Kết quả đo trên CSIC `/tienda1`:** Nhóm B nhảy vọt từ **`2.74%` lên `67.24%` (`860/1.279`)**, tổng thể từ `17.07%` lên `72.07%` với **`0.00%` FPR**.
- **Giới hạn trung thực:** Những lỗi đúng kiểu dữ liệu nhưng sai giá trị nghiệp vụ trong DB (như sửa giá sách từ `100.000` thành `10.000`) thuộc trách nhiệm kiểm tra ở backend, không WAF nào tự biết dữ liệu bảng giá trong DB.

---

## Phần 3 — Machine Learning, Isolation Forest & Dataset (6 câu)

### Câu 9: Bộ dataset `defense_v2` có quy mô bao nhiêu và nhóm làm gì để chứng minh không bị rò rỉ dữ liệu (Data Leakage)?
**Chốt nhanh:** Bộ `defense_v2` có **49.231 mẫu HTTP duy nhất**, đã kiểm chứng **0 mẫu trùng lặp** giữa Train/Val/Test và toàn bộ 4 tập benchmark ngoài.
- **Chia tập:** Train `34.897` · Validation `7.167` · Test `7.167`.
- **Đa nguồn:** Gộp `openappsec_curated` (~71%), `hf_http` (~14%), `synthetic_bookie` (~11%) và dữ liệu bổ sung `phase_e` (~4%, gồm SSRF & biến thể khó). *(Lưu ý: tên kiểu `hf_http_test` ở cột `source` chỉ là nhãn file gốc khi tải về trước khi gộp và chia lại.)*
- **Chống rò rỉ:** Chuẩn hóa toàn bộ HTTP request rồi băm SHA-256 (`canonical_hash`), loại sạch `16.442` hash cấm từ `val`, `test`, `CSIC 2010`, `benchmark_1000`, `strange_suite_v33`, `blind_heldout_vault_v2` → kết quả đối chiếu `pairwise_canonical_hash_overlaps = 0` trên mọi cặp.

### Câu 10: 49.231 mẫu có bị ít quá không, và nhóm xử lý mất cân bằng lớp (Class Imbalance) trong tập train thế nào?
**Chốt nhanh:** Với bài toán bảng `27 đặc trưng` cho WAF tầng HTTP, `49.231` mẫu sạch không trùng là ngang chuẩn **ECML/PKDD 2007 (~50k)** và rất đủ dùng; nhóm xử lý lệch lớp bằng **Cost-Sensitive XGBoost** và đánh giá bằng **Macro F1**.
- `CSIC 2010` (~61k dòng thô) có nhiều mẫu lặp và đời cũ nên nhóm giữ tách riêng hoàn toàn để làm kiểm chứng ngoài miền (Zero-shot).
- Trong `train.csv`: `BENIGN` (`18.610`), `XSS` (`5.724`), `PATH` (`5.693`) nhiều gấp 3.5–4 lần `CMD` (`1.867`), `SQLi` (`1.619`), `SSRF` (`1.384`).
- Nhờ đánh trọng số lớp (**Cost-Sensitive**) và regularization (`max_depth=6`, `reg_lambda=2.0`), 3 lớp ít mẫu đều đạt **F1 từ `97.62%` đến `98.95%`**, kéo **Macro F1 lên `98.70%`**.

### Câu 11: Nhóm đã thử những mô hình ML nào? Kết quả so sánh và lý do chọn `XGBoost` làm mô hình chính?
**Chốt nhanh:** Nhóm benchmark 5 mô hình (`LogisticRegression`, `DecisionTree`, `RandomForest`, `XGBoost`, `LightGBM`) và chọn **Cost-Sensitive Regularized XGBoost v2.0** vì cân bằng tốt nhất giữa độ chính xác (`99.13%` Test), tốc độ (`0.71 ms`) và tính năng xuất **UBJSON không dùng Pickle**.
- **So sánh 5 mô hình (`models_benchmark_v2.json` — Macro F1):** Logistic Regression `90.45%` · Decision Tree `96.00%` · Random Forest `98.94%` · LightGBM `98.78%` · **XGBoost `98.76%`**.
- **Kết quả bản Champion XGBoost v2.0 trên `7.167` mẫu Test:** Accuracy **`99.13%`**, Macro Precision **`98.51%`**, Macro Recall **`98.89%`**, Macro F1 **`98.70%`**, latency trung bình **`0.707 ms`** (`p99: 1.65 ms`).
- **Kiểm chứng ngoài miền:** Bắt **`100% (221/221)`** payload thật Nhóm A trên CSIC 2010 và **`100% (80/80)`** bộ SSRF E4 (cả thô lẫn mã hóa).

### Câu 12: 27 đặc trưng gồm những nhóm thông tin nào và "Zero Training-Serving Skew" nghĩa là gì?
**Chốt nhanh:** 27 đặc trưng đo cả cấu trúc chuỗi, độ hỗn loạn (entropy), độ sâu mã hóa và bộ đếm từ khóa/regex của 6 lớp; **Zero Training-Serving Skew** nghĩa là lúc train và lúc chạy thật trên Gateway gọi **đúng 1 hàm trích xuất chung** nên không bị lệch dữ liệu.
- **4 nhóm đặc trưng trong 27-D:** `(1) Cấu trúc & Entropy` (`length`, `entropy`, `param_value_entropy_ratio`, `numeric_anomaly_flag`, `natural_text_ratio`, `safe_structured_ratio`, `protocol_complexity_score`); `(2) Đếm ký tự đặc biệt` (nháy đơn/kép, `<`, `>`, `;`, `-`, `/`, `\`, ngoặc, `special_char_ratio`); `(3) Dấu hiệu tấn công` (từ khóa & regex của SQLi, XSS, Path, CMD, SSRF); `(4) `**`encoding_layer_depth`** trích trực tiếp trên HTTP thô trước khi chuẩn hóa, kết hợp **Per-Parameter Max-Pooling** (chấm từng tham số riêng lẻ rồi lấy điểm cao nhất để hacker không pha loãng bằng cách nhồi text sạch dài vào trường khác).

### Câu 13: XGBoost đã đạt 99.13% rồi, giữ thêm Isolation Forest (`44.5%–49%` recall) để làm gì?
**Chốt nhanh:** Vì XGBoost chỉ nhận diện được **6 lớp đã học** (Supervised), còn **Isolation Forest** là mô hình không giám sát (Unsupervised) **chỉ học mẫu sạch** nên giúp phát hiện **tấn công lạ / Zero-Day** nằm ngoài 6 lớp đó.
- `iforest_v2` dùng `300` cây (`max_samples=512`), hiệu chuẩn điểm theo phân vị thực nghiệm kèm guard chống báo nhầm đường dẫn gốc `/`.
- Đứng một mình chỉ đạt `44.5%` (ngưỡng chặn) đến `49.0%` (`@60`), nên nó đóng vai trò **Tầng 3 (trọng số 25%)** và tham gia **Dual-AI Consensus**, không tự ép chặn đơn lẻ.

### Câu 14: Vì sao không lưu model bằng `.pkl` hay `.joblib` như thông thường mà phải đổi sang `.ubj` và `.npz` kèm SHA-256?
**Chốt nhanh:** Để loại bỏ lỗ hổng **Remote Code Execution qua `pickle` deserialization** và chặn nguy cơ bị tráo file model trước khi nạp vào WAF (**Fail-Closed Integrity**).
- `xgb_v2.ubj` là định dạng JSON nhị phân thuần dữ liệu của XGBoost; `iforest_v2.npz` là mảng NumPy thuần nạp với `allow_pickle=False` (không chạy bất kỳ bytecode Python nào khi load).
- Cả Gateway lẫn Sidecar `:8001` đều kiểm tra đúng **mã băm SHA-256** của từng file model khi khởi động; sai hash sẽ từ chối khởi động an toàn.

---

## Phần 4 — Hiệu Năng & Chống Tấn Công Ngược Vào Chính WAF (4 câu)

### Câu 15: Viết bằng Python/FastAPI mà chạy cả 29 luật + 27-D + 2 model AI + SQLite trên mỗi request thì làm sao đạt `306 RPS` ở `C=50` mà không bị treo event loop hay lock DB?
**Chốt nhanh:** Nhóm tách việc tính toán CPU sang worker thread, giữ cache cấu hình trên RAM, và dùng hàng đợi ghi bất đồng bộ 1 luồng cho SQLite WAL.
- **Không nghẽn async event loop:** Toàn bộ khâu kiểm tra bảo mật CPU-bound được đẩy sang thread pool qua `anyio.to_thread.run_sync`.
- **Không lock khi đọc chế độ WAF:** Cache `waf_mode` trên RAM TTL, khi làm mới dùng bộ đếm thế hệ `_WAF_MODE_GEN` và nhả `_WAF_MODE_LOCK` trước khi truy vấn SQLite.
- **Không lock khi ghi log SQLite:** Bật chế độ **WAL**, **pre-hash `body_bytes` thành `body_hash`** trước khi đẩy vào hàng đợi `_PENDING_WRITES` rồi để 1 background single-writer thread ghi theo lô (tự cắt gọn khi vượt `50.000` dòng).
- **Số liệu đo thực tế:** AI pipeline trung bình **`0.681 ms`**, toàn bộ khâu kiểm tra **`1.057 ms`**, HTTP E2E 2-hop **`3.792 ms`** (`p95: 5.329 ms`), thông lượng **`306.24 RPS`** tại `C=50`.

### Câu 16: Luật `SSRF-005` phân giải DNS từ URL người dùng gửi lên. Nếu attacker gửi hàng loạt tên miền rác không tồn tại để ép WAF chờ DNS timeout thì sao?
**Chốt nhanh:** `SSRF-005` áp dụng **negative DNS cache 15 giây** cho tên miền phân giải lỗi và giới hạn **tối đa 3 lần lookup DNS trên mỗi request** (`ssrf_request_dns_budget`).
- Nếu một tên miền rác bị lỗi phân giải (`OSError`), kết quả được cache âm `15s` để các request lặp lại không đánh DNS tiếp.
- Dù 1 request nhồi hàng chục URL/tham số khác nhau, WAF cũng chỉ phân giải tối đa `3` host/request, chặn triệt để đòn làm kiệt thread DNS.

### Câu 17: WAF tự bảo vệ mình trước các payload cực dài, ReDoS hay tràn RAM như thế nào?
**Chốt nhanh:** Nhờ chuẩn hóa tuyến tính không quay lui trên cửa sổ trượt `16 KB`, giới hạn cứng kích thước body và không giữ `body_bytes` lớn trong hàng đợi ghi log.
- **`InputNormalizer`:** Giải mã tối đa 3 lớp (`d <= 3`) và quét regex trên cửa sổ trượt **16 KB** (`overlap=512`), tránh bùng nổ thời gian ReDoS.
- **Giới hạn kích thước:** Request body tối đa **`1 MB`** (`413 Payload Too Large`), response từ upstream tối đa **`10 MB`** (`502 RESPONSE_TOO_LARGE`, trừ `HEAD`), DLP tối đa `512 KB`, log body lưu DB tối đa `2 KB`.
- **Chống phình RAM ở hàng đợi ghi log:** Gateway băm sẵn `body_bytes` ngay trước khi enqueue `_PENDING_WRITES` và xóa `body_bytes` thô khỏi tuple chờ ghi.

### Câu 18: Khi bọc WAF cho ứng dụng hiện đại (SPA như Next.js/React — ví dụ Lingual), trang load một lúc hàng chục file JS/CSS/font dễ bị dính `429 Rate Limit`. Nhóm xử lý sao?
**Chốt nhanh:** Tách riêng **scope `static` (`180 req/phút`)** và cho phép passthrough đối với các đường dẫn asset tĩnh thay vì gộp chung vào hạn mức API (`60 req/phút`).
- Các đường dẫn như `/_next/static/`, `/_nuxt/`, `/assets/` và phần mở rộng tĩnh (`.js`, `.css`, `.woff2`, ảnh...) được tách hạn mức riêng `180/phút`, trong khi các endpoint nhạy cảm như `/auth` vẫn siết chặt **`10 req/phút`** để chống brute-force.

---

## Phần 5 — Bảo Mật Chính SOC Dashboard, IP Thật & Quyền Riêng Tư Log (3 câu)

### Câu 19: Request đi qua Cloudflare Tunnel và Docker Network thì làm sao lấy đúng IP thật của attacker, và làm sao chống attacker tự gửi giả header `X-Forwarded-For` để né Rate Limit?
**Chốt nhanh:** Gateway chỉ tin đọc `CF-Connecting-IP` / `X-Forwarded-For` khi kết nối đến từ đúng IP trong **`TRUSTED_PROXY_IPS` (`172.28.0.1`)**, đồng thời khóa cổng `:8000` về `127.0.0.1`.
- Vì `:8000` chỉ mở trên loopback cho `cloudflared` (không mở trực tiếp ra LAN/Internet), mọi traffic ngoài phải đi qua Cloudflare Edge, nơi Cloudflare **tự ghi đè lại `CF-Connecting-IP` thật**.
- Với kết nối không nằm trong `TRUSTED_PROXY_IPS`, WAF bỏ qua hoàn toàn header giả mạo của client và lấy thẳng IP socket TCP.

### Câu 20: SOC Dashboard có nút chuyển `ACTIVE_BLOCKING ↔ MONITOR_ONLY` và `Clear Logs`. Làm sao chống người lạ mở F12/DevTools lấy API Key gọi thẳng vào Gateway?
**Chốt nhanh:** Trình duyệt **không bao giờ giữ `ADMIN_API_KEY`**; mọi lệnh đều đi qua **Next.js Server-Side BFF** (`/api/gateway/[...path]`).
- Lớp BFF phía server kiểm tra **HTTP Basic Auth** (so sánh hằng thời gian `constantTimeEqual`), kiểm tra **`Origin`/`Host`** chống CSRF trên mọi lệnh `POST`, gắn header **`X-Frame-Options: DENY` + `CSP: frame-ancestors 'none'`** chống clickjacking, rồi mới chèn `X-API-Key` nội bộ sang Gateway.
- Gọi thẳng `http://127.0.0.1:8000/api/dashboard/*` không có key bị từ chối **`401 Unauthorized`**.

### Câu 21: Khi hiển thị `Sanitized Request Body` trên Event Inspector, mật khẩu hay token của người dùng thường có bị lộ vào SQLite không?
**Chốt nhanh:** **Không** — traffic sạch chỉ lưu mã băm SHA-256 (`body_hash`), còn sự kiện bị gắn cờ được hàm `sanitize_body()` **che ngay tại Gateway trước khi ghi xuống DB**.
- Hàm che thay mọi trường nhạy cảm (`password`, `token`, `cookie`, `authorization`, `api_key`, `otp`, `cvv`...), chuỗi JWT (`eyJ...`) và số thẻ thành **`[REDACTED]`** và cắt tối đa `2 KB` (hiển thị pill `<field> ▸ REDACTED` và badge `truncated` trên UI).
- Riêng sự kiện DLP ở chiều trả về chỉ lưu tên trường bị rò, tuyệt đối không lưu dữ liệu mật thật vào log.

---

## Phần 6 — Câu Hỏi Xoáy Lấy Điểm 9–10: Hạn Chế & Hướng Phát Triển (2 câu)

### Câu 22: Theo em hệ thống Blue Team hiện tại còn những hạn chế thẳng thắn nào?
**Chốt nhanh:** Có 3 giới hạn thực tế: mô hình giám sát ML mới phủ 6 lớp tấn công chính, hạ tầng còn ở mức single-node (SQLite/RAM), và chưa có cấu hình ngoại lệ rule theo từng route trên giao diện.
- Một số tấn công đặc thù như `NoSQLi`, `Mass Assignment`, `BOLA`, `SSTI`, `XXE` hiện dựa vào Tầng 1 (Rules/Guards/Schema) và Tầng 3 (IForest) chứ chưa có nhãn phân loại riêng trong XGBoost.
- Rate Limiter trong RAM và SQLite WAL chạy cực nhanh cho 1 node (~306 RPS), nhưng nếu scale ngang nhiều container Gateway sẽ cần đồng bộ qua Redis/PostgreSQL.

### Câu 23: Nếu phát triển dự án này lên sản phẩm thực tế (không dừng ở mức đồ án), em sẽ làm gì tiếp theo?
**Chốt nhanh:** Ưu tiên thu traffic sạch thực tế để giảm báo nhầm theo từng app thay vì tải thêm các bộ dataset học thuật cũ, rồi nâng cấp vòng lặp feedback SOC và hạ tầng phân tán.
- **Dữ liệu & AI (Human-in-the-Loop):** Chạy `MONITOR_ONLY` thu mẫu sạch đặc thù + gắn nút `Mark False Positive` trên SOC để tinh chỉnh giảm FPR, đồng thời mở rộng nhãn XGBoost sang NoSQLi / SSTI / XXE / GraphQL.
- **Vận hành SOC:** Thêm cơ chế **Rule Exception theo từng route** (tắt riêng 1 rule trên 1 API hợp lệ) và cho phép nạp OpenAPI Schema riêng cho từng target.
- **Hạ tầng:** Chuyển Rate Limiter sang **Redis** (chạy multi-node Gateway) và chuyển kho log sang **PostgreSQL / ClickHouse**.

---

## Phần 7 — Bookie Target API (`vulnerable-api`) & Demo Web Thật Trên Render (2 câu)

### Câu 24: Tại sao nhóm tự xây ứng dụng Bookie Bookstore (`vulnerable-api :5000`) thay vì dùng sẵn DVWA hay OWASP Juice Shop? Bên trong cài những lỗ hổng nào và cô lập an toàn ra sao?
**Chốt nhanh:** Nhóm tự xây Bookie bằng Django/DRF để kiểm soát sạch 100% đặc tả OpenAPI 3.0 cho Schema Validator/Red Team và cài đủ 8 kịch bản lỗ hổng OWASP Web + API Top 10 trong một hệ thống bán sách thực tế.
- **Đặc tả sạch & khớp 2 chiều:** Xuất sẵn `GET /api/v1/vulnerable/openapi.json` giúp cả `SchemaValidator` (Blue Team) lẫn `APIReconAgent` (Red Team) đọc chuẩn, không dính rác từ app bên thứ ba.
- **8 kịch bản lỗ hổng OWASP cài cắm có chủ đích:** `auth/login` (SQLi Auth Bypass / Brute Force), `books/search` (SQLi UNION), `reviews` (XSS), `files/download` (Path Traversal), `admin/ping` (Command Injection RCE), `orders/<id>` (BOLA/IDOR), `books/fetch-cover` (SSRF), `users/profile/update` (Mass Assignment), kèm `users/list` (Excessive Data Exposure cho DLP).
- **Cô lập an toàn:** Cổng `5000` khóa cứng vào `127.0.0.1` trong Docker Compose, chạy trên mạng cô lập `pbl6-network` (`172.28.0.0/16`) để không thể đi vòng qua WAF và không mở dịch vụ nhạy cảm của host/LAN khi demo RCE/SSRF.

### Câu 25: Tại sao cùng là web Bookie mà khi bắn Red Team vào bản deploy trên Render (`bookie.vcong.ggff.net`) chỉ ra `PASSED_WAF` / `302` / `405` chứ không `EXPLOITED` như bản lab (`waf.vcong.ggff.net`)?
**Chốt nhanh:** Vì bản Render là ứng dụng production viết an toàn (Django ORM tham số hóa, `@login_required`, RBAC, CSRF), còn `vulnerable-api` cố tình mở lộ `/api/v1/vulnerable/*` để chứng minh khả năng **Virtual Patching** của WAF.
- **Bản Render (`bookie-bookstore.onrender.com` + Neon PostgreSQL `Expires: Never`):** Không có route `/api/v1/vulnerable/*`, truy vấn dùng ORM chống SQLi và có kiểm tra xác thực/quyền nên payload chỉ nhận `200 PASSED_WAF`, `302` (chuyển về đăng nhập) hoặc `405` (sai method).
- **Giá trị khi demo song song:** `waf.vcong.ggff.net` (`vulnerable-api`) chứng minh **trước khi bật khiên bị `EXPLOITED`, bật khiên chặn `403`**, còn `bookie.vcong.ggff.net` & `lingual.vcong.ggff.net` chứng minh WAF bọc được cả web thật trên cloud mà không làm hỏng trải nghiệm người dùng.

---

## Phần 8 — Multi-Protocol Sniffer & Input Normalizer (2 câu)

### Câu 26: WAF nhận diện và bóc tách 4 giao thức API (`REST`, `GraphQL`, `SOAP/XML`, `JSON-RPC 2.0`) như thế nào? Xử lý GraphQL Deep Nesting và XML XXE ra sao?
**Chốt nhanh:** `ApiProtocolDetector` (`protocol_detector.py`) phân loại giao thức theo đường dẫn, `Content-Type` và cấu trúc body, bóc lớp vỏ giao thức để đưa payload sạch vào 29 luật & mô hình 27-D, đồng thời kiểm tra bất thường riêng của GraphQL/XML.
- **5 nhánh phân loại (`ApiProtocol`):** `REST`, `GRAPHQL` (`/graphql`, `application/graphql`, JSON chứa `query`/`mutation`), `SOAP_XML` (`text/xml`, `application/soap+xml`, Envelope/WSDL), `JSON_RPC` (`"jsonrpc": "2.0"`), và `GENERIC_WEB`.
- **Chống GraphQL Deep Nesting DoS:** Bóc truy vấn và cảnh báo khi độ sâu lồng nhau vượt ngưỡng gây cạn kiệt tài nguyên parser.
- **Chống XML XXE tuyến tính:** Tiền kiểm marker `<!doctype`/`<!entity` rồi đối sánh `_XXE_PATTERN` giới hạn `[^<>]*` và tách `<![CDATA[...]]>` bằng `str.find` (thời gian tuyến tính, không bị ReDoS).

### Câu 27: `InputNormalizer` chống né luật bằng những bước chuẩn hóa nào? Nếu attacker gửi `%2527` (double URL-encode) hay `UN/**/ION` thì WAF nhìn thấy gì?
**Chốt nhanh:** `InputNormalizer` (`normalizer.py`) chuẩn hóa chuỗi qua **5 bước tuyến tính có giới hạn** (tối đa `16 KB`, lặp giải mã tối đa `3` lớp) để lột sạch ngụy trang trước khi đối sánh luật — `%2527` về `'` và `UN/**/ION` về `UN ION`.
- **Bước 1 — Giải mã tuần tự (`max_depth = 3`):** URL percent-decoding lặp (`%2527` → `%27` → `'`) kết hợp giải mã `\u00xx` và `\xxx` ASCII hex.
- **Bước 2 — Giải mã HTML entity:** Đổi `&lt;` → `<`, `&#x27;` → `'`.
- **Bước 3 — Chuẩn hóa Unicode NFKC:** Đưa ký tự fullwidth / homoglyph giả dạng về ký tự chuẩn.
- **Bước 4 — Xóa ký tự ẩn & rác:** Cắt null byte (`\x00`), ký tự điều khiển và ký tự zero-width (`\u200b–\u200f`, `\ufeff`).
- **Bước 5 — Bóc comment SQL tuyến tính:** Dùng `str.find` thay thế `/* ... */` bằng khoảng trắng (`UN/**/ION` → `UN ION`) rồi gộp khoảng trắng thừa — không dùng regex `DOTALL` quay lui để tránh ReDoS.

---

## Phần 9 — Rate Limiter, Kill Chain Sessions & AuditLog (3 câu)

### Câu 28: Bộ Rate Limiter dùng thuật toán gì, các ngưỡng cho từng nhóm đường dẫn ra sao, và chống attacker xoay `User-Agent`/token hay tránh phạt oan người dùng chung Wi-Fi NAT thế nào?
**Chốt nhanh:** Dùng **Sliding Window (cửa sổ trượt 60s) trên RAM (`deque`)** với giới hạn `50.000` khóa LRU; tách 5 ngưỡng theo độ nhạy của đường dẫn và khóa kép (Session Fingerprint + IP Hard Cap).
- **5 ngưỡng mặc định (`rate_limiter.py`):** `auth = 10 req/phút` (chống brute-force), `admin = 15/phút`, `files = 20/phút`, `global = 60/phút`, `static = 180/phút` (kèm passthrough asset tĩnh `/_next/static/`, `/assets/`, `.js/.css/.woff2`...).
- **Chống xoay `User-Agent`/token & chống kẹt Wi-Fi NAT:** Người dùng hợp lệ có session cookie/Bearer token (băm SHA-256 16 ký tự) được tính hạn mức tách riêng khỏi người dùng khác cùng IP Wi-Fi; nhưng đồng thời có **IP Hard Cap** chặn kẻ tấn công cố tình vứt token hoặc xoay `User-Agent` liên tục.
- **Phạt lũy tiến (Exponential Backoff):** Vi phạm lặp lại trong cửa sổ `600 giây` bị trả `HTTP 429` kèm header `Retry-After` tăng từ `120s` lên tối đa `900s` (15 phút).

### Câu 29: Tab `Kill Chain Sessions` trên SOC Dashboard hoạt động thế nào và giúp ích gì hơn bảng log từng dòng?
**Chốt nhanh:** `Kill Chain Sessions` gom các sự kiện rời rạc theo **IP nguồn / phiên tấn công** thành một chuỗi diễn biến theo thời gian, gắn nhãn giai đoạn Cyber Kill Chain để chuyên viên SOC nhìn ra cả chiến dịch thay vì từng cảnh báo lẻ.
- Mỗi phiên hiển thị `client_ip`, thời điểm bắt đầu, tổng số sự kiện, thời lượng (`Ns`), danh sách các giai đoạn đã xuất hiện (`RECONNAISSANCE`, `EXPLOITATION`, `EVASION`, `PRIVILEGE ABUSE`, `EXFILTRATION`) và `Max Risk`.
- Hỗ trợ lọc theo từng giai đoạn Kill Chain hoặc theo IP nguồn (debounce `300 ms`), click vào thẻ để xổ trình tự từng request trong phiên đó.

### Câu 30: Bảng `AuditLog` trong SQLite có vai trò gì?
**Chốt nhanh:** `AuditLog` ghi lại toàn bộ nhật ký kiểm toán các thao tác quản trị nhạy cảm (đổi chế độ `ACTIVE_BLOCKING ↔ MONITOR_ONLY`, `Clear Logs`, thay đổi `Targets`) để chống chối bỏ và truy vết khi xảy ra sự cố cấu hình.

---

## Phần 10 — Docker Hardening, Cloudflare Tunnel, Kiểm Thử & Tình Huống Demo (5 câu)

### Câu 31: Tại sao chia hệ thống thành 4 container Docker và nhóm đã hardening (gia cố) container như thế nào?
**Chốt nhanh:** Tách 4 service (`vulnerable-api`, `ml-engine`, `gateway`, `dashboard`) trên mạng nội bộ `172.28.0.0/16` để tách biệt vai trò và áp dụng phòng thủ chiều sâu ngay ở tầng hạ tầng.
- **Tách vai trò:** `vulnerable-api` (`:5000`) là đích mô phỏng lỗ hổng; `ml-engine` (`:8001`) kiểm chứng độc lập SHA-256 + smoke-test 27-D; `gateway` (`:8000`) chạy FastAPI WAF; `dashboard` (`:3001/:3000`) làm giao diện SOC BFF.
- **Gia cố (Hardening):** Chạy tài khoản **non-root**, tuyệt đối **không mount `./attack-lab`** vào cụm Blue Team, cơ chế **fail-closed** nếu thiếu `ADMIN_API_KEY` hoặc `DASHBOARD_ADMIN_USER/PASS`, gắn `healthcheck`, và khóa toàn bộ cổng mở về `127.0.0.1` (cũng không lộ header `X-WAF-*` trừ khi bật `EXPOSE_DEBUG_HEADERS=true`).

### Câu 32: Cloudflare Tunnel (`pbl6-waf`) khác gì mở port (port forwarding) trên router, và tại sao phải cấu hình `protocol: http2`?
**Chốt nhanh:** Cloudflare Tunnel mở kết nối đi ra từ máy lab lên Cloudflare Edge nên **không cần mở port inbound trên router, không lộ IP nhà mạng** và tự động có HTTPS cho `*.vcong.ggff.net`; chuyển sang `protocol: http2` giúp giữ kết nối ổn định thay cho UDP/QUIC dễ bị timeout.
- Vì `cloudflared` tự thiết lập outbound tunnel tới `http://127.0.0.1:8000`, kẻ tấn công chỉ thấy IP edge của Cloudflare và phải đi qua đúng lớp WAF.
- Cấu hình mặc định QUIC (UDP) hay gặp lỗi `timeout: no recent network activity` ở mạng nội địa; ép `protocol: http2` (TCP) trong `~/.cloudflared/config.yml` khắc phục triệt để tình trạng rớt tunnel giữa chừng khi demo.

### Câu 33: Nhóm kiểm thử chất lượng phần Blue Team qua những lớp test nào?
**Chốt nhanh:** Kiểm thử tự động 5 lớp từ tĩnh đến thực nghiệm tải: Lint/Typecheck, Unit/Integration Test, Django Check, Next.js Build/Test và Quality Gate/Profiling.
- **Python (`gateway/`, `ml-engine/`, `tests/unit/`):** `ruff check` + `pytest` kiểm tra luật, Normalizer, SSRF DNS cache, Rate Limiter, SHA-256 integrity, 27-D zero-skew và BFF telemetry.
- **Bookie (`vulnerable-api/`):** `python manage.py check`, `makemigrations --check --dry-run` và `manage.py test`.
- **Dashboard (`dashboard/`):** `npm run lint`, `npx tsc --noEmit`, `npm run build` và `npm test` (kiểm tra Basic Auth, CSRF Origin check, UI TargetsModal & Sanitized Body).
- **Hạ tầng & Cổng chất lượng:** `docker compose config -q`, `scripts/verify_quality_gates.py` và đo tải `scripts/run_gateway_profiling.py --in-process`.

### Câu 34: *(Tình huống Demo)* Lúc bắn SQLi liên tục từ Red Team, sao trên SOC lại hiện `RATE_LIMIT 429` thay vì `SQL_INJECTION 403` — có phải WAF bắt nhầm không?
**Chốt nhanh:** **Không phải bắt nhầm** — đây là hành vi đúng thiết kế vì **Rate Limiter đứng ở cửa 1 trước Rule & AI** để chặn spam sớm, tiết kiệm CPU.
- Khi Red Team bắn liên tiếp vượt `60 req/phút` (hoặc `10 req/phút` vào `/auth`), cửa Rate Limiter đá ngay `429` trước khi đưa vào bộ phân tích SQLi/ML (nên trên Inspector thấy Layer 1–3 = `0.0`).
- Chỉ cần giãn nhịp bắn (`Delay = 200–500 ms`), request đi qua được cửa Rate Limiter và sẽ bị bắt đúng nhãn **`SQL_INJECTION 403`** ở Tầng 1–3.

### Câu 35: *(Tình huống Demo)* Cột Client IP trên SOC hiện dãy ký tự dài kiểu `2405:4802:...` — đó có phải địa chỉ MAC của máy tấn công không?
**Chốt nhanh:** **Không — đó là địa chỉ IPv6 công khai** của máy truy cập qua Cloudflare Tunnel; WAF/SOC hoạt động ở Layer 7 **không bao giờ đọc được địa chỉ MAC** của kẻ tấn công ngoài Internet.
- Địa chỉ MAC thuộc **Layer 2 (Data Link)**, chỉ tồn tại trong cùng một mạng LAN và bị ghi đè lại qua mỗi hop router trên Internet.
- Khi traffic đi qua mạng 4G/Wi-Fi có IPv6 của nhà mạng Việt Nam (`2405:4802:...`) vào Cloudflare, header `CF-Connecting-IP` mang đúng địa chỉ IPv6 đó về cho WAF hiển thị và Rate Limit.

---

## Checklist 5 Con Số Thuộc Lòng Trước Khi Vào Phòng

1. **Ablation (1.000 mẫu):** Rules Only `53.62% Recall / 69.81% F1` → Hybrid **`98.12% Recall / 99.05% F1`** (`0.00%` FPR).
2. **Dataset `defense_v2`:** **`49.231` mẫu unique**, **`0` trùng lặp** (`34.897 / 7.167 / 7.167`), Champion XGBoost **`99.13%` Test Acc / `98.70%` Macro F1**.
3. **CSIC 2010 (ngoài miền):** Nhóm A **`100% (221/221)`**; Nhóm B dùng OpenAPI Schema tăng `2.74% → 67.24%`; vận hành `T=80` giữ **`0.00%` FPR / `100%` Precision**.
4. **Hiệu năng & Tải:** AI pipeline **`0.681 ms`**, Full inspection **`1.057 ms`**, 2-Hop E2E **`3.792 ms`**, thông lượng **`306.24 RPS`** (`C=50`).
5. **Đối kháng & SSRF:** SSRF E4 **`100% (80/80)`** · Familiar **`100% (45/45)`** · Expanded Strange **`97.37% (111/114)`** · Blind Vault v2 **`86.67% (26/30)`**.

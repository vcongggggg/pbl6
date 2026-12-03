# Báo Cáo Ponytail Audit Toàn Dự Án PBL6

- **Repository:** `C:\Study\HocKy6\PBL6`
- **Nhánh / Commit tại thời điểm audit:** `feat/attack-lab-wire-up` (`0b3bd38`)
- **Ngày audit:** `2026-12-02`
- **Mô tả hệ thống:** Cyber Range phòng thủ/tấn công web tự xây dựng gồm 5 dịch vụ: Blue Team AI-WAF Reverse Proxy ([gateway/](file:///C:/Study/HocKy6/PBL6/gateway)), pipeline đặc trưng & huấn luyện 26-D Zero-Pickle ([ml-engine/](file:///C:/Study/HocKy6/PBL6/ml-engine)), SOC Dashboard Next.js ([dashboard/](file:///C:/Study/HocKy6/PBL6/dashboard)), bộ Red Team Black-Box tự động tích hợp Dueling-DQN ([attack-lab/](file:///C:/Study/HocKy6/PBL6/attack-lab)), và Web API mục tiêu Bookie ([vulnerable-api/](file:///C:/Study/HocKy6/PBL6/vulnerable-api)).
- **Giả định tải:** Lab Cyber Range 2 máy trong mạng LAN — máy Blue Team chạy Gateway (`:8000`) + Dashboard (`:3000`) phục vụ 1–5 operator giám sát và chịu burst >=150 RPS; máy Red Team chạy CLI `--concurrency <= 10` và Web Console (`:8080`/`:8081`).

---

## 1. Đánh giá tổng quan theo từng module

### 1.1. `gateway/` & `shared/` (~13,902 dòng | 79 file nguồn/cấu hình, 182 test)
- **Điểm mạnh:** Kiến trúc Reverse Proxy phòng thủ bài bản: nạp model Zero-Pickle kèm kiểm tra SHA-256 fail-closed (`.ubj` + `.npz`), suy luận XGBoost bằng bảng tra NumPy không rẽ nhánh, pure-ASGI `RequestContextMiddleware` (`X-Request-ID`), `secrets.compare_digest` cho Admin API Key, giới hạn streaming body 1 MB, SQLite WAL + leader-follower group commit, bảo toàn multi `Set-Cookie`, tự động xóa `X-API-Key` khi forward upstream.
- **Tình trạng test & cô lập:** 182 unit/integration test phủ tốt sprint 1–4, nhưng `conftest.py` chạy mặc định ở `MONITOR_ONLY` với `EXPOSE_DEBUG_HEADERS=true`, bỏ trống kiểm chứng `expose_debug_headers=False`, ReDoS trên 1 MB body, và làm mù ML qua header. Thư mục `shared/` hiện rỗng (chỉ có `README.md`); `ml_detector.py` chèn `sys.path` để import trực tiếp từ `ml-engine/features`.
- **Rủi ro lớn nhất:** ReDoS khóa GIL ~30 giây chỉ bằng 1 POST 1 MB (`XSS-004`/`CMD-003`/`CMD-004`); làm mù cả ML lẫn Anomaly bằng 1 header `SOAPAction`; cắt ngắn JWT `[:32]` gây đụng độ user sau NAT và xoay cookie vượt `BOLA-002`; `BOLADetector` chặn nhầm khách xem sách công khai; bypass `MASS-001` qua form-urlencoded; truy vấn SQLite đồng bộ trên `async def`.
- **Mã thừa / có thể rút gọn:** ~350–450 dòng (`schemas/common.py`, `AppException`, `allowed_hosts`, `max_body_log_bytes`, `refresh_spec_from_target`, lặp SHA-256 verifier ~50 dòng, file `proxy.py` 1,421 dòng).

### 1.2. `ml-engine/` (~7,786 dòng | 24 file)
- **Điểm mạnh:** Đường chạy v2 (`features/extractor.py` 26-D, `xgb_v2.ubj`, `iforest_v2.npz`, `health_server.py` `:8001`) dùng định dạng Zero-Pickle kiểm tra SHA-256 fail-closed trong 27.3 ms (`scaler_scale` min `0.0759`, `n_node_samples` max `512 <= 512`), có kiểm chứng zero-leakage disjoint.
- **Tình trạng test:** Bộ test đặc trưng tốt, nhưng **3 test legacy `.joblib` đang fail** vì Gateway đã từ chối `.joblib` fail-closed, 1 test ghi đè `docs/reports/anomaly_eval.md` thật mỗi khi chạy, và **0 test** cho `health_server.py` lẫn `train_defense_v2.py`.
- **Rủi ro lớn nhất:** **Lệch đặc trưng 26-D train/serve** do Gateway gọi `normalize_http_for_ml` trước `extract_26_from_http` (đưa `encoding_layer_depth` về `0.0` và làm lệch 9/26 đặc trưng khi có comment nội tuyến), `joblib.load` không kiểm SHA-256 trong `evaluate_anomaly.py`, thiếu `requirements.txt`.
- **Mã thừa / rác:** ~2,200 dòng code v1 17-D/40-D (`train_rf.py`, `train_iforest.py`, `evaluate.py`, `evaluate_anomaly.py`, `http_context.py`, `FeatureNormalizer`), 2 file `.joblib` cũ (`artifacts/rf_model.joblib`, `artifacts/iforest_model.joblib`, tổng ~2.2 MB — giữ nguyên theo quyết định user/verify_docker_compose), và `generate_notebooks.py` cứng đường dẫn `C:\Study\HocKy6\PBL6`.

### 1.3. `dashboard/` (~8,683 dòng | 19 file, ~1,900 LOC Next.js/TS, 0 test)
- **Điểm mạnh:** Next.js 14 (`14.2.35`) + Tailwind + Recharts gọn, TypeScript chặt chẽ, không có `dangerouslySetInnerHTML`/`innerHTML`/`eval`, không rò API key vào bundle trình duyệt nhờ đi qua BFF server-side.
- **Tình trạng test:** **0 test tự động** (không có test runner, không test BFF whitelist/auth) và chưa có `error.tsx`. Chỉ tồn tại route `/` (không có `/arena` như `README.md` mô tả).
- **Rủi ro lớn nhất:** **BFF proxy `/api/gateway/[...path]` không xác thực** (mở `:3000` trên LAN, bất kỳ máy nào hay CSRF đều tắt được WAF hoặc xóa log), crash trắng trang khi `risk_score` null ở Kill Chain sessions, nút Copy crash trên LAN HTTP do `navigator.clipboard` là `undefined`, và polling xóa trắng bảng khi lỗi mạng thoáng qua.
- **Mã thừa:** Nhánh SSE chết + `PUT`/`DELETE` dư trong `route.ts`, import `Legend` và nhánh non-compact không dùng, biến build `NEXT_PUBLIC_API_BASE_URL` dư.

### 1.4. `attack-lab/` (~34,424 dòng | 46 file, ~267 test gồm `tests/unit/`)
- **Điểm mạnh:** Tách biệt hoàn toàn khỏi Blue Team, kiểm tra SHA-256 fail-closed trước khi nạp weight DQN (`weights_only=True` / `allow_pickle=False`), giới hạn RAM cho `TrafficCaptureStore` (200 mục) và OOB hit stores (200 token), crawler stream dừng ở 300 KB, SQLite `--resume` tăng dần, regression test đợt 2–3b tốt (`297 passed, 1 skipped` khi có `NO_PROXY`).
- **Tình trạng test & CI:** Chạy tốt cục bộ, nhưng **CI đang bỏ qua toàn bộ `attack-lab/tests/` (189 test)** và **CI `ruff check attack-lab/` đang đỏ 12 lỗi** (`11 E402` + `1 I001`).
- **Rủi ro lớn nhất:** 2 lỗi mặc định CLI vô hiệu hóa ngầm DQN (`--model` trỏ v1) và làm `APIReconAgent` không bao giờ chạy từ CLI (`--surface` luôn trỏ JSON Bookie); injection chưa escape ở trang lỗi 502 và `showDetail()` của `web_ui.py`; proxy/console không xác thực + lộ header xác thực; `_AUTH_SESSIONS` không giới hạn + rò socket UDP DNS vĩnh viễn + open UDP responder ở port 53; `_ADVISOR` dùng chung bị ghi đè giữa các stream; lệch 2 hàm build request (`runner.py` vs `web_ui.py`).
- **Mã thừa:** Hai god file ~2,000 dòng (`runner.py` 1,996L, `web_ui.py` 2,027L), trùng lặp crawler HTML/JS (`recon.py` vs `crawler.py`) và `DEFAULT_TEST_CASES`, cùng bộ v1 RL (`DQNEvasionAdvisor`, `environment/env.py`, `ToolRegistry`).

### 1.5. `vulnerable-api/` (~16,918 dòng | 68 file nguồn/dữ liệu, 83 test)
- **Điểm mạnh:** `manage.py check` sạch (0 lỗi), 0 migration drift, **83/83 Django test pass**, container bind `127.0.0.1:5000` và chạy non-root `appuser`.
- **Tình trạng test & cô lập:** Test unit của Django chạy ổn nhưng CI không chạy, và `books/test_vulnerable_api.py` (6 test) còn thiếu 4 endpoint (`order_detail`, `fetch_cover`, `profile_update`, `users_list`).
- **Rủi ro lớn nhất:** File fixture **28.4 MB** không đâu dùng (`books/fixtures/render_demo_data.json`, chiếm 83% dung lượng module) chứa email cá nhân và hash PBKDF2 đang được commit + copy vào Docker; container khởi động sạch có **0 sách, 0 đơn hàng** làm hỏng ngay bài lab BOLA/tìm kiếm; thiếu `iputils-ping`, không timeout ở `subprocess.getoutput`, trùng key JSON `"status"`, lỗi 500 khi JSON không phải dict hoặc thiếu `VNP_HASH_KEY`.

### 1.6. `scripts/` + Docker / CI / Docs (`scripts/`: 43 file / ~24,272 dòng)
- **Điểm mạnh:** `docker compose config` hợp lệ, không commit file `.env` thật chứa secret.
- **Rủi ro lớn nhất:** `gateway/Dockerfile` thiếu `libgomp1` cho XGBoost; `docker-compose.yml` cứng `APP_ENV=development` và bỏ sót 6 biến WAF từ `.env.example`; `verify_quality_gates.py` chạy `generate_reconciliation_matrix.py --check` nhưng script đó bỏ qua `--check` và ghi đè file đang track; `run_adversarial_benchmark_live_http.py` crash ngay khi import; 4 script benchmark import sai module `normalize_http_for_ml` (luôn bị `None`).
- **Rác & trôi tài liệu:** Chỉ **4/43** script được code/CI/README gọi; 5 script builder DOCX/PPTX (~8,694 dòng) trùng lặp cấu trúc; 7 script cứng đường dẫn Windows `C:\Study\...`; còn script mock Juice Shop trên port 3000; 70 lỗi `ruff` trong `scripts/`; tài liệu ở `README.md`, `scripts/README.md`, `Makefile`, `AGENTS.md` bị lệch so với thực tế.

---

## 2. Danh mục đầy đủ 42 phát hiện (`A-01` .. `A-42`)

### Nhóm 1 — `gateway/`

- **A-01 [Must fix] — ReDoS khóa GIL ~30 giây trong 3 rule WAF** ([xss.py](file:///C:/Study/HocKy6/PBL6/gateway/app/security/rules/xss.py#L51), [command_injection.py](file:///C:/Study/HocKy6/PBL6/gateway/app/security/rules/command_injection.py#L39-L51))
  - **What this is:** Ba regex `XSS-004`, `CMD-003`, `CMD-004` chạy qua từng cửa sổ 16 KB của body request.
  - **Problem:** `[^>]*` trong `XSS-004` và `[^\n;&|]*` / `[^\n|;&]+` trong `CMD-003`/`CMD-004` gây backtracking $O(N^2)$ khi lặp lại từ khóa mở đầu. Đo thực tế trên `RuleEngine.inspect_request`: 128 KB tốn **3,663.9 ms**, 120 KB tốn **3,812.2 ms**; ở giới hạn 1 MB (~66 cửa sổ), 1 POST giữ GIL của Uvicorn ~30 giây.
  - **Fix:** Đổi `XSS-004` từ `[^>]*` thành `[^<>]*` (khớp `XSS-002`) và giới hạn phần đệm của `CMD-003`/`CMD-004` (vd `{0,200}`).
  - **If we skip it:** Một request đơn lẻ làm treo toàn bộ WAF Gateway.

- **A-02 [Must fix] — Một header `SOAPAction` giả làm mù cả MLDetector và AnomalyDetector trên body JSON** ([protocol_detector.py](file:///C:/Study/HocKy6/PBL6/gateway/app/security/protocol_detector.py#L80-L335), [proxy.py](file:///C:/Study/HocKy6/PBL6/gateway/app/api/proxy.py#L192-L253))
  - **What this is:** Trích văn bản từ request XML/SOAP để đưa vào bộ trích đặc trưng 26-D.
  - **Problem:** Gắn thêm `SOAPAction: 1` vào request JSON POST làm phân loại thành `SOAP_XML`. Regex `re.findall(r">([^<>]+)<", raw_xml)` trả rỗng `""` cho JSON (và bỏ sót thuộc tính XML), làm `proxy.py:L192` truyền `ml_body = ""` cho cả ML lẫn Anomaly trong khi JSON gốc vẫn tới backend.
  - **Fix:** Chỉ thay `ml_body` bằng `extracted_text` khi `extracted_text` không rỗng (nếu rỗng fallback về `body_bytes`), và trích thêm giá trị thuộc tính XML.
  - **If we skip it:** Mất hoàn toàn tầng phát hiện AI chỉ bằng 1 header HTTP.

- **A-03 [Must fix] — Cắt ngắn JWT `[:32]` làm trùng mọi user và xoay cookie vượt `BOLA-002`** ([proxy.py](file:///C:/Study/HocKy6/PBL6/gateway/app/api/proxy.py#L759-L763), [bola_detector.py](file:///C:/Study/HocKy6/PBL6/gateway/app/security/bola_detector.py#L124-L145))
  - **What this is:** Tạo khóa `session_id` cho Rate Limiter và `BOLADetector`.
  - **Problem:** Mọi JWT HS256 chung 36 ký tự header đầu, nên `[:32]` cho cùng `session_id` với mọi user sau cùng NAT (4 user xem 1 đơn của mình bị chặn `BOLA-002`). Ngược lại, xoay `Cookie: session_id=<uuid>` mỗi request giữ `distinct_ids == 1` và vượt hoàn toàn `BOLA-002`.
  - **Fix:** Băm SHA-256 toàn bộ token (`[:16]`) thay vì cắt `[:32]`, và thêm bucket theo IP vào `BOLADetector`.
  - **If we skip it:** Người dùng chung IP bị khóa lẫn nhau còn bot đổi cookie quét ID thoải mái.

- **A-04 [Must fix] — `BOLADetector` chặn nhầm khách hàng xem sách công khai** ([bola_detector.py](file:///C:/Study/HocKy6/PBL6/gateway/app/security/bola_detector.py#L24-L56), [bola_detector.py](file:///C:/Study/HocKy6/PBL6/gateway/app/security/bola_detector.py#L145-L168))
  - **What this is:** Luật phát hiện quét ID ngang theo chuỗi đường dẫn có tham số số.
  - **Problem:** `_SKIP_COLLECTION_NAMES` không loại `books`, `categories`, `cart`, nên khách xem 4 cuốn sách liên tiếp trong 60 giây kích hoạt `BOLA-002` (điểm 87.3 >= 85.0) và nhận HTTP 403.
  - **Fix:** Loại trừ các collection danh mục công khai (`books`, `categories`, `products`, `items`, `cart`, `wishlist`, `rate`) hoặc chỉ áp BOLA lên tài nguyên riêng tư (`orders`, `users`, `accounts`, `invoices`, `profiles`, `payments`).
  - **If we skip it:** Khách hàng bình thường bị WAF chặn khi dạo cửa hàng Bookie.

- **A-05 [Must fix] — Bypass `MASS-001` (và `NoSQLi`) qua `application/x-www-form-urlencoded`** ([engine.py](file:///C:/Study/HocKy6/PBL6/gateway/app/security/engine.py#L227), [mass_assignment.py](file:///C:/Study/HocKy6/PBL6/gateway/app/security/rules/mass_assignment.py#L48-L76), [nosqli.py](file:///C:/Study/HocKy6/PBL6/gateway/app/security/rules/nosqli.py#L57))
  - **What this is:** Kiểm tra tên trường đặc quyền nhạy cảm trong body request.
  - **Problem:** `engine.py:L227` gắn `location_key="form_key:<k>"`, nhưng `mass_assignment.py:L76` và `nosqli.py:L57` chỉ khớp `"key:"`, nên 7/11 trường leo thang quyền gửi qua form POST bị bỏ lọt hoàn toàn.
  - **Fix:** Sửa điều kiện nhận `location_key.startswith(("key:", "form_key:"))` (kèm `ssrf.py:L46`).
  - **If we skip it:** Request form POST mang `permissions=all`, `wallet_balance=999999` đi qua không bị bắt rule.

- **A-06 [Must fix] — Blocking SQLite I/O và parse DLP đồng bộ trực tiếp trên asyncio event loop** ([dashboard.py](file:///C:/Study/HocKy6/PBL6/gateway/app/api/dashboard.py#L68-L131), [proxy.py](file:///C:/Study/HocKy6/PBL6/gateway/app/api/proxy.py#L72-L92), [proxy.py](file:///C:/Study/HocKy6/PBL6/gateway/app/api/proxy.py#L1247-L1252))
  - **What this is:** Truy vấn SQLite ở `/dashboard/stats`, `_resolve_active_waf_mode` và quét JSON DLP 512 KB.
  - **Problem:** Các thao tác đồng bộ này chạy thẳng trên event loop; khi SQLite WAL đang ghi hoặc response lớn, vòng poll dashboard 3s làm đứng mọi request proxy đang chạy.
  - **Fix:** Đưa truy vấn DB của `get_dashboard_stats`, cache miss `_resolve_active_waf_mode` (kèm lock chống stampede) và DLP response lớn sang `anyio.to_thread.run_sync`.
  - **If we skip it:** Latency proxy tăng vọt và đứng kết nối khi dashboard mở song song tải cao.

- **A-07 [Must fix] — Bỏ rơi sự kiện DLP outbound khi request đã có cảnh báo inbound** ([proxy.py](file:///C:/Study/HocKy6/PBL6/gateway/app/api/proxy.py#L1276-L1296))
  - **What this is:** Lưu `SecurityEvent(attack_type="EXCESSIVE_DATA_EXPOSURE")` khi response lộ secret.
  - **Problem:** Điều kiện `if detection_kwargs is None:` bỏ qua ghi DB mọi vụ DLP nếu trước đó request đã tạo `detection_kwargs` (ví dụ toàn bộ chế độ `MONITOR_ONLY` hoặc cảnh báo `SchemaValidator`).
  - **Fix:** Khi `detection_kwargs` đã có, lưu thêm `SecurityEvent` DLP riêng hoặc gộp `dlp_leaked_fields`/`dlp_redacted` vào `details_extra` và nâng mức risk/action tương ứng.
  - **If we skip it:** Rò rỉ credential ở chế độ monitor biến mất hoàn toàn khỏi lịch sử SOC.

- **A-08 [Should fix] — `/health/target` lộ lỗi/topology không xác thực & rò telemetry nội bộ khi tắt debug headers** ([health.py](file:///C:/Study/HocKy6/PBL6/gateway/app/api/health.py#L34-L74), [proxy.py](file:///C:/Study/HocKy6/PBL6/gateway/app/api/proxy.py#L793-L821), [proxy.py](file:///C:/Study/HocKy6/PBL6/gateway/app/api/proxy.py#L1184-L1273))
  - **What this is:** Endpoint `/health/target`, header `X-WAF-DLP-*` và body HTTP 429.
  - **Problem:** `/health/target` không cần admin auth, không cache, trả `target_url` + exception thô; ngay cả khi `expose_debug_headers=False`, DLP vẫn gắn header cảnh báo còn 429 vẫn trả `risk_score`/`matched_rules`/`client_ip`.
  - **Fix:** Yêu cầu `require_admin` (hoặc ẩn chi tiết + cache 5s) cho `/health/target` và bọc header DLP + field nội bộ 429 sau `settings.expose_debug_headers`.
  - **If we skip it:** Kẻ tấn công ẩn danh dò được cấu trúc nội bộ và khuếch đại request tới upstream.

### Nhóm 2 — `ml-engine/`

- **A-09 [Must fix] — Lệch đặc trưng 26-D giữa train và serve** ([extractor.py](file:///C:/Study/HocKy6/PBL6/ml-engine/features/extractor.py#L686-L759), [ml_detector.py](file:///C:/Study/HocKy6/PBL6/gateway/app/security/ml_detector.py#L66-L100), [normalizer.py](file:///C:/Study/HocKy6/PBL6/gateway/app/security/normalizer.py#L22-L70))
  - **What this is:** Chuỗi xử lý đầu vào trước khi gọi `extract_26_from_http`.
  - **Problem:** Train dùng dữ liệu thô, còn Gateway gọi `normalize_http_for_ml` trước (`InputNormalizer.normalize` giải mã trước 3 lớp URL/HTML và xóa `/*...*/`). Thực nghiệm live trên model v2: `encoding_layer_depth` tụt `2.0 -> 0.0`, query có comment lệch **9/26 đặc trưng** (IsolationForest tụt `100.0 -> 77.32`); `test_feature_parity.py` chỉ kiểm tra 17-D cũ.
  - **Fix:** Truyền HTTP thô vào `extract_26_from_http` cho `global_vec` (hoặc chuyển bước chuẩn hóa cần thiết vào `canonicalizer.py` rồi retrain), kèm test parity 26-D cho `predict_http`.
  - **If we skip it:** Mô hình nhận phân phối đặc trưng sai lệch trên mọi payload có mã hóa hoặc obfuscation comment.

- **A-10 [Must fix] — 3 test `ml-engine` đang fail và 1 test ghi đè report thật** ([test_anomaly_eval.py](file:///C:/Study/HocKy6/PBL6/ml-engine/tests/test_anomaly_eval.py#L85-L192), [test_train_rf.py](file:///C:/Study/HocKy6/PBL6/ml-engine/tests/test_train_rf.py#L174-L208))
  - **What this is:** Suite test SHA-256 / tương thích Gateway của `ml-engine` và test sinh report markdown.
  - **Problem:** Cả 3 test kiểm tra `.joblib` mà Gateway đã khóa fail-closed (`is_loaded=False`); `test_generate_markdown_report_structure` nhận `tmp_path` nhưng không truyền vào `generate_markdown_report`, ghi đè thẳng lên `docs/reports/anomaly_eval.md`.
  - **Fix:** Đổi mục tiêu 3 test sang `xgb_v2.ubj` / `iforest_v2.npz` (kèm assert `.joblib` bị từ chối) và truyền `output_path=tmp_path / "anomaly_eval.md"`.
  - **If we skip it:** `pytest ml-engine/tests/` hỏng sẵn và làm bẩn file git mỗi lần chạy.

- **A-11 [Must fix] — `joblib.load` chưa verify SHA-256 (CWE-502) và export `.joblib` dư** ([evaluate_anomaly.py](file:///C:/Study/HocKy6/PBL6/ml-engine/models/evaluate_anomaly.py#L179-L186), [train_defense_v2.py](file:///C:/Study/HocKy6/PBL6/ml-engine/models/train_defense_v2.py#L23-L416))
  - **What this is:** Tải và xuất artifact định dạng pickle/joblib trong `ml-engine/models/`.
  - **Problem:** `evaluate_anomaly.py:L185-186` gọi `joblib.load()` không kiểm tra SHA-256; `train_defense_v2.py:L415-416` xuất thêm `iforest_v2.joblib` không có caller nào dùng.
  - **Fix:** Xóa xuất `.joblib` + `import joblib` ở `train_defense_v2.py`; dọn hoặc chuyển `evaluate_anomaly.py` sang đọc `.ubj`/`.npz` đã kiểm SHA-256.
  - **If we skip it:** Vi phạm cam kết Zero-Pickle CWE-502 của dự án.

- **A-12 [Should fix] — Thiếu hoàn toàn test cho `health_server.py` và `train_defense_v2.py`** ([health_server.py](file:///C:/Study/HocKy6/PBL6/ml-engine/health_server.py), [train_defense_v2.py](file:///C:/Study/HocKy6/PBL6/ml-engine/models/train_defense_v2.py))
  - **What this is:** Sidecar chặn healthcheck Docker Compose và pipeline train/xuất v2 chính.
  - **Problem:** 0 test kiểm tra `verify_and_load_artifacts()` (hợp lệ + tamper SHA-256) và độ khớp điểm số của file `.npz` xuất ra so với sklearn `IsolationForest`.
  - **Fix:** Thêm unit test cho 2 module này trong `ml-engine/tests/`.
  - **If we skip it:** Lỗi ở Docker healthcheck hoặc export cây NPZ lọt thẳng ra runtime.

- **A-13 [Should fix] — Bỏ rơi body dạng `list`, tham số `headers`/`normalize` vô tác dụng và import hỏng ở CSIC benchmark** ([extractor.py](file:///C:/Study/HocKy6/PBL6/ml-engine/features/extractor.py#L120-L154), [extractor.py](file:///C:/Study/HocKy6/PBL6/ml-engine/features/extractor.py#L633-L692), [evaluate_csic2010.py](file:///C:/Study/HocKy6/PBL6/ml-engine/benchmarks/evaluate_csic2010.py#L45-L48))
  - **What this is:** `resolve_payload_text`, `extract_26_from_http`, và benchmark CSIC2010.
  - **Problem:** `resolve_payload_text` bỏ rơi body `list` (mảng JSON); `extract_26_from_http` nhận `headers` và `normalize` nhưng bỏ qua cả hai; `evaluate_csic2010.py:L46` import sai `normalize_http_for_ml` nên luôn ra `None`.
  - **Fix:** Serialize `list` bằng `json.dumps(body)`, xóa/nối đúng tham số bỏ qua, và xóa đoạn `try/except` hỏng trong `evaluate_csic2010.py`.
  - **If we skip it:** Body JSON dạng mảng cho đặc trưng rỗng và benchmark hiểu sai chuẩn hóa.

- **A-14 [Should fix] — Thiếu `ml-engine/requirements.txt`, cứng đường dẫn Windows và ~2,200 dòng v1 dư thừa** ([ml-engine/Dockerfile](file:///C:/Study/HocKy6/PBL6/ml-engine/Dockerfile#L17), [generate_notebooks.py](file:///C:/Study/HocKy6/PBL6/ml-engine/notebooks/generate_notebooks.py#L4), [ml-engine/artifacts/](file:///C:/Study/HocKy6/PBL6/ml-engine/artifacts))
  - **What this is:** Quản lý phụ thuộc, script tạo notebook, và tàn dư v1 17-D/40-D.
  - **Problem:** `ml-engine/README.md:L23` nhắc `requirements.txt` nhưng file không tồn tại; `generate_notebooks.py` cứng `C:\Study\HocKy6\PBL6`; 5 file v1 (`train_rf.py`, `train_iforest.py`, `evaluate.py`, `evaluate_anomaly.py`, `http_context.py`) và `FeatureNormalizer` không còn caller production, trong khi `__init__.py` chưa export hàm v2 (2 file `.joblib` tổng ~2.2 MB vẫn được `scripts/verify_docker_compose.py` giữ lại để kiểm tra).
  - **Fix:** Tạo `ml-engine/requirements.txt`, dùng `Path(__file__).resolve().parent`, lưu trữ/xóa mã v1 thừa (giữ nguyên 2 file `.joblib` cũ), và export API v2 trong `__init__.py`.
  - **If we skip it:** Khó tái lập môi trường train và dễ nhầm giữa API v1 và v2.

### Nhóm 3 — `dashboard/` & Gateway Telemetry

- **A-15 [Must fix] — BFF proxy không xác thực và dùng key fallback mặc định trên LAN `:3000`** ([route.ts](file:///C:/Study/HocKy6/PBL6/dashboard/src/app/api/gateway/%5B...path%5D/route.ts#L5-L108), [docker-compose.yml](file:///C:/Study/HocKy6/PBL6/docker-compose.yml#L101))
  - **What this is:** Route proxy `/api/gateway/[...path]` tự thêm `X-API-Key` phía server.
  - **Problem:** Không kiểm session hay `Origin` trên `POST`, mở cổng `3000` trên `0.0.0.0`, và fallback khóa mặc định cũ (`<retired-default-admin-key>`). Mọi host trên LAN hoặc CSRF đều gọi được `toggle-waf-mode` (`OFF`) và `reset-demo`.
  - **Fix:** Thêm xác thực operator phía server + kiểm tra `Origin`/`Host`, bỏ fallback secret (fail-closed HTTP 500), và khóa method theo từng endpoint.
  - **If we skip it:** WAF có thể bị tắt từ xa không cần khóa admin.

- **A-16 [Must fix] — Crash trắng trang khi `risk_score` null và lỗi nút Copy trên LAN HTTP** ([page.tsx](file:///C:/Study/HocKy6/PBL6/dashboard/src/app/page.tsx#L411), [dashboard.py](file:///C:/Study/HocKy6/PBL6/gateway/app/api/dashboard.py#L539), [LiveEventsTable.tsx](file:///C:/Study/HocKy6/PBL6/dashboard/src/components/events/LiveEventsTable.tsx#L59-L64), [PayloadEvidenceDrawer.tsx](file:///C:/Study/HocKy6/PBL6/dashboard/src/components/events/PayloadEvidenceDrawer.tsx#L36-L40))
  - **What this is:** Định dạng điểm rủi ro trong Kill Chain Sessions và chức năng Copy payload.
  - **Problem:** `/sessions` trả nguyên `ev.risk_score` (nullable trong DB), gọi `ev.risk_score.toFixed(1)` gây `TypeError` sập cả trang (chưa có `error.tsx`); trên HTTP LAN, `navigator.clipboard` không tồn tại gây crash khi bấm Copy.
  - **Fix:** Dùng `(ev.risk_score ?? 0).toFixed(1)` + `or 0.0` ở backend, bọc `navigator.clipboard?.writeText` kèm fallback, và thêm `error.tsx`.
  - **If we skip it:** Operator gặp trắng trang hoặc lỗi JS ngay trong các thao tác SOC cơ bản.

- **A-17 [Must fix] — Sai số liệu `/distribution`, `/stats` và lọc không khớp ở `/sessions`** ([dashboard.py](file:///C:/Study/HocKy6/PBL6/gateway/app/api/dashboard.py#L81-L91), [dashboard.py](file:///C:/Study/HocKy6/PBL6/gateway/app/api/dashboard.py#L304-L363), [dashboard.py](file:///C:/Study/HocKy6/PBL6/gateway/app/api/dashboard.py#L474-L517))
  - **What this is:** Ba API thống kê chính cho SOC Dashboard.
  - **Problem:** `/distribution` tính tổng toàn bộ attack rồi chỉ đếm 4 key cứng (bỏ rơi 8 họ như BOLA/SSRF/DLP/Rate-limit -> ra `0%`); `/stats` đếm trùng `MONITOR` rate-limit vào cả 2 cột và ước lượng sai `safe_requests`; `/sessions` lọc `total_events` theo `stage`/`client_ip` nhưng trả về `events` chưa lọc.
  - **Fix:** Tổng hợp động mọi `attack_type` ở `/distribution`, phân tách điều kiện đếm ở `/stats`, và áp cùng điều kiện lọc lên truy vấn `all_events` của `/sessions`.
  - **If we skip it:** Biểu đồ SOC hiển thị sai tỷ lệ tấn công và sai danh sách sự kiện theo giai đoạn.

- **A-18 [Should fix] — Polling race, thiếu debounce ở `sessionsIp` và xóa trắng màn hình khi lỗi mạng** ([page.tsx](file:///C:/Study/HocKy6/PBL6/dashboard/src/app/page.tsx#L88-L147), [page.tsx](file:///C:/Study/HocKy6/PBL6/dashboard/src/app/page.tsx#L336-L342))
  - **What this is:** Vòng polling 3 giây và thanh lọc IP ở `SOCDashboard`.
  - **Problem:** Thiếu `AbortController`/sequence guard nên response chậm ghi đè bộ lọc mới; `sessionsIp` gõ mỗi phím bắn 2 request và reset timer; khối `catch` gán mọi danh sách về `[]`, làm biểu đồ/bảng biến mất mỗi khi Gateway restart.
  - **Fix:** Dùng `AbortController`, debounce `sessionsIp` 300 ms, và giữ dữ liệu cũ + hiện banner lỗi khi fetch thất bại.
  - **If we skip it:** Giao diện nhấp nháy và mất dữ liệu tạm thời khi mạng/Gateway chập chờn.

- **A-19 [Should fix] — BFF `fetch` thiếu timeout, nhánh SSE/method chết và rò listener nhỏ ở React** ([route.ts](file:///C:/Study/HocKy6/PBL6/dashboard/src/app/api/gateway/%5B...path%5D/route.ts#L103-L154), [PayloadEvidenceDrawer.tsx](file:///C:/Study/HocKy6/PBL6/dashboard/src/components/events/PayloadEvidenceDrawer.tsx#L26-L39), [ThreatTimelineChart.tsx](file:///C:/Study/HocKy6/PBL6/dashboard/src/components/ThreatTimelineChart.tsx#L12-L31), [AttackDistributionChart.tsx](file:///C:/Study/HocKy6/PBL6/dashboard/src/components/AttackDistributionChart.tsx#L13-L25), [dashboard/Dockerfile](file:///C:/Study/HocKy6/PBL6/dashboard/Dockerfile#L16-L17))
  - **What this is:** Kết nối HTTP từ BFF, code dư trong component biểu đồ và cleanup effect React.
  - **Problem:** `fetch` BFF không có timeout (`AbortSignal.timeout`) dễ treo worker; nhánh SSE + `PUT`/`DELETE` chưa từng được gọi; `PayloadEvidenceDrawer` gắn listener `keydown` cả khi đóng và reset timer mỗi 3s; `Legend` & nhánh non-compact không dùng; `NEXT_PUBLIC_API_BASE_URL` dư trên client.
  - **Fix:** Gắn `AbortSignal.timeout(10_000)` (trả 504), xóa code/export chết và dọn cleanup `useEffect`/`useCallback`.
  - **If we skip it:** Gateway treo sẽ treo lây BFF và code UI mang nhiều nhánh chết.

- **A-20 [Should fix] — `dashboard/` có 0 test tự động** ([dashboard/package.json](file:///C:/Study/HocKy6/PBL6/dashboard/package.json#L5-L10))
  - **What this is:** Kiểm thử tự động cho toàn bộ tầng UI và BFF security boundary.
  - **Problem:** Không có test nào kiểm tra chặn path-traversal/whitelist/auth ở `route.ts` hay render `page.tsx`.
  - **Fix:** Bổ sung test nhẹ cho `route.ts` (whitelist, auth, fail-closed, timeout) và smoke test render component chính.
  - **If we skip it:** Hồi quy bảo mật ở BFF chỉ phát hiện khi triển khai.

### Nhóm 4 — `attack-lab/`

- **A-21 [Must fix] — CLI `--mode ai_agent` mặc định bỏ qua hoàn toàn DQN Advisor** ([runner.py](file:///C:/Study/HocKy6/PBL6/attack-lab/runner.py#L721), [runner.py](file:///C:/Study/HocKy6/PBL6/attack-lab/runner.py#L1203-L1208), [runner.py](file:///C:/Study/HocKy6/PBL6/attack-lab/runner.py#L1710-L1714))
  - **What this is:** Tham số `--model` mặc định khi chạy `runner.py`.
  - **Problem:** Parser đặt mặc định `--model` là file v1 `evasion_agent.pt`, làm `run_campaign()` tạo `DQNEvasionAdvisor` v1, trong khi `execute_endpoint_test()` dòng 721 chỉ gọi `PentestDQNAdvisor` v2 — kết quả CLI luôn chạy mà không có DQN (`selected_tech = None`).
  - **Fix:** Đổi mặc định `--model` trong `build_arg_parser()` thành `None` để tự nạp `pentest_dqn_v2.pt` (và dọn nhánh runtime v1 thừa).
  - **If we skip it:** Mọi lệnh CLI `--mode ai_agent` không hề dùng mô hình DQN đã train.

- **A-22 [Must fix] — Mặc định `-s/--surface` làm live OpenAPI recon không bao giờ chạy từ CLI** ([runner.py](file:///C:/Study/HocKy6/PBL6/attack-lab/runner.py#L1231-L1246), [runner.py](file:///C:/Study/HocKy6/PBL6/attack-lab/runner.py#L1706-L1709))
  - **What this is:** Chọn nguồn attack surface khi chạy `runner.py` từ dòng lệnh.
  - **Problem:** `--surface` mặc định luôn là `scenarios/attack_surface.json` nên nhánh `elif surface:` luôn thắng, chặn nhánh `APIReconAgent` (dòng 1235). Quét mục tiêu khác Bookie qua CLI vẫn bắn nhầm endpoint của Bookie.
  - **Fix:** Đổi mặc định `--surface` thành `None` trong parser, chỉ dùng `scenarios/attack_surface.json` khi recon live thất bại.
  - **If we skip it:** CLI không tự khám phá được target mới.

- **A-23 [Must fix] — HTML/DOM injection chưa escape trên trang lỗi 502 (:8081) và `showDetail()` (:8080)** ([web_ui.py](file:///C:/Study/HocKy6/PBL6/attack-lab/web_ui.py#L591-L594), [web_ui.py](file:///C:/Study/HocKy6/PBL6/attack-lab/web_ui.py#L1655-L1657))
  - **What this is:** Hiển thị URL lỗi ở intercept proxy và thông tin probe ở bảng Inspector.
  - **Problem:** Trang 502 chèn thẳng `upstream_url` + `exc` không `html.escape()`, còn `showDetail()` chèn thẳng `p.method`, `p.endpoint`, `p.verdict`, `p.transformation` vào `innerHTML` không qua `esc()`.
  - **Fix:** Bọc `html.escape()` ở Python và `esc(...)` cho mọi trường động trong `showDetail()`.
  - **If we skip it:** Quét/proxy qua target độc hại có thể chạy script trong trình duyệt của operator.

- **A-24 [Must fix] — Console + Proxy `:8080`/`:8081` không xác thực, lộ token bắt được và GET stream có side effect** ([web_ui.py](file:///C:/Study/HocKy6/PBL6/attack-lab/web_ui.py#L141-L178), [web_ui.py](file:///C:/Study/HocKy6/PBL6/attack-lab/web_ui.py#L479-L642), [traffic_capture.py](file:///C:/Study/HocKy6/PBL6/attack-lab/agent/traffic_capture.py#L74-L88))
  - **What this is:** Điểm vào điều khiển quét, proxy HTTP/WS và danh sách traffic bắt được.
  - **Problem:** Nếu bind LAN (`RED_WEB_HOST=0.0.0.0`), bất kỳ máy nào cũng trỏ proxy vào IP nội bộ (SSRF/open relay) và đọc plaintext cookie/Authorization qua `GET /api/capture/list`; ngay cả trên localhost, `GET /api/attack/stream` kích hoạt bắn request chỉ bằng một thẻ `<img>` hay request cross-origin.
  - **Fix:** Bổ sung `RED_API_KEY` bảo vệ `/api/*` + `capture_app`, ẩn giá trị `replay_headers` trong `/api/capture/list`, và kiểm tra `Origin` (hoặc chuyển khởi tạo stream sang `POST` lấy token ngắn hạn).
  - **If we skip it:** Mở console trên LAN thành relay mở và lộ credential đã bắt.

- **A-25 [Must fix] — `_AUTH_SESSIONS` không giới hạn, rò socket UDP DNS vĩnh viễn và open UDP responder** ([web_ui.py](file:///C:/Study/HocKy6/PBL6/attack-lab/web_ui.py#L72-L108), [web_ui.py](file:///C:/Study/HocKy6/PBL6/attack-lab/web_ui.py#L449-L673), [oob.py](file:///C:/Study/HocKy6/PBL6/attack-lab/agent/oob.py#L284-L288))
  - **What this is:** Bộ nhớ phiên console và bảng listener UDP DNS OOB theo `(host, port)`.
  - **Problem:** `_AUTH_SESSIONS` chỉ xóa lười theo TTL nên spam login làm phình RAM; `_get_dns_oob_server` bind socket + thread `0.0.0.0:<port>` vĩnh viễn theo mỗi `oob_dns_port` cho đến khi tắt process; và `DNSCallbackServer._handle()` trả lời mọi gói UDP kể cả domain chưa đăng ký.
  - **Fix:** Giới hạn số entry `_AUTH_SESSIONS` (vd 64), refcount/giới hạn + đóng listener rỗi trên `_DNS_OOB_SERVERS` (mặc định host `127.0.0.1` nếu không cấu hình), và chỉ phản hồi DNS khi `token is not None`.
  - **If we skip it:** Dễ cạn socket/thread khi đổi port nhiều lần và biến cổng 53 thành UDP responder mở.

- **A-26 [Must fix] — `_ADVISOR` dùng chung làm hỏng SSE song song, KPI nhảy lùi khi concurrency > 1 và thiếu feedback DQN ở CLI** ([web_ui.py](file:///C:/Study/HocKy6/PBL6/attack-lab/web_ui.py#L62-L1218), [pentest_advisor.py](file:///C:/Study/HocKy6/PBL6/attack-lab/agent/pentest_advisor.py#L60-L206), [runner.py](file:///C:/Study/HocKy6/PBL6/attack-lab/runner.py#L721-L753))
  - **What this is:** Quản lý `_session_bias` trên `PentestDQNAdvisor`, stream `concurrency > 1`, và mã hóa state 74-D trong CLI.
  - **Problem:** Một `_ADVISOR` toàn cục phục vụ mọi stream (`reset_session_bias()` ở stream mới xóa bias của stream đang chạy); ở `concurrency > 1`, buffer theo case làm snapshot `totals` nhảy lùi trên UI; còn `runner.py` luôn truyền `tried_action_ids=set()`, `consecutive_blocks=attempt` và không gọi `record_feedback()`.
  - **Fix:** Giữ weight đọc-chỉ trên `_ADVISOR` và truyền `session_bias` riêng mỗi stream/case; stamp `summary` lúc yield ở console; truyền đúng state và gọi `record_feedback()` dưới `advisor_lock` ở `runner.py`.
  - **If we skip it:** Các lần quét đồng thời phá xếp hạng DQN và số liệu UI chạy sai.

- **A-27 [Must fix] — Lọc campaign rỗng tự chạy nhầm toàn bộ họ khác và thiếu variant cho form/multipart-form** ([synthesizer.py](file:///C:/Study/HocKy6/PBL6/attack-lab/agent/synthesizer.py#L107-L206), [synthesizer.py](file:///C:/Study/HocKy6/PBL6/attack-lab/agent/synthesizer.py#L721-L727), [web_ui.py](file:///C:/Study/HocKy6/PBL6/attack-lab/web_ui.py#L360-L366))
  - **What this is:** `_filter_campaign()` và bảng `PAYLOAD_LIBRARY` trong synthesizer.
  - **Problem:** `_filter_campaign()` trả `matched if matched else cases`, làm chọn `campaign="xxe"` trên API không có XXE lại bắn nhầm SQLi/XSS; đồng thời `PAYLOAD_LIBRARY` thiếu key `form` và `multipart-form` nên `--payload-variants > 1` im lặng tụt về 1 variant với mọi form HTML crawl được.
  - **Fix:** Trả thẳng `matched` ở `_filter_campaign()` và cho `get_payload_variants()` fallback `form`/`multipart-form` sang `json`/`query`.
  - **If we skip it:** Chọn chiến dịch hẹp vẫn bắn lung tung, còn fuzz nhiều biến thể bỏ qua toàn bộ HTML form.

- **A-28 [Must fix] — Lệch 2 hàm build HTTP request, Blind/OOB ở Console rớt auth/retry và `LogicExploitEngine` quên token** ([runner.py](file:///C:/Study/HocKy6/PBL6/attack-lab/runner.py#L446-L526), [web_ui.py](file:///C:/Study/HocKy6/PBL6/attack-lab/web_ui.py#L243-L314), [web_ui.py](file:///C:/Study/HocKy6/PBL6/attack-lab/web_ui.py#L1098-L1186), [exploits.py](file:///C:/Study/HocKy6/PBL6/attack-lab/agent/exploits.py#L125-L380))
  - **What this is:** Đóng gói HTTP request giữa CLI/console, nhánh blind/OOB trong console và `run_logic_suite()`.
  - **Problem:** `_request_parts_for_payload` (`runner.py`) lệch `_build_http_request_parts` (`web_ui.py`) ở 4 điểm (gộp `extra_fields` sau làm đè payload, không URL-quote path param, gắn body cho GET, mặc định JSON thay vì query); blind/OOB/DNS-OOB trong `web_ui.py` gọi thẳng `client.request` nên rớt `replay_headers` + 401 refresh; `run_logic_suite()` chỉ truyền `token` cho `test_jwt()` và bỏ qua 4 bài logic còn lại (kèm tạo mới `httpx.Client` mỗi probe ở `_sync_request`).
  - **Fix:** Gộp thành 1 hàm `build_request_parts()` trong `agent/tools.py`, đưa blind/OOB qua `_request_with_auth_retry`, truyền `Authorization` cho cả 4 test logic và tái sử dụng 1 `httpx.Client`.
  - **If we skip it:** CLI và Console gửi request khác nhau, còn xác minh blind/OOB/logic sai lệch trên endpoint cần đăng nhập.

- **A-29 [Must fix] — Lỗi format log `%e`, rò handle SQLite khi exception và cộng biến đếm không lock** ([synthesizer.py](file:///C:/Study/HocKy6/PBL6/attack-lab/agent/synthesizer.py#L400), [web_ui.py](file:///C:/Study/HocKy6/PBL6/attack-lab/web_ui.py#L466-L468), [runner.py](file:///C:/Study/HocKy6/PBL6/attack-lab/runner.py#L1358), [runner.py](file:///C:/Study/HocKy6/PBL6/attack-lab/runner.py#L1546-L1559))
  - **What this is:** Log lỗi tải surface, đóng `RunStore` khi lỗi và đếm `_saved_count[0]`.
  - **Problem:** `synthesizer.py:L400` dùng `%e` cho đối tượng Exception gây `TypeError` ngay trong logger; `list_runs`/`update_run`/`save_run` không có `try/finally: store.close()`; `_saved_count[0] += 1` chạy từ thread pool không khóa.
  - **Fix:** Đổi `%e` -> `%s`, bọc `try/finally` cho `RunStore`, và khóa cập nhật `_saved_count[0]`.
  - **If we skip it:** File surface lỗi gây crash logger và lỗi DB khóa file `runs.db` trên Windows.

- **A-30 [Should fix] — God files ~2,000 dòng, trùng lặp crawler/fallback/v1, thiếu test & 12 lỗi `ruff`** ([web_ui.py](file:///C:/Study/HocKy6/PBL6/attack-lab/web_ui.py), [runner.py](file:///C:/Study/HocKy6/PBL6/attack-lab/runner.py), [recon.py](file:///C:/Study/HocKy6/PBL6/attack-lab/agent/recon.py#L746-L890), [tools.py](file:///C:/Study/HocKy6/PBL6/attack-lab/agent/tools.py#L731-L795), [planner.py](file:///C:/Study/HocKy6/PBL6/attack-lab/agent/planner.py))
  - **What this is:** Cấu trúc module, code trùng lặp giữa `recon.py`/`crawler.py`/`runner.py`, v1 RL thừa và 12 lỗi `ruff`.
  - **Problem:** `web_ui.py` (2,027L) và `runner.py` (1,996L) trộn quá nhiều việc; `discover_from_html()` (~145L) lặp `Crawler` và chưa dùng streaming 300 KB; `DEFAULT_TEST_CASES` lặp `FALLBACK_TEST_CASES`; `ToolRegistry`/`probe_websocket_sync`/v1 `DQNEvasionAdvisor` không còn caller runtime; thiếu test cho A-21..A-28; và `ruff check attack-lab/` đang có 12 lỗi (11 `E402` + 1 `I001`).
  - **Fix:** Dọn 12 lỗi `ruff`, tách HTML/JS + `capture_app` khỏi `web_ui.py`, cho `discover_from_html()` gọi `Crawler`, dùng chung `FALLBACK_TEST_CASES`, xóa `ToolRegistry`/`probe_websocket_sync`/nhánh runtime v1 và bổ sung test cho các lỗi vừa sửa.
  - **If we skip it:** CI lint đỏ mãi và lỗi cũ tiếp tục lặp lại giữa hai bản code song song.

### Nhóm 5 — `vulnerable-api/`

- **A-31 [Must fix] — File fixture 28.4 MB không dùng chứa email cá nhân và hash PBKDF2 bị commit + đưa vào Docker** ([render_demo_data.json](file:///C:/Study/HocKy6/PBL6/vulnerable-api/books/fixtures/render_demo_data.json), [vulnerable-api/Dockerfile](file:///C:/Study/HocKy6/PBL6/vulnerable-api/Dockerfile#L21))
  - **What this is:** File dump nằm trong `vulnerable-api/books/fixtures/`.
  - **Problem:** Có 0 tham chiếu qua `git grep render_demo_data`, chiếm 83% dung lượng `vulnerable-api/`, chứa 8 user kèm hash mật khẩu PBKDF2 và email cá nhân thật (`vcong@gmail.com`).
  - **Fix:** Xóa khỏi git (và thêm `books/fixtures/` vào `.dockerignore`).
  - **If we skip it:** Lộ thông tin cá nhân/hash và làm phình repo + Docker image thêm 28.4 MB.

- **A-32 [Must fix] — Container `vulnerable-api` sạch rỗng dữ liệu, thiếu `ping` và `subprocess.getoutput` không timeout** ([entrypoint.sh](file:///C:/Study/HocKy6/PBL6/vulnerable-api/entrypoint.sh#L15-L25), [vulnerable-api/Dockerfile](file:///C:/Study/HocKy6/PBL6/vulnerable-api/Dockerfile#L12-L25), [api_vulnerable.py](file:///C:/Study/HocKy6/PBL6/vulnerable-api/books/api_vulnerable.py#L248))
  - **What this is:** Môi trường khởi chạy Docker sạch và endpoint ping mẫu của Bookie.
  - **Problem:** `.dockerignore` bỏ `*.sqlite3` còn `entrypoint.sh` chỉ tạo `demo_admin` -> 0 sách, 0 đơn hàng (lỗi BOLA 404). `Dockerfile` không cài `iputils-ping` và `api_vulnerable.py:L248` dùng `subprocess.getoutput` không giới hạn thời gian.
  - **Fix:** Chạy `seed_fake_data` khi DB rỗng trong `entrypoint.sh`, cài `iputils-ping` vào `Dockerfile`, và thay `subprocess.getoutput` bằng `subprocess.run(..., shell=True, capture_output=True, text=True, timeout=5)`.
  - **If we skip it:** Chạy stack Docker sạch hỏng ngay các kịch bản test sách/đơn hàng và lệnh ping có thể treo thread.

- **A-33 [Must fix] — Trùng key JSON `"status"`, lỗi 500 ngoài ý muốn và phình `_VULNERABLE_REVIEWS`** ([api_vulnerable.py](file:///C:/Study/HocKy6/PBL6/vulnerable-api/books/api_vulnerable.py#L33-L432), [orders.py](file:///C:/Study/HocKy6/PBL6/vulnerable-api/books/views/orders.py#L89-L116), [vnpay.py](file:///C:/Study/HocKy6/PBL6/vulnerable-api/books/vnpay.py#L37-L50))
  - **What this is:** Các endpoint API mẫu và luồng thanh toán VNPay khi chạy lab.
  - **Problem:** Dòng 290/295 ghi đè key `"status"` trong response BOLA order; JSON dạng mảng/chuỗi làm crash `.get()` (500); thiếu `try/except` quanh `user.save()` ở `profile_update`; `VNP_HASH_KEY=None` làm `None.encode('utf-8')` crash 500; `_VULNERABLE_REVIEWS` phình vô hạn trong RAM.
  - **Fix:** Đổi key dòng 295 thành `"order_status"`, kiểm `isinstance(data, dict)`, bọc lỗi save/hash key rỗng và giới hạn độ dài `_VULNERABLE_REVIEWS`.
  - **If we skip it:** Scanner gửi JSON lạ gây 500 giả hoặc làm tăng RAM theo thời gian chạy.

- **A-34 [Should fix] — Thiếu test cho 4 endpoint Bookie, dependencies thừa và che lỗi `collectstatic`** ([test_vulnerable_api.py](file:///C:/Study/HocKy6/PBL6/vulnerable-api/books/test_vulnerable_api.py), [vulnerable-api/requirements.txt](file:///C:/Study/HocKy6/PBL6/vulnerable-api/requirements.txt), [vulnerable-api/Dockerfile](file:///C:/Study/HocKy6/PBL6/vulnerable-api/Dockerfile#L12-L26))
  - **What this is:** Bao phủ test endpoint mẫu và danh sách gói cài đặt Docker.
  - **Problem:** Chưa có test cho `vulnerable_order_detail`, `vulnerable_fetch_cover`, `vulnerable_profile_update`, `vulnerable_users_list`; `requirements.txt` giữ `Pillow`, `psycopg2`, `gunicorn`, `coverage` không import (kéo theo `build-essential` + `libpq-dev` vào runtime image); và `collectstatic || true` giấu lỗi build static.
  - **Fix:** Bổ sung smoke test 4 endpoint, dọn 4 package + build tool thừa, chốt phiên bản và bỏ `|| true` ở `collectstatic`.
  - **If we skip it:** Image nặng vô ích và lỗi static hay hồi quy endpoint không được phát hiện.

### Nhóm 6 — Gateway Perf/Lean + Docker / CI / `scripts/` / Docs

- **A-35 [Must fix] — `gateway/Dockerfile` thiếu `libgomp1`, `docker-compose.yml` cứng `APP_ENV=development` và rớt biến `.env.example`** ([gateway/Dockerfile](file:///C:/Study/HocKy6/PBL6/gateway/Dockerfile#L6-L23), [ml_detector.py](file:///C:/Study/HocKy6/PBL6/gateway/app/security/ml_detector.py#L25-L28), [docker-compose.yml](file:///C:/Study/HocKy6/PBL6/docker-compose.yml#L64-L78))
  - **What this is:** Cấu hình build Gateway và environment Compose.
  - **Problem:** `gateway/Dockerfile` thiếu `libgomp1` (không như `ml-engine/Dockerfile:L14`) và `ml_detector.py:L27` chỉ bắt `ImportError` nên thiếu thư viện sẽ sập app; `docker-compose.yml` cứng `APP_ENV=development` (bỏ qua guard production secret) và không truyền 6 biến WAF từ `.env.example`; `gateway/Dockerfile:L11-15` cài `.` trước `COPY . .` và chạy UID 1001 lên bind-mount `./data`.
  - **Fix:** Cài `libgomp1`, sửa `COPY . .` trước `pip install`, bắt lỗi tải native library trong `ml_detector.py`, đổi sang `${APP_ENV:-development}` và forward 6 biến WAF trong Compose.
  - **If we skip it:** Container Gateway lỗi khi nạp XGBoost và không thể chuyển cấu hình bảo mật qua `.env`.

- **A-36 [Must fix] — CI `--check` ghi đè file đang track và pipeline CI bỏ sót 272 test + 70 lỗi lint** ([ci.yml](file:///C:/Study/HocKy6/PBL6/.github/workflows/ci.yml#L31-L39), [verify_quality_gates.py](file:///C:/Study/HocKy6/PBL6/scripts/verify_quality_gates.py#L100-L101), [generate_reconciliation_matrix.py](file:///C:/Study/HocKy6/PBL6/scripts/generate_reconciliation_matrix.py#L405))
  - **What this is:** Bước quality gates và toàn bộ job `backend-checks` trong GitHub Actions.
  - **Problem:** `generate_reconciliation_matrix.py` bỏ qua cờ `--check` và ghi thẳng `OUT_MD.write_text(...)`; CI bỏ qua `attack-lab/tests/` (189 test), `vulnerable-api` (83 test), `ruff` cho `tests/` + `scripts/` (70 lỗi), và `docker compose config`.
  - **Fix:** Hỗ trợ `--check` thực sự (chỉ so sánh không ghi file), dọn `scripts/` và bổ sung các bước test/lint/compose vào CI.
  - **If we skip it:** Mọi lần chạy `verify_quality_gates.py` làm bẩn git và phần lớn test ngoài `gateway` không chạy trên CI.

- **A-37 [Must fix] — 1 script benchmark crash khi import và 4 script import sai `normalize_http_for_ml`** ([run_adversarial_benchmark_live_http.py](file:///C:/Study/HocKy6/PBL6/scripts/run_adversarial_benchmark_live_http.py#L55), [audit_csic2010_taxonomy.py](file:///C:/Study/HocKy6/PBL6/scripts/audit_csic2010_taxonomy.py#L43), [build_phase_e_augmentation.py](file:///C:/Study/HocKy6/PBL6/scripts/build_phase_e_augmentation.py#L55), [evaluate_phase_e_suites.py](file:///C:/Study/HocKy6/PBL6/scripts/evaluate_phase_e_suites.py#L73), [run_csic_tienda1_schema_experiment.py](file:///C:/Study/HocKy6/PBL6/scripts/run_csic_tienda1_schema_experiment.py#L43))
  - **What this is:** Các script đánh giá benchmark của PBL6.
  - **Problem:** `run_adversarial_benchmark_live_http.py:L55` import `_validate_cyber_range_target_url` không còn tồn tại nên chết ngay `ImportError`; 4 script còn lại import `normalize_http_for_ml` từ `features.canonicalizer` (nơi không có) nên rơi vào `except ImportError` thành `None` im lặng.
  - **Fix:** Thay import chết ở script live HTTP bằng validator nội bộ và sửa import `normalize_http_for_ml` (hoặc đồng bộ từ `canonicalizer.py`) cho 4 script.
  - **If we skip it:** Script live benchmark không chạy được và các số liệu benchmark bị lệch chuẩn hóa im lặng.

- **A-38 [Should fix] — Nút thắt hiệu năng & giới hạn bộ nhớ trên hot path của Gateway** ([protocol_detector.py](file:///C:/Study/HocKy6/PBL6/gateway/app/security/protocol_detector.py#L101-L177), [traffic.py](file:///C:/Study/HocKy6/PBL6/gateway/app/services/traffic.py#L132), [proxy.py](file:///C:/Study/HocKy6/PBL6/gateway/app/api/proxy.py#L292-L420), [services/proxy.py](file:///C:/Study/HocKy6/PBL6/gateway/app/services/proxy.py#L108-L116), [models.py](file:///C:/Study/HocKy6/PBL6/gateway/app/db/models.py#L14-L61), [normalizer.py](file:///C:/Study/HocKy6/PBL6/gateway/app/security/normalizer.py#L40-L68), [main.py](file:///C:/Study/HocKy6/PBL6/gateway/app/main.py#L83))
  - **What this is:** Xử lý JSON POST, hàng đợi log SQLite, đọc response upstream, cleanup nền và biên dịch regex.
  - **Problem:** 6 lần `json.loads()` mỗi POST JSON (`record_traffic` còn decode+redact rồi vứt kết quả); `_persist_background_logs` follower giữ chung threadpool AnyIO 40 thread; `ProxyService.forward` đọc full `upstream_response.content` vào RAM không giới hạn; bảng SQLite thiếu cơ chế pruning; `normalizer.py` biên dịch lại 4 regex 15–40 lần/request; `get_rate_limiter` lấy lock dư; `periodic_rate_limiter_cleanup` quét trên event loop.
  - **Fix:** Tính thẳng `sha256(body_bytes)` trong `record_traffic`, bỏ flatten dư ở `_extract_rest`, dùng 1 thread writer riêng với bounded queue cho SQLite, giới hạn kích thước buffer response + cắt log SQLite định kỳ, pre-compile regex trong `normalizer.py`, giảm lock dư và offload cleanup sang worker thread.
  - **If we skip it:** Tải song song lớn hoặc file tải về lớn gây nghẽn threadpool, tăng latency và phình RAM/DB.

- **A-39 [Should fix] — Bất nhất chế độ `WAF_MODE=OFF`, double-count `RATE_LIMIT`, 429 trên asset tĩnh và substring FP trong `rate_limiter`** ([proxy.py](file:///C:/Study/HocKy6/PBL6/gateway/app/api/proxy.py#L886-L1046), [proxy.py](file:///C:/Study/HocKy6/PBL6/gateway/app/api/proxy.py#L1168-L1384), [rate_limiter.py](file:///C:/Study/HocKy6/PBL6/gateway/app/security/rate_limiter.py#L82-L91))
  - **What this is:** Thực thi các chế độ WAF và phân loại scope rate limit theo path.
  - **Problem:** Khi `WAF_MODE=OFF` vẫn chạy toàn bộ AI/Rule inspection và ghi `SecurityEvent`; nhánh risk `RATE_LIMIT` gọi lại `check_rate_limit()` lần thứ 2 cho cùng 1 request (kể cả khi `rate_limit_enabled=False`); `_static_asset_passthrough` vẫn trả 429 ở `MONITOR_ONLY`; `resolve_scope` khớp substring thô làm `/authors/`, `/books/shipping`, `/profiles/` bị ép limit thấp.
  - **Fix:** Bypass inspection khi `WAF_MODE=OFF`, không double-count trong `RATE_LIMIT`, tôn trọng `MONITOR_ONLY` ở static passthrough, và khớp theo path segment trong `resolve_scope`.
  - **If we skip it:** Chế độ `OFF`/`MONITOR_ONLY` hành xử sai kỳ vọng và nhiều route bình thường bị limit oan.

- **A-40 [Should fix] — God function `proxy_endpoint` (680 dòng) và mã/cấu hình chết đã kiểm chứng trong `gateway/`** ([proxy.py](file:///C:/Study/HocKy6/PBL6/gateway/app/api/proxy.py#L474-L1343), [config.py](file:///C:/Study/HocKy6/PBL6/gateway/app/core/config.py#L23-L39), [common.py](file:///C:/Study/HocKy6/PBL6/gateway/app/schemas/common.py), [errors.py](file:///C:/Study/HocKy6/PBL6/gateway/app/core/errors.py#L11-L35), [schema_validator.py](file:///C:/Study/HocKy6/PBL6/gateway/app/security/schema_validator.py#L887-L918), [ml_detector.py](file:///C:/Study/HocKy6/PBL6/gateway/app/security/ml_detector.py#L334-L592), [anomaly.py](file:///C:/Study/HocKy6/PBL6/gateway/app/security/anomaly.py#L125-L167), [dashboard.py](file:///C:/Study/HocKy6/PBL6/gateway/app/api/dashboard.py#L366-L404))
  - **What this is:** Độ phình của `gateway/app/api/proxy.py` (1,421L) và các lớp/hàm không có caller toàn repo.
  - **Problem:** `proxy.py` nhúng template HTML 175L + lặp builder 403/429; `schemas/common.py`, `AppException`, `allowed_hosts`, `max_body_log_bytes`, `refresh_spec_from_target` có 0 caller; `ml_detector.py` và `anomaly.py` lặp ~50L verify SHA-256 + `ml_detector.py:L590-592` gọi `np.asarray` ngay trong nhánh `np is None`; `dashboard.py:L366,404` lặp `Depends(require_admin)`.
  - **Fix:** Tách template/response helper khỏi `proxy.py`, gom helper SHA-256 chung cho ML & Anomaly, sửa nhánh `np is None`, và xóa các symbol/config chết đã xác nhận.
  - **If we skip it:** Bảo trì `proxy.py` nặng nề và nhánh fallback không có `numpy` bị lỗi runtime.

- **A-41 [Should fix] — Rác & trùng lặp lớn trong `scripts/` (39/43 không tham chiếu, 70 lỗi ruff) và thư mục rỗng** ([scripts/](file:///C:/Study/HocKy6/PBL6/scripts), [verify_docker_compose.py](file:///C:/Study/HocKy6/PBL6/scripts/verify_docker_compose.py), [test_curl_postman_scenarios.py](file:///C:/Study/HocKy6/PBL6/scripts/test_curl_postman_scenarios.py))
  - **What this is:** 43 script (~24.3k LOC) và các thư mục rỗng (`shared/`, `docker/`, `config/`, `scratch/`).
  - **Problem:** 5 script builder DOCX/PPTX (~8,694 LOC) cần gom gọn; `verify_phase1/2_live.py` còn test Juice Shop; `generate_1000_dataset.py` trùng `generate_benchmark_dataset.py`; `verify_docker_compose.py` chỉ kiểm 3/4 dịch vụ, vẫn tìm `.joblib` cũ và luôn ghi `"VERIFIED 100% PASS"`; `test_curl_postman_scenarios.py` gửi sai tên key JSON (`review_text`/`target`); 7 script cứng đường dẫn `C:\Study\...`; 70 lỗi ruff trong `scripts/`.
  - **Fix:** Gom 5 script DOCX/PPTX vào `scripts/docs_gen/` + README ngắn (giữ nguyên `build_pbl6_report_docx_chuanhoa.py`, `verify_quality_gates.py`, `generate_reconciliation_matrix.py`), cập nhật `verify_docker_compose.py` + `test_curl_postman_scenarios.py`, sửa 70 lỗi `ruff` & đường dẫn cứng trên các script giữ lại, và xóa script trùng/Juice Shop cũ.
  - **If we skip it:** Khối script ngày càng khó phân biệt phần dùng thật và phần rác cũ.

- **A-42 [Nice to have] — Đồng bộ tài liệu & packaging bị trôi (`README.md`, `Makefile`, `pyproject.toml`, `scripts/README.md`, `AGENTS.md`)** ([README.md](file:///C:/Study/HocKy6/PBL6/README.md#L4-L98), [Makefile](file:///C:/Study/HocKy6/PBL6/Makefile#L16-L23), [pyproject.toml](file:///C:/Study/HocKy6/PBL6/gateway/pyproject.toml#L9-L11))
  - **What this is:** Tài liệu hướng dẫn, `Makefile` và cấu hình gói Python của Gateway.
  - **Problem:** `README.md` chỉ nhầm sang `planner.py`, route `/arena` không tồn tại và lệch `28` vs `16 signatures`; `attack-lab/README.md`, `ml-engine/README.md`, `scripts/README.md` và `AGENTS.md` nêu file/lệnh cũ không tồn tại; `Makefile` chỉ lint/test mỗi `gateway/`; `gateway/pyproject.toml` trỏ tới `readme = "README.md"` không có (gây `SetuptoolsWarning`).
  - **Fix:** Cập nhật toàn bộ README/AGENTS/Makefile khớp code sau fix và tạo hoặc bỏ `readme =` trong `gateway/pyproject.toml`.
  - **If we skip it:** Người chấm/người mới chạy theo tài liệu sẽ gõ nhầm lệnh hoặc gặp 404.

---

## 3. Kết luận & Phạm vi chưa kiểm tra

- **Verdict:** Cần xử lý dứt điểm các nhóm nghiêm trọng **A-01..A-12, A-15..A-17, A-21..A-29, A-31..A-33, A-35..A-37** trước khi đóng băng bản nộp.
- **Tiềm năng tinh gọn (Lean):** Có thể cắt giảm **~3,500 dòng** (~2,200L v1 `ml-engine` + ~400L code/config chết `gateway` + ~350–800L trùng lặp/v1 `attack-lab` + script Juice Shop cũ) + gom **5 script DOCX/PPTX (~8,694 dòng)** vào `scripts/docs_gen/`, xóa **28.4 MB** fixture `render_demo_data.json`, và **-5 dependency thừa**.
- **Không kiểm tra trong lượt audit này:** Chưa chạy `docker compose build` thật; chưa chạy `pytest`/`npm run build` trong phiên audit này để giữ read-only (vì `gateway/tests/conftest.py` tạo lại DB test và `test_anomaly_eval.py` ghi đè file trong repo); chưa đọc chi tiết JSON bên trong 2 file `.ipynb` và toàn bộ thân `train_pentest_dqn.py`. Các số liệu ReDoS, lệch 26-D, `ImportError` và 83/83 test Django đã được xác minh trực tiếp bằng công cụ.

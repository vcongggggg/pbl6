# Attack Lab Component (Local Security Testing)

Thư mục `attack-lab/` chịu trách nhiệm cung cấp các kịch bản tấn công (attack scenarios) và công cụ tự động hóa gửi request phục vụ kiểm thử, đo đạc và demo phòng thủ an ninh mạng trong môi trường Lab.

## Cấu trúc thư mục:
```text
attack-lab/
├── agent/
│   ├── recon.py                 # Task 10.1: OpenAPI reconnaissance
│   ├── planner.py               # Task 10.2: offline planner
│   ├── tools.py                 # Task 10.3: HttpDispatcher, AuthSession & SqlmapApiWrapper
│   ├── evasion.py               # Task 10.3: Semantic tamper & EvasionEngine
│   ├── oob.py                   # Blind / OOB HTTP + DNS callback server
│   ├── crawler.py               # Crawler da trang (link/form/JS, cùng host)
│   └── store.py                 # RunStore: lưu trữ campaign (SQLite) + resume
├── environment/
│   ├── actions.py               # Stable discrete action vocabulary
│   ├── attack_graph.py          # Graph from attack_surface.json
│   └── env.py                   # State machine and reward adapter
├── scenarios/
│   ├── sqli.json               # Kịch bản SQL Injection
│   ├── xss.json                # Kịch bản Cross-Site Scripting
│   ├── traversal.json          # Kịch bản Path Traversal
│   ├── command_injection.json  # Kịch bản Command Injection
│   ├── brute_force.json        # Kịch bản dò quét xác thực
│   ├── api_abuse.json          # Kịch bản gửi request tần suất cao
│   └── obfuscated.json         # Kịch bản payload biến đổi / mã hóa
├── campaigns/                  # Kịch bản chuỗi tấn công tổng hợp
├── models/                     # Pentest Dueling Double-DQN (74-D/36-A: pentest_dqn_v2.pt + .npz)
├── tests/                      # Unit test (pytest attack-lab/tests/)
├── runner.py                   # CLI tool thực thi gửi request tự động
├── web_ui.py                   # Console web (FastAPI + SSE stream; fail-closed RED_API_KEY khi bind non-loopback)
├── web_ui_capture.py           # Capture stream & HAR helpers cho web console
└── web_ui_html.py              # Template HTML console web
```

## Task 10.2 — Attack Graph Environment

`agent/planner.py` reads the Task 10.1 `attack_surface.json` (or a ReconReport
dictionary) and returns endpoint/action candidates. `environment/` defines the
stable discrete action indices and a fixed-width observation for the future
PyTorch agent: 17 episode/endpoint/telemetry features, one-hot
vulnerability-family features, and a 14-entry action-availability mask.
Candidates expose a phase and named transformation descriptor. The environment
is offline: it does not build payloads or send
requests. The authorized campaign runner supplies normalized response
telemetry to `AttackEnvironment.step()`.

Reward contract: HTTP 403 gives `-1`; `+10` requires explicit
`confirmed_bypass: true` telemetry. Any other response, including other 2xx or
4xx statuses, is not treated as a bypass. Planning-only steps without response
telemetry return `0`.
A contradictory `403` plus `confirmed_bypass: true` record is rejected.

```python
import sys
from pathlib import Path

sys.path.insert(0, str(Path("attack-lab").resolve()))
from agent.planner import AttackPlanner

planner = AttackPlanner("attack-lab/scenarios/attack_surface.json")
plan = planner.reset()
candidate = plan["candidates"][0]
next_plan = planner.step(candidate["action_id"], {"status_code": 403})
```

The `attack-lab` directory has a hyphen, so add it to `sys.path` (or
`PYTHONPATH`) and import `agent.planner`; it cannot itself be a Python package
name.

## Task 10.3 — Tool-Augmented Evasion Engine

`agent/tools.py` và `agent/evasion.py` triển khai công cụ kiểm thử động (DAST) và cơ chế biến dị payload thích ứng (Adaptive Mutation) khi bị WAF chặn (HTTP 403):

- **HttpDispatcher (`agent/tools.py`)**:
  - Gửi request HTTP an toàn qua WAF Gateway (`http://localhost:8000`).
  - Hỗ trợ rate limiting, retry tự động với backoff.
  - Bóc tách WAF telemetry headers: `X-WAF-Action`, `X-WAF-Risk-Score`, `X-WAF-ML-Type`, `X-Request-ID` và response body JSON.
- **SqlmapApiWrapper (`agent/tools.py`)**:
  - Tương tác với REST API của `sqlmapapi.py` (tạo task, cấu hình options, khởi chạy scan, lấy log và kết quả phát hiện).
- **EvasionEngine & Tamper Catalog (`agent/evasion.py`)**:
  - Cung cấp tập luật biến dị bảo toàn ngữ nghĩa (Semantic-Preserving Tamper Mutations) cho các họ tấn công chính (xem `TAMPER_CATALOG` trong `agent/evasion.py`):
    - **SQLi**: `inline_comment`, `case_randomize`, `double_url_encode`, `between_operator`, `versioned_comment`, `hpp_query_pollution`, `sqli_scientific_float`, `sqli_char_chr_concat`.
    - **XSS**: `case_randomize`, `event_handler`, `double_url_encode`, `html_entity_encoding`, `xss_json_unicode_escape`, `xss_svg_mathml_onbegin`.
    - **Path Traversal**: `double_url_encode`, `nested_traversal`, `backslash_substitute`, `null_byte_extension`, `path_overlong_mixed_slash`.
    - **Command Injection**: `whitespace_ifs`, `quote_concatenation`, `subshell`, `cmd_dollar_at_split`, `cmd_wildcard_glob`.
  - Biến dị đơn `mutate(payload, family, technique=None)` trả về `(mutated_payload, technique_dùng)`; ghép chuỗi `mutate_chained(payload, family, techniques)` áp dụng tuần tự nhiều kỹ thuật. Vòng lặp thích ứng đa vòng gửi request thật qua `HttpDispatcher` là `adaptive_evasion_round(method, path, param_name, baseline_payload, family, ...)` (alias `evade = adaptive_evasion_round`); nó trả về dict telemetry, không nhận các kwarg `endpoint` / `attack_type` / `original_payload` và không có thuộc tính `.success` / `.rounds_attempted` / `.final_payload`.

```python
import sys
from pathlib import Path

sys.path.insert(0, str(Path("attack-lab").resolve()))
from agent.tools import HttpDispatcher
from agent.evasion import EvasionEngine

dispatcher = HttpDispatcher(base_url="http://localhost:8000")
engine = EvasionEngine(dispatcher=dispatcher, max_attempts=4)

# Biến dị đơn: mutate() trả về (payload_mới, kỹ_thuật_đã_dùng)
mutated, technique = engine.mutate(
    "' UNION SELECT 1, @@version -- ", family="sqli"
)
print(f"Kỹ thuật: {technique}")
print(f"Payload sau biến dị: {mutated}")

# Ghép chuỗi nhiều kỹ thuật: mutate_chained() trả về (payload_mới, "a+b+c")
chained, chain = engine.mutate_chained(
    "' UNION SELECT 1, @@version -- ",
    family="sqli",
    techniques=["inline_comment", "case_randomize", "double_url_encode"],
)
print(f"Chuỗi kỹ thuật: {chain}")
print(f"Payload sau chuỗi biến dị: {chained}")
```

## Task 10.4 — Red Team CLI Runner & AI Campaign Orchestrator

`runner.py` là công cụ dòng lệnh (CLI Runner) điều phối các chiến dịch kiểm thử bảo mật tự động và đánh giá độ bền đối kháng (Adversarial Robustness) của WAF Gateway. Module tích hợp trinh sát bề mặt OpenAPI, môi trường Attack Graph, mô hình Deep RL Dueling Double-DQN (`models/pentest_dqn_v2.pt` / NPZ fallback `pentest_dqn_v2.npz`) và bộ luật biến dị bảo toàn ngữ nghĩa (`agent/evasion.py`).

### 1. Cú pháp & Cờ lệnh CLI (`python attack-lab/runner.py`)

| Cờ lệnh (Flag) | Viết tắt | Mặc định | Mô tả chi tiết |
| :--- | :---: | :---: | :--- |
| `--mode` | `-m` | `ai_agent` | Chế độ thực thi: `ai_agent` (né tránh thích ứng đa vòng bằng DQN/Tamper), `replay` (chạy lại 1 vòng với payload gốc), `live` (bắn trực tiếp vào Gateway). |
| `--campaign` | `-c` | `all` | Phân loại tấn công: `sqli`, `xss`, `traversal`, `cmd`, `ssrf`, `bola`, `mass_assignment`, `data_exposure`, `ssti`, `xxe`, `upload`, `brute`, hoặc `all`. |
| `--target` | `-t` | `http://localhost:8000` | URL Gateway WAF (đường dẫn proxy an toàn). |
| `--max-rounds` | `-r` | `4` | Số vòng thử đột biến tối đa cho mỗi endpoint khi bị chặn 403. |
| `--output` | `-o` | `attack-lab/artifacts/campaign_report.json` | Đường dẫn file JSON xuất kết quả đo lường chi tiết. |
| `--dry-run` | `-d` | `False` | Cờ chạy mô phỏng cục bộ không mở kết nối socket mạng (phục vụ CI/CD và offline testing). |
| `--quiet` | `-q` | `False` | Tắt bảng hiển thị terminal đẹp mắt (chỉ xuất JSON report). |
| `--surface` | `-s` | `None` | Đường dẫn file đặc tả bề mặt tấn công sau trinh sát (mặc định `None` để chạy live `APIReconAgent`). |
| `--model` | | `None` (`attack-lab/models/pentest_dqn_v2.pt`) | Đường dẫn checkpoint mô hình Pentest Dueling Double-DQN (tự fallback sang `pentest_dqn_v2.npz` nếu thiếu PyTorch). |
| `--auth-login` | | `None` | Đường dẫn endpoint login (vd `/api/v1/vulnerable/auth/login/`); kèm `--auth-user`/`--auth-pass` để login trước campaign. |
| `--auth-user` / `--auth-pass` | | `None` | Tài khoản / mật khẩu login trước campaign. |
| `--auth-token` | | `None` | Token tĩnh (Bearer) dùng cho mọi request, không cần login. |
| `--payload-variants` | | `3` | Số biến thể payload tối đa cho mỗi (endpoint, param, family) lấy từ thư viện payload (1 = chỉ baseline). |
| `--sqlmap` | | `False` | Quét sâu các case SQLi bằng sqlmapapi daemon (cần chạy `sqlmapapi -s` trước; daemon không chạy thì chỉ cảnh báo). |
| `--sqlmap-url` / `--sqlmap-max-cases` / `--sqlmap-timeout` | | `http://127.0.0.1:8775` / `3` / `60` | URL daemon, số case SQLi tối đa, timeout mỗi scan (giây). |
| `--sqlmap-user` / `--sqlmap-password` | | `None` / `None` | Username/password Basic auth của sqlmapapi daemon (sqlmap bản mới bắt buộc). |
| `--crawl` | | `False` | Bổ sung trinh sát bằng crawler (link/form/JS cùng host). |
| `--crawl-max-pages` / `--crawl-max-depth` | | `20` / `2` | Số trang tối đa / độ sâu tối đa của crawler. |
| `--concurrency` | | `1` | Số case chạy song song (thread pool, tối đa 10; 1 = tuần tự). |
| `--retries` / `--retry-backoff` | | `0` / `0.5` | Số lần gửi lại mỗi request khi lỗi mạng hoặc 429/5xx; độ trễ cơ sở backoff (giây, tối đa 5s/lần). |
| `--resume` | | `None` | Resume run cũ: chạy tiếp chỉ các case chưa có kết quả (vd `--resume a1b2c3d4e5f6`). |
| `--list-runs` | | `False` | Liệt kê các run đã lưu trong store rồi thoát. |
| `--oob-dns-domain` | | `None` | Bật DNS OOB: domain dùng cho probe (vd `oob.example.com`) — cần NS record trỏ về máy chạy listener. |
| `--oob-dns-port` / `--oob-dns-host` | | `53` / `127.0.0.1` | Cổng UDP / địa chỉ bind của DNS OOB listener (53 cần quyền root/admin; test dùng cổng cao). |

### 2. Các ví dụ chạy phổ biến

#### Chạy mô phỏng kiểm thử nhanh (Dry-run mode, toàn bộ 4 họ tấn công):
```bash
python attack-lab/runner.py --dry-run
```

#### Chạy chiến dịch SQL Injection đối kháng trực tiếp WAF Gateway:
```bash
python attack-lab/runner.py --mode ai_agent --campaign sqli --target http://localhost:8000 --max-rounds 4
```

#### Chạy chế độ Replay để đo lường tỷ lệ phát hiện Baseline của WAF:
```bash
python attack-lab/runner.py --mode replay --campaign all --output attack-lab/artifacts/baseline_replay.json
```

#### Chạy kiểm thử tự động trong CI/CD không in bảng terminal:
```bash
python attack-lab/runner.py --dry-run --campaign all --quiet --output artifacts/ci_report.json
```

### 3. Tích hợp Python API (`run_campaign`)

Script tự động hóa hoặc ứng dụng Python tích hợp có thể trực tiếp import và gọi hàm `run_campaign()`:

```python
import sys
from pathlib import Path

sys.path.insert(0, str(Path("attack-lab").resolve()))
from runner import run_campaign

# Thực thi chiến dịch và nhận kết quả cấu trúc
report = run_campaign(
    mode="ai_agent",
    campaign="sqli",
    target="http://localhost:8000",
    max_rounds=4,
    dry_run=False,
    quiet=True
)

summary = report["summary"]
print(f"Tổng số request: {summary['total_requests']}")
print(f"Số request bị chặn: {summary['blocked_count']}")
print(f"Tỷ lệ bypass: {summary['bypass_rate_pct']}%")
print(f"Threat Score trung bình: {summary['avg_threat_score']} / 100")
```

### 4. Quy chuẩn Thang đo & Báo cáo Telemetry
- **Thang đo Threat Score:** Tuân thủ quy tắc chuẩn toàn hệ thống `0 - 100` (theo `AGENTS.md`).
- **Telemetry mỗi vòng (Round Telemetry):** `round`, `technique`, `payload`, `status_code`, `is_blocked`, `threat_score`, `latency_ms`, `confirmed_bypass`.

### 5. Tính năng đã nối vào luồng chạy chính (runner + web console)

- **Ghép chuỗi biến đổi (Chaining):** `EvasionEngine.mutate_chained()` / `chain_mutations()` đã nối vào `runner.py` (`execute_endpoint_test`) và `web_ui.py` (`/api/attack/stream`). Mặc định `auto`: khi bị chặn liên tiếp >= 2 lần (hoặc hết kỹ thuật đơn) thì thử chuỗi 3 kỹ thuật đầu catalog (vd: `inline_comment+case_randomize+double_url_encode`); kỹ thuật thắng ghi dạng `a+b+c` trong report. Tắt bằng `--chain off` / chọn `Off` trên console.
- **Stealth (xoay UA / jitter / XFF):** `HttpDispatcher` nhận `rotate_ua` (xoay User-Agent từ pool trình duyệt thật, seed được để lặp lại), `jitter=(min, max)` giây (trễ ngẫu nhiên trước mỗi request), `xff_rotate` (xoay header `X-Forwarded-For` bằng IP riêng ngẫu nhiên, chỉ lab). UA thực tế đã gửi ghi trong `DispatchResult.user_agent` và round telemetry. CLI: `--rotate-ua --jitter-ms 50-300 --xff-rotate`; console: checkbox Xoay User-Agent / X-Forwarded-For + ô Jitter.
- **Kiểm chứng mù / ngoại băng (Blind / OOB):** module mới `agent/oob.py`.
  - Time-based blind: `BlindVerifier` đo latency baseline (trung vị) rồi gửi payload `SLEEP`/`pg_sleep`, kết luận bằng `time_based_verdict()` (ngưỡng `delay - margin`). CLI `--blind --blind-delay 2`; console checkbox Time-based blind. Kết quả vào `result["blind_verification"]` + event SSE `blind`.
  - OOB: `OOBCallbackServer` (HTTP server nhỏ trên 127.0.0.1, token riêng mỗi case) + probe SSRF qua `/books/fetch-cover/?url=<callback>`; hit được poll tối đa `--oob-timeout` giây. CLI `--oob`; console checkbox OOB callback. Kết quả vào `result["oob"]` + event SSE `oob`. Console: listener blind/oob hiển thị ở inspector + dòng tóm tắt trong bảng probe + kết quả vào `blind_oob` khi Export JSON/Markdown.
- **Xác thực & Logic nghiệp vụ:** `LogicExploitEngine` mở rộng thêm `test_jwt` (no-token / sai chữ ký / `alg=none` / hết hạn, đối chiếu baseline), `test_csrf`, `test_price_manipulation` (echo giá giả = server tôn trọng giá client), `test_mass_assignment` (leo thang `is_staff`/`role`), cộng `run_race_condition` đã có; gom lại bằng `run_logic_suite()`. Logic probe đi qua cùng tiền tố proxy với luồng chính (`proxy_prefix="/api/proxy"` khi bắn qua Gateway, `""` khi bắn thẳng API gốc). CLI: `--logic --logic-tests jwt,csrf,race,price,mass_assignment --logic-token <jwt> --logic-csrf-token <csrf> --logic-concurrency 10` (kết quả vào `report["logic_tests"]`); console: `POST /api/logic/run` + nút Run Logic (chọn method GET/POST/PUT/PATCH — csrf/race/price/mass chỉ chạy trên method thay đổi trạng thái; ô proxy_prefix mặc định `/api/proxy`, để trống khi bắn thẳng API gốc).
- **PoC curl:** `PoCGenerator.generate_curl_command()` (quoting `shlex`, khớp ngữ nghĩa bản Python cho cả 7 request_type (query/form/json/path/xml/graphql/multipart/multipart-form); multipart upload đi qua stdin pipe (`printf %s '<nội dung>' | curl -F "file=@-;filename=..."`, không dùng `=<nội dung>` vì curl hiểu `<` là đường dẫn file trên đĩa); graphql gửi `{"query": ..., "variables": ...}`, multipart-form gửi `--form-string "field=<giá trị>"` (field chữ; `-F` hiểu giá trị bắt đầu bằng `<`/`@` là đường dẫn file trên đĩa và báo lỗi curl (26)); extra field đi kèm upload cũng dùng `--form-string`, chỉ file upload giữ `-F "file=@-;..."`). Khi bypass, runner lưu cả `poc_<family>_<ts>_<rand>.py` và `poc_<family>_<ts>_<rand>.sh` vào `artifacts/` (hậu tố ngẫu nhiên để nhiều bypass cùng giây không ghi đè nhau); console đính `poc_curl` vào event SSE `probe`, hiển thị trong inspector và xuất kèm trong báo cáo Markdown (mục Proof-of-Concept).

- **Xác nhận khai thác (Exploitation confirmation):** `agent/tools.py:confirm_exploitation()` + `needs_exploitation_confirmation()`. Với XSS/traversal/cmd, verdict không còn quyết định bằng keyword heuristic nữa: verdict = `EXPLOITED` khi và chỉ khi có bằng chứng trong response — XSS: canary `PBL6_XSS` trong payload xuất hiện NGUYÊN VĂN (không qua `html.unescape`) trong ngữ cảnh thực thi — thẻ `<script>` thô, event handler (`on*=...`) hoặc `javascript:` URL — trên response 2xx `text/html`; trang đã escape (`&lt;script&gt;...`) hoặc API JSON echo lại canary trong `{"error": ...}` KHÔNG được tính; response 403 của WAF echo lại payload cũng không xác nhận (chỉ gọi `confirm_exploitation()` khi 2xx và không bị chặn); traversal: nội dung thật của file đích (`root:x:0:0`, `SECRET_KEY`, `INSTALLED_APPS`...); cmd: output thật của lệnh (`uid=...`, `gid=...`, `bytes from ...`, `ttl=...`, dòng `root` của `whoami`). Không có bằng chứng thì verdict là `PASSED_WAF` (vượt WAF nhưng chưa chứng minh khai thác được). SQLi giữ nguyên (đã có blind/OOB riêng); SSRF có OOB. Runner ghi `exploitation_confirmed` từng round + cả case (`result["exploitation_confirmed"]`, `bypassed` vẫn giữ nghĩa cũ là vượt WAF); blind/OOB/DNS OOB xác nhận thật thì `case_confirmed` cũng True (trước đây chỉ `bypassed` được set nên `exploitation_confirmed` vẫn False); console ghi `confirmed` vào event SSE `probe`, hiện dấu ✓ ở cột Verdict + inspector, xuất kèm cột Confirmed trong JSON/Markdown.
- **Phạm vi target (gỡ giới hạn URL 01/12/2026):** không còn allowlist host — `validate_http_url()` (web_ui) và `LogicExploitEngine` (exploits) chấp nhận mọi URL http/https, chỉ còn chặn URL sai định dạng hoặc nhúng credentials. Người vận hành chịu trách nhiệm chỉ kiểm thử hệ thống mình có quyền (xem mục Nguyên tắc an toàn bên dưới).

## Nâng cấp red team — đợt 2 (01–02/12/2026)

Năm mục còn thiếu trong đánh giá 23:19 01/12 đã triển khai xong (test: `pytest attack-lab/tests/ tests/unit/` — 218 pass + 1 skip, ruff 11 lỗi baseline):

- **Phiên đăng nhập (Session handling):** `AuthSession` (`agent/tools.py`) — login sync/async (token trích từ JSON: `access_token`/`access`/`token`/`jwt`/`auth_token`, kể cả lồng trong `data`), cookie phiên do `httpx.Client` giữ tự động, token tĩnh thì login là no-op thành công, login thất bại trả `False`. `HttpDispatcher` nhận `auth=`, tự login lại 1 lần khi gặp 401 rồi gửi lại đúng request; header `Authorization` do người dùng đặt sẵn không bao giờ bị ghi đè. CLI: `--auth-login/--auth-user/--auth-pass/--auth-token` (login trước campaign; token phiên tự dùng cho logic suite nếu `--logic-token` không đặt; login thất bại thì cảnh báo và chạy tiếp không xác thực). Console: đăng nhập qua `POST /api/auth/login` (body JSON, lưu phiên trong RAM, TTL 1 giờ, trả `session_id`), stream lấy `auth_session_id` từ `POST /api/attack/token` (mật khẩu/token không còn đi qua URL GET, không vào access log); UI :8080 có ô nhập auth (login path/user/pass/token/proxy prefix) + event SSE `auth` sau login + `done.auth`. `proxy_prefix` đồng bộ theo target: `/api/proxy` khi target là Gateway :8000, để trống khi bắn thẳng API gốc :5000 (không có route `/api/proxy`). Refresh 401 ghi đè token bằng `update()` (không dùng `setdefault` kẻo gửi lại token cũ) và được khóa (`asyncio.Lock` ở console, `threading.Lock` double-checked ở `HttpDispatcher`) khi chạy song song. Double-check nhận biết cả app chỉ dùng cookie (token luôn None) qua `login_attempts` tăng + `logged_in`; `refresh()` không xóa token trước khi login xong (token chỉ đổi khi login mới thành công, login thất bại giữ nguyên token cũ); lần gửi lại request đích chạy NGOÀI khóa để không chặn worker khác (nhất là khi request chậm hoặc retry kèm sleep backoff).
- **Họ tấn công mới + thư viện payload + sqlmap:** thêm `SSTI` / `XXE` / `FILE_UPLOAD` / `BRUTE_FORCE` vào `CANONICAL_FAMILY_PAYLOADS` + fallback + recon indicators (SSTI: param template/render/name/greeting/page; XXE: content-type xml hoặc param xml/data/payload; BRUTE_FORCE: cùng route auth như AUTH_BYPASS, target param `password`) và tamper catalog (đổi delimiter, viết lại biểu thức, entity param, double extension, null-byte, IP decimal/hex...). `FILE_UPLOAD` trước đây chỉ có trong recon mà synthesizer bỏ sót — nay hoạt động: request_type `multipart`, payload = tên file, `upload_content` = canary `<?php echo "PBL6_UPLOAD";?>`. Thư viện payload: `PAYLOAD_LIBRARY` (2–4 biến thể/họ) + `get_payload_variants()`; `synthesize_test_cases(..., payload_variants=N)`; CLI `--payload-variants`, console gửi `payload_variants` qua `POST /api/attack/token` (`AttackTokenRequest.payload_variants`). Không gian action DQN cố tình giữ 36 chiều (đổi sẽ phá weights đã train); họ mới đột biến qua catalog, DQN chỉ xếp hạng khi có action khớp, còn không thì fallback theo thứ tự catalog — an toàn, không crash. Xác nhận khai thác mở rộng: SSTI = `"49"` trong body VÀ payload gốc không bị echo nguyên văn; XXE = dấu hiệu nội dung file như traversal; UPLOAD = `PBL6_UPLOAD` trong body; BRUTE_FORCE = response chứa token phiên (access_token/token/jwt/...) sau lần thử — chứng minh credential đó hợp lệ (thêm đợt 2.5, trước đây luôn False). sqlmap: `SqlmapApiWrapper` (trước đây là dead code) đã nối qua `run_sqlmap_scans()` — CLI `--sqlmap/--sqlmap-url/--sqlmap-max-cases/--sqlmap-timeout`, poll tới `terminated`/timeout, findings + log (tối đa 50 dòng cuối) vào mỗi entry `report["sqlmap"]`; daemon không chạy thì chỉ cảnh báo, campaign không fail. URL gửi cho sqlmap dùng giá trị lành `1` thay cho baseline_payload (sqlmap tự thử injection; đưa payload sẵn vào URL sẽ kích hoạt WAF). `run_sqlmap_scans()` gửi `options["headers"]` kèm `Content-Type: application/json` (case POST JSON) / `application/xml` (case XML) và header `Authorization` + `Cookie` phiên đăng nhập (từ `AuthSession` + cookie jar của dispatcher) để sqlmap quét được endpoint cần xác thực. sqlmap bản mới bắt buộc Basic auth: chạy daemon `sqlmapapi -s --username <user> --password <pass>` và truyền `--sqlmap-user/--sqlmap-password`. **Chạy live trên Windows (user tự chạy sau khi patch nối tiếp được apply — main không chạy live scan):** (1) Cài sqlmap: `git clone --depth 1 https://github.com/sqlmapproject/sqlmap.git` (cần Python 3). (2) Trong thư mục sqlmap vừa clone, chạy daemon: `python sqlmapapi.py -s --username <user> --password <pass>` (mặc định nghe `http://127.0.0.1:8775`; giữ cửa sổ này chạy trong suốt lúc scan). (3) Mở cửa sổ khác, chạy runner trỏ vào lab của mình: `python attack-lab/runner.py --campaign sqli --target http://localhost:8000 --sqlmap --sqlmap-user <user> --sqlmap-password <pass>` (tuỳ chọn `--sqlmap-url` mặc định `http://127.0.0.1:8775`, `--sqlmap-max-cases` mặc định 3, `--sqlmap-timeout` mặc định 60s). Runner tự dựng URL sqlmap bằng giá trị lành `1` cho mỗi tham số (không đưa payload tấn công sẵn vào URL). Kết quả vào `report["sqlmap"]` (findings + 50 dòng log cuối mỗi entry); daemon chưa chạy thì chỉ cảnh báo, campaign vẫn chạy tiếp. Campaign mới: `ssrf`, `bola`, `mass_assignment`, `data_exposure`, `ssti`, `xxe`, `upload`, `brute` (CLI `--campaign` + select trên console).
- **Crawler da trang:** `agent/crawler.py` — BFS cùng host (`max_pages` 20, `max_depth` 2), thu thập form/link/route JS, đọc `robots.txt` + `sitemap.xml`, bỏ qua file tĩnh và host ngoài; giới hạn tải 300 KB/response bằng stream theo chunk (`httpx stream` + `iter_bytes`, dừng đúng cap — trước đây `resp.text` decode toàn bộ body rồi mới cắt nên trang/bundle lớn vẫn tốn trọn băng thông + RAM) + tối đa 6 JS bundle, fast-fail khi host chết (cả `robots.txt` + `sitemap.xml` đều lỗi transport thì dừng ngay, hoặc 3 lỗi transport liên tiếp trong BFS); dùng chung `_HTMLSurfaceParser` + bộ đánh giá indicator của `APIReconAgent` nên endpoint ra cùng định dạng với OpenAPI recon. Dùng chung `httpx.Client` của dispatcher (giữ cookie phiên + token auth). CLI `--crawl/--crawl-max-pages/--crawl-max-depth`; case từ crawl được gộp vào test_cases (dedupe theo endpoint/method/family/param/payload), kết quả vào `report["crawl"]`. Console: gửi `crawl` qua `POST /api/attack/token` (`AttackTokenRequest.crawl`); crawl dùng chung AuthSession của stream (login chạy trước recon, từ đợt 2.5 — trước đây crawl chạy không xác thực) và dùng chung cookie phiên đăng nhập qua client riêng của Crawler (app cookie-session như Bookie Django mới crawl được trang sau login; app token-auth đã đi qua header). Nút Recon Target cũng login trước qua `POST /api/auth/login` (hàm JS chung `loginIfNeeded`) và gửi `auth_session_id` lên `/api/recon` (`ReconRequest.auth_session_id`) — trước đây chỉ Launch Attack login nên recon crawl ẩn danh dù đã điền auth.
- **Transports XML / multipart-form / GraphQL / WebSocket (đợt 2.5):** `_build_http_request_parts` console nay trả 8-tuple (thêm `content` + `headers`, khớp runner `_request_parts_for_payload` 7-tuple) — trước đây console không có nhánh xml nên case XXE bị gửi dạng query param. `xml`: body XML thô + `Content-Type: application/xml`. `multipart-form`: multipart tổng quát (không phải upload file) — payload là giá trị 1 field thường, `files={param: (None, payload)}` ép httpx dùng multipart/form-data (`files={}` rỗng thì httpx vẫn gửi urlencoded); synthesizer map endpoint body `multipart/form-data` (không phải FILE_UPLOAD) sang `multipart-form`. `graphql`: `json_data={"query": payload}` (+ `variables` từ extra_fields); synthesizer phát hiện endpoint POST `/graphql` và sinh case introspection `{ __schema { queryType { name } } }` (family EXCESSIVE_DATA_EXPOSURE); injection qua argument GraphQL cần build query theo schema nên chưa làm. `probe_websocket` (`agent/tools.py`, cần `websockets>=17`): bắt tay + gửi payload text + đọc 1 phản hồi, trả `{"connected","echoed","response","error"}`; đã nối qua `POST /api/ws/probe` + nút WS Probe trên UI :8080 (điểm vào đơn lẻ). Campaign-level WS fuzzing vẫn chưa có — recon chưa phát hiện endpoint ws:// nên chưa sinh case WS trong campaign.
- **Concurrency + retry + lưu trữ run:** retry trong `HttpDispatcher` (`max_retries`/`retry_backoff_s` — gửi lại khi lỗi mạng hoặc 429/5xx, backoff hàm mũ 0.5s→5s; mặc định 0 = hành vi cũ) và trong console `_request_with_auth_retry` (`retries` qua token, mặc định 1). Concurrency CLI `--concurrency N` (thread pool tối đa 10 worker, kết quả giữ đúng thứ tự case nhờ `executor.map`; DQN advisor được khóa quanh `recommend` để tránh race trên `_session_bias`); console: gửi `concurrency` qua `POST /api/attack/token` (tối đa 10, mặc định 1 = tuần tự như trước; >1 chạy song song qua semaphore, emit SSE từng case khi xong qua `as_completed`, `done` tổng hợp đủ) + ô nhập Concurrency trên UI; mỗi attempt chụp `my_round` ngay sau khi tăng bộ đếm để probe song song không trùng số round (trước đây cùng đọc `round_counter[0]` cuối attempt nên 5 task cùng ra số 5, frontend ghi đè mất 4/5 probe). Lưu trữ: `agent/store.py` (`RunStore`, SQLite stdlib, `artifacts/runs.db`, connection thread-safe + khóa riêng) — mỗi run lưu metadata + danh sách case + kết quả từng case, report có `run_id`; `--resume <run_id>` chạy tiếp chỉ các case chưa có kết quả (bị ngắt giữa chừng), gộp kết quả cũ + mới theo đúng thứ tự case gốc và tính lại summary; `--list-runs` liệt kê; console có `GET /api/runs` + nút Run history. Lưu tăng dần: `create_run()` tạo dòng runs TRƯỚC khi campaign chạy, mỗi case xong ghi ngay bằng `save_result()` (kể cả khi chạy song song), `finally` cập nhật summary tiến độ khi bị ngắt, cuối campaign `update_run()` hoàn thiện — trước đây chỉ `save_run()` một lần cuối campaign nên Ctrl-C giữa chừng mất sạch tiến độ. Khi `--resume`, kết quả của run cũ được chép sẵn vào run mới ngay sau `create_run()` (kèm `_saved_count` = số kết quả cũ) nên resume lần 2 bị ngắt vẫn giữ đủ tiến độ; `finally` chỉ ghi `status: interrupted` + đóng store khi campaign chưa xong (chạy xong thì `update_run()`/`close()` ở dưới lo, không để sót handle SQLite mở).
- **DNS OOB:** `DNSCallbackServer` (`agent/oob.py`) — UDP listener ghi lại query cho `<token>.<domain>`, token hex an toàn cho DNS label, trả lời A record `127.0.0.1`; `build_dns_oob_payload()` gói tên miền theo họ (SSRF: `http://<name>/`, XXE: ENTITY SYSTEM). CLI `--oob-dns-domain/--oob-dns-port/--oob-dns-host`; probe DNS chạy cho case SSRF/XXE chưa bypass (sau probe HTTP OOB), hit → `bypassed`, technique `dns_oob_hit`; report có `oob_dns` + từng result có `dns_oob`. Console: gửi `oob_dns_domain`/`oob_dns_port` qua `POST /api/attack/token` + event SSE `dns_oob`. Console giữ bảng listener theo (host, port): 1 cổng 1 listener phục vụ nhiều domain cùng lúc (đăng ký thêm qua `add_domain()`, `dns_name(token, domain)` sinh đúng domain từng stream) — stream khác không bao giờ stop() listener đang có stream chờ hit; dọn khi process thoát. Export Markdown in đúng `DNS OOB <family> <endpoint>: HIT <dns_name>` (trước đây rẽ nhầm nhánh OOB nên in `HIT undefined`). **Giới hạn hạ tầng (quan trọng):** DNS OOB thật cần một domain công khai có NS record trỏ về máy chạy listener (hoặc lab resolver forward zone đó về listener). Trên localhost thuần hoặc mạng không có NS delegation, query không bao giờ tới được listener — code chỉ cung cấp listener + builder, hạ tầng do người vận hành chuẩn bị. Port 53 cần quyền root/admin; test dùng cổng cao (vd 15353). Đo thực tế 02/12 trên VM main: `dig @127.0.0.1 -p 15353 <token>.oob.pbl6.lab` tới được listener (hit được ghi nhận, test `test_dns_real_query_recorded_via_dig` pass) nhưng `dig` timeout vì listener không trả lời được — sendto UDP từ Python bị chặn (PermissionError) nên test UDP thật bằng socket (`test_dns_real_udp_roundtrip`) skip trên VM này (chạy được trên Windows, pytest 219 pass). Với DNS OOB chỉ phía ghi nhận mới quan trọng (runner chờ hit, không cần câu trả lời DNS).

### Ví dụ chạy đợt 2

```bash
# Login trước, chạy SSRF + XXE với crawl + DNS OOB (cần domain có NS trỏ về máy này)
python attack-lab/runner.py --campaign ssrf --auth-login /api/v1/vulnerable/auth/login/ \
  --auth-user admin --auth-pass admin123 --crawl --oob-dns-domain oob.example.com

# Chạy song song 4 case/lượt, retry 2 lần, nhiều biến thể payload
python attack-lab/runner.py --campaign all --concurrency 4 --retries 2 --payload-variants 3

# Quét sâu SQLi bằng sqlmap (cần chạy `sqlmapapi -s --username <user> --password <pass>` trước; truyền --sqlmap-user/--sqlmap-password)
python attack-lab/runner.py --campaign sqli --sqlmap --sqlmap-max-cases 3

# Campaign bị ngắt giữa chừng → chạy tiếp từ run đã lưu
python attack-lab/runner.py --list-runs
python attack-lab/runner.py --resume a1b2c3d4e5f6
```


## Nâng cấp red team — đợt 3 (14/12/2026)

Bốn điểm yếu trong đánh giá mức ~2/5 (không đọc lỗi để sửa request,
không nối chuỗi sau khai thác, payload nông + không dò ngữ cảnh/CSRF,
DQN chỉ là AI né WAF) — ba điểm đầu đã triển khai, điểm cuối ghi rõ
giới hạn:

- **Vòng phản hồi lỗi (`agent/feedback.py`):** gặp 400/422 (thiếu/sai
  field, không phải WAF chặn) runner đọc body lỗi validation của DRF/
  Django, FastAPI/Pydantic, HTML errorlist và text thuần, sinh giá trị
  lành theo tên field + message lỗi (email/password/số/ngày...), vá
  `extra_fields` rồi thử lại CÙNG payload — tối đa 3 lần vá/case,
  không tính vào vòng né WAF, không bao giờ vá field đang mang payload.
  Technique ghi `error_repair:<fields>`, report có `repaired_fields`.
- **CSRF token từ form thật:** parser recon giữ giá trị hidden input
  (gồm `csrfmiddlewaretoken`) thay vì bỏ qua; runner lấy token chủ
  động trước vòng đầu cho case form POST/PUT/PATCH (GET trang form
  bằng client dùng chung giữ cookie), và phản ứng khi 403 do CSRF của
  app đích (phân biệt với 403 WAF qua dấu hiệu trong body) bằng cách
  lấy token rồi thử lại một lần.
- **Nối chuỗi sau khai thác (`agent/chain.py`, mặc định bật, tắt bằng
  `--no-post-exploit`):** token thu hoạch từ response bypass được mang
  đi gọi endpoint identity/admin/list (so sánh có/không token để kết
  luận `access_gained`/`privilege_escalation`); case SQLi/auth-bypass
  thành công được dò ngữ cảnh kiểu sqlmap — ORDER BY tăng dần đếm số
  cột, UNION SELECT marker xác nhận cột hiển thị, fingerprint
  `@@version`/`version()`/`sqlite_version()` nhận diện DB; case CMD
  đã xác nhận được đào sâu bằng `id; whoami; hostname`. Kết quả vào
  `report["post_exploitation"]`; token thô chỉ sống trong bộ nhớ pha
  này và bị che (`***` + 4 ký tự cuối) trước khi report ghi ra đĩa.
- **Payload variants mặc định 1 → 3** (CLI, `run_campaign`, web
  console): mỗi (endpoint, param, family) thử tối đa 3 biến thể từ thư
  viện payload thay vì 1 mẫu cố định. Campaign dài hơn tương ứng;
  `--payload-variants 1` khôi phục hành vi cũ.
- **Giới hạn còn lại (nói thẳng):** DQN (`pentest_dqn_v2`) vẫn là bộ
  chọn tamper khi bị WAF chặn, không phải AI tìm lỗ hổng mới; các lớp
  feedback/chain ở trên là rule-based. Endpoint viết an toàn bằng ORM
  thì không payload SQLi nào khai thác được — công cụ nay phân biệt
  được "request chưa hợp lệ" (400, tự sửa) với "không có lỗ hổng"
  (request hợp lệ nhưng không xác nhận được khai thác) thay vì bắn
  lặp vô ích.


## Công cụ chuẩn ngành trong Red Team Studio (External Tools)

Studio (`web_ui.py` :8080) gọi trực tiếp các công cụ kiểm thử chuẩn ngành
qua lớp adapter `agent/external_tools.py`: **Nuclei** (template
CVE/misconfig/exposure), **ffuf** + **Katana** (dò endpoint/crawl),
**Dalfox** (XSS), **Schemathesis** (fuzz OpenAPI), **sqlmap** (kiểm chứng sâu SQLi,
chạy CLI trực tiếp trong panel, không cần daemon), **Interactsh**
(callback OOB). ZAP mới hiển thị trạng thái cài đặt; Burp/Caido dùng thủ
công rồi export `.har` import vào Studio.

- **Cài trên Windows:** chạy
  `powershell -ExecutionPolicy Bypass -File attack-lab\tools\install-tools.ps1`
  (Go + Nuclei/Katana/Interactsh + ffuf + Dalfox + Schemathesis + ZAP,
  tự thêm `%USERPROFILE%\go\bin` vào PATH, cập nhật template Nuclei).
- **Dùng trong Studio:** panel "Công cụ chuẩn ngành" hiện trạng thái
  đã/chưa cài từng công cụ. Tick công cụ rồi bấm **Bắt đầu vòng chạy**
  để chạy kèm campaign (Katana/ffuf ở pha recon, Nuclei/Dalfox/
  Schemathesis/Interactsh sau pha probe), hoặc **Chạy riêng công cụ đã
  chọn** để demo từng công cụ. Kết quả hiện thành step trong timeline,
  finding vào báo cáo pentest (Markdown/JSON) của vòng chạy.
- Khi chọn Katana hoặc ffuf trong campaign, Studio chạy chúng trước bước lập kế hoạch DQN và đưa endpoint cùng origin tìm được vào tập case. Case mới từ công cụ được ưu tiên trong giới hạn `Case tối đa`; các scanner chuyên biệt chạy sau đó trên case đã chọn.
- **API:** `GET /api/tools/status`, `POST /api/tools/run`
  (`{target_url, tools, profile, wordlist, timeout_s, auth_session_id}`),
  và `external_tools/external_profile/external_wordlist/external_timeout_s`
  trong `POST /api/attack/token`.
- **Đo đúng cách khi demo:** chạy hai lượt — qua WAF
  `http://127.0.0.1:8000` (403 là bằng chứng WAF chặn) và thẳng API gốc
  `http://127.0.0.1:5000` (lỗ hổng thật của app) — rồi so sánh. ffuf nên
  discovery thẳng `:5000` để tránh nhiễu 403 của WAF. Wordlist mặc định
  `attack-lab/wordlists/api-common.txt`; có thể trỏ SecLists ngoài repo.
- **An toàn vận hành:** subprocess list argv không shell, timeout cứng,
  kẹp trần rate/concurrency, header xác thực bị che trong command/report,
  công cụ chưa cài chỉ báo `missing` kèm lệnh cài chứ không làm sập
  campaign. Đường dẫn binary ghi đè bằng env `RED_TOOL_<TÊN>_PATH`.
  Finding của công cụ ngoài không tự tính là bypass WAF — verdict vẫn do
  telemetry WAF + xác nhận khai thác của nhóm quyết định. Interactsh dùng
  server công khai nên callback rời khỏi lab; hôm bảo vệ ưu tiên OOB
  local (`agent/oob.py`) cho demo chính.

---

## Nguyên tắc an toàn:
- Công cụ KHÔNG còn giới hạn target bằng code (allowlist localhost/RFC1918/`RED_ALLOWED_HOSTS` đã gỡ bỏ theo lệnh user 01/12/2026). Người vận hành chỉ được kiểm thử các hệ thống mình có quyền — hệ thống của chính mình, môi trường lab, hoặc target đã được phê duyệt bằng văn bản (scope / rules of engagement). Tuyệt đối không gửi payload tới hệ thống không có quyền kiểm thử.

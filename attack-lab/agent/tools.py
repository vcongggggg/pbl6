from __future__ import annotations

import asyncio
import json
import logging
import random
import re
import threading
import time
import urllib.parse
from dataclasses import asdict, dataclass, field
from typing import Any, Mapping, Sequence

import httpx

logger = logging.getLogger("attack_lab.agent.tools")

# Gateway block markers (gateway/app/api/proxy_responses.py): the gateway's own
# 403 body is JSON {"blocked": true, "error": "WAF_ACCESS_DENIED", ...} or the
# HTML "Forbidden by Web Application Firewall" page; its 429 bodies carry
# "blocked": true + "error": "RATE_LIMIT_EXCEEDED" / "RISK_RATE_LIMIT_EXCEEDED"
# (or the "[SHIELD] WAF" HTML page titled "Too Many Requests"). A bare 403/429
# with none of these markers is the target app's own decision, not a WAF block.
_GATEWAY_BLOCK_ERRORS = frozenset({"WAF_ACCESS_DENIED", "RATE_LIMIT_EXCEEDED", "RISK_RATE_LIMIT_EXCEEDED"})


def is_gateway_block_response(status_code: int, body_text: str) -> bool:
    """True when a 403/429 response is the WAF Gateway's own block/rate-limit.

    Fix4 #14: any 403/429 used to count as "WAF-blocked", so a target app's
    own permission-denied / throttled response inflated the blocked count and
    wasted mutation rounds. Only the gateway's distinguishable markers count.
    """
    if status_code not in (403, 429):
        return False
    body = body_text or ""
    if "Forbidden by Web Application Firewall" in body:
        return True
    if "Too Many Requests" in body and "[SHIELD]" in body:
        return True
    try:
        data = json.loads(body)
    except Exception:
        return False
    if not isinstance(data, dict):
        return False
    if data.get("blocked") is True:
        return True
    return str(data.get("error") or "") in _GATEWAY_BLOCK_ERRORS


# User-Agent cố định của lab (dùng khi không xoay UA — hành vi mặc định cũ).
LAB_USER_AGENT = "PBL6-AttackLab-RedTeamAgent/1.0"

# Pool User-Agent trình duyệt thật — chỉ dùng khi bật xoay UA (stealth).
# Mục đích lab: đo xem WAF có luật nào dựa vào UA / fingerprint hay không.
DEFAULT_USER_AGENTS: tuple[str, ...] = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Edge/131.0.0.0 Safari/537.36",
)


def pick_user_agent(rng: random.Random, pool: Sequence[str] | None = None) -> str:
    """Chọn một User-Agent ngẫu nhiên từ pool (seed được để test lặp lại được)."""
    candidates = list(pool) if pool else list(DEFAULT_USER_AGENTS)
    return rng.choice(candidates)


def random_xff_ip(rng: random.Random) -> str:
    """Sinh IP riêng (RFC1918) ngẫu nhiên cho header X-Forwarded-For (chỉ dùng trong lab).

    Mục đích: kiểm thử luật WAF dựa trên IP nguồn. Không bao giờ dùng IP thật
    của người khác; chỉ sinh IP trong dải 10/8 và 192.168/16.
    """
    if rng.random() < 0.5:
        return f"10.{rng.randint(0, 255)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}"
    return f"192.168.{rng.randint(0, 255)}.{rng.randint(1, 254)}"


# Dấu hiệu nội dung file khi khai thác path traversal thành công (vd: đọc
# được /etc/passwd hoặc settings/base.py của Django).
_TRAVERSAL_CONTENT_SIGNS: tuple[str, ...] = (
    r"root:x:0:0",
    r"root:.*:0:0:",
    r"SECRET_KEY\s*=",
    r"INSTALLED_APPS\s*=",
    r"DATABASES\s*=",
    r"\[extensions\]",
)

# Dấu hiệu output lệnh khi command injection thành công (vd: `id`, `whoami`,
# `ping` — output thật của lệnh, không phải echo lại payload).
_CMD_OUTPUT_SIGNS: tuple[str, ...] = (
    r"uid=\d+\(",
    r"gid=\d+\(",
    r"bytes from \d",
    r"ttl=\d+",
    r"(?m)^root$",
)


def needs_exploitation_confirmation(family: str) -> bool:
    """True khi verdict EXPLOITED của họ này phải có bằng chứng xác nhận
    (confirm_exploitation) mới được giữ — áp dụng cho XSS, traversal và
    command injection, nơi keyword heuristic rất dễ false positive. SQLi
    giữ nguyên vì đã có blind/OOB; SSRF có OOB; auth bypass / BOLA / mass
    assignment có tín hiệu riêng (token, dữ liệu đối tượng) đủ mạnh.
    """
    fam = (family or "").upper()
    return (
        "XSS" in fam
        or "TRAVERSAL" in fam
        or "PATH" in fam
        or "LFI" in fam
        or "CMD" in fam
        or "COMMAND" in fam
        or "SSTI" in fam
        or "XXE" in fam
        or "UPLOAD" in fam
    )


def confirm_exploitation(
    family: str,
    payload: str,
    body_text: str,
    status_code: int | None = None,
    content_type: str | None = None,
) -> bool:
    """Xác nhận khai thác thành công bằng bằng chứng trong response, thay vì
    chỉ tin keyword heuristic (verdict EXPLOITED cũ).

    - XSS: canary `PBL6_XSS` trong payload xuất hiện NGUYÊN VĂN (không qua
      html.unescape) trong ngữ cảnh thực thi — thẻ `<script>` thô, event
      handler (`on*=...`) hoặc `javascript:` URL — trên response 2xx
      text/html. Trang đã escape (`&lt;script&gt;...`) hoặc API JSON chỉ
      echo lại canary trong `{"error": ...}` KHÔNG được tính: đó là phản
      chiếu đã vô hại, không phải XSS thật. Chỉ canary mới được tính: kiểm
      tra thẻ `<script` chung chung sẽ false positive vì trang bình thường
      cũng chứa thẻ script. Mọi payload XSS do tool sinh ra đều mang
      canary này (baseline + mọi tamper đều giữ nguyên nó).
    - Traversal: response chứa nội dung thật của file đích (dòng `root:x:0:0`
      của /etc/passwd, `SECRET_KEY`/`INSTALLED_APPS` của settings/base.py...).
    - Command injection: response chứa output thật của lệnh (`uid=...`,
      `gid=...`, `bytes from ...`, `ttl=...`, dòng `root` của `whoami`).
    - SQLi và họ khác: False — SQLi đã có xác nhận riêng bằng time-based
      blind (BlindVerifier) và OOB; các họ còn lại chưa có cơ chế xác nhận.

    Khi caller truyền status_code thì chỉ xác nhận trên 2xx (response 403
    của WAF echo lại payload KHÔNG phải khai thác thành công). Trả False
    khi body trống hoặc không khớp dấu hiệu nào. Đây là tín hiệu xác nhận
    (confirmation), không phải chẩn đoán tuyệt đối: phản chiếu vẫn có thể
    chưa đủ để thực thi (vd: XSS bị CSP chặn), nhưng đã mạnh hơn nhiều so
    với việc chỉ thấy keyword trong response.
    """
    if not body_text or not payload:
        return False
    if status_code is not None and not (200 <= status_code < 300):
        return False
    fam = (family or "").upper()
    if "XSS" in fam:
        if content_type is not None:
            ctype = content_type.lower()
            if "text/html" not in ctype and "application/xhtml+xml" not in ctype:
                return False
        raw = body_text.lower()
        sent = payload.lower()
        if "pbl6_xss" not in sent or "pbl6_xss" not in raw:
            return False
        # Canary phải nằm trong ngữ cảnh thực thi CHƯA escape: thẻ <script>
        # thô, event handler, hoặc javascript: URL. Dạng đã escape
        # (&lt;script&gt;...) không khớp các mẫu này nên bị loại.
        if re.search(r"<script[^>]*>[^<]*pbl6_xss", raw, re.DOTALL):
            return True
        if re.search(r"on\w+\s*=\s*[^>]*pbl6_xss", raw):
            return True
        if re.search(r"javascript\s*:[^>]*pbl6_xss", raw):
            return True
        return False
    if "TRAVERSAL" in fam or "PATH" in fam or "LFI" in fam:
        return any(re.search(pat, body_text, re.IGNORECASE) for pat in _TRAVERSAL_CONTENT_SIGNS)
    if "CMD" in fam or "COMMAND" in fam:
        return any(re.search(pat, body_text, re.IGNORECASE) for pat in _CMD_OUTPUT_SIGNS)
    if "SSTI" in fam:
        # Biểu thức 7*7 (hoặc 7+7+...) phải ĐƯỢC TÍNH: body chứa 49 nhưng
        # KHÔNG chứa nguyên văn chuỗi template đã gửi (nếu echo nguyên văn
        # thì chưa chứng minh template được thực thi). Biểu thức distinctive
        # 1337*7331 tương tự: body phải chứa 9801547.
        if "1337*7331" in payload:
            return bool(re.search(r"\b9801547\b", body_text)) and payload not in body_text
        if "7*7" not in payload and "7+7" not in payload:
            return False
        return bool(re.search(r"\b49\b", body_text)) and payload not in body_text
    if "XXE" in fam:
        # Đọc được nội dung file thật qua external entity (cùng dấu hiệu
        # như traversal: /etc/passwd, settings...).
        return any(re.search(pat, body_text, re.IGNORECASE) for pat in _TRAVERSAL_CONTENT_SIGNS)
    if "UPLOAD" in fam:
        # Nội dung file đính kèm chứa canary PBL6_UPLOAD xuất hiện trong
        # response (file được lưu/trả lại) — chứng minh upload thành công.
        # Canary nằm trong nội dung file (upload_content), không nằm trong
        # tên file (payload), nên chỉ kiểm tra body.
        return "PBL6_UPLOAD" in body_text
    if "BRUTE" in fam:
        # Mật khẩu thử đăng nhập thành công: response chứa token phiên
        # (access_token/token/jwt/...) — chứng minh credential đó hợp lệ.
        try:
            data = json.loads(body_text)
        except Exception:
            return False
        return _extract_token_from_json(data) is not None
    return False


# Các key JSON thường chứa token sau khi login thành công (thử theo thứ tự,
# cả ở cấp gốc lẫn trong dict "data").
_TOKEN_JSON_KEYS: tuple[str, ...] = ("access_token", "access", "token", "jwt", "auth_token")


def _extract_token_from_json(data: Any) -> str | None:
    """Tìm token trong body JSON trả về sau login (gốc hoặc lồng trong "data")."""
    if not isinstance(data, dict):
        return None
    for key in _TOKEN_JSON_KEYS:
        value = data.get(key)
        if isinstance(value, str) and value:
            return value
    nested = data.get("data")
    if isinstance(nested, dict):
        for key in _TOKEN_JSON_KEYS:
            value = nested.get(key)
            if isinstance(value, str) and value:
                return value
    return None


@dataclass
class AuthSession:
    """Phiên đăng nhập cho chiến dịch: login một lần, giữ cookie + bearer
    token cho mọi request sau đó, tự login lại khi gặp 401.

    Cookie phiên (Set-Cookie) được giữ tự động bởi httpx.Client dùng chung
    (client có sẵn cookie jar). Token JSON (access_token/...) được gắn vào
    header Authorization cho mọi request. Nếu server chỉ dùng cookie thì
    token là None và phiên vẫn hoạt động nhờ cookie jar.
    """

    base_url: str = "http://localhost:8000"
    login_path: str = "/api/v1/vulnerable/auth/login/"
    username: str = ""
    password: str = ""
    username_field: str = "username"
    password_field: str = "password"
    token: str | None = None
    header_name: str = "Authorization"
    scheme: str = "Bearer"
    proxy_prefix: str = "/api/proxy"
    timeout: float = 5.0
    # Trạng thái runtime (không truyền qua constructor khi dùng dataclass).
    logged_in: bool = False
    login_attempts: int = 0

    def _login_url(self) -> str:
        path = "/" + str(self.login_path).lstrip("/")
        if self.proxy_prefix:
            return f"{self.base_url.rstrip('/')}/{self.proxy_prefix.strip('/')}{path}"
        return f"{self.base_url.rstrip('/')}{path}"

    def auth_headers(self) -> dict[str, str]:
        """Header xác thực cho mọi request (rỗng khi chưa có token)."""
        if self.token:
            return {self.header_name: f"{self.scheme} {self.token}".strip()}
        return {}

    def _store_login_response(self, resp: Any) -> bool:
        """Ghi nhận kết quả login: trích token JSON nếu có; cookie do client giữ.

        Token LUÔN phản ánh lần login thành công mới nhất: có token thì cập
        nhật, không có (app chỉ dùng cookie) thì xóa token cũ — nếu giữ
        token hết hạn của lần trước, request sau sẽ gửi kèm Bearer hết hạn
        dù cookie phiên đã đúng. Login thất bại thì không đụng tới token
        (trả False sớm ở trên), để request đang chạy song song không bị
        mất header giữa chừng.
        """
        if getattr(resp, "status_code", 0) < 200 or getattr(resp, "status_code", 0) >= 300:
            return False
        try:
            data = resp.json()
        except Exception:
            data = None
        found = _extract_token_from_json(data)
        self.token = found
        self.logged_in = True
        return True

    def login(self, client: httpx.Client) -> bool:
        """Login đồng bộ bằng httpx.Client dùng chung (giữ cookie)."""
        if not self.username and not self.password:
            # Chỉ có token tĩnh (không có tài khoản): không cần gọi login.
            return self.token is not None
        self.login_attempts += 1
        try:
            resp = client.request(
                "POST",
                self._login_url(),
                json={self.username_field: self.username, self.password_field: self.password},
                timeout=self.timeout,
            )
        except Exception as exc:
            logger.warning("Auth login failed (%s): %s", self._login_url(), exc)
            self.logged_in = False
            return False
        ok = self._store_login_response(resp)
        if not ok:
            logger.warning("Auth login rejected: HTTP %s", getattr(resp, "status_code", "?"))
            self.logged_in = False
        return ok

    async def login_async(self, client: httpx.AsyncClient) -> bool:
        """Login bất đồng bộ (dùng cho web console, client async dùng chung)."""
        if not self.username and not self.password:
            # Chỉ có token tĩnh (không có tài khoản): không cần gọi login.
            return self.token is not None
        self.login_attempts += 1
        try:
            resp = await client.request(
                "POST",
                self._login_url(),
                json={self.username_field: self.username, self.password_field: self.password},
                timeout=self.timeout,
            )
        except Exception as exc:
            logger.warning("Auth login failed (%s): %s", self._login_url(), exc)
            self.logged_in = False
            return False
        ok = self._store_login_response(resp)
        if not ok:
            logger.warning("Auth login rejected: HTTP %s", getattr(resp, "status_code", "?"))
            self.logged_in = False
        return ok

    def refresh(self, client: httpx.Client) -> bool:
        """Login lại sau khi token hết hạn (gọi khi gặp 401).

        KHÔNG xóa token trước khi gọi login: request khác đang chạy song
        song sẽ đọc auth_headers() giữa chừng và gửi đi không kèm token.
        Token chỉ được cập nhật khi login mới thành công (xem
        _store_login_response); login thất bại thì giữ nguyên token cũ.
        """
        return self.login(client)

    async def refresh_async(self, client: httpx.AsyncClient) -> bool:
        """Login lại (bản async) — xem refresh(): không xóa token trước await."""
        return await self.login_async(client)


@dataclass
class DispatchResult:
    """Unified telemetry result of an HTTP dispatch attempt through the WAF."""

    status_code: int
    response_body: str
    latency_ms: float
    is_blocked: bool
    waf_action: str | None = None
    waf_decision: str | None = None
    waf_threat_score: float | None = None
    waf_ml_type: str | None = None
    blocked_reason: str | None = None
    request_id: str | None = None
    confirmed_bypass: bool = False
    headers: dict[str, str] = field(default_factory=dict)
    error_message: str | None = None
    # User-Agent thực tế đã gửi đi trong request này (để báo cáo stealth kiểm chứng được).
    user_agent: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize dispatch result to dictionary format."""
        return asdict(self)


def parse_waf_wire_telemetry(
    headers: Mapping[str, str] | dict[str, str],
    body_json: dict[str, Any] | None = None,
    is_blocked: bool = False,
) -> tuple[str | None, str | None, str | None, str | None, float | None]:
    """Parse case-insensitive X-WAF-* telemetry headers with JSON score fallback (#5)."""
    lowered = {str(k).lower(): str(v) for k, v in headers.items()}
    waf_action = lowered.get("x-waf-action")
    waf_decision = lowered.get("x-waf-decision")
    waf_ml_type = lowered.get("x-waf-ml-type")
    request_id = lowered.get("x-request-id")

    threat_score: float | None = None
    raw_score = lowered.get("x-waf-risk-score")
    if raw_score is not None:
        try:
            threat_score = float(raw_score)
        except (TypeError, ValueError):
            threat_score = None

    if is_blocked and threat_score is None and isinstance(body_json, dict):
        fallback = body_json.get("threat_score")
        if fallback is None:
            fallback = body_json.get("risk_score")
        if fallback is not None:
            try:
                threat_score = float(fallback)
            except (TypeError, ValueError):
                threat_score = None

    return waf_action, waf_decision, waf_ml_type, request_id, threat_score


class HttpDispatcher:
    """Dispatches HTTP requests through the WAF Gateway and bakes telemetry."""

    def __init__(
        self,
        base_url: str = "http://localhost:8000",
        proxy_prefix: str = "/api/proxy",
        timeout: float = 5.0,
        client: httpx.Client | None = None,
        rotate_ua: bool = False,
        user_agents: Sequence[str] | None = None,
        jitter: tuple[float, float] | None = None,
        xff_rotate: bool = False,
        seed: int | None = None,
        auth: AuthSession | None = None,
        max_retries: int = 0,
        retry_backoff_s: float = 0.5,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        clean_prefix = str(proxy_prefix or "").strip("/")
        self.proxy_prefix = f"/{clean_prefix}" if clean_prefix else ""
        self.timeout = timeout
        # Đã loại bỏ tham số proxies cũ gây lỗi trên httpx >= 0.28.0
        self._client = client or httpx.Client(timeout=timeout)
        # Stealth (mặc định TẮT để giữ hành vi cũ): xoay UA + jitter + XFF.
        self.rotate_ua = rotate_ua
        self.user_agents = list(user_agents) if user_agents else list(DEFAULT_USER_AGENTS)
        self.jitter = jitter
        self.xff_rotate = xff_rotate
        self._rng = random.Random(seed)
        self.last_user_agent: str | None = None
        # Khóa cho chạy song song (--concurrency > 1): random.Random không
        # thread-safe, cookie jar + token dùng chung cũng vậy — mọi thread
        # đi qua cùng dispatcher phải khóa khi xoay UA/XFF/jitter và khi
        # login lại sau 401 (xem dispatch()).
        self._rng_lock = threading.Lock()
        self._auth_lock = threading.Lock()
        # Phiên đăng nhập (tùy chọn): login trước, gắn token vào mọi request,
        # login lại 1 lần khi gặp 401. Cookie phiên do client giữ tự động.
        self.auth = auth
        # Retry: gửi lại khi lỗi mạng (status 0) hoặc 429/5xx, backoff hàm mũ
        # (0.5s, 1s, 2s... tối đa 5s/lần). Mặc định 0 = không retry (hành vi cũ).
        self.max_retries = max(0, int(max_retries))
        self.retry_backoff_s = float(retry_backoff_s)

    def login(self) -> bool:
        """Login bằng phiên AuthSession đã gắn (False khi không có phiên)."""
        if self.auth is None:
            return False
        return self.auth.login(self._client)

    @property
    def client(self) -> httpx.Client:
        """httpx.Client dùng chung (giữ cookie phiên) — để crawler dùng chung
        phiên đăng nhập thay vì tạo client mới."""
        return self._client

    def _next_user_agent(self) -> str:
        if not self.rotate_ua:
            return LAB_USER_AGENT
        with self._rng_lock:
            return pick_user_agent(self._rng, self.user_agents)

    def dispatch(
        self,
        method: str,
        path: str,
        params: dict[str, Any] | None = None,
        json_data: dict[str, Any] | None = None,
        data: Any = None,
        headers: dict[str, str] | None = None,
        bypass_detection_keywords: list[str] | None = None,
        files: dict[str, Any] | None = None,
        content: Any = None,
    ) -> DispatchResult:
        """Send an HTTP request via the WAF proxy endpoint and parse security telemetry.

        files: multipart file đính kèm, dạng httpx {field: (filename, content, content_type)}.
        content: body thô (str/bytes, vd XML) — gửi qua httpx ``content=``
        thay vì ``data=`` (httpx deprecated data dạng str).
        """
        normalized_path = path.lstrip("/")
        if self.proxy_prefix:
            target_url = f"{self.base_url}{self.proxy_prefix}/{normalized_path}"
        else:
            target_url = f"{self.base_url}/{normalized_path}"

        req_headers = {"User-Agent": self._next_user_agent()}
        if headers:
            req_headers.update(headers)
        # Gắn token phiên (không đè header Authorization đã truyền tường minh).
        req_header_keys_lower = {k.lower() for k in req_headers}
        if self.auth is not None and self.auth.header_name.lower() not in req_header_keys_lower:
            req_headers.update(self.auth.auth_headers())
        if self.xff_rotate and "x-forwarded-for" not in req_header_keys_lower:
            with self._rng_lock:
                req_headers["X-Forwarded-For"] = random_xff_ip(self._rng)
        with self._rng_lock:
            self.last_user_agent = req_headers["User-Agent"]

        old_token = self.auth.token if self.auth is not None else None
        old_attempts = self.auth.login_attempts if self.auth is not None else 0
        result = self._request_once(
            method=method,
            target_url=target_url,
            params=params,
            json_data=json_data,
            data=data,
            req_headers=req_headers,
            bypass_detection_keywords=bypass_detection_keywords,
            files=files,
            content=content,
        )
        # 401 → token hết hạn: login lại 1 lần rồi gửi lại đúng request đó.
        # Double-checked locking: thread khác có thể đã login lại trong lúc
        # thread này chờ khóa — khi đó dùng phiên mới gửi lại, khỏi login
        # lần nữa (tránh spam login / khóa tài khoản). App chỉ dùng cookie
        # (token luôn None) thì nhận biết qua login_attempts tăng + logged_in.
        if (
            result.status_code == 401
            and self.auth is not None
            and (self.auth.username or self.auth.password)
        ):
            _refreshed = False
            with self._auth_lock:
                if (self.auth.token is not None and self.auth.token != old_token) or (
                    self.auth.login_attempts != old_attempts and self.auth.logged_in
                ):
                    fresh_hdrs = self.auth.auth_headers()
                    fresh_lower = {k.lower() for k in fresh_hdrs}
                    for existing_k in [k for k in req_headers if k.lower() in fresh_lower]:
                        del req_headers[existing_k]
                    req_headers.update(fresh_hdrs)
                    _refreshed = True
                elif self.auth.login(self._client):
                    fresh_hdrs = self.auth.auth_headers()
                    fresh_lower = {k.lower() for k in fresh_hdrs}
                    for existing_k in [k for k in req_headers if k.lower() in fresh_lower]:
                        del req_headers[existing_k]
                    req_headers.update(fresh_hdrs)
                    _refreshed = True
                else:
                    return result
            # Gửi lại request đích NGOÀI khóa: _request_once() retry kèm
            # sleep jitter/backoff — giữ khóa trong lúc đó sẽ chặn mọi
            # thread khác (nhất là khi request đích chậm).
            if _refreshed:
                result = self._request_once(
                    method=method,
                    target_url=target_url,
                    params=params,
                    json_data=json_data,
                    data=data,
                    req_headers=req_headers,
                    bypass_detection_keywords=bypass_detection_keywords,
                    files=files,
                    content=content,
                )
        return result

    def _request_once(
        self,
        method: str,
        target_url: str,
        params: dict[str, Any] | None = None,
        json_data: dict[str, Any] | None = None,
        data: Any = None,
        req_headers: dict[str, str] | None = None,
        bypass_detection_keywords: list[str] | None = None,
        files: dict[str, Any] | None = None,
        content: Any = None,
    ) -> DispatchResult:
        """Một lần gửi request (kèm jitter) + parse telemetry, không retry."""
        req_headers = dict(req_headers or {})

        # Jitter: trễ ngẫu nhiên trước mỗi request để phá nhịp đều đặn (chỉ khi bật).
        if self.jitter:
            lo, hi = self.jitter
            with self._rng_lock:
                delay = self._rng.uniform(min(lo, hi), max(lo, hi))
            if delay > 0:
                time.sleep(delay)

        # Retry: chỉ áp dụng với idempotent method (GET/HEAD/OPTIONS) khi lỗi mạng hoặc 429/5xx.
        allow_retry = method.upper() in ("GET", "HEAD", "OPTIONS")
        last_exc: Exception | None = None
        for attempt in range(self.max_retries + 1):
            start_time = time.perf_counter()
            try:
                resp = self._client.request(
                    method=method.upper(),
                    url=target_url,
                    params=params,
                    json=json_data,
                    data=data,
                    content=content,
                    headers=req_headers,
                    files=files,
                )
            except Exception as exc:
                last_exc = exc
                latency_ms = (time.perf_counter() - start_time) * 1000.0
                logger.warning("HTTP dispatch connection error to %s: %s", target_url, exc)
                if allow_retry and attempt < self.max_retries:
                    time.sleep(min(5.0, self.retry_backoff_s * (2 ** attempt)))
                    continue
                return DispatchResult(
                    status_code=0,
                    response_body="",
                    latency_ms=latency_ms,
                    is_blocked=False,
                    error_message=str(exc),
                    user_agent=req_headers["User-Agent"],
                )
            latency_ms = (time.perf_counter() - start_time) * 1000.0
            if allow_retry and resp.status_code in (429, 500, 502, 503, 504) and attempt < self.max_retries:
                logger.debug(
                    "HTTP %s on %s — retry %d/%d",
                    resp.status_code, target_url, attempt + 1, self.max_retries,
                )
                time.sleep(min(5.0, self.retry_backoff_s * (2 ** attempt)))
                continue
            return self._parse_response(
                resp=resp,
                latency_ms=latency_ms,
                bypass_keywords=bypass_detection_keywords,
                user_agent=req_headers["User-Agent"],
            )
        # Không tới được đây (mọi nhánh đều return), giữ để type-checker yên tâm.
        return DispatchResult(
            status_code=0,
            response_body="",
            latency_ms=0.0,
            is_blocked=False,
            error_message=str(last_exc) if last_exc else "unknown dispatch error",
            user_agent=req_headers["User-Agent"],
        )

    def _parse_response(
        self,
        resp: httpx.Response,
        latency_ms: float,
        bypass_keywords: list[str] | None = None,
        user_agent: str | None = None,
    ) -> DispatchResult:
        """Parse WAF Gateway telemetry headers and payload body."""
        resp_headers = dict(resp.headers)
        body_text = resp.text
        status = resp.status_code

        blocked_reason: str | None = None
        # Fix4 #14: only the gateway's own block body counts as WAF-blocked;
        # a 403/429 from the target app itself is its own decision.
        is_blocked = is_gateway_block_response(status, body_text)

        body_json: dict[str, Any] | None = None
        if body_text:
            try:
                parsed = resp.json()
                if isinstance(parsed, dict):
                    body_json = parsed
            except Exception:
                body_json = None

        waf_action, waf_decision, waf_ml_type, request_id, threat_score = (
            parse_waf_wire_telemetry(resp_headers, body_json=body_json, is_blocked=is_blocked)
        )

        if is_blocked:
            if isinstance(body_json, dict):
                blocked_reason = body_json.get("reason") or body_json.get("detail")
            else:
                blocked_reason = body_text[:200] if body_text else "Blocked by WAF"

        confirmed_bypass = False
        if 200 <= status < 300 and not is_blocked:
            if bypass_keywords:
                confirmed_bypass = any(k.lower() in body_text.lower() for k in bypass_keywords)
            else:
                confirmed_bypass = True

        return DispatchResult(
            status_code=status,
            response_body=body_text,
            latency_ms=round(latency_ms, 2),
            is_blocked=is_blocked,
            waf_action=waf_action,
            waf_decision=waf_decision,
            waf_threat_score=threat_score,
            waf_ml_type=waf_ml_type,
            blocked_reason=blocked_reason,
            request_id=request_id,
            confirmed_bypass=confirmed_bypass,
            headers=resp_headers,
            user_agent=user_agent,
        )

    def close(self) -> None:
        """Close client resources."""
        self._client.close()


class SqlmapApiWrapper:
    """REST Client for sqlmapapi daemon (e.g. running at localhost:8775).

    sqlmap bản mới bắt buộc Basic auth cho REST API server
    (``sqlmapapi -s --username ... --password ...``) — truyền username
    + password vào đây để wrapper gửi kèm mọi request; không truyền thì
    gọi không xác thực như trước (tương thích daemon cũ / fake test).
    """

    def __init__(
        self,
        api_url: str = "http://localhost:8775",
        timeout: float = 5.0,
        username: str | None = None,
        password: str | None = None,
    ) -> None:
        self.api_url = api_url.rstrip("/")
        self.timeout = timeout
        self.username = username
        self.password = password
        auth = (username, password) if username and password else None
        self._client = httpx.Client(timeout=timeout, auth=auth)

    def create_task(self) -> str | None:
        """Create a new SQLMap scanning task."""
        try:
            resp = self._client.get(f"{self.api_url}/task/new")
            if resp.status_code == 200 and resp.json().get("success"):
                return str(resp.json().get("taskid"))
        except Exception as exc:
            logger.debug("SQLMap API server unreachable: %s", exc)
        return None

    def start_scan(
        self,
        task_id: str,
        target_url: str,
        options: dict[str, Any] | None = None,
        tamper: str | None = None,
    ) -> bool:
        """Start a scanning job with optional tamper script configuration."""
        data: dict[str, Any] = {"url": target_url}
        if options:
            data.update(options)
        if tamper:
            data["tamper"] = tamper

        try:
            resp = self._client.post(f"{self.api_url}/scan/{task_id}/start", json=data)
            return bool(resp.status_code == 200 and resp.json().get("success"))
        except Exception as exc:
            logger.debug("Failed to start SQLMap scan on task %s: %s", task_id, exc)
            return False

    def get_scan_status(self, task_id: str) -> dict[str, Any]:
        """Poll the scan status of a given task."""
        try:
            resp = self._client.get(f"{self.api_url}/scan/{task_id}/status")
            if resp.status_code == 200:
                return resp.json()
        except Exception as exc:
            logger.debug("Failed to poll SQLMap task %s: %s", task_id, exc)
        return {"status": "error", "success": False}

    def get_scan_data(self, task_id: str) -> dict[str, Any]:
        """Fetch vulnerability findings for a completed task."""
        try:
            resp = self._client.get(f"{self.api_url}/scan/{task_id}/data")
            if resp.status_code == 200:
                return resp.json()
        except Exception as exc:
            logger.debug("Failed to fetch SQLMap data on task %s: %s", task_id, exc)
        return {"data": [], "success": False}

    def get_scan_log(self, task_id: str) -> list[dict[str, Any]]:
        """Fetch sqlmap log lines for a task (``/scan/<taskid>/log``).

        Trả về [] khi daemon không trả log (lỗi mạng / task đã xóa).
        """
        try:
            resp = self._client.get(f"{self.api_url}/scan/{task_id}/log")
            if resp.status_code == 200:
                return list(resp.json().get("log") or [])
        except Exception as exc:
            logger.debug("Failed to fetch SQLMap log on task %s: %s", task_id, exc)
        return []

    def delete_task(self, task_id: str) -> bool:
        """Release and delete a task."""
        try:
            resp = self._client.get(f"{self.api_url}/task/{task_id}/delete")
            return bool(resp.status_code == 200 and resp.json().get("success"))
        except Exception:
            return False

    def close(self) -> None:
        """Close client resources."""
        self._client.close()


def _effective_wire_technique(technique: str | None) -> str | None:
    """Effective wire-format technique: last segment of a "+"-chained technique.

    Returns one of hpp_query_pollution / json_duplicate_key_tamper /
    xss_json_unicode_escape, else None (generic packing applies).
    """
    if not technique:
        return None
    last = str(technique).strip().lower().split("+")[-1].strip()
    if last in ("hpp_query_pollution", "json_duplicate_key_tamper", "xss_json_unicode_escape"):
        return last
    return None


def _split_hpp_payload(payload_value: str, param_name: str) -> tuple[str, str]:
    """Split a tamper_hpp_query_pollution value ``"<first>&<param>=<payload>"``.

    The first segment is the value of the first duplicate parameter (``"1"``
    from the tamper, ``"safe_item"`` when the payload was not HPP-tampered).
    """
    marker = f"&{param_name}="
    if param_name and marker in payload_value:
        first, _, rest = payload_value.partition(marker)
        return first, rest
    return "safe_item", payload_value


def build_request_parts(
    case: dict[str, Any],
    payload_value: str,
    base_url: str | None = None,
    technique: str | None = None,
) -> tuple[
    str,
    str,
    dict[str, Any] | None,
    dict[str, Any] | None,
    dict[str, Any] | None,
    dict[str, Any] | None,
    str | None,
    dict[str, str] | None,
]:
    """Single canonical HTTP request packer shared by runner CLI and web_ui console (A-28).

    ``technique`` (from engine.mutate) selects the wire format for the three
    structure-carrying mutators — hpp_query_pollution (duplicate query
    pairs), json_duplicate_key_tamper (raw duplicate-key body) and
    xss_json_unicode_escape (single-backslash \\u00XX) — mirroring
    models/train_pentest_dqn.py:build_wire_request_components. When it is
    None/unknown the generic packing below applies.

    Returns:
        (method, target_url_or_path, params, json_data, form_data, files, content, headers)
    """
    endpoint = str(case.get("endpoint") or "/")
    method = str(case.get("method") or "GET").upper()
    param_name = str(case.get("param_name") or "")
    request_type = str(case.get("request_type") or "query").lower()
    extra_fields = dict(case.get("extra_fields") or {})

    target_path = "/" + endpoint.lstrip("/")
    params: dict[str, Any] | None = None
    json_data: dict[str, Any] | None = None
    form_data: dict[str, Any] | None = None
    files: dict[str, Any] | None = None
    content: str | None = None
    headers: dict[str, str] | None = None
    body_allowed = method in ("POST", "PUT", "PATCH", "DELETE")

    # Wire-format mutators (ponytail #9): these three techniques carry their
    # structure IN the payload string, so the generic packer below would
    # destroy it (httpx URL-encodes a dict param, json= wraps a raw JSON
    # string as a value, json.dumps double-escapes \u00XX). Mirror
    # models/train_pentest_dqn.py:build_wire_request_components.
    wire_technique = _effective_wire_technique(technique)
    if wire_technique == "hpp_query_pollution" and param_name:
        # Duplicate pairs via urlencode(): q=<first>&q=<payload> (+ extra
        # fields first, as in the trainer). The query string is embedded in
        # the target URL because a dict cannot hold duplicate keys.
        first_val, raw_payload = _split_hpp_payload(str(payload_value), param_name)
        pairs = [(str(k), str(v)) for k, v in extra_fields.items()]
        pairs += [(param_name, first_val), (param_name, raw_payload)]
        sep = "&" if "?" in target_path else "?"
        target_path = f"{target_path}{sep}{urllib.parse.urlencode(pairs)}"
        if request_type == "json" and body_allowed:
            json_data = dict(extra_fields)
            json_data[param_name] = raw_payload
    elif wire_technique == "json_duplicate_key_tamper" and param_name and request_type == "json" and body_allowed:
        # Raw body_bytes with a duplicated key — must go out as `content`,
        # never through httpx json= (which cannot express duplicate keys).
        stripped = str(payload_value).strip()
        if stripped.startswith("{") and '"benign_preview"' in stripped:
            content = stripped
        else:
            parts = [f"{json.dumps(k)}: {json.dumps(v)}" for k, v in extra_fields.items()]
            parts.append(f'{json.dumps(param_name)}: "benign_preview"')
            parts.append(f"{json.dumps(param_name)}: {json.dumps(payload_value)}")
            content = "{" + ", ".join(parts) + "}"
        headers = {"Content-Type": "application/json"}
    elif wire_technique == "xss_json_unicode_escape" and request_type == "json" and body_allowed:
        # Single-backslash \u00XX on the wire: json.dumps escapes the
        # backslash (\\u003c), so undo exactly that doubling, as the trainer
        # does with re.sub(r"\\\\u(00..)", r"\\u\1", raw_json).
        body_obj = dict(extra_fields)
        if param_name:
            body_obj[param_name] = payload_value
        raw_json = json.dumps(body_obj)
        raw_json = re.sub(r"\\\\u(00[0-9a-fA-F]{2})", r"\\u\1", raw_json)
        content = raw_json
        headers = {"Content-Type": "application/json"}
    elif request_type == "multipart":
        content_multipart = case.get("upload_content") or '<?php echo "PBL6_UPLOAD"; ?>'
        content_type = case.get("upload_content_type") or "application/octet-stream"
        if param_name:
            files = {param_name: (str(payload_value), content_multipart, content_type)}
        form_data = dict(extra_fields) if extra_fields else None
    elif request_type == "multipart-form":
        form_data = dict(extra_fields) if extra_fields else None
        if param_name:
            files = {param_name: (None, str(payload_value))}
    elif request_type == "xml":
        content = str(payload_value)
        headers = {"Content-Type": "application/xml"}
    elif request_type == "graphql":
        json_data = {"query": str(payload_value)}
        if extra_fields:
            json_data["variables"] = dict(extra_fields)
    elif request_type == "path":
        quoted_val = urllib.parse.quote(str(payload_value), safe="")
        placeholder = f"{{{param_name}}}" if param_name else ""
        if placeholder and placeholder in target_path:
            target_path = target_path.replace(placeholder, quoted_val)
        elif "{" in target_path and "}" in target_path:
            target_path = re.sub(r"\{[^}]+\}", quoted_val, target_path)
        if extra_fields:
            json_data = dict(extra_fields)
    elif request_type == "form" and body_allowed:
        form_data = dict(extra_fields)
        if param_name:
            form_data[param_name] = payload_value
        if not form_data:
            form_data = None
    elif request_type == "json" and body_allowed:
        json_data = dict(extra_fields)
        if param_name:
            json_data[param_name] = payload_value
        if not json_data:
            json_data = None
    else:
        params = dict(extra_fields)
        if param_name:
            params[param_name] = payload_value
        if not params:
            params = None

    if request_type != "path" and "{" in target_path and "}" in target_path:
        # Expand placeholders only in the path portion: an HPP query string
        # appended above may legitimately contain braces inside the payload.
        path_part, _, query_part = target_path.partition("?")
        path_part = re.sub(r"\{[^}]+\}", "1", path_part)
        target_path = path_part + (f"?{query_part}" if query_part else "")

    target = f"{base_url.rstrip('/')}{target_path}" if base_url is not None else target_path
    return method, target, params, json_data, form_data, files, content, headers


async def probe_websocket(url: str, payload: str, timeout: float = 5.0) -> dict[str, Any]:
    """Probe WebSocket tối thiểu: bắt tay, gửi payload text, đọc 1 phản hồi.

    Cần gói ``websockets`` (>= 17, đã có trong venv audit). Trả về dict:
    {"connected": bool, "echoed": bool, "response": str | None,
    "error": str | None}. "echoed" = True khi response chứa nguyên văn
    payload (server echo lại). Không raise khi kết nối thất bại hay
    timeout — lỗi ghi vào "error". Chưa nối vào campaign (chỉ có probe
    + test): endpoint ws:// cần được recon phát hiện trước (việc sau).
    """
    try:
        import websockets
    except ImportError:
        return {
            "connected": False,
            "echoed": False,
            "response": None,
            "error": "websockets chưa cài đặt (pip install websockets>=17)",
        }
    try:
        async with websockets.connect(url, open_timeout=timeout) as ws:
            await ws.send(payload)
            try:
                raw = await asyncio.wait_for(ws.recv(), timeout=timeout)
            except TimeoutError:
                return {"connected": True, "echoed": False, "response": None, "error": "timeout chờ phản hồi"}
            response = raw if isinstance(raw, str) else raw.decode("utf-8", errors="replace")
            return {
                "connected": True,
                "echoed": payload in response,
                "response": response,
                "error": None,
            }
    except Exception as exc:  # noqa: BLE001 - probe thất bại là kết quả, không phải lỗi
        return {"connected": False, "echoed": False, "response": None, "error": str(exc)[:300]}

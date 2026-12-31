# -*- coding: utf-8 -*-
"""Vòng phản hồi lỗi (error-feedback) cho Red Team.

Trước đây runner chỉ phản ứng khi WAF chặn (403/429): gặp 400/422 do
thiếu field bắt buộc thì vẫn bắn lại nguyên cấu trúc cũ qua các vòng
đột biến payload — request không bao giờ "hợp lệ" nên payload không
tới được logic đích. Module này đọc body lỗi validation của các stack
phổ biến (DRF/Django, FastAPI/Pydantic, HTML form errorlist), suy ra
field thiếu/sai kiểu và sinh giá trị lành để vá request rồi thử lại —
đúng cách pentester thật đọc message lỗi để sửa request.

Kèm theo: trích CSRF token + hidden field từ HTML form (Django thật
luôn có ``csrfmiddlewaretoken`` ẩn; parser recon cũ bỏ qua field này
nên mọi POST form đều bị 403 CSRF), và thu hoạch token/secret từ
response khai thác thành công để pha nối chuỗi (agent/chain.py) dùng.
"""
from __future__ import annotations

import json
import re
from html.parser import HTMLParser
from typing import Any

# Field lỗi không gắn với field cụ thể — không vá được bằng cách thêm field.
_NON_FIELD_KEYS = {"non_field_errors", "detail", "message", "error", "errors", "__all__"}

_CSRF_FIELD_NAMES = (
    "csrfmiddlewaretoken",
    "_csrf",
    "csrf_token",
    "authenticity_token",
    "__requestverificationtoken",
)

_CSRF_FAILURE_SIGNS = (
    "csrf verification failed",
    "csrf token missing",
    "csrf token incorrect",
    "invalid csrf",
    "csrf cookie not set",
    "forbidden (csrf",
)


def is_csrf_failure(status_code: int, body: str) -> bool:
    """True khi 403 đến từ CSRF của app đích chứ không phải WAF chặn."""
    if status_code != 403 or not body:
        return False
    low = body.lower()
    return any(sign in low for sign in _CSRF_FAILURE_SIGNS)


def _messages_from_value(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        out: list[str] = []
        for item in value:
            out.extend(_messages_from_value(item))
        return out
    if isinstance(value, dict):
        out = []
        for item in value.values():
            out.extend(_messages_from_value(item))
        return out
    return [str(value)] if value is not None else []


def parse_validation_errors(body: str) -> dict[str, list[str]]:
    """Trích {field: [message]} từ body lỗi 400/422.

    Hỗ trợ các dạng thật gặp ở lab + web Django/FastAPI:
    - DRF: ``{"email": ["This field is required."]}``
    - DRF lồng: ``{"errors": {"email": [...]}}`` / ``{"detail": {...}}``
    - FastAPI/Pydantic: ``{"detail": [{"loc": ["body", "email"], "msg": "..."}]}``
    - Django HTML form: ``<ul class="errorlist"><li>...</li></ul>`` kèm
      ``id_<field>`` trong trang (gán lỗi cho field xuất hiện gần nhất
      trong HTML là không đáng tin — chỉ lấy field từ ``for="id_x"``
      của label đi kèm errorlist nếu có).
    - Text thuần: ``"field 'email' is required"`` / ``"email: This field..."``
    """
    if not body:
        return {}
    errors: dict[str, list[str]] = {}

    def _add(field: str, messages: list[str]) -> None:
        field = str(field).strip()
        if not field or field.lower() in _NON_FIELD_KEYS:
            return
        errors.setdefault(field, []).extend(messages or ["invalid"])

    try:
        data = json.loads(body)
    except (ValueError, TypeError):
        data = None

    if isinstance(data, dict):
        # FastAPI/Pydantic: detail là list các {loc, msg}.
        detail = data.get("detail")
        if isinstance(detail, list):
            for item in detail:
                if isinstance(item, dict) and item.get("loc"):
                    loc = [str(p) for p in item["loc"] if str(p) not in ("body", "query", "path", "header")]
                    if loc:
                        _add(loc[-1], [str(item.get("msg") or "invalid")])
        # Container lồng: {"errors": {...}} hoặc {"detail": {...}}.
        for container_key in ("errors", "detail", "fields"):
            nested = data.get(container_key)
            if isinstance(nested, dict):
                for field, value in nested.items():
                    _add(field, _messages_from_value(value))
        # DRF phẳng: mọi key còn lại có value list/str là field lỗi.
        for field, value in data.items():
            if field in ("errors", "detail", "fields"):
                continue
            if isinstance(value, (list, str, dict)):
                _add(field, _messages_from_value(value))
        if errors:
            return errors

    # Django HTML: errorlist đi kèm label for="id_<field>".
    for match in re.finditer(
        r'<ul[^>]*class="[^"]*errorlist[^"]*"[^>]*>(.*?)</ul>\s*(?:<label[^>]*for="id_([A-Za-z0-9_]+)")?',
        body,
        re.IGNORECASE | re.DOTALL,
    ):
        items = re.findall(r"<li[^>]*>(.*?)</li>", match.group(1), re.IGNORECASE | re.DOTALL)
        messages = [re.sub(r"<[^>]+>", "", i).strip() for i in items if i.strip()]
        if match.group(2):
            _add(match.group(2), messages)
    if errors:
        return errors

    # Text thuần các mẫu phổ biến.
    for pattern in (
        r"field ['\"]([A-Za-z0-9_]+)['\"] is required",
        r"['\"]([A-Za-z0-9_]+)['\"] is required",
        r"missing (?:required )?(?:field|parameter)[: ]+['\"]?([A-Za-z0-9_]+)",
        r"^([A-Za-z0-9_]+): (?:This field|Enter a valid|A valid|Ensure this)",
    ):
        for match in re.finditer(pattern, body, re.IGNORECASE | re.MULTILINE):
            _add(match.group(1), ["required"])
    return errors


def benign_value_for(field: str, messages: list[str] | None = None) -> Any:
    """Sinh giá trị lành hợp lệ cho field theo tên + message lỗi.

    Ưu tiên tín hiệu kiểu trong message (server nói rõ nó muốn gì),
    sau đó mới tới heuristic theo tên field.
    """
    name = field.lower()
    text = " ".join(messages or []).lower()

    if "valid integer" in text or "whole number" in text:
        return 1
    if "valid number" in text or "decimal" in text:
        return 1.0
    if "valid email" in text or "email" in name:
        return "redteam@example.com"
    if "valid url" in text or name in ("url", "website", "link", "homepage"):
        return "https://example.com/"
    if "valid date" in text or "date" in name:
        return "2026-01-01"
    if "boolean" in text or name.startswith(("is_", "has_", "can_")) or name in ("active", "enabled"):
        return True
    if "password" in name or "passwd" in name:
        return "RedTeam@12345"
    if "username" in name or name in ("user", "login", "account"):
        return "redteam_user"
    if "phone" in name or "mobile" in name or "tel" in name:
        return "0900000000"
    if any(k in name for k in ("price", "amount", "total", "cost", "balance")):
        return 10000
    if any(k in name for k in ("quantity", "qty", "count", "stock", "age", "year", "page", "limit")):
        return 1
    if name == "id" or name.endswith("_id") or name.endswith("id") and len(name) > 2:
        return 1
    if "name" in name:
        return "Red Team"
    if any(k in name for k in ("address", "street", "city", "country")):
        return "Da Nang"
    if any(k in name for k in ("title", "subject", "summary")):
        return "Red Team Probe"
    if any(k in name for k in ("description", "content", "comment", "message", "note", "bio", "text")):
        return "red team probe content"
    if "code" in name or "otp" in name:
        return "123456"
    return "redteam"


def repair_extra_fields(
    extra_fields: dict[str, Any],
    body: str,
    *,
    exclude_field: str | None = None,
) -> tuple[dict[str, Any], list[str]]:
    """Vá extra_fields theo lỗi validation; trả (fields_mới, field_đã_vá).

    Không đụng field đang mang payload tấn công (exclude_field) — vá
    field đó bằng giá trị lành sẽ xóa mất payload. Field đã có giá trị
    mà server vẫn báo sai kiểu thì thay bằng giá trị lành đúng kiểu;
    field báo "required" mà đã có giá trị thì bỏ qua (lỗi nằm chỗ khác,
    vá nữa chỉ lặp vô hạn).
    """
    errors = parse_validation_errors(body)
    if not errors:
        return dict(extra_fields), []
    repaired: list[str] = []
    new_fields = dict(extra_fields)
    for field, messages in errors.items():
        if exclude_field and field == exclude_field:
            continue
        joined = " ".join(messages).lower()
        already = field in new_fields and new_fields[field] not in (None, "")
        if already and ("required" in joined or "blank" in joined or "may not be blank" in joined):
            continue
        value = benign_value_for(field, messages)
        if new_fields.get(field) == value:
            continue
        new_fields[field] = value
        repaired.append(field)
    return new_fields, repaired


class _HiddenFieldParser(HTMLParser):
    """Thu thập hidden input (name -> value) của mọi form trong trang."""

    def __init__(self) -> None:
        super().__init__()
        self.hidden: dict[str, str] = {}

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() != "input":
            return
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        if attr_map.get("type", "").lower() == "hidden" and attr_map.get("name"):
            self.hidden[attr_map["name"]] = attr_map.get("value", "")


def extract_hidden_fields(html: str) -> dict[str, str]:
    if not html:
        return {}
    parser = _HiddenFieldParser()
    try:
        parser.feed(html)
    except Exception:
        return {}
    return dict(parser.hidden)


def extract_csrf_token(html: str) -> tuple[str, str] | None:
    """Trả (tên field, token) của CSRF hidden input đầu tiên tìm thấy."""
    hidden = extract_hidden_fields(html)
    for name in _CSRF_FIELD_NAMES:
        if hidden.get(name):
            return name, hidden[name]
    # Meta tag kiểu Rails/Laravel: <meta name="csrf-token" content="...">
    match = re.search(
        r'<meta[^>]+name=["\']csrf-token["\'][^>]+content=["\']([^"\']+)["\']',
        html or "",
        re.IGNORECASE,
    )
    if match:
        return "csrf_token", match.group(1)
    return None


_TOKEN_KEYS = (
    "access_token", "access", "token", "auth_token", "jwt",
    "refresh_token", "refresh", "session_token", "id_token",
)


def extract_secrets(body: str) -> dict[str, Any]:
    """Thu hoạch token + cờ quyền từ response (JSON) khai thác thành công.

    Dùng cho pha nối chuỗi: token chiếm được ở bước 1 (SQLi auth bypass,
    login...) phải được mang sang bước 2 thay vì dừng ở preview.
    """
    secrets: dict[str, Any] = {}
    if not body:
        return secrets
    try:
        data = json.loads(body)
    except (ValueError, TypeError):
        data = None

    def _walk(node: Any, depth: int = 0) -> None:
        if depth > 4:
            return
        if isinstance(node, dict):
            for key, value in node.items():
                low = str(key).lower()
                if low in _TOKEN_KEYS and isinstance(value, str) and len(value) >= 8:
                    secrets.setdefault("token", value)
                    secrets.setdefault("token_key", low)
                elif low in ("is_staff", "is_superuser", "is_admin", "role", "roles"):
                    secrets.setdefault(low, value)
                elif low in ("username", "email") and isinstance(value, str):
                    secrets.setdefault(low, value)
                else:
                    _walk(value, depth + 1)
        elif isinstance(node, list):
            for item in node[:5]:
                _walk(item, depth + 1)

    if data is not None:
        _walk(data)
    if "token" not in secrets:
        # JWT trần trong text/HTML.
        match = re.search(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}", body)
        if match:
            secrets["token"] = match.group(0)
            secrets["token_key"] = "jwt"
    return secrets


def redact_secrets(secrets: dict[str, Any]) -> dict[str, Any]:
    """Bản che token để ghi vào report (chỉ giữ 4 ký tự cuối)."""
    out = dict(secrets)
    token = out.get("token")
    if isinstance(token, str) and token:
        out["token"] = f"***{token[-4:]}"
        out["token_present"] = True
    return out

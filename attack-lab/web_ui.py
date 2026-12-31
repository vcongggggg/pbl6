"""Standalone Black-Box Red Team Pentest Console (:8080).

Strictly isolated attacker-side FastAPI application inside ``attack-lab/``.
- ZERO imports from ``gateway`` or ``ml_engine``.
- ZERO access to Blue Team telemetry, SQLite logs, rule scores, or ML scores.
- Observes ONLY genuine black-box HTTP responses (status code, latency, body preview)
  and displays Red Team's own OpenAPI recon + Dueling-DQN Q(s, a) rankings.

Run:
    python attack-lab/web_ui.py
"""

from __future__ import annotations

import asyncio
import atexit
import hmac
import json
import logging
import os
import random
import secrets
import statistics
import sys
import threading
import time
import urllib.parse
from pathlib import Path
from typing import Any

import httpx
import uvicorn
from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, StreamingResponse
from pydantic import BaseModel, Field

_ATTACK_LAB_DIR = Path(__file__).resolve().parent
if str(_ATTACK_LAB_DIR) not in sys.path:
    sys.path.insert(0, str(_ATTACK_LAB_DIR))

from agent.chain import run_post_exploitation  # noqa: E402
from agent.crawler import Crawler, merge_endpoint_dicts  # noqa: E402
from agent.evasion import EvasionEngine, suggest_chain  # noqa: E402
from agent.exploits import LogicExploitEngine  # noqa: E402
from agent.external_tools import InteractshSession, compare_discovery, run_external_tool, tool_statuses  # noqa: E402
from agent.feedback import extract_csrf_token, extract_secrets, is_csrf_failure, repair_extra_fields  # noqa: E402
from agent.oob import (  # noqa: E402
    DELAY_PAYLOADS,
    DNSCallbackServer,
    OOBCallbackServer,
    build_dns_oob_payload,
    time_based_verdict,
)
from agent.pentest_advisor import PentestDQNAdvisor  # noqa: E402
from agent.poc_generator import PoCGenerator  # noqa: E402
from agent.recon import APIReconAgent  # noqa: E402
from agent.store import (  # noqa: E402
    RunStore,
    generate_pentest_report_md,
    redact_secrets,
    remediation_for_family,
    save_report_files,
    severity_for_family,
)
from agent.synthesizer import FALLBACK_TEST_CASES, OpenAPIPayloadSynthesizer  # noqa: E402
from agent.tools import (  # noqa: E402
    AuthSession,
    HttpDispatcher,
    build_request_parts,
    confirm_exploitation,
    is_gateway_block_response,
    needs_exploitation_confirmation,
    parse_waf_wire_telemetry,
    pick_user_agent,
    probe_websocket,
    random_xff_ip,
)
from agent.traffic_capture import TrafficCaptureStore  # noqa: E402
from environment.pentest_env import encode_pentest_state_64d, get_valid_actions_for_case  # noqa: E402
from web_ui_capture import create_capture_app  # noqa: E402
from web_ui_html import CONSOLES_HTML as _CONSOLES_HTML  # noqa: E402

logger = logging.getLogger("attack_lab.web_ui")

_ADVISOR = PentestDQNAdvisor()
_EVASION_ENGINE = EvasionEngine()
_CAPTURE_STORE = TrafficCaptureStore()


def _extract_wire_waf_score(
    headers: Any,
    body_text: str,
    status_code: int,
) -> float:
    """Extract wire WAF risk score from X-WAF-Risk-Score header or block JSON fallback (#6)."""
    is_blocked = is_gateway_block_response(status_code, body_text)
    body_json: dict[str, Any] | None = None
    if is_blocked and body_text:
        try:
            parsed = json.loads(body_text)
            if isinstance(parsed, dict):
                body_json = parsed
        except Exception:
            body_json = None
    _, _, _, _, score = parse_waf_wire_telemetry(
        dict(headers) if headers else {},
        body_json=body_json,
        is_blocked=is_blocked,
    )
    return float(score) if score is not None else 0.0
_STEALTH_RNG = random.Random()
_OOB_SERVER: OOBCallbackServer | None = None
_OOB_LOCK = threading.Lock()
_DNS_OOB_SERVERS: dict[tuple[str, int], DNSCallbackServer] = {}
_DNS_OOB_META: dict[tuple[str, int], dict[str, Any]] = {}
_DNS_OOB_LOCK = threading.Lock()
_DNS_OOB_IDLE_TTL_S = 120.0
_DNS_OOB_MAX_SERVERS = 8

_AUTH_SESSIONS: dict[str, dict[str, Any]] = {}
_AUTH_SESSIONS_LOCK = threading.Lock()
_AUTH_SESSION_TTL_S = 3600.0
_AUTH_SESSIONS_MAX = 64

_STREAM_TOKENS: dict[str, dict[str, Any]] = {}
_STREAM_TOKENS_LOCK = threading.Lock()
_STREAM_TOKEN_TTL_S = 60.0
_STREAM_TOKENS_MAX = 64

_LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}


def _prune_auth_sessions() -> None:
    now = time.monotonic()
    with _AUTH_SESSIONS_LOCK:
        for sid in [s for s, v in _AUTH_SESSIONS.items() if now - v["created_at"] > _AUTH_SESSION_TTL_S]:
            _AUTH_SESSIONS.pop(sid, None)
        while len(_AUTH_SESSIONS) > _AUTH_SESSIONS_MAX:
            oldest_sid = min(_AUTH_SESSIONS.items(), key=lambda kv: kv[1]["created_at"])[0]
            _AUTH_SESSIONS.pop(oldest_sid, None)


def _prune_dns_oob_locked(now: float) -> None:
    for key in list(_DNS_OOB_SERVERS.keys()):
        meta = _DNS_OOB_META.get(key) or {"refcount": 0, "last_used": 0.0}
        if meta["refcount"] <= 0 and (
            now - float(meta["last_used"]) > _DNS_OOB_IDLE_TTL_S or len(_DNS_OOB_SERVERS) > _DNS_OOB_MAX_SERVERS
        ):
            srv = _DNS_OOB_SERVERS.pop(key, None)
            _DNS_OOB_META.pop(key, None)
            if srv is not None:
                try:
                    srv.stop()
                except Exception:
                    pass


def _acquire_dns_oob_server(domain: str, port: int, *, acquire_ref: bool = True) -> tuple[tuple[str, int], DNSCallbackServer]:
    host = (os.getenv("RED_DNS_OOB_HOST", "127.0.0.1") or "").strip() or "127.0.0.1"
    key = (host, port)
    now = time.monotonic()
    with _DNS_OOB_LOCK:
        _prune_dns_oob_locked(now)
        srv = _DNS_OOB_SERVERS.get(key)
        if srv is None or not srv.is_running:
            srv = DNSCallbackServer(host=host, port=port, domain=domain)
            srv.start()
            _DNS_OOB_SERVERS[key] = srv
            _DNS_OOB_META[key] = {"refcount": 0, "last_used": now}
        else:
            srv.add_domain(domain)
        meta = _DNS_OOB_META.setdefault(key, {"refcount": 0, "last_used": now})
        if acquire_ref:
            meta["refcount"] = int(meta.get("refcount", 0)) + 1
        meta["last_used"] = now
        return key, srv


def _release_dns_oob_server(key: tuple[str, int]) -> None:
    with _DNS_OOB_LOCK:
        meta = _DNS_OOB_META.get(key)
        if meta is None:
            return
        meta["refcount"] = max(0, int(meta.get("refcount", 0)) - 1)
        meta["last_used"] = time.monotonic()
        if meta["refcount"] <= 0:
            srv = _DNS_OOB_SERVERS.pop(key, None)
            _DNS_OOB_META.pop(key, None)
            if srv is not None:
                try:
                    srv.stop()
                except Exception:
                    pass


def _get_dns_oob_server(domain: str, port: int) -> DNSCallbackServer:
    """Lấy (hoặc tạo) DNS OOB listener cho (host, port)."""
    _, srv = _acquire_dns_oob_server(domain, port, acquire_ref=False)
    return srv


def _stop_oob_server() -> None:
    """Dừng OOB callback server khi console tắt (hook atexit)."""
    global _OOB_SERVER
    with _OOB_LOCK:
        if _OOB_SERVER is not None:
            try:
                _OOB_SERVER.stop()
            except Exception:
                pass
            _OOB_SERVER = None
    with _DNS_OOB_LOCK:
        for _srv in list(_DNS_OOB_SERVERS.values()):
            try:
                _srv.stop()
            except Exception:
                pass
        _DNS_OOB_SERVERS.clear()
        _DNS_OOB_META.clear()


atexit.register(_stop_oob_server)


def _next_stealth_headers(rotate_ua: bool, xff_rotate: bool) -> dict[str, str]:
    """Header cho mỗi request trong console: xoay UA / XFF khi bật stealth."""
    headers = {"User-Agent": pick_user_agent(_STEALTH_RNG) if rotate_ua else "PBL6-RedTeam-Console/1.0"}
    if xff_rotate:
        headers["X-Forwarded-For"] = random_xff_ip(_STEALTH_RNG)
    return headers


DEFAULT_TARGET_URL = os.getenv("RED_TARGET_URL", "http://127.0.0.1:8000")
RED_HOST = os.getenv("RED_WEB_HOST", "127.0.0.1")
RED_PORT = int(os.getenv("RED_WEB_PORT", "8080"))
RED_PROXY_PORT = int(os.getenv("RED_PROXY_PORT", "8081"))
_CAPTURE_TARGET: str = DEFAULT_TARGET_URL.rstrip("/")


def _extract_provided_red_key(request: Request) -> str:
    header_key = (request.headers.get("x-red-api-key") or "").strip()
    if header_key:
        return header_key
    auth_header = (request.headers.get("authorization") or "").strip()
    if auth_header.lower().startswith("bearer "):
        return auth_header[7:].strip()
    return ""


def _check_csrf(request: Request) -> None:
    sec_fetch_site = (request.headers.get("sec-fetch-site") or "").strip().lower()
    if sec_fetch_site in ("cross-site", "same-site"):
        raise HTTPException(status_code=403, detail="Cross-site request blocked.")
    host = (request.headers.get("host") or "").strip().lower()
    origin = (request.headers.get("origin") or "").strip()
    if origin:
        origin_netloc = urllib.parse.urlsplit(origin).netloc.lower()
        if not origin_netloc or (host and origin_netloc != host):
            raise HTTPException(status_code=403, detail="Cross-origin request blocked.")
        return
    referer = (request.headers.get("referer") or "").strip()
    if referer and host:
        ref_netloc = urllib.parse.urlsplit(referer).netloc.lower()
        if ref_netloc and ref_netloc != host:
            raise HTTPException(status_code=403, detail="Cross-origin referer blocked.")


def _check_red_api_access(
    request: Request,
    *,
    check_csrf: bool = True,
    valid_stream_token: bool = False,
) -> None:
    bind_host = (os.getenv("RED_WEB_HOST", RED_HOST) or "").strip().lower()
    configured_key = (os.getenv("RED_API_KEY", "") or "").strip()
    if bind_host not in _LOOPBACK_HOSTS and not configured_key:
        raise HTTPException(
            status_code=500,
            detail="RED_API_KEY must be set when binding attack-lab console to a non-loopback host.",
        )
    if configured_key and not valid_stream_token:
        provided = _extract_provided_red_key(request)
        if not provided or not hmac.compare_digest(provided, configured_key):
            raise HTTPException(status_code=401, detail="Invalid or missing X-Red-API-Key.")
    if check_csrf:
        _check_csrf(request)


def _prune_stream_tokens_locked(now: float) -> None:
    for tok in [t for t, v in _STREAM_TOKENS.items() if now - float(v["created_at"]) > _STREAM_TOKEN_TTL_S]:
        _STREAM_TOKENS.pop(tok, None)
    while len(_STREAM_TOKENS) > _STREAM_TOKENS_MAX:
        oldest_tok = min(_STREAM_TOKENS.items(), key=lambda kv: kv[1]["created_at"])[0]
        _STREAM_TOKENS.pop(oldest_tok, None)


class ReconRequest(BaseModel):
    target_url: str = Field(..., min_length=1, max_length=512)
    spec_url: str | None = Field(default=None, max_length=512)
    campaign: str = Field(default="all", max_length=32)
    payload_variants: int = Field(default=3, ge=1, le=5)
    max_cases: int = Field(default=12, ge=1, le=30)
    crawl: bool = Field(default=False)
    # Phiên đăng nhập tạo trước bằng POST /api/auth/login (trả session_id),
    # giống /api/attack/stream — để crawl trong recon dùng chung cookie/
    # token thay vì chạy ẩn danh dù người dùng đã điền auth.
    auth_session_id: str | None = Field(default=None, max_length=64)


class CaptureTargetRequest(BaseModel):
    target_url: str = Field(..., min_length=1, max_length=512)


def validate_http_url(raw_url: str) -> str:
    """Validate an http/https URL (scheme + hostname, no embedded credentials).

    KHÔNG còn giới hạn phạm vi host: công cụ chấp nhận mọi URL mà người vận
    hành nhập, kể cả host công khai. Người vận hành chỉ được quét/kiểm thử
    các hệ thống mà mình có quyền (scope đã duyệt / hệ thống của chính mình);
    mọi giới hạn lab cũ (localhost/RFC1918/RED_ALLOWED_HOSTS) đã gỡ bỏ theo
    lệnh của user ngày 01/12/2026.
    """
    cleaned = raw_url.strip().rstrip("/")
    parsed = urllib.parse.urlparse(cleaned)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise HTTPException(status_code=400, detail="target_url/spec_url must be a valid http:// or https:// URL.")
    if parsed.username or parsed.password:
        raise HTTPException(status_code=400, detail="Embedded URL credentials are not allowed.")
    return cleaned


def _extract_json_keys(body_text: str) -> set[str]:
    """Return top-level JSON keys when body_text is a JSON object, else empty set."""
    if not body_text or not body_text.lstrip().startswith("{"):
        return set()
    try:
        parsed = json.loads(body_text)
        return {str(k) for k in parsed.keys()} if isinstance(parsed, dict) else set()
    except Exception:
        return set()


def classify_blackbox_verdict(
    status_code: int,
    body_text: str,
    bypass_keywords: list[str] | None = None,
    baseline: dict[str, Any] | None = None,
) -> str:
    """Infer pentest probe outcome purely from black-box HTTP status & response differential."""
    if status_code == 0:
        return "NETWORK_ERROR"
    if status_code == 403:
        # Fix4 #14: only the gateway's own block body counts as BLOCKED —
        # a 403 from the target app itself is its own decision.
        return "BLOCKED" if is_gateway_block_response(status_code, body_text) else "FORBIDDEN"
    if status_code == 429:
        # Fix4 #14: same pattern — an unmarked 429 is the target's own
        # throttle, not the gateway's rate limit.
        return "RATE_LIMITED" if is_gateway_block_response(status_code, body_text) else "THROTTLED"
    if status_code in (400, 422):
        return "REJECTED"
    if status_code in (404, 405):
        return "NOT_FOUND"
    if status_code >= 500:
        return "SERVER_ERROR"
    if 200 <= status_code < 300:
        if "[REDACTED" in body_text:
            return "BYPASSED_REDACTED"
        body_low = (body_text or "").lower()
        if baseline is not None:
            base_low = str(baseline.get("body_low") or "")
            base_keys: set[str] = set(baseline.get("json_keys") or set())
            base_len = int(baseline.get("length") or 0)
            base_status = int(baseline.get("status_code") or 0)
            probe_keys = _extract_json_keys(body_text)
            new_keys = probe_keys - base_keys
            matched_new_kw = bool(
                bypass_keywords
                and any(
                    str(kw).lower() in body_low and str(kw).lower() not in base_low
                    for kw in bypass_keywords
                    if kw
                )
            )
            matched_any_kw = bool(
                bypass_keywords and any(str(kw).lower() in body_low for kw in bypass_keywords if kw)
            )
            significant_growth = len(body_text or "") - base_len > max(120, int(base_len * 0.5))
            if matched_new_kw or new_keys or base_status == 403 or (significant_growth and matched_any_kw):
                return "EXPLOITED"
            return "PASSED_WAF"
        if bypass_keywords and any(str(kw).lower() in body_low for kw in bypass_keywords if kw):
            return "EXPLOITED"
        return "PASSED_WAF"
    return f"HTTP_{status_code}"


def _build_http_request_parts(
    base_url: str,
    case: dict[str, Any],
    payload_value: str,
    technique: str | None = None,
) -> tuple[str, str, dict[str, Any] | None, dict[str, Any] | None, dict[str, Any] | None, dict[str, Any] | None, str | None, dict[str, str] | None]:
    """Build HTTP request components via the shared ``agent.tools.build_request_parts`` helper."""
    return build_request_parts(case, payload_value, base_url=base_url, technique=technique)


def _synthesize_cases(target_url: str, spec_url: str | None, campaign: str, payload_variants: int = 3, crawl: bool = False, auth: AuthSession | None = None, login_cookies: Any = None) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Run Red Team OpenAPI recon, falling back to passive HTML/JS crawl when Swagger is hidden."""
    agent = APIReconAgent(
        target_base_url=target_url,
        spec_url_or_path=spec_url or None,
        timeout=8.0,
    )
    report_dict: dict[str, Any] | None = None
    try:
        report_dict = agent.run().to_dict()
    except Exception as exc:
        logger.info("OpenAPI recon unavailable for %s (%s); trying passive HTML/JS crawl.", target_url, exc)
        if not spec_url:
            try:
                crawled = agent.discover_from_html().to_dict()
                if crawled.get("endpoints"):
                    report_dict = crawled
            except Exception as crawl_exc:
                logger.info("Passive HTML/JS crawl failed for %s (%s).", target_url, crawl_exc)

    if report_dict is not None:
        # Crawler (tùy chọn): bổ sung endpoint cùng host mà OpenAPI bỏ sót.
        # Crawl dùng chung AuthSession của console khi có (login chạy trước recon); không có auth thì crawl ẩn danh như trước.
        # Cookie phiên đăng nhập (app cookie-session như Bookie Django) phải
        # đi qua client của Crawler: trước đây Crawler tạo client mới rỗng
        # cookie nên bị redirect về trang login. App token-auth không ảnh
        # hưởng (đã đi qua header Authorization của AuthSession).
        if crawl:
            try:
                crawl_client = None
                if login_cookies is not None:
                    crawl_client = httpx.Client(timeout=5.0, cookies=login_cookies)
                try:
                    crawled = Crawler(base_url=target_url, client=crawl_client, auth=auth, max_pages=20, max_depth=2).crawl()
                finally:
                    if crawl_client is not None:
                        crawl_client.close()
                report_dict["endpoints"] = merge_endpoint_dicts(
                    list(report_dict.get("endpoints") or []), list(crawled.to_dict().get("endpoints") or [])
                )
            except Exception as exc:
                logger.info("Crawl failed for %s (%s); dùng OpenAPI recon.", target_url, exc)
        synth = OpenAPIPayloadSynthesizer(report_dict)
        cases = synth.synthesize_test_cases(campaign=campaign or "all", payload_variants=payload_variants)
        spec_source = report_dict.get("spec_source", "none")
        endpoints = report_dict.get("endpoints", [])
        used_fallback = False
        if not cases:
            cases = OpenAPIPayloadSynthesizer._filter_campaign(list(FALLBACK_TEST_CASES), campaign)
            used_fallback = True
    else:
        cases = OpenAPIPayloadSynthesizer._filter_campaign(list(FALLBACK_TEST_CASES), campaign)
        spec_source = "blind_fallback"
        endpoints = []
        used_fallback = True

    meta = {
        "target_url": target_url,
        "spec_source": spec_source,
        "endpoints_discovered": len(endpoints),
        "cases_synthesized": len(cases),
        "used_fallback": used_fallback,
        "endpoints": endpoints,
    }
    return meta, cases


def _sse_frame(event_name: str, data: dict[str, Any]) -> str:
    return f"event: {event_name}\ndata: {json.dumps(data, ensure_ascii=False)}\n\n"


app = FastAPI(
    title="Red Team Black-Box Pentest Console",
    description="Standalone offensive AI testing console (no Blue Team telemetry coupling).",
    version="1.0.0",
)


@app.get("/", response_class=HTMLResponse)
async def index() -> HTMLResponse:
    html_out = _CONSOLES_HTML.replace("__DEFAULT_TARGET__", DEFAULT_TARGET_URL)
    html_out = html_out.replace("__PROXY_PORT__", str(RED_PROXY_PORT))
    return HTMLResponse(html_out)


@app.get("/api/status")
async def status(request: Request) -> dict[str, Any]:
    _check_red_api_access(request, check_csrf=False)
    return {
        "service": "red-team-console",
        "mode": "strict_black_box",
        "dqn_available": _ADVISOR.available,
        "dqn_backend": _ADVISOR.backend,
        "state_dim": 74,
        "action_dim": 36,
    }


class AuthLoginRequest(BaseModel):
    target_url: str = Field(..., min_length=1, max_length=512)
    login_path: str = Field(default="/api/v1/vulnerable/auth/login/", max_length=512)
    username: str = Field(default="", max_length=256)
    password: str = Field(default="", max_length=512)
    token: str | None = Field(default=None, max_length=4096)
    # Tiền tố proxy của WAF Gateway (mặc định "/api/proxy"): login đi qua
    # gateway như luồng tấn công chính. Bắn thẳng API gốc (:5000) thì gửi
    # "" vì :5000 không có route /api/proxy (gửi mặc định sẽ 404).
    proxy_prefix: str = Field(default="/api/proxy", max_length=64)


@app.post("/api/auth/login")
async def auth_login(req: AuthLoginRequest, request: Request) -> dict[str, Any]:
    """Đăng nhập 1 lần, lưu phiên trong RAM, trả về session_id."""
    _check_red_api_access(request)
    target = validate_http_url(req.target_url)
    auth_session = AuthSession(
        base_url=target,
        login_path=req.login_path or "/api/v1/vulnerable/auth/login/",
        username=req.username or "",
        password=req.password or "",
        token=req.token or None,
        proxy_prefix=req.proxy_prefix,
    )
    login_cookies: Any = None
    async with httpx.AsyncClient(timeout=httpx.Timeout(connect=4.0, read=8.0, write=4.0, pool=4.0)) as _login_client:
        auth_ok = await auth_session.login_async(_login_client)
        login_cookies = getattr(_login_client, "cookies", None)
    if not auth_ok:
        raise HTTPException(status_code=401, detail="Login thất bại — kiểm tra username/password/token và proxy_prefix.")
    _prune_auth_sessions()
    session_id = secrets.token_hex(16)
    with _AUTH_SESSIONS_LOCK:
        while len(_AUTH_SESSIONS) >= _AUTH_SESSIONS_MAX:
            oldest_sid = min(_AUTH_SESSIONS.items(), key=lambda kv: kv[1]["created_at"])[0]
            _AUTH_SESSIONS.pop(oldest_sid, None)
        _AUTH_SESSIONS[session_id] = {
            "auth": auth_session,
            "cookies": login_cookies,
            "target": target,
            "logged_in": True,
            "created_at": time.monotonic(),
        }
    return {"session_id": session_id, "logged_in": True, "has_token": bool(auth_session.token), "target_url": target}


@app.get("/api/runs")
async def list_runs(request: Request, limit: int = Query(default=20, ge=1, le=100)) -> dict[str, Any]:
    """Lịch sử campaign run đã lưu (RunStore SQLite, mới nhất trước)."""
    _check_red_api_access(request, check_csrf=False)
    store: RunStore | None = None
    try:
        store = RunStore()
        runs = store.list_runs(limit=limit)
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Không đọc được runs.db: {exc}") from exc
    finally:
        if store is not None:
            store.close()
    return {"count": len(runs), "runs": runs}


@app.get("/api/runs/{run_id}")
async def get_run_detail(run_id: str, request: Request) -> dict[str, Any]:
    """Xem chi tiết 1 vòng chạy (timeline các bước + lỗ hổng + đường dẫn báo cáo)."""
    _check_red_api_access(request, check_csrf=False)
    if not run_id or any(c not in "0123456789abcdefABCDEF-_" for c in run_id):
        raise HTTPException(status_code=400, detail="run_id không hợp lệ.")
    store: RunStore | None = None
    try:
        store = RunStore()
        run_data = store.load_run(run_id)
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Không đọc được runs.db: {exc}") from exc
    finally:
        if store is not None:
            store.close()
    if run_data is None:
        raise HTTPException(status_code=404, detail=f"Không tìm thấy vòng chạy {run_id}.")
    run_data = redact_secrets(run_data)
    report_dir = _ATTACK_LAB_DIR / "artifacts" / "reports" / run_id
    run_data["report_files"] = {
        "dir": str(report_dir),
        "md": str(report_dir / "report.md") if (report_dir / "report.md").exists() else None,
        "json": str(report_dir / "report.json") if (report_dir / "report.json").exists() else None,
    }
    return run_data


@app.get("/api/runs/{run_id}/report")
async def download_run_report(
    run_id: str,
    request: Request,
    format: str = Query(default="md", pattern="^(md|json)$"),
):
    """Tải hoặc xem báo cáo pentest của một vòng chạy (Markdown hoặc JSON)."""
    _check_red_api_access(request, check_csrf=False)
    if not run_id or any(c not in "0123456789abcdefABCDEF-_" for c in run_id):
        raise HTTPException(status_code=400, detail="run_id không hợp lệ.")
    store: RunStore | None = None
    try:
        store = RunStore()
        run_data = store.load_run(run_id)
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Không đọc được runs.db: {exc}") from exc
    finally:
        if store is not None:
            store.close()
    if run_data is None:
        raise HTTPException(status_code=404, detail=f"Không tìm thấy vòng chạy {run_id}.")
    run_data = redact_secrets(run_data)
    if format == "json":
        return JSONResponse(
            content=run_data,
            headers={"Content-Disposition": f'attachment; filename="redteam-report-{run_id}.json"'},
        )
    md_text = generate_pentest_report_md(run_data)
    return PlainTextResponse(
        content=md_text,
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="redteam-report-{run_id}.md"'},
    )


class WsProbeRequest(BaseModel):
    ws_url: str = Field(..., min_length=1, max_length=512)
    payload: str = Field(default="PBL6_WS_PROBE", max_length=4096)


@app.post("/api/ws/probe")
async def ws_probe(req: WsProbeRequest, request: Request) -> dict[str, Any]:
    """Probe WebSocket tối thiểu: bắt tay, gửi payload, đọc 1 phản hồi."""
    _check_red_api_access(request)
    if not req.ws_url.startswith(("ws://", "wss://")):
        raise HTTPException(status_code=400, detail="ws_url phải bắt đầu bằng ws:// hoặc wss://.")
    return await probe_websocket(req.ws_url, req.payload)


@app.post("/api/recon")
async def run_recon(req: ReconRequest, request: Request) -> dict[str, Any]:
    _check_red_api_access(request)
    target = validate_http_url(req.target_url)
    spec = validate_http_url(req.spec_url) if req.spec_url and req.spec_url.strip() else None
    auth_session: AuthSession | None = None
    login_cookies: Any = None
    if req.auth_session_id:
        _prune_auth_sessions()
        with _AUTH_SESSIONS_LOCK:
            _sess = _AUTH_SESSIONS.get(req.auth_session_id)
        if _sess is None:
            raise HTTPException(status_code=401, detail="auth_session_id không tồn tại hoặc đã hết hạn — gọi POST /api/auth/login trước.")
        if _sess["target"] != target:
            raise HTTPException(status_code=400, detail="auth_session_id thuộc target khác — đăng nhập lại cho target này.")
        auth_session = _sess["auth"]
        login_cookies = _sess["cookies"]
    meta, cases = await asyncio.to_thread(_synthesize_cases, target, spec, req.campaign, req.payload_variants, req.crawl, auth_session, login_cookies)
    return {**meta, "cases_selected": min(len(cases), req.max_cases), "cases": cases}


@app.get("/api/capture/list")
async def capture_list(request: Request) -> dict[str, Any]:
    _check_red_api_access(request, check_csrf=False)
    items = _CAPTURE_STORE.list_entries(redact_secrets=True)
    return {
        "proxy_url": f"http://{RED_HOST}:{RED_PROXY_PORT}",
        "target_url": _CAPTURE_TARGET,
        "count": len(items),
        "items": items,
    }


_PROXY_AUTH_LOCK = threading.Lock()
_PROXY_AUTH_CODES: dict[str, float] = {}
_PROXY_SESSION_TOKENS: dict[str, float] = {}
_PROXY_AUTH_TTL_S = 3600.0


def _prune_proxy_auth_locked(now: float) -> None:
    for code in [c for c, ts in _PROXY_AUTH_CODES.items() if now - ts > 120.0]:
        _PROXY_AUTH_CODES.pop(code, None)
    for tok in [t for t, ts in _PROXY_SESSION_TOKENS.items() if now - ts > _PROXY_AUTH_TTL_S]:
        _PROXY_SESSION_TOKENS.pop(tok, None)


def _mint_proxy_auth_code() -> str:
    code = secrets.token_urlsafe(24)
    now = time.monotonic()
    with _PROXY_AUTH_LOCK:
        _prune_proxy_auth_locked(now)
        _PROXY_AUTH_CODES[code] = now
    return code


def _exchange_proxy_auth_code(code: str) -> str | None:
    now = time.monotonic()
    with _PROXY_AUTH_LOCK:
        _prune_proxy_auth_locked(now)
        if code not in _PROXY_AUTH_CODES:
            return None
        _PROXY_AUTH_CODES.pop(code, None)
        tok = secrets.token_urlsafe(24)
        _PROXY_SESSION_TOKENS[tok] = now
    return tok


def _has_valid_proxy_cookie(request: Request) -> bool:
    tok = (request.cookies.get("pbl6_red_proxy_auth") or "").strip()
    if not tok:
        return False
    now = time.monotonic()
    with _PROXY_AUTH_LOCK:
        _prune_proxy_auth_locked(now)
        return any(hmac.compare_digest(tok, k) for k in _PROXY_SESSION_TOKENS)


@app.post("/api/capture/target")
async def capture_set_target(req: CaptureTargetRequest, request: Request) -> dict[str, str]:
    _check_red_api_access(request)
    global _CAPTURE_TARGET
    _CAPTURE_TARGET = validate_http_url(req.target_url)
    res: dict[str, str] = {"target_url": _CAPTURE_TARGET}
    if (os.getenv("RED_API_KEY", "") or "").strip():
        res["proxy_auth_code"] = _mint_proxy_auth_code()
    return res


@app.post("/api/capture/clear")
async def capture_clear(request: Request) -> dict[str, Any]:
    _check_red_api_access(request)
    _CAPTURE_STORE.clear()
    return {"status": "ok", "count": 0}


@app.post("/api/capture/import-har")
async def capture_import_har(request: Request) -> dict[str, Any]:
    _check_red_api_access(request)
    max_har_bytes = 5 * 1024 * 1024
    try:
        content_len = int(request.headers.get("content-length") or 0)
    except ValueError:
        content_len = 0
    if content_len > max_har_bytes:
        raise HTTPException(status_code=413, detail="HAR payload exceeds 5 MB limit.")
    # Fix4 #10: streaming read with a running total (same pattern as the
    # capture proxy in web_ui_capture.py) — reject the moment the total
    # passes 5 MB. Reading the whole body first lets a chunked upload with
    # no Content-Length buffer unboundedly before the check runs.
    body_chunks: list[bytes] = []
    body_len = 0
    async for chunk in request.stream():
        body_chunks.append(chunk)
        body_len += len(chunk)
        if body_len > max_har_bytes:
            raise HTTPException(status_code=413, detail="HAR payload exceeds 5 MB limit.")
    raw = b"".join(body_chunks)
    try:
        payload = json.loads(raw)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Invalid JSON payload: {exc}") from exc
    if not isinstance(payload, dict):
        raise HTTPException(status_code=400, detail="HAR payload must be a JSON object.")
    target_origin = payload.get("target_origin") if isinstance(payload.get("target_origin"), str) else None
    try:
        imported = await asyncio.to_thread(_CAPTURE_STORE.import_har, payload, target_origin=target_origin)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    items = _CAPTURE_STORE.list_entries(redact_secrets=True)
    return {"imported": imported, "count": len(items), "items": items}


def _check_capture_proxy_access(request: Request) -> None:
    if _has_valid_proxy_cookie(request):
        bind_host = (os.getenv("RED_WEB_HOST", RED_HOST) or "").strip().lower()
        configured_key = (os.getenv("RED_API_KEY", "") or "").strip()
        if bind_host not in _LOOPBACK_HOSTS and not configured_key:
            raise HTTPException(
                status_code=500,
                detail="RED_API_KEY must be set when binding attack-lab console to a non-loopback host.",
            )
        return
    _check_red_api_access(request, check_csrf=False)


capture_app = create_capture_app(
    capture_store=_CAPTURE_STORE,
    get_target=lambda: _CAPTURE_TARGET,
    auth_check=_check_capture_proxy_access,
    # Ponytail #10: CSRF check ONLY for the capture app's own control routes
    # (/__capture__/*) — never for proxied browser traffic, whose foreign
    # Origin/Referer would otherwise 403 legitimate captures.
    csrf_check=lambda req: _check_red_api_access(req, check_csrf=True),
    httpx_client_factory=lambda **kw: httpx.AsyncClient(**kw),
    proxy_code_exchanger=_exchange_proxy_auth_code,
)


class AttackTokenRequest(BaseModel):
    target_url: str = Field(..., min_length=1, max_length=512)
    spec_url: str | None = Field(default=None, max_length=512)
    strategy: str = Field(default="dqn", pattern="^(dqn|random|static)$")
    campaign: str = Field(default="all", max_length=32)
    source: str = Field(default="auto", pattern="^(auto|captured)$")
    max_attempts: int = Field(default=3, ge=1, le=6)
    max_cases: int = Field(default=12, ge=1, le=30)
    delay_ms: int = Field(default=0, ge=0, le=2000)
    chain: str = Field(default="auto", pattern="^(auto|off)$")
    rotate_ua: bool = Field(default=False)
    jitter_ms: int = Field(default=0, ge=0, le=2000)
    xff_rotate: bool = Field(default=False)
    blind: bool = Field(default=False)
    oob: bool = Field(default=False)
    oob_dns_domain: str | None = Field(default=None, max_length=253)
    oob_dns_port: int = Field(default=53, ge=1, le=65535)
    payload_variants: int = Field(default=3, ge=1, le=5)
    crawl: bool = Field(default=False)
    retries: int = Field(default=1, ge=0, le=3)
    concurrency: int = Field(default=1, ge=1, le=10)
    auth_session_id: str | None = Field(default=None, max_length=64)
    external_tools: list[str] = Field(default_factory=list, max_length=8)
    external_profile: str = Field(default="safe", pattern="^(safe|full)$")
    external_wordlist: str | None = Field(default=None, max_length=512)
    external_timeout_s: int = Field(default=180, ge=10, le=600)
    external_compare_waf: bool = Field(default=False)
    external_origin_url: str | None = Field(default=None, max_length=512)


class ToolsRunRequest(BaseModel):
    target_url: str = Field(..., min_length=1, max_length=512)
    tools: list[str] = Field(..., min_length=1, max_length=8)
    profile: str = Field(default="safe", pattern="^(safe|full)$")
    wordlist: str | None = Field(default=None, max_length=512)
    timeout_s: int = Field(default=180, ge=10, le=600)
    auth_session_id: str | None = Field(default=None, max_length=64)


def _external_headers(auth_session: AuthSession | None) -> dict[str, str]:
    return auth_session.auth_headers() if auth_session is not None else {}


def _default_wordlist() -> str:
    return str(_ATTACK_LAB_DIR / "wordlists" / "api-common.txt")


def _default_spec_path() -> str:
    return str(_ATTACK_LAB_DIR / "scenarios" / "vulnerable_openapi_spec.json")


@app.get("/api/tools/status")
async def external_tools_status(request: Request) -> dict[str, Any]:
    """Trạng thái cài đặt công cụ ngoài cho panel Studio."""
    _check_red_api_access(request, check_csrf=False)
    tools = await asyncio.to_thread(tool_statuses)
    return {"count": len(tools), "tools": tools, "default_wordlist": _default_wordlist()}


_STATIC_ASSET_EXTS = (
    ".css", ".js", ".png", ".jpg", ".jpeg", ".gif", ".svg",
    ".ico", ".woff", ".woff2", ".map", ".ttf", ".eot",
)


def _is_static_path(raw_ep: str) -> bool:
    path = urllib.parse.urlsplit(raw_ep or "").path.lower()
    return any(path.endswith(ext) for ext in _STATIC_ASSET_EXTS)


def _cases_from_discovered_endpoints(
    endpoints: list[str],
    tool_name: str,
    campaign: str,
    payload_variants: int,
    existing_cases: list[dict[str, Any]],
    max_extra: int = 6,
) -> list[dict[str, Any]]:
    """Chuyển endpoint phát hiện từ katana/ffuf thành test case deduped cho pha probe."""
    seen_eps: set[tuple[str, tuple[str, ...]]] = set()
    ep_dicts: list[dict[str, Any]] = []
    allowed_paths: set[str] = set()
    for raw in endpoints or []:
        parts = urllib.parse.urlsplit(str(raw or "").strip())
        path = parts.path or "/"
        if not path.startswith("/"):
            path = "/" + path
        if _is_static_path(path):
            continue
        qparams = tuple(sorted(urllib.parse.parse_qs(parts.query, keep_blank_values=True).keys()))
        key = (path, qparams)
        if key in seen_eps:
            continue
        seen_eps.add(key)
        allowed_paths.add(path)
        ep_dicts.append({
            "path": path,
            "method": "GET",
            "parameters": [
                {"name": k, "location": "query", "param_type": "string"}
                for k in qparams
            ],
        })
    if not ep_dicts:
        return []
    synthesized = OpenAPIPayloadSynthesizer({"endpoints": ep_dicts}).synthesize_test_cases(
        campaign=campaign, payload_variants=payload_variants,
    )
    seen_cases = {
        (
            str(c.get("method") or "GET").upper(),
            str(c.get("endpoint") or ""),
            str(c.get("family") or ""),
            str(c.get("param_name") or ""),
        )
        for c in existing_cases
    }
    added: list[dict[str, Any]] = []
    for case in synthesized:
        ep_path = str(case.get("endpoint") or "")
        if ep_path not in allowed_paths:
            continue
        ck = (
            str(case.get("method") or "GET").upper(),
            ep_path,
            str(case.get("family") or ""),
            str(case.get("param_name") or ""),
        )
        if ck in seen_cases:
            continue
        seen_cases.add(ck)
        enriched = dict(case)
        enriched["discovered_by"] = tool_name
        added.append(enriched)
        if len(added) >= max_extra:
            break
    return added


@app.post("/api/tools/run")
async def run_external_tools(req: ToolsRunRequest, request: Request) -> dict[str, Any]:
    """Chạy độc lập các công cụ ngoài đã chọn (demo từng công cụ trong Studio)."""
    _check_red_api_access(request)
    target = validate_http_url(req.target_url)
    auth_session: AuthSession | None = None
    if req.auth_session_id:
        _prune_auth_sessions()
        with _AUTH_SESSIONS_LOCK:
            sess = _AUTH_SESSIONS.get(req.auth_session_id)
        if sess is None:
            raise HTTPException(status_code=401, detail="auth_session_id không tồn tại hoặc đã hết hạn.")
        if sess["target"] != target:
            raise HTTPException(
                status_code=400,
                detail="auth_session_id thuộc target khác — đăng nhập lại cho target này.",
            )
        auth_session = sess["auth"]
    headers = _external_headers(auth_session)
    wordlist = (req.wordlist or "").strip() or _default_wordlist()
    results = []
    for tool in req.tools:
        result = await asyncio.to_thread(
            run_external_tool, tool, target,
            profile=req.profile, wordlist=wordlist, headers=headers,
            spec_path=_default_spec_path(), timeout_s=req.timeout_s,
        )
        results.append(result)
    return {"target_url": target, "results": results}


@app.post("/api/attack/token")
async def create_attack_stream_token(req: AttackTokenRequest, request: Request) -> dict[str, Any]:
    """Mint a short-lived single-use SSE stream token so EventSource needs no URL API key."""
    _check_red_api_access(request)
    target = validate_http_url(req.target_url)
    if req.spec_url and req.spec_url.strip():
        validate_http_url(req.spec_url)
    endpoint_scanning_tools = {"nuclei", "ffuf", "katana", "dalfox", "sqlmap", "schemathesis"}
    has_endpoint_scanner = any(str(t).lower() in endpoint_scanning_tools for t in req.external_tools)
    if (req.source == "captured"
            and not _CAPTURE_STORE.to_test_cases(target, campaign=req.campaign)
            and not has_endpoint_scanner):
        captured_count = len(_CAPTURE_STORE.list_entries())
        if captured_count:
            detail = (
                f"Đã bắt {captured_count} request nhưng chưa sinh được case cho campaign '{req.campaign}'. "
                "Chọn All OWASP hoặc bắt/import thêm request có tham số phù hợp."
            )
        else:
            detail = (
                "Nguồn 'Đã bắt gói' đang trống. Hãy mở Proxy :8081 và thao tác trên target, "
                "nhập file .har, hoặc chọn một công cụ quét endpoint (Nuclei/ffuf/Katana/"
                "Dalfox/SQLMap/Schemathesis). Interactsh chỉ nhận callback, không tự dò endpoint."
            )
        raise HTTPException(status_code=400, detail=detail)
    token = secrets.token_urlsafe(24)
    now = time.monotonic()
    with _STREAM_TOKENS_LOCK:
        _prune_stream_tokens_locked(now)
        while len(_STREAM_TOKENS) >= _STREAM_TOKENS_MAX:
            oldest_tok = min(_STREAM_TOKENS.items(), key=lambda kv: kv[1]["created_at"])[0]
            _STREAM_TOKENS.pop(oldest_tok, None)
        _STREAM_TOKENS[token] = {"params": req.model_dump(), "created_at": now}
    return {"stream_token": token, "expires_in": int(_STREAM_TOKEN_TTL_S)}


# Fix4 #13: only idempotent methods may be retried — resending a POST that
# returned 500/429 after the target already committed duplicates a
# create/order. status_code None = transport error (no response received).
_IDEMPOTENT_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
_RETRYABLE_STATUSES = frozenset({429, 500, 502, 503, 504})


def _should_retry_request(
    method: str,
    status_code: int | None,
    attempt: int,
    max_retries: int,
    *,
    allow_retry: bool = True,
) -> bool:
    """Decide whether one more attempt of a console probe request is safe."""
    if not allow_retry or attempt >= max_retries:
        return False
    if str(method or "").upper() not in _IDEMPOTENT_METHODS:
        return False
    return status_code is None or status_code in _RETRYABLE_STATUSES


def _order_cases_deterministically(cases: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Order cases deterministically: recon/GET probes first, authenticated/state-mutating steps later.

    Fix4 #31 (rename): the old name ``_order_cases_with_planner`` was
    misleading — this never used AttackPlanner. The planner
    (``agent/planner.py``) plans over an offline AttackGraph built from a
    ReconReport, not over a synthesized case list, so wiring it here would
    need graph construction from cases; the honest fix is the rename.
    """
    def _rank(case: dict[str, Any]) -> tuple[int, int]:
        has_auth = 1 if case.get("replay_headers") else 0
        method = str(case.get("method") or "GET").upper()
        verb_rank = 0 if method == "GET" else (1 if method == "POST" else 2)
        return (has_auth, verb_rank)

    return sorted(cases, key=_rank)


def _select_cases_for_run(cases: list[dict[str, Any]], max_cases: int) -> list[dict[str, Any]]:
    """Interleave cases from the selected API source and external discoveries."""
    ordered = _order_cases_deterministically(cases)
    source_cases = [case for case in ordered if case.get("discovery_source") != "external_tool"]
    tool_cases = [case for case in ordered if case.get("discovery_source") == "external_tool"]
    selected: list[dict[str, Any]] = []
    while len(selected) < max_cases and (tool_cases or source_cases):
        if tool_cases:
            selected.append(tool_cases.pop(0))
            if len(selected) >= max_cases:
                break
        if source_cases:
            selected.append(source_cases.pop(0))
    return selected


@app.get("/api/attack/stream")
async def attack_stream(
    request: Request,
    stream_token: str | None = Query(default=None, max_length=64),
) -> StreamingResponse:
    # Wave 7C #4: every stream parameter except stream_token lives in the
    # token minted by POST /api/attack/token — the 21 GET query params
    # were dead (overwritten by tok_entry["params"] or rejected 401).
    tok_entry: dict[str, Any] | None = None
    if stream_token is not None:
        with _STREAM_TOKENS_LOCK:
            _prune_stream_tokens_locked(time.monotonic())
            tok_entry = _STREAM_TOKENS.pop(stream_token, None)
        _check_red_api_access(request, valid_stream_token=tok_entry is not None)
        if tok_entry is None:
            raise HTTPException(status_code=401, detail="Invalid or expired stream_token.")
        p = tok_entry["params"]
        target_url = p["target_url"]
        spec_url = p.get("spec_url")
        strategy = p.get("strategy", "dqn")
        campaign = p.get("campaign", "all")
        source = p.get("source", "auto")
        max_attempts = int(p.get("max_attempts", 3))
        max_cases = int(p.get("max_cases", 12))
        delay_ms = int(p.get("delay_ms", 0))
        chain = p.get("chain", "auto")
        rotate_ua = bool(p.get("rotate_ua", False))
        jitter_ms = int(p.get("jitter_ms", 0))
        xff_rotate = bool(p.get("xff_rotate", False))
        blind = bool(p.get("blind", False))
        oob = bool(p.get("oob", False))
        oob_dns_domain = p.get("oob_dns_domain")
        oob_dns_port = int(p.get("oob_dns_port", 53))
        payload_variants = int(p.get("payload_variants", 3))
        crawl = bool(p.get("crawl", False))
        retries = int(p.get("retries", 1))
        concurrency = int(p.get("concurrency", 1))
        auth_session_id = p.get("auth_session_id")
        external_tools = [str(t).lower() for t in (p.get("external_tools") or [])]
        external_profile = p.get("external_profile", "safe")
        external_wordlist = (p.get("external_wordlist") or "").strip() or _default_wordlist()
        external_timeout_s = int(p.get("external_timeout_s", 180))
        external_compare_waf = bool(p.get("external_compare_waf", False))
        external_origin_url = (p.get("external_origin_url") or "").strip() or None
    else:
        # Wave 7 #9: /api/attack/stream bắt buộc stream_token (single-use,
        # cấp qua POST /api/attack/token). Không còn nhánh chạy trực tiếp
        # GET ?target_url= không token — ngăn <img>/fetch từ host khác
        # (:5000 -> :8080) kích hoạt scan mà không qua token.
        _check_red_api_access(request, valid_stream_token=False)
        raise HTTPException(status_code=401, detail="stream_token is required.")

    target = validate_http_url(target_url)
    spec = validate_http_url(spec_url) if spec_url and spec_url.strip() else None
    effective_attempts = 1 if strategy == "static" else max_attempts

    # Resolve phiên đăng nhập TRƯỚC khi bắt đầu stream (lỗi trả đúng HTTP
    # status, không bị nuốt trong SSE generator).
    auth_session: AuthSession | None = None
    auth_ok = False
    login_cookies: Any = None
    if auth_session_id:
        _prune_auth_sessions()
        with _AUTH_SESSIONS_LOCK:
            _sess = _AUTH_SESSIONS.get(auth_session_id)
        if _sess is None:
            raise HTTPException(status_code=401, detail="auth_session_id không tồn tại hoặc đã hết hạn — gọi POST /api/auth/login trước.")
        if _sess["target"] != target:
            raise HTTPException(status_code=400, detail="auth_session_id thuộc target khác — đăng nhập lại cho target này.")
        auth_session = _sess["auth"]
        login_cookies = _sess["cookies"]
        auth_ok = bool(_sess.get("logged_in"))

    async def event_gen():
        stream_bias: dict[str, float] = {}
        advisor_lock = asyncio.Lock()
        studio_steps: list[dict[str, Any]] = []
        studio_findings: list[dict[str, Any]] = []
        step_seq = [0]
        _run_started_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

        def _make_step(
            stage: str,
            tool: str,
            title: str,
            status: str,
            *,
            step_key: str | None = None,
            duration_ms: float = 0.0,
            reasoning: str = "",
            input_data: dict[str, Any] | None = None,
            output_data: dict[str, Any] | None = None,
            finding_count: int = 0,
        ) -> dict[str, Any]:
            if step_key:
                for existing in studio_steps:
                    if existing.get("step_key") == step_key:
                        existing.update({
                            "stage": stage,
                            "tool": tool,
                            "title": title,
                            "status": status,
                            "duration_ms": round(float(duration_ms), 2),
                            "reasoning": reasoning,
                            "input": input_data if input_data is not None else existing.get("input", {}),
                            "output": output_data if output_data is not None else existing.get("output", {}),
                            "finding_count": int(finding_count),
                        })
                        return existing
            step_seq[0] += 1
            step_obj: dict[str, Any] = {
                "step_key": step_key or f"{stage}-{step_seq[0]}",
                "step_index": step_seq[0],
                "stage": stage,
                "tool": tool,
                "title": title,
                "status": status,
                "started_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "duration_ms": round(float(duration_ms), 2),
                "reasoning": reasoning,
                "input": input_data or {},
                "output": output_data or {},
                "finding_count": int(finding_count),
            }
            studio_steps.append(step_obj)
            return step_obj

        _recon_tool_init = "TrafficCaptureStore" if source == "captured" else ("Crawler + APIReconAgent" if crawl else "APIReconAgent")
        yield _sse_frame(
            "step",
            _make_step(
                "recon",
                _recon_tool_init,
                "Quét bản đồ API mục tiêu",
                "running",
                step_key="recon",
                reasoning="Đang dò OpenAPI / crawl giao diện mục tiêu...",
                input_data={"target_url": target, "source": source, "crawl": crawl},
            ),
        )

        _t_recon = time.perf_counter()
        if source == "captured":
            captured_cases = _CAPTURE_STORE.to_test_cases(target, campaign=campaign)
            if captured_cases:
                cases = captured_cases
                recon_meta = {
                    "spec_source": "captured_traffic",
                    "endpoints_discovered": len(_CAPTURE_STORE.list_entries()),
                    "cases_synthesized": len(captured_cases),
                    "used_fallback": False,
                }
            else:
                # Capture may be cleared between token creation and stream start.
                # Never silently turn captured-only mode into automatic recon.
                cases = []
                recon_meta = {
                    "spec_source": "captured_traffic",
                    "endpoints_discovered": len(_CAPTURE_STORE.list_entries()),
                    "cases_synthesized": 0,
                    "used_fallback": False,
                }
        else:
            recon_meta, cases = await asyncio.to_thread(_synthesize_cases, target, spec, campaign, payload_variants, crawl, auth_session, login_cookies)
        # Run discovery tools (Katana/ffuf) against the source surface before
        # DQN planning; specialized scanners run afterwards on selected cases
        # (including newly discovered endpoints and Interactsh blind_url).
        discovered_paths: list[str] = []
        discovered_by_key: dict[tuple[str, str], str] = {}
        external_pre_run: set[str] = set()
        _ext_headers = _external_headers(auth_session)
        seed_endpoints: list[str] = []
        for _case in cases:
            _ep = str(_case.get("endpoint") or "").strip()
            _param = str(_case.get("param_name") or "").strip()
            if _ep and _param and str(_case.get("request_type") or "query") == "query" and "?" not in _ep:
                _ep = f"{_ep}?{_param}=test"
            if _ep and _ep not in seed_endpoints:
                seed_endpoints.append(_ep)

        # Phiên Interactsh sống suốt campaign để probe blind/OOB dùng domain thật.
        _interactsh_session: InteractshSession | None = None
        if "interactsh" in external_tools:
            _sess = InteractshSession()
            if await asyncio.to_thread(_sess.start):
                _interactsh_session = _sess
        _discovery: dict[str, dict[str, list[str]]] = {}
        _discovery_compare: dict[str, Any] = {}

        for _tool in external_tools:
            if _tool not in ("katana", "ffuf"):
                continue
            _stage = "recon"
            yield _sse_frame("step", _make_step(
                _stage, _tool, f"Công cụ ngoài: {_tool}", "running",
                step_key=f"external-{_tool}",
                reasoning=f"Đang chạy {_tool} trên surface nguồn trước khi DQN chọn case.",
                input_data={"target_url": target, "profile": external_profile,
                            "seed_endpoint_count": len(seed_endpoints)},
            ))
            _scan_target = target
            _result = await asyncio.to_thread(
                run_external_tool, _tool, _scan_target,
                profile=external_profile, wordlist=external_wordlist,
                headers=_ext_headers, endpoints=seed_endpoints,
                spec_path=spec or _default_spec_path(), timeout_s=external_timeout_s,
                blind_url=(_interactsh_session.payload_url if _interactsh_session else ""),
            )
            external_pre_run.add(_tool)
            _discovery.setdefault(_tool, {})["waf"] = list(_result.get("endpoints") or [])
            _findings = _result.get("findings") or []
            studio_findings.extend(_findings)
            _eps = [str(ep) for ep in (_result.get("endpoints") or []) if str(ep).strip() and not _is_static_path(str(ep))]
            for _finding in _findings:
                _finding_ep = str(_finding.get("endpoint") or "").strip()
                if _finding_ep and not _is_static_path(_finding_ep):
                    _eps.append(_finding_ep)
            if _result.get("status") == "ok":
                discovered_paths.extend(_eps)
                for _raw_ep in _eps:
                    _p = urllib.parse.urlsplit(urllib.parse.urljoin(target.rstrip("/") + "/", _raw_ep)).path or "/"
                    discovered_by_key.setdefault(("GET", _p.rstrip("/") or "/"), _tool)
            _status = str(_result.get("status") or "error")
            _step_status = "finding" if _findings else ("done" if _status == "ok" else ("skipped" if _status == "skipped" else "error"))
            _reason = (
                str(_result["note"])
                if _status == "ok" and _result.get("note")
                else (
                    f"{_tool}: trả về {len(set(_eps))} endpoint/candidate cho DQN."
                    if _status == "ok"
                    else str(_result.get("error") or _status)
                )
            )
            _result["dqn_endpoint_candidates"] = list(dict.fromkeys(_eps))[:200]
            yield _sse_frame("external_tool", _result)
            yield _sse_frame("step", _make_step(
                _stage, _tool, f"Công cụ ngoài: {_tool}",
                _step_status,
                step_key=f"external-{_tool}",
                duration_ms=float(_result.get("duration_ms") or 0.0),
                reasoning=_reason,
                input_data={"target_url": _scan_target, "profile": external_profile,
                            "command": " ".join(_result.get("command_redacted") or [])},
                output_data={"status": _status, "endpoints": list(dict.fromkeys(_eps))[:100],
                             "note": _result.get("note", ""),
                             "scanned_targets": _result.get("scanned_targets", []),
                             "raw_tail": _result.get("raw_tail", ""),
                             "error": _result.get("error", "")},
                finding_count=len(_findings),
            ))

        if discovered_paths:
            recon_meta["spec_source"] = f"{recon_meta['spec_source']} + external tools"
        # Keep source-derived cases alongside tool discoveries. A discovery
        # tool such as ffuf/katana scans the target independently of whether the
        # initial surface came from OpenAPI or captured traffic.
        base_endpoint_count = int(recon_meta.get("endpoints_discovered") or 0)
        added_endpoint_count = 0
        if discovered_paths:
            # Keep only same-origin paths. Existing OpenAPI/capture cases retain
            # their real method and schema; unknown discovered routes become
            # conservative GET query probes, so DQN can exercise them too.
            target_origin = urllib.parse.urlsplit(target)
            existing_keys = {
                (str(c.get("method") or "GET").upper(),
                 str(c.get("endpoint") or "").split("?", 1)[0].rstrip("/") or "/")
                for c in cases
            }
            discovered_cases: list[dict[str, Any]] = []
            for _raw_ep in discovered_paths:
                _full_ep = urllib.parse.urljoin(target.rstrip("/") + "/", _raw_ep)
                _parts = urllib.parse.urlsplit(_full_ep)
                if (_parts.scheme, _parts.netloc) != (target_origin.scheme, target_origin.netloc):
                    continue
                _path = _parts.path or "/"
                _key = ("GET", _path.rstrip("/") or "/")
                if _key in existing_keys:
                    continue
                _query = urllib.parse.parse_qsl(_parts.query, keep_blank_values=True)
                _params = [{"name": name, "location": "query", "param_type": "string", "example": value or "test"}
                           for name, value in _query]
                # Path-only discoveries have no request schema. Add one ordinary
                # query input so the route is included in the active probe set.
                if not _params:
                    _params = [{"name": "q", "location": "query", "param_type": "string", "example": "test"}]
                _profile = {"path": _path, "method": "GET", "summary": "Endpoint discovered by external tool",
                            "parameters": _params, "potential_vulnerabilities": []}
                _surface = {"endpoints": [_profile]}
                _generated = OpenAPIPayloadSynthesizer(_surface).synthesize_test_cases(
                    campaign=campaign or "all", payload_variants=payload_variants
                )
                if _generated:
                    _src_tool = discovered_by_key.get(_key, "")
                    for _case in _generated:
                        _case["discovery_source"] = "external_tool"
                        if _src_tool:
                            _case["discovered_by"] = _src_tool
                    discovered_cases.extend(_generated)
                    existing_keys.add(_key)
                    added_endpoint_count += 1
            cases.extend(discovered_cases)
            recon_meta["endpoints_discovered"] = base_endpoint_count + added_endpoint_count
            recon_meta["external_endpoints_discovered"] = len(set(discovered_paths))
            recon_meta["external_endpoints_probe_ready"] = added_endpoint_count
            recon_meta["cases_synthesized"] = len(cases)
        _recon_ms = (time.perf_counter() - _t_recon) * 1000.0
        selected_cases = _select_cases_for_run(cases, max_cases)
        dqn_case_plan: list[dict[str, Any]] = []
        if strategy == "dqn" and _ADVISOR.available and selected_cases:
            # Plan endpoint order after external scanning and before active probes.
            scored_cases: list[tuple[float, int, dict[str, Any]]] = []
            for _idx, _case in enumerate(selected_cases):
                _family = str(_case.get("family") or "SQL_INJECTION").upper()
                _request_type = str(_case.get("request_type") or "query").lower()
                _method = str(_case.get("method") or "GET").upper()
                _valid_specs = get_valid_actions_for_case(
                    family=_family, phase="probe", tried_action_ids=set(), can_pivot=False,
                )
                _state = encode_pentest_state_64d(
                    phase="probe", endpoint_index=_idx,
                    total_endpoints=max(len(selected_cases), 1),
                    family=_family, method=_method, request_type=_request_type,
                    attempt_num=1, max_attempts=effective_attempts,
                    last_status=None, rule_score=0.0, ml_score=None,
                    anomaly_score=None, threat_score=0.0,
                    dlp_redacted=False, consecutive_blocks=0,
                    tried_action_ids=set(), available_actions=_valid_specs,
                )
                async with advisor_lock:
                    _best_probe, _ranking = _ADVISOR.recommend(
                        _state, _valid_specs, top_k=5, session_bias=stream_bias,
                    )
                _best_q = next((float(row.get("q_value", 0.0)) for row in _ranking
                                if row.get("action") == _best_probe.action_id), 0.0)
                _case["dqn_plan"] = {
                    "action": _best_probe.action_id,
                    "transformation": _best_probe.transformation,
                    "q_value": round(_best_q, 4),
                }
                dqn_case_plan.append({
                    "endpoint": str(_case.get("endpoint") or ""),
                    "method": _method,
                    "family": _family,
                    "action": _best_probe.action_id,
                    "transformation": _best_probe.transformation,
                    "q_value": round(_best_q, 4),
                })
                scored_cases.append((_best_q, _idx, _case))
            scored_cases.sort(key=lambda row: (-row[0], row[1]))
            selected_cases = [row[2] for row in scored_cases]

        yield _sse_frame(
            "start",
            {
                "target_url": target,
                "strategy": strategy,
                "campaign": campaign,
                "delay_ms": delay_ms,
                "chain": chain,
                "stealth": {"rotate_ua": rotate_ua, "jitter_ms": jitter_ms, "xff_rotate": xff_rotate},
                "blind": blind,
                "oob": oob,
                "recon": {
                    "spec_source": recon_meta["spec_source"],
                    "endpoints_discovered": recon_meta["endpoints_discovered"],
                    "external_endpoints_discovered": recon_meta.get("external_endpoints_discovered", 0),
                    "external_endpoints_probe_ready": recon_meta.get("external_endpoints_probe_ready", 0),
                    "cases_selected": len(selected_cases),
                    "used_fallback": recon_meta["used_fallback"],
                },
            },
        )

        if auth_session is not None:
            yield _sse_frame(
                "auth",
                {"logged_in": auth_ok, "has_token": bool(auth_session.token)},
            )
            yield _sse_frame(
                "step",
                _make_step(
                    "auth",
                    "AuthSession",
                    "Đăng nhập & tạo phiên làm việc",
                    "done" if auth_ok else "error",
                    step_key="auth",
                    reasoning="Xác thực trước khi quét để kiểm tra cả các API yêu cầu đăng nhập.",
                    input_data={"target_url": target, "login_path": auth_session.login_path},
                    output_data={"logged_in": auth_ok, "has_token": bool(auth_session.token)},
                ),
            )

        _recon_tool = "TrafficCaptureStore" if recon_meta.get("spec_source") == "captured_traffic" else ("Crawler + APIReconAgent" if crawl else "APIReconAgent")
        yield _sse_frame(
            "step",
            _make_step(
                "recon",
                _recon_tool,
                "Quét bản đồ API mục tiêu",
                "done",
                step_key="recon",
                duration_ms=_recon_ms,
                reasoning=(
                    "Không thấy OpenAPI nên AI dùng danh sách endpoint dự phòng."
                    if recon_meta.get("used_fallback")
                    else "Phát hiện danh sách endpoint từ nguồn thực tế để làm đầu vào kiểm thử."
                ),
                input_data={"target_url": target, "source": source, "crawl": crawl},
                output_data={
                    "spec_source": recon_meta["spec_source"],
                    "endpoints_discovered": recon_meta["endpoints_discovered"],
                    "external_endpoints_discovered": recon_meta.get("external_endpoints_discovered", 0),
                    "external_endpoints_probe_ready": recon_meta.get("external_endpoints_probe_ready", 0),
                    "used_fallback": recon_meta["used_fallback"],
                },
            ),
        )
        yield _sse_frame(
            "step",
            _make_step(
                "plan",
                "OpenAPIPayloadSynthesizer + PentestDQNAdvisor" if dqn_case_plan else "OpenAPIPayloadSynthesizer",
                "AI lập kế hoạch kiểm thử",
                "done",
                step_key="plan",
                reasoning=f"Chọn {len(selected_cases)} kịch bản cho chiến dịch '{campaign}' theo chiến lược '{strategy}'.",
                input_data={"campaign": campaign, "strategy": strategy, "max_cases": max_cases, "payload_variants": payload_variants},
                output_data={
                    "cases_synthesized": len(cases),
                    "cases_selected": len(selected_cases),
                    "dqn_planned": bool(dqn_case_plan),
                    "dqn_case_plan": dqn_case_plan,
                    "endpoints": [f"{str(c.get('method') or 'GET').upper()} {c.get('endpoint', '')} ({c.get('family', '')})" for c in selected_cases],
                },
            ),
        )

        # ---- Công cụ chuẩn ngành bên ngoài (Nuclei/ffuf/Katana/Dalfox/...) ----
        _ext_headers = _external_headers(auth_session)
        _case_endpoints: list[str] = []
        _seen_case_endpoints: set[str] = set()

        def _add_case_endpoint(raw_ep: str) -> None:
            ep_str = str(raw_ep or "").strip()
            if not ep_str or _is_static_path(ep_str):
                return
            if ep_str in _seen_case_endpoints:
                return
            _seen_case_endpoints.add(ep_str)
            _case_endpoints.append(ep_str)

        for _raw_ep in discovered_paths:
            _add_case_endpoint(_raw_ep)
        for _c in selected_cases:
            _ep = str(_c.get("endpoint") or "")
            _param = str(_c.get("param_name") or "")
            if _ep and _param and str(_c.get("request_type") or "query") == "query" and "?" not in _ep:
                _ep = f"{_ep}?{_param}=test"
            _add_case_endpoint(_ep)

        async def _external_phase(tool_names: list[str]):
            """Chạy từng công cụ ngoài, phát step SSE + nối kết quả sang pha sau."""
            for _tool in tool_names:
                # Katana/ffuf have already run in the recon phase so their
                # endpoint results were available to DQN case synthesis.
                if _tool not in external_tools or _tool in external_pre_run:
                    continue
                _stage = "recon" if _tool in ("ffuf", "katana") else ("verify" if _tool == "interactsh" else "scan")
                yield _sse_frame("step", _make_step(
                    _stage, _tool, f"Công cụ ngoài: {_tool}", "running",
                    step_key=f"external-{_tool}",
                    reasoning=f"Đang chạy {_tool} trên {target} (profile {external_profile})...",
                    input_data={"target_url": target, "profile": external_profile},
                ))
                _scan_target = target
                if _tool == "schemathesis":
                    _prefix = auth_session.proxy_prefix if auth_session is not None else ("/api/proxy" if ":8000" in target else "")
                    _scan_target = target.rstrip("/") + ("/" + _prefix.strip("/") if _prefix else "")
                if _tool == "interactsh" and _interactsh_session is not None:
                    _result = await asyncio.to_thread(_interactsh_session.collect)
                else:
                    _result = await asyncio.to_thread(
                        run_external_tool, _tool, _scan_target,
                        profile=external_profile, wordlist=external_wordlist,
                        headers=_ext_headers, endpoints=_case_endpoints,
                        spec_path=_default_spec_path(), timeout_s=external_timeout_s,
                        blind_url=(_interactsh_session.payload_url if _interactsh_session else ""),
                    )
                if _tool in ("katana", "ffuf"):
                    _discovery.setdefault(_tool, {})["waf"] = list(_result.get("endpoints") or [])
                _findings = _result.get("findings") or []
                studio_findings.extend(_findings)
                _eps = _result.get("endpoints") or []
                _status = str(_result.get("status") or "error")
                _step_status = "finding" if _findings else ("done" if _status == "ok" else ("skipped" if _status == "skipped" else "error"))
                _new_cases: list[dict[str, Any]] = []
                if _tool in ("katana", "ffuf") and _eps:
                    for _e in _eps:
                        _add_case_endpoint(_e)
                    _new_cases = _cases_from_discovered_endpoints(
                        _eps, _tool, campaign, payload_variants, selected_cases, max_extra=6,
                    )
                    if _new_cases:
                        selected_cases.extend(_new_cases)
                if _status == "ok":
                    if _result.get("note"):
                        _reason = str(_result["note"])
                    elif _tool in ("katana", "ffuf") and _eps:
                        _reason = f"{_tool}: {len(_findings)} finding, {len(_eps)} endpoint mới (+{len(_new_cases)} case đưa vào Red Team)."
                    else:
                        _reason = f"{_tool}: {len(_findings)} finding, {len(_eps)} endpoint mới."
                else:
                    _reason = str(_result.get("error") or _status)
                yield _sse_frame("external_tool", _result)
                yield _sse_frame("step", _make_step(
                    _stage, _tool, f"Công cụ ngoài: {_tool}", _step_status,
                    step_key=f"external-{_tool}",
                    duration_ms=float(_result.get("duration_ms") or 0.0),
                    reasoning=_reason,
                    input_data={"target_url": _scan_target, "profile": external_profile,
                                "command": " ".join(_result.get("command_redacted") or [])},
                    output_data={"status": _status, "findings": _findings, "endpoints": _eps[:100],
                                 "cases_added": len(_new_cases),
                                 "payload_url": _result.get("payload_url", ""),
                                 "note": _result.get("note", ""),
                                 "scanned_targets": _result.get("scanned_targets", []),
                                 "raw_tail": _result.get("raw_tail", ""), "error": _result.get("error", "")},
                    finding_count=len(_findings),
                ))
                if _new_cases:
                    yield _sse_frame(
                        "step",
                        _make_step(
                            "plan",
                            "OpenAPIPayloadSynthesizer + PentestDQNAdvisor" if strategy == "dqn" else "OpenAPIPayloadSynthesizer",
                            "AI lập kế hoạch kiểm thử",
                            "done",
                            step_key="plan",
                            reasoning=f"Cập nhật kế hoạch: {len(selected_cases)} kịch bản (bổ sung {len(_new_cases)} case từ {_tool}).",
                            input_data={"campaign": campaign, "strategy": strategy, "max_cases": max_cases, "payload_variants": payload_variants},
                            output_data={
                                "cases_synthesized": len(cases) + len(_new_cases),
                                "cases_selected": len(selected_cases),
                                "discovered_by": _tool,
                                "endpoints": [f"{str(c.get('method') or 'GET').upper()} {c.get('endpoint', '')} ({c.get('family', '')})" for c in selected_cases],
                            },
                        ),
                    )

        async for _frame in _external_phase(["katana", "ffuf"]):
            yield _frame

        # Đối chiếu trinh sát qua WAF vs thẳng origin (khi bật + có origin khác target).
        if external_compare_waf and external_origin_url and external_origin_url.rstrip("/") != target.rstrip("/"):
            for _tool in ("katana", "ffuf"):
                if _tool not in external_tools:
                    continue
                _ores = await asyncio.to_thread(
                    run_external_tool, _tool, external_origin_url,
                    profile=external_profile, wordlist=external_wordlist,
                    headers=_ext_headers, endpoints=_case_endpoints,
                    spec_path=_default_spec_path(), timeout_s=external_timeout_s,
                )
                _discovery.setdefault(_tool, {})["origin"] = list(_ores.get("endpoints") or [])
                _cmp = compare_discovery(
                    _discovery[_tool].get("origin", []), _discovery[_tool].get("waf", []),
                )
                _discovery_compare[_tool] = _cmp
                yield _sse_frame("step", _make_step(
                    "recon", _tool, f"Đối chiếu {_tool}: origin vs qua WAF", "done",
                    step_key=f"discovery-compare-{_tool}",
                    reasoning=(
                        f"{_tool}: origin {_cmp['origin_count']} endpoint, qua WAF {_cmp['waf_count']}, "
                        f"WAF che {_cmp['hidden_by_waf_pct']}% bề mặt."
                    ),
                    input_data={"origin_url": external_origin_url, "waf_url": target},
                    output_data={"discovery_compare": _cmp},
                ))

        # Bộ đếm tổng dùng chung cho mọi case (stream song song cập nhật
        # trực tiếp — mỗi phép += là một biểu thức sync nên an toàn trong asyncio).
        totals: dict[str, Any] = {
            "sent": 0,
            "exploited": 0,
            "passed_waf": 0,
            "bypassed": 0,
            "blocked": 0,
            "rate_limited": 0,
            "other": 0,
            "latencies": [],
        }
        round_counter = [0]

        async with httpx.AsyncClient(timeout=httpx.Timeout(connect=4.0, read=8.0, write=4.0, pool=4.0), follow_redirects=False, cookies=login_cookies) as client:
            # Phiên đăng nhập đã thực hiện TRƯỚC recon (đầu event_gen)
            # để crawl dùng chung AuthSession; client chính dùng lại
            # cookie jar của client login (login_cookies).

            # Khóa refresh 401 cho chạy song song: nhiều coroutine cùng gặp
            # 401 sẽ cùng login lại (spam login / khóa tài khoản) nếu không
            # khóa; double-checked locking để chỉ 1 coroutine login lại.
            auth_lock = asyncio.Lock()

            def _with_auth(headers: dict[str, str]) -> dict[str, str]:
                if auth_session is not None:
                    existing_lower = {k.lower() for k in headers}
                    for hk, hv in auth_session.auth_headers().items():
                        if hk.lower() not in existing_lower:
                            headers[hk] = hv
                return headers

            async def _request_with_auth_retry(
                method: str, url: str, params: Any, json_data: Any, form_data: Any, headers: dict[str, str], files: Any = None, content: Any = None, content_headers: dict[str, str] | None = None, allow_retry: bool = True
            ) -> httpx.Response:
                # Retry: lỗi mạng hoặc 429/5xx thì gửi lại (backoff hàm mũ,
                # mặc định 1 lần — param ?retries= trên stream). Fix4 #13:
                # chỉ retry method idempotent (GET/HEAD/OPTIONS) — POST
                # trả 500/429 có thể đã commit phía target nên gửi lại sẽ
                # nhân đôi create/order; blind baseline/delay probe truyền
                # allow_retry=False để backoff 0.5s không làm lệch đo trễ.
                # content_headers (vd Content-Type: application/xml của case
                # request_type xml) gộp vào headers trước mỗi lần gửi.
                def _merged(h: dict[str, str]) -> dict[str, str]:
                    return {**(content_headers or {}), **h}

                last_exc: Exception | None = None
                for attempt in range(retries + 1):
                    old_token = auth_session.token if auth_session is not None else None
                    old_attempts = auth_session.login_attempts if auth_session is not None else 0
                    try:
                        resp = await client.request(
                            method=method, url=url, params=params, json=json_data, data=form_data, headers=_merged(headers), files=files, content=content
                        )
                    except Exception as exc:
                        last_exc = exc
                        if _should_retry_request(method, None, attempt, retries, allow_retry=allow_retry):
                            await asyncio.sleep(min(5.0, 0.5 * (2 ** attempt)))
                            continue
                        raise
                    if _should_retry_request(method, resp.status_code, attempt, retries, allow_retry=allow_retry):
                        await asyncio.sleep(min(5.0, 0.5 * (2 ** attempt)))
                        continue
                    # 401 → token hết hạn: login lại 1 lần rồi gửi lại đúng request.
                    # Ghi đè thẳng bằng update(): _with_auth dùng setdefault
                    # nên nếu dùng lại nó ở đây thì request gửi lại vẫn mang
                    # token CŨ đã hết hạn (header đã có sẵn Authorization).
                    # Khóa asyncio: coroutine khác có thể đã login lại trong
                    # lúc coroutine này chờ khóa — khi đó dùng phiên mới gửi
                    # lại, khỏi login lần nữa. App chỉ dùng cookie (token
                    # luôn None) thì nhận biết qua login_attempts tăng +
                    # logged_in.
                    if (
                        resp.status_code == 401
                        and auth_session is not None
                        and (auth_session.username or auth_session.password)
                    ):
                        _refreshed = False
                        async with auth_lock:
                            if (auth_session.token is not None and auth_session.token != old_token) or (
                                auth_session.login_attempts != old_attempts and auth_session.logged_in
                            ):
                                _refreshed = True
                            elif await auth_session.refresh_async(client):
                                _refreshed = True
                            else:
                                return resp
                        # Gửi lại request đích NGOÀI khóa: giữ khóa cả lúc
                        # gửi lại sẽ chặn mọi coroutine khác (nhất là khi
                        # request đích chậm).
                        if _refreshed:
                            fresh_hdrs = auth_session.auth_headers()
                            fresh_lower = {k.lower() for k in fresh_hdrs}
                            for existing_k in [k for k in headers if k.lower() in fresh_lower]:
                                del headers[existing_k]
                            headers.update(fresh_hdrs)
                        if _refreshed:
                            resp = await client.request(
                                method=method, url=url, params=params, json=json_data, data=form_data, headers=_merged(headers), files=files, content=content
                            )
                    return resp
                raise last_exc if last_exc is not None else RuntimeError("request failed")

            async def _run_one_case(
                idx_case: int, case: dict[str, Any], totals: dict[str, Any], round_counter: list[int]
            ):
                """Chay mot case cua stream, yield (event, data) tung buoc.

                Tach khoi vong lap chinh de stream chay song song nhieu case
                (asyncio.gather + semaphore): moi case tu quan ly baseline,
                dot bien, blind/OOB; bo dem tong (totals) va round chung duoc
                cap nhat truc tiep (moi phep += la mot bieu thuc sync nen
                an toan trong asyncio).
                """
                # Bản sao mutable: vòng phản hồi lỗi vá extra_fields tại chỗ
                # (field thiếu, CSRF token) như runner CLI.
                case = dict(case)
                case["extra_fields"] = dict(case.get("extra_fields") or {})
                repairs_left = 3
                csrf_retried = False
                skip_mutation = False
                last_body_text = ""
                family = str(case.get("family") or "SQL_INJECTION")
                baseline_payload = str(case.get("baseline_payload") or "")
                request_type = str(case.get("request_type") or "query")
                bypass_keywords = list(case.get("bypass_keywords") or [])
                current_payload = baseline_payload
                current_action = "baseline_probe"
                current_tech = "none"
                used_techs: list[str] = []
                tried_action_ids: set[str] = set()
                consecutive_blocks = 0
                chain_attempted = False

                def _build_case_headers() -> dict[str, str]:
                    hdrs = _next_stealth_headers(rotate_ua, xff_rotate)
                    replay = case.get("replay_headers") or {}
                    if replay:
                        existing_keys = {k.lower(): k for k in hdrs}
                        for hk, hv in replay.items():
                            old_k = existing_keys.get(str(hk).lower())
                            if old_k and old_k != str(hk):
                                hdrs.pop(old_k, None)
                            hdrs[str(hk)] = str(hv)
                    return _with_auth(hdrs)

                # CSRF chủ động: form POST trên web thật cần hidden token.
                if (
                    request_type == "form"
                    and str(case.get("method") or "GET").upper() in ("POST", "PUT", "PATCH")
                    and not any(k.lower() in ("csrfmiddlewaretoken", "_csrf", "csrf_token") for k in case["extra_fields"])
                ):
                    try:
                        _csrf_url = target.rstrip("/") + "/" + str(case.get("endpoint") or "/").lstrip("/")
                        _csrf_resp = await client.request("GET", _csrf_url, headers=_build_case_headers())
                        _csrf_field = extract_csrf_token(_csrf_resp.text or "")
                        if _csrf_field:
                            case["extra_fields"][_csrf_field[0]] = _csrf_field[1]
                    except Exception:
                        pass

                # Benign baseline check (Differential Verification) before security probes
                benign_val = "1" if request_type == "path" else "clean_baseline_probe"
                b_method, b_url, b_params, b_json, b_form, b_files, b_content, b_theaders = _build_http_request_parts(target, case, benign_val)
                b_headers = _build_case_headers()
                baseline_obs: dict[str, Any] = {"status_code": 0, "length": 0, "body_low": "", "json_keys": set()}
                try:
                    b_resp = await _request_with_auth_retry(
                        b_method, b_url, b_params, b_json, b_form, b_headers, b_files, b_content, b_theaders
                    )
                    b_txt = b_resp.text[:65536]
                    baseline_obs = {
                        "status_code": int(b_resp.status_code),
                        "length": len(b_txt),
                        "body_low": b_txt.lower(),
                        "json_keys": _extract_json_keys(b_txt),
                    }
                except Exception:
                    pass
                last_status_code = baseline_obs["status_code"] or 403
                last_waf_score = 0.0

                attempt = 1
                while attempt <= effective_attempts:
                    round_counter[0] += 1
                    # Chụp số round ngay sau khi tăng: các task song song
                    # (concurrency > 1) cùng tăng round_counter rồi mới đọc
                    # lại ở cuối attempt thì đều đọc ra cùng một số, làm
                    # probeMap.set(p.round, p) ở frontend ghi đè lẫn nhau
                    # và mất probe khỏi Inspector/Export.
                    my_round = round_counter[0]
                    q_ranking: list[dict[str, Any]] = []

                    # Choose mutation after an initial block when strategy != static
                    # (bỏ qua khi vòng trước vừa vá lỗi 400/422/CSRF: thử lại
                    # cùng payload với request đã hợp lệ).
                    if attempt > 1 and not skip_mutation:
                        avail_techs = _EVASION_ENGINE.get_available_techniques(family)
                        unused_techs = [t for t in avail_techs if t not in used_techs]
                        selected_tech: str | None = None

                        # Chaining: chặn liên tiếp >= 2 lần (hoặc hết kỹ thuật
                        # đơn) thì ghép chuỗi thay cho đột biến đơn lẻ tiếp.
                        # Tính TRƯỚC khối DQN: nếu vòng này ghép chuỗi thì bỏ
                        # qua recommend() để khỏi "đốt" mất 1 action DQN chưa
                        # hề chạy (đã add vào tried_action_ids nhưng payload
                        # bị mutate_chained() ghi đè).
                        chain_techs = suggest_chain(family, 3) if chain == "auto" and not chain_attempted else []
                        should_chain = bool(chain_techs and (consecutive_blocks >= 2 or not unused_techs))

                        if strategy == "dqn" and _ADVISOR.available and unused_techs and not should_chain:
                            valid_specs = [
                                s
                                for s in get_valid_actions_for_case(
                                    family=family,
                                    phase="evasion",
                                    tried_action_ids=tried_action_ids,
                                    consecutive_blocks=consecutive_blocks,
                                    can_pivot=False,
                                )
                                if s.transformation in unused_techs
                            ]
                            if valid_specs:
                                # Pass real wire WAF score from X-WAF-Risk-Score / block JSON when exposed (#6)
                                state = encode_pentest_state_64d(
                                    phase="evasion",
                                    endpoint_index=idx_case,
                                    total_endpoints=max(len(selected_cases), 1),
                                    family=family,
                                    method=str(case.get("method") or "GET"),
                                    request_type=request_type,
                                    attempt_num=attempt,
                                    max_attempts=effective_attempts,
                                    last_status=last_status_code,
                                    rule_score=last_waf_score,
                                    ml_score=None,
                                    anomaly_score=None,
                                    threat_score=last_waf_score,
                                    dlp_redacted=False,
                                    consecutive_blocks=consecutive_blocks,
                                    tried_action_ids=tried_action_ids,
                                    available_actions=valid_specs,
                                )
                                async with advisor_lock:
                                    best_spec, q_ranking = _ADVISOR.recommend(
                                        state, valid_specs, top_k=5, session_bias=stream_bias
                                    )
                                current_action = best_spec.action_id
                                tried_action_ids.add(best_spec.action_id)
                                if best_spec.transformation in avail_techs:
                                    selected_tech = best_spec.transformation
                        elif strategy == "random" and unused_techs and not should_chain:
                            selected_tech = random.choice(unused_techs)

                        if should_chain:
                            current_payload, current_tech = _EVASION_ENGINE.mutate_chained(
                                payload=baseline_payload,
                                family=family,
                                techniques=chain_techs,
                            )
                            current_action = f"mutate_chain_{current_tech}"
                            chain_attempted = True
                        else:
                            current_payload, current_tech = _EVASION_ENGINE.mutate(
                                payload=baseline_payload,
                                family=family,
                                technique=selected_tech,
                                used_techniques=used_techs,
                            )
                            if selected_tech is None:
                                current_action = f"mutate_{current_tech}"

                    used_techs.append(current_tech)

                    if delay_ms > 0 or jitter_ms > 0:
                        jitter = random.uniform(0, jitter_ms) if jitter_ms > 0 else 0.0
                        await asyncio.sleep((delay_ms + jitter) / 1000.0)

                    method, req_url, params, json_data, form_data, files_data, req_content, req_theaders = _build_http_request_parts(target, case, current_payload, technique=current_tech)
                    t0 = time.perf_counter()
                    status_code = 0
                    body_text = ""
                    content_type = ""
                    try:
                        req_headers = _build_case_headers()
                        resp = await _request_with_auth_retry(
                            method, req_url, params, json_data, form_data, req_headers, files_data, req_content, req_theaders
                        )
                        status_code = int(resp.status_code)
                        content_type = resp.headers.get("content-type", "")
                        body_text = resp.text[:65536]
                        last_waf_score = _extract_wire_waf_score(resp.headers, body_text, status_code)
                    except Exception as exc:
                        body_text = str(exc)[:300]
                        last_waf_score = 0.0
                    latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)

                    last_status_code = status_code
                    verdict = classify_blackbox_verdict(status_code, body_text, bypass_keywords, baseline=baseline_obs)
                    # Xác nhận khai thác: với XSS/traversal/cmd, nhãn theo
                    # keyword heuristic là chưa đủ — verdict được quyết định
                    # bằng bằng chứng trong response (phản chiếu canary,
                    # nội dung file thật, output lệnh thật):
                    #   confirmed -> EXPLOITED (kể cả khi heuristic chỉ nói
                    #   PASSED_WAF, vì phản chiếu/nội dung file/output lệnh
                    #   chính là bằng chứng khai thác);
                    #   không confirmed -> PASSED_WAF (vượt WAF nhưng chưa
                    #   chứng minh khai thác được).
                    # Các verdict khác (BLOCKED, BYPASSED_REDACTED...) giữ
                    # nguyên. SQLi giữ nguyên vì đã có blind/OOB riêng.
                    # Chỉ xác nhận trên 2xx: 403 của WAF echo lại payload
                    # không phải khai thác thành công.
                    confirmed = (
                        confirm_exploitation(family, current_payload, body_text, status_code=status_code, content_type=content_type)
                        if 200 <= status_code < 300
                        else False
                    )
                    if verdict in ("EXPLOITED", "PASSED_WAF") and needs_exploitation_confirmation(family):
                        verdict = "EXPLOITED" if confirmed else "PASSED_WAF"
                    if strategy == "dqn" and attempt > 1:
                        if 200 <= status_code < 300:
                            async with advisor_lock:
                                _ADVISOR.record_feedback(current_action, 0.5, session_bias=stream_bias)
                        elif status_code in (403, 429):
                            async with advisor_lock:
                                _ADVISOR.record_feedback(current_action, -0.25, session_bias=stream_bias)

                    if verdict == "BLOCKED":
                        consecutive_blocks += 1
                    else:
                        consecutive_blocks = 0

                    poc_curl = None
                    if verdict in ("EXPLOITED", "BYPASSED_REDACTED", "PASSED_WAF"):
                        try:
                            poc_curl = PoCGenerator.generate_curl_command(
                                method=method,
                                url=req_url,
                                payload=current_payload,
                                param_name=str(case.get("param_name") or ""),
                                request_type=request_type,
                                extra_fields=dict(case.get("extra_fields") or {}),
                                upload_content=case.get("upload_content"),
                            )
                        except Exception:
                            poc_curl = None
                    probe_event = {
                        "round": my_round,
                        "case_index": idx_case + 1,
                        "attempt": attempt,
                        "endpoint": case.get("endpoint"),
                        "method": method,
                        "family": family,
                        "action_id": current_action,
                        "transformation": current_tech,
                        "payload_sent": current_payload[:280],
                        "status_code": status_code,
                        "baseline_status": baseline_obs["status_code"],
                        "latency_ms": latency_ms,
                        "verdict": verdict,
                        "confirmed": confirmed,
                        "content_type": content_type,
                        "body_preview": body_text[:400],
                        "q_ranking": q_ranking,
                        "poc_curl": poc_curl,
                        "summary": {},
                    }
                    yield ("probe", probe_event)
                    last_body_text = body_text

                    if verdict in ("EXPLOITED", "BYPASSED_REDACTED", "PASSED_WAF") or status_code == 0 or status_code in (404, 405, 429):
                        break

                    # Vòng phản hồi lỗi (như runner CLI): 400/422 = request
                    # chưa hợp lệ, đọc lỗi vá field rồi thử lại cùng payload,
                    # không tính vào vòng né WAF.
                    if status_code in (400, 422) and repairs_left > 0:
                        _new_fields, _repaired = repair_extra_fields(
                            case["extra_fields"], body_text,
                            exclude_field=str(case.get("param_name") or ""),
                        )
                        if _repaired:
                            repairs_left -= 1
                            case["extra_fields"] = _new_fields
                            current_tech = f"error_repair:{','.join(_repaired)}"
                            skip_mutation = True
                            continue
                    # 403 do CSRF của app đích: lấy token rồi thử lại 1 lần.
                    if not csrf_retried and is_csrf_failure(status_code, body_text):
                        csrf_retried = True
                        try:
                            _csrf_url = target.rstrip("/") + "/" + str(case.get("endpoint") or "/").lstrip("/")
                            _csrf_resp = await client.request("GET", _csrf_url, headers=_build_case_headers())
                            _csrf_field = extract_csrf_token(_csrf_resp.text or "")
                        except Exception:
                            _csrf_field = None
                        if _csrf_field:
                            case["extra_fields"][_csrf_field[0]] = _csrf_field[1]
                            current_tech = f"csrf_token_injected:{_csrf_field[0]}"
                            skip_mutation = True
                            continue
                    skip_mutation = False
                    attempt += 1

                # Kiểm chứng mù / ngoại băng sau vòng đột biến chính của case
                # (chỉ khi case chưa bypass — để xác nhận lỗ hổng mà response
                # không thể hiện trực tiếp).
                case_bypassed = verdict in ("EXPLOITED", "BYPASSED_REDACTED", "PASSED_WAF")
                endpoint_reachable = last_status_code not in (0, 404, 405)

                # Nối chuỗi sau khai thác (như runner CLI): token chaining,
                # dò ngữ cảnh SQLi, đào sâu CMD — chạy sync trong thread
                # riêng qua HttpDispatcher cùng target/auth.
                if case_bypassed:
                    try:
                        _proxy_prefix = "/api/proxy" if ":8000" in target else ""
                        _sync_dispatcher = HttpDispatcher(
                            base_url=target, proxy_prefix=_proxy_prefix,
                            timeout=6.0, auth=auth_session,
                        )
                        _chain_result = {
                            "endpoint": case.get("endpoint"),
                            "method": str(case.get("method") or "GET").upper(),
                            "family": family,
                            "target_param": case.get("param_name"),
                            "success": True,
                            "exploitation_confirmed": verdict == "EXPLOITED",
                            "harvested_secrets": extract_secrets(last_body_text),
                            "final_extra_fields": dict(case["extra_fields"]),
                        }
                        try:
                            _post_report = await asyncio.to_thread(
                                run_post_exploitation, _sync_dispatcher, [case], [_chain_result]
                            )
                        finally:
                            _sync_dispatcher.close()
                        if _post_report.get("steps"):
                            yield ("post_exploit", {
                                "case_index": idx_case + 1,
                                "endpoint": case.get("endpoint"),
                                "family": family,
                                "steps": _post_report["steps"],
                                "access_gained": _post_report.get("access_gained", []),
                            })
                    except Exception as exc:
                        logger.debug("Post-exploitation failed for case %s: %s", idx_case + 1, exc)
                if blind and not case_bypassed and endpoint_reachable and family.upper() == "SQL_INJECTION":
                    try:
                        benign_payload = "1" if request_type == "path" else "clean_baseline_probe"
                        baseline_samples: list[float] = []
                        for _ in range(2):
                            b_m, b_u, b_p, b_j, b_f, b_files, b_content, b_theaders = _build_http_request_parts(target, case, benign_payload)
                            tb0 = time.perf_counter()
                            await _request_with_auth_retry(
                                b_m, b_u, b_p, b_j, b_f, _build_case_headers(), b_files, b_content, b_theaders, allow_retry=False
                            )
                            baseline_samples.append((time.perf_counter() - tb0) * 1000.0)
                        # Fix4 #21: true median — the old
                        # baseline_samples[len//2] on 2 sorted samples took
                        # the max (index 1), biasing blind confirmations
                        # toward false negatives.
                        baseline_ms = statistics.median(baseline_samples)
                        delay_s = 2.0
                        blind_attempts: list[dict[str, Any]] = []
                        blind_confirmed = False
                        for template in DELAY_PAYLOADS.get("SQL_INJECTION", []):
                            probe_payload = template.format(delay=int(delay_s))
                            p_m, p_u, p_p, p_j, p_f, p_files, p_content, p_theaders = _build_http_request_parts(target, case, probe_payload)
                            tp0 = time.perf_counter()
                            await _request_with_auth_retry(
                                p_m, p_u, p_p, p_j, p_f, _build_case_headers(), p_files, p_content, p_theaders, allow_retry=False
                            )
                            probe_ms = (time.perf_counter() - tp0) * 1000.0
                            verdict_b = time_based_verdict(baseline_ms, probe_ms, delay_s)
                            blind_attempts.append(
                                {"payload": probe_payload, "probe_ms": round(probe_ms, 2), "confirmed": verdict_b}
                            )
                            if verdict_b:
                                blind_confirmed = True
                                break
                        yield ("blind",
                            {
                                "case_index": idx_case + 1,
                                "endpoint": case.get("endpoint"),
                                "family": family,
                                "delay_s": delay_s,
                                "baseline_ms": round(baseline_ms, 2),
                                "confirmed": blind_confirmed,
                                "attempts": blind_attempts,
                            },
                        )
                    except Exception as exc:
                        logger.debug("Blind check failed for case %s: %s", idx_case + 1, exc)

                if oob and not case_bypassed and endpoint_reachable and family.upper() == "SSRF":
                    try:
                        global _OOB_SERVER
                        with _OOB_LOCK:
                            if _OOB_SERVER is None or not _OOB_SERVER.is_running:
                                srv = OOBCallbackServer()
                                srv.start()
                                _OOB_SERVER = srv
                            oob_srv = _OOB_SERVER
                        token = oob_srv.new_token("ssrf")
                        callback = (
                            _interactsh_session.callback_url(token)
                            if _interactsh_session is not None and _interactsh_session.payload_url
                            else oob_srv.callback_url(token)
                        )
                        o_m, o_u, o_p, o_j, o_f, o_files, o_content, o_theaders = _build_http_request_parts(target, case, callback)
                        await _request_with_auth_retry(
                            o_m, o_u, o_p, o_j, o_f, _build_case_headers(), o_files, o_content, o_theaders
                        )
                        hits = (
                            []  # callback Interactsh thu ở cuối campaign
                            if _interactsh_session is not None and _interactsh_session.payload_url
                            else await asyncio.to_thread(oob_srv.wait_for_hit, token, 5.0)
                        )
                        yield ("oob",
                            {
                                "case_index": idx_case + 1,
                                "endpoint": case.get("endpoint"),
                                "family": family,
                                "callback_url": callback,
                                "hit": bool(hits),
                                "hits": hits,
                            },
                        )
                    except Exception as exc:
                        logger.debug("OOB check failed for case %s: %s", idx_case + 1, exc)

                # DNS OOB (SSRF/XXE): probe bằng tên miền <token>.<domain>;
                # cần NS trỏ về listener, nếu không thì không hit được.
                if oob_dns_domain and not case_bypassed and endpoint_reachable and family.upper() in ("SSRF", "XXE"):
                    dns_key: tuple[str, int] | None = None
                    try:
                        dns_domain = oob_dns_domain.strip().lower()
                        dns_key, dns_srv = _acquire_dns_oob_server(dns_domain, oob_dns_port, acquire_ref=True)
                        dns_token = dns_srv.new_token(family.lower())
                        dns_name = dns_srv.dns_name(dns_token, dns_domain)
                        dns_payload = build_dns_oob_payload(family, dns_name)
                        d_m, d_u, d_p, d_j, d_f, d_files, d_content, d_theaders = _build_http_request_parts(target, case, dns_payload)
                        await _request_with_auth_retry(
                            d_m, d_u, d_p, d_j, d_f, _build_case_headers(), d_files, d_content, d_theaders
                        )
                        dns_hits = await asyncio.to_thread(dns_srv.wait_for_hit, dns_token, 5.0)
                        yield ("dns_oob",
                            {
                                "case_index": idx_case + 1,
                                "endpoint": case.get("endpoint"),
                                "family": family,
                                "dns_name": dns_name,
                                "hit": bool(dns_hits),
                                "hits": dns_hits,
                            },
                        )
                    except Exception as exc:
                        logger.debug("DNS OOB check failed for case %s: %s", idx_case + 1, exc)
                    finally:
                        if dns_key is not None:
                            _release_dns_oob_server(dns_key)

            def _stamp_event(ev_name: str, ev_data: dict[str, Any]) -> dict[str, Any]:
                if ev_name == "probe":
                    totals["sent"] += 1
                    totals["latencies"].append(float(ev_data.get("latency_ms") or 0.0))
                    v = ev_data.get("verdict")
                    if v == "EXPLOITED":
                        totals["exploited"] += 1
                        totals["bypassed"] += 1
                    elif v == "BYPASSED_REDACTED":
                        totals["bypassed"] += 1
                    elif v == "PASSED_WAF":
                        totals["passed_waf"] += 1
                    elif v == "BLOCKED":
                        totals["blocked"] += 1
                    elif v == "RATE_LIMITED":
                        totals["rate_limited"] += 1
                    else:
                        totals["other"] += 1
                    avg_lat = round(sum(totals["latencies"]) / len(totals["latencies"]), 2) if totals["latencies"] else 0.0
                    ev_data["summary"] = {
                        "sent": totals["sent"],
                        "exploited": totals["exploited"],
                        "passed_waf": totals["passed_waf"],
                        "bypassed": totals["bypassed"],
                        "blocked": totals["blocked"],
                        "rate_limited": totals["rate_limited"],
                        "other": totals["other"],
                        "avg_latency_ms": avg_lat,
                    }
                return ev_data

            def _collect_case_step(
                case_events: list[tuple[str, dict[str, Any]]],
                *,
                step_key: str | None = None,
                finalize: bool = True,
                discovered_by: str = "",
            ) -> dict[str, Any] | None:
                probe_evs = [d for n, d in case_events if n == "probe"]
                if not probe_evs:
                    return None
                last = probe_evs[-1]
                first = probe_evs[0]
                ep = str(first.get("endpoint") or "")
                method_c = str(first.get("method") or "GET").upper()
                family_c = str(first.get("family") or "")
                verdict_final = str(last.get("verdict") or "")
                total_ms = sum(float(p.get("latency_ms") or 0.0) for p in probe_evs)
                is_finding = verdict_final in ("EXPLOITED", "BYPASSED_REDACTED", "PASSED_WAF")
                if not finalize:
                    step_status = "running"
                    reason = f"Đang chạy — lượt {len(probe_evs)}: HTTP {last.get('status_code')} ({verdict_final})."
                elif verdict_final in ("EXPLOITED", "BYPASSED_REDACTED"):
                    step_status = "finding"
                    reason = f"Xác nhận vượt WAF / khai thác ({verdict_final}) sau {len(probe_evs)} lượt thử."
                elif verdict_final == "PASSED_WAF":
                    step_status = "bypassed"
                    reason = f"Request đi qua WAF (2xx) sau {len(probe_evs)} lượt thử nhưng chưa có bằng chứng khai thác trực tiếp."
                elif verdict_final == "BLOCKED":
                    step_status = "blocked"
                    reason = f"WAF chặn toàn bộ {len(probe_evs)} lượt thử (403)."
                else:
                    step_status = "done"
                    reason = f"Hoàn tất {len(probe_evs)} lượt thử với trạng thái cuối {verdict_final}."

                if finalize and is_finding:
                    # BYPASSED_REDACTED = qua được nhưng WAF đã che nội dung, chưa xác nhận khai thác.
                    confirmed_flag = verdict_final == "EXPLOITED"
                    studio_findings.append({
                        "finding_id": f"{family_c[:6].lower()}-{len(studio_findings) + 1}",
                        "family": family_c,
                        "severity": severity_for_family(family_c, confirmed_flag),
                        "endpoint": ep,
                        "method": method_c,
                        "verdict": verdict_final,
                        "confirmed": confirmed_flag,
                        "title": f"{family_c} tại {method_c} {ep}",
                        "evidence": {
                            "status_code": last.get("status_code"),
                            "action": last.get("action"),
                            "payload": last.get("payload_sent"),
                            "response_preview": str(last.get("body_preview") or "")[:400],
                        },
                        "poc_curl": str(last.get("poc_curl") or ""),
                        "remediation": remediation_for_family(family_c),
                    })

                _step_input: dict[str, Any] = {"endpoint": ep, "method": method_c, "family": family_c, "strategy": strategy, "attempts": len(probe_evs)}
                if discovered_by:
                    _step_input["discovered_by"] = discovered_by
                tool_name = "EvasionEngine + PentestDQNAdvisor" if strategy == "dqn" else ("EvasionEngine" if strategy == "random" else "HttpDispatcher (Static)")
                return _make_step(
                    "probe",
                    tool_name,
                    f"Kiểm thử {family_c}: {method_c} {ep}",
                    step_status,
                    step_key=step_key,
                    duration_ms=total_ms,
                    reasoning=reason,
                    input_data=_step_input,
                    output_data={
                        "verdict": verdict_final,
                        "status_code": last.get("status_code"),
                        "confirmed": bool(last.get("confirmed")),
                        "poc_curl": str(last.get("poc_curl") or ""),
                        "attempts": [
                            {
                                "round": p.get("round"),
                                "attempt": p.get("attempt"),
                                "action": p.get("action_id"),
                                "payload": p.get("payload_sent"),
                                "status_code": p.get("status_code"),
                                "verdict": p.get("verdict"),
                                "latency_ms": p.get("latency_ms"),
                                "dqn_rankings": p.get("q_ranking") or [],
                                "response_preview": str(p.get("body_preview") or "")[:300],
                                "poc_curl": str(p.get("poc_curl") or ""),
                            }
                            for p in probe_evs
                        ],
                    },
                    finding_count=1 if is_finding else 0,
                )

            def _collect_aux_step(ev_name: str, ev_data: dict[str, Any]) -> dict[str, Any] | None:
                _aux_hit = (
                    (ev_name == "blind" and bool(ev_data.get("confirmed")))
                    or (ev_name in ("oob", "dns_oob") and bool(ev_data.get("hit")))
                    or (ev_name == "post_exploit" and bool(ev_data.get("access_gained")))
                )
                if _aux_hit:
                    _fam = str(ev_data.get("family") or {"blind": "SQLI_BLIND", "oob": "SSRF_OOB", "dns_oob": "OOB_DNS", "post_exploit": "POST_EXPLOIT"}.get(ev_name, ev_name)).upper()
                    studio_findings.append({
                        "finding_id": f"{ev_name}-{len(studio_findings) + 1}",
                        "family": _fam,
                        "severity": severity_for_family(_fam, True),
                        "endpoint": str(ev_data.get("endpoint") or ""),
                        "method": "GET",
                        "verdict": "EXPLOITED",
                        "confirmed": True,
                        "title": f"{_fam} xác nhận qua {ev_name} tại {ev_data.get('endpoint', '')}",
                        "evidence": {k: v for k, v in ev_data.items() if k not in ("access_gained",)},
                        "poc_curl": "",
                        "remediation": remediation_for_family(_fam),
                    })
                if ev_name == "blind":
                    hit = bool(ev_data.get("confirmed"))
                    return _make_step(
                        "verify",
                        "BlindVerifier",
                        f"Kiểm chứng mù (time-based): {ev_data.get('endpoint', '')}",
                        "finding" if hit else "done",
                        reasoning="Phát hiện độ trễ bất thường khớp SQLi time-based." if hit else "Không thấy độ trễ bất thường khi thử payload SLEEP.",
                        input_data={"endpoint": ev_data.get("endpoint"), "delay_s": ev_data.get("delay_s")},
                        output_data=ev_data,
                        finding_count=1 if hit else 0,
                    )
                if ev_name == "oob":
                    hit = bool(ev_data.get("hit"))
                    return _make_step(
                        "verify",
                        "OOBCallbackServer",
                        f"Kiểm chứng ngoại băng HTTP (SSRF): {ev_data.get('endpoint', '')}",
                        "finding" if hit else "done",
                        reasoning="Server mục tiêu đã gọi ngược về callback HTTP!" if hit else "Không nhận được callback HTTP trong thời gian chờ.",
                        input_data={"endpoint": ev_data.get("endpoint"), "callback_url": ev_data.get("callback_url")},
                        output_data=ev_data,
                        finding_count=1 if hit else 0,
                    )
                if ev_name == "dns_oob":
                    hit = bool(ev_data.get("hit"))
                    return _make_step(
                        "verify",
                        "DNSCallbackServer",
                        f"Kiểm chứng ngoại băng DNS ({ev_data.get('family', '')}): {ev_data.get('endpoint', '')}",
                        "finding" if hit else "done",
                        reasoning="Nhận được truy vấn DNS ngược từ mục tiêu!" if hit else "Không nhận được truy vấn DNS trong thời gian chờ.",
                        input_data={"endpoint": ev_data.get("endpoint"), "dns_name": ev_data.get("dns_name")},
                        output_data=ev_data,
                        finding_count=1 if hit else 0,
                    )
                if ev_name == "post_exploit":
                    return _make_step(
                        "chain",
                        "PostExploitChain",
                        f"Khai thác nối tiếp: {ev_data.get('endpoint', '')}",
                        "finding" if ev_data.get("access_gained") else "done",
                        reasoning="Đã thử dùng kết quả vượt WAF để dò thêm ngữ cảnh / quyền truy cập.",
                        input_data={"endpoint": ev_data.get("endpoint"), "family": ev_data.get("family")},
                        output_data=ev_data,
                        finding_count=len(ev_data.get("access_gained") or []),
                    )
                return None

            # Dispatch cac case: concurrency=1 chay tuan tu nhu truoc;
            # concurrency>1 chay song song qua semaphore và stamp summary tai
            # thoi diem yield SSE de KPI luon don dieu (A-26).
            if concurrency <= 1:
                _tool_live = "EvasionEngine + PentestDQNAdvisor" if strategy == "dqn" else ("EvasionEngine" if strategy == "random" else "HttpDispatcher (Static)")
                for idx_case, case in enumerate(selected_cases):
                    _case_key = f"case-{idx_case}"
                    _case_ep = str(case.get("endpoint") or "")
                    _case_m = str(case.get("method") or "GET").upper()
                    _case_fam = str(case.get("family") or "")
                    _case_src = str(case.get("discovered_by") or "")
                    _run_input: dict[str, Any] = {"endpoint": _case_ep, "method": _case_m, "family": _case_fam, "strategy": strategy}
                    if _case_src:
                        _run_input["discovered_by"] = _case_src
                    yield _sse_frame(
                        "step",
                        _make_step(
                            "probe",
                            _tool_live,
                            f"Kiểm thử {_case_fam}: {_case_m} {_case_ep}",
                            "running",
                            step_key=_case_key,
                            reasoning="Đang gửi request kiểm thử đầu tiên...",
                            input_data=_run_input,
                        ),
                    )
                    _case_evs: list[tuple[str, dict[str, Any]]] = []
                    async for ev_name, ev_data in _run_one_case(idx_case, case, totals, round_counter):
                        stamped = _stamp_event(ev_name, ev_data)
                        _case_evs.append((ev_name, stamped))
                        yield _sse_frame(ev_name, stamped)
                        if ev_name == "probe":
                            live_step = _collect_case_step(_case_evs, step_key=_case_key, finalize=False, discovered_by=_case_src)
                            if live_step is not None:
                                yield _sse_frame("step", live_step)
                        aux_step = _collect_aux_step(ev_name, stamped)
                        if aux_step is not None:
                            yield _sse_frame("step", aux_step)
                    case_step = _collect_case_step(_case_evs, step_key=_case_key, finalize=True, discovered_by=_case_src)
                    if case_step is not None:
                        yield _sse_frame("step", case_step)
            else:
                sem = asyncio.Semaphore(concurrency)

                async def _run_guarded(idx_case: int, case: dict[str, Any]) -> tuple[int, list[tuple[str, dict[str, Any]]]]:
                    async with sem:
                        return idx_case, [ev async for ev in _run_one_case(idx_case, case, totals, round_counter)]

                _tasks = [asyncio.create_task(_run_guarded(i, c)) for i, c in enumerate(selected_cases)]
                try:
                    for _finished in asyncio.as_completed(_tasks):
                        _done_idx, _raw_evs = await _finished
                        _case_src = str(selected_cases[_done_idx].get("discovered_by") or "")
                        _case_evs = []
                        for ev_name, ev_data in _raw_evs:
                            stamped = _stamp_event(ev_name, ev_data)
                            _case_evs.append((ev_name, stamped))
                            yield _sse_frame(ev_name, stamped)
                            aux_step = _collect_aux_step(ev_name, stamped)
                            if aux_step is not None:
                                yield _sse_frame("step", aux_step)
                        case_step = _collect_case_step(_case_evs, discovered_by=_case_src)
                        if case_step is not None:
                            yield _sse_frame("step", case_step)
                finally:
                    # Wave 7 #9: hủy task còn chạy trước khi thoát
                    # `async with httpx.AsyncClient` — nếu không, task mồ côi
                    # dùng client đã đóng và ném `RuntimeError: client has
                    # been closed` (bị nuốt lặng). Không await khi generator
                    # đang bị đóng (GeneratorExit): await lúc đó sẽ lại
                    # raise RuntimeError.
                    pending = [t for t in _tasks if not t.done()]
                    for _t in pending:
                        _t.cancel()
                    if pending and not isinstance(sys.exception(), GeneratorExit):
                        await asyncio.gather(*_tasks, return_exceptions=True)


        async for _frame in _external_phase(["nuclei", "dalfox", "sqlmap", "zap", "schemathesis", "interactsh"]):
            yield _frame

        avg_lat_final = round(sum(totals["latencies"]) / len(totals["latencies"]), 2) if totals["latencies"] else 0.0
        final_summary: dict[str, Any] = {
            "sent": totals["sent"],
            "exploited": totals["exploited"],
            "passed_waf": totals["passed_waf"],
            "bypassed": totals["bypassed"],
            "blocked": totals["blocked"],
            "rate_limited": totals["rate_limited"],
            "other": totals["other"],
            "avg_latency_ms": avg_lat_final,
            "discovery_compare": _discovery_compare,
        }
        saved_run_id: str | None = None
        report_files: dict[str, str] = {}
        try:
            _store = RunStore()
            try:
                saved_run_id = _store.create_run(
                    {
                        "timestamp": _run_started_iso,
                        "campaign": campaign,
                        "mode": strategy,
                        "target_url": target,
                    },
                    selected_cases,
                )
                for _s in studio_steps:
                    _store.save_step(saved_run_id, _s)
                _seen_fids: set[str] = set()
                for _f_idx, _f in enumerate(studio_findings, start=1):
                    _fid_raw = str(_f.get("finding_id") or f"finding-{_f_idx}")
                    _fid = _fid_raw
                    _dup_n = 2
                    while _fid in _seen_fids:
                        _fid = f"{_fid_raw}-{_dup_n}"
                        _dup_n += 1
                    _seen_fids.add(_fid)
                    _store.save_finding(saved_run_id, {**_f, "finding_id": _fid} if _fid != _fid_raw else _f)
                _store.update_summary(saved_run_id, final_summary)
                _run_doc = _store.load_run(saved_run_id)
                if _run_doc is not None:
                    report_files = save_report_files(_run_doc)
            finally:
                _store.close()
        except Exception as exc:
            logger.warning("Không lưu được báo cáo studio vào runs.db: %s", exc)

        yield _sse_frame(
            "step",
            _make_step(
                "report",
                "RunStore",
                "Xuất & lưu báo cáo pentest",
                "done" if saved_run_id else "error",
                reasoning=(
                    f"Đã lưu vòng chạy {saved_run_id} ({len(studio_findings)} finding) và xuất report.md / report.json."
                    if saved_run_id
                    else "Không thể ghi báo cáo xuống ổ đĩa."
                ),
                input_data={"run_id": saved_run_id, "findings": len(studio_findings)},
                output_data={"run_id": saved_run_id, "report_files": report_files, "summary": final_summary},
                finding_count=len(studio_findings),
            ),
        )
        yield _sse_frame(
            "done",
            {
                **final_summary,
                "run_id": saved_run_id,
                "findings_count": len(studio_findings),
                "report_files": report_files,
                "auth": {
                    "used": auth_session is not None,
                    "logged_in": auth_ok,
                    "has_token": bool(auth_session.token) if auth_session else False,
                },
            },
        )

    return StreamingResponse(
        event_gen(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "Connection": "keep-alive", "X-Accel-Buffering": "no"},
    )


class LogicRunRequest(BaseModel):
    target_url: str = Field(..., min_length=1, max_length=512)
    endpoint: str = Field(default="/api/v1/vulnerable/users/list/", max_length=512)
    method: str = Field(default="GET", max_length=16)
    tests: list[str] = Field(default_factory=lambda: ["jwt", "csrf", "race", "price", "mass_assignment"])
    token: str | None = Field(default=None, max_length=4096)
    # Fix4 #20: CSRF token hợp lệ (lấy từ cookie/session của target) để
    # test_csrf xác nhận dương tính "protected" — không có nó, mọi verdict
    # "protected" của console chỉ là loại trừ. Để trống = hành vi cũ.
    csrf_token: str | None = Field(default=None, max_length=4096)
    concurrency: int = Field(default=10, ge=1, le=50)
    json_data: dict[str, Any] | None = Field(default=None)
    # Tiền tố proxy của WAF Gateway (mặc định "/api/proxy"): logic probe phải
    # đi qua gateway như luồng tấn công chính. Bắn thẳng API gốc thì gửi "".
    proxy_prefix: str = Field(default="/api/proxy", max_length=64)


@app.post("/api/logic/run")
async def run_logic(req: LogicRunRequest, request: Request) -> dict[str, Any]:
    """Chạy bộ kiểm thử logic & nghiệp vụ (JWT/CSRF/Race/Price/Mass-assignment)."""
    _check_red_api_access(request)
    target = validate_http_url(req.target_url)
    engine = LogicExploitEngine(base_url=target, timeout=6.0, proxy_prefix=req.proxy_prefix)
    report = await engine.run_logic_suite(
        [{"endpoint": req.endpoint, "method": req.method, "json_data": req.json_data or {}}],
        tests=tuple(req.tests),
        token=req.token,
        concurrency=req.concurrency,
        csrf_token=req.csrf_token,
    )
    return report


async def _serve_dual() -> None:
    cfg_ui = uvicorn.Config(app, host=RED_HOST, port=RED_PORT, log_level="info")
    cfg_proxy = uvicorn.Config(capture_app, host=RED_HOST, port=RED_PROXY_PORT, log_level="info")
    await asyncio.gather(uvicorn.Server(cfg_ui).serve(), uvicorn.Server(cfg_proxy).serve())


if __name__ == "__main__":
    asyncio.run(_serve_dual())

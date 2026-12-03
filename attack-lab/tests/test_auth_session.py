# -*- coding: utf-8 -*-
"""Kiểm thử AuthSession: login lấy token, cookie phiên, gắn header,
refresh khi 401. Dùng MockTransport — không gọi mạng thật.
"""
import sys
from pathlib import Path

import httpx
import pytest

ATTACK_LAB_DIR = Path(__file__).resolve().parents[1]
if str(ATTACK_LAB_DIR) not in sys.path:
    sys.path.insert(0, str(ATTACK_LAB_DIR))

from agent.tools import AuthSession, HttpDispatcher  # noqa: E402

BASE = "http://localhost:8000"
LOGIN_PATH = "/api/proxy/api/v1/vulnerable/auth/login/"


def _client(handler):
    return httpx.Client(transport=httpx.MockTransport(handler), timeout=5.0)


def _session(**kwargs):
    kwargs.setdefault("base_url", BASE)
    return AuthSession(**kwargs)


def test_login_extracts_bearer_token_from_json():
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == LOGIN_PATH
        assert request.method == "POST"
        return httpx.Response(200, json={"access_token": "tok123"})

    session = _session(username="u1", password="p1")
    assert session.login(_client(handler)) is True
    assert session.token == "tok123"
    assert session.logged_in is True
    assert session.auth_headers() == {"Authorization": "Bearer tok123"}


def test_login_reads_nested_data_token_and_rejects_401():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"data": {"token": "nested-9"}})

    session = _session(username="u1", password="p1")
    assert session.login(_client(handler)) is True
    assert session.token == "nested-9"

    def bad_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, json={"detail": "bad credentials"})

    session2 = _session(username="u1", password="wrong")
    assert session2.login(_client(bad_handler)) is False
    assert session2.logged_in is False
    assert session2.auth_headers() == {}


def test_login_keeps_cookie_session_without_token():
    seen: dict[str, str] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == LOGIN_PATH:
            return httpx.Response(
                200, json={"ok": True}, headers={"Set-Cookie": "sessionid=abc123; Path=/"}
            )
        seen["cookie"] = request.headers.get("Cookie", "")
        return httpx.Response(200, json={"ok": True})

    client = _client(handler)
    session = _session(username="u1", password="p1")
    assert session.login(client) is True
    assert session.token is None  # chỉ cookie, không có token JSON
    assert client.cookies.get("sessionid") == "abc123"

    dispatcher = HttpDispatcher(base_url=BASE, client=client, auth=session)
    result = dispatcher.dispatch("GET", "/api/v1/vulnerable/books/")
    assert result.status_code == 200
    assert "sessionid=abc123" in seen["cookie"]


def test_dispatcher_attaches_token_and_refreshes_once_on_401():
    calls: list[tuple[str, str, str | None]] = []
    state = {"logins": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == LOGIN_PATH:
            state["logins"] += 1
            return httpx.Response(200, json={"access_token": f"tok-{state['logins']}"})
        calls.append(
            (request.method, request.url.path, request.headers.get("Authorization"))
        )
        if state["logins"] == 1:
            return httpx.Response(401, json={"detail": "expired"})
        return httpx.Response(200, json={"ok": True})

    client = _client(handler)
    session = _session(username="u1", password="p1")
    dispatcher = HttpDispatcher(base_url=BASE, client=client, auth=session)
    assert dispatcher.login() is True
    result = dispatcher.dispatch("GET", "/api/v1/vulnerable/books/")
    assert result.status_code == 200
    assert state["logins"] == 2  # login ban đầu + login lại sau 401
    assert calls[0][2] == "Bearer tok-1"
    assert calls[1][2] == "Bearer tok-2"  # request gửi lại mang token mới


def test_dispatcher_keeps_explicit_authorization_header():
    seen: dict[str, str] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["auth"] = request.headers.get("Authorization", "")
        return httpx.Response(200, json={"ok": True})

    session = _session(token="static-token")
    dispatcher = HttpDispatcher(base_url=BASE, client=_client(handler), auth=session)
    result = dispatcher.dispatch(
        "GET", "/api/v1/vulnerable/books/", headers={"Authorization": "Bearer manual"}
    )
    assert result.status_code == 200
    assert seen["auth"] == "Bearer manual"


def test_static_token_session_needs_no_login():
    session = _session(token="static-token")
    assert session.login(_client(lambda r: httpx.Response(200))) is True
    assert session.auth_headers() == {"Authorization": "Bearer static-token"}


@pytest.mark.asyncio
async def test_login_async_extracts_token():
    async def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"access_token": "async-tok"})

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler), timeout=5.0)
    session = _session(username="u1", password="p1")
    assert await session.login_async(client) is True
    assert session.token == "async-tok"
    await client.aclose()

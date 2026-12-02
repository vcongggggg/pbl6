# -*- coding: utf-8 -*-
"""sqlmapapi bản mới bắt buộc Basic auth (đợt 2.5 mục 4).

`sqlmapapi -s` không có --username/--password sẽ từ chối khởi động;
wrapper cũ gọi không xác thực nên không làm việc được với daemon mới.
Test: wrapper có username/password thì gửi header Authorization
Basic; không có thì gọi như trước (tương thích daemon cũ).
"""
import base64
import sys
from pathlib import Path

import httpx

ATTACK_LAB_DIR = Path(__file__).resolve().parents[1]
if str(ATTACK_LAB_DIR) not in sys.path:
    sys.path.insert(0, str(ATTACK_LAB_DIR))

from agent.tools import SqlmapApiWrapper  # noqa: E402


def _wrapper_with_mock_transport(wrapper: SqlmapApiWrapper, seen: dict) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        seen["authorization"] = request.headers.get("authorization", "")
        return httpx.Response(200, json={"success": True, "taskid": "task-1"})

    # Giữ đúng đối tượng auth mà wrapper đã dựng, chỉ thay transport.
    wrapper._client = httpx.Client(  # noqa: SLF001
        transport=httpx.MockTransport(handler), timeout=5.0, auth=wrapper._client.auth  # noqa: SLF001
    )


def test_sqlmap_wrapper_sends_basic_auth() -> None:
    wrapper = SqlmapApiWrapper(api_url="http://127.0.0.1:8775", username="admin", password="secret")
    seen: dict[str, str] = {}
    _wrapper_with_mock_transport(wrapper, seen)
    assert wrapper.create_task() == "task-1"
    expected = "Basic " + base64.b64encode(b"admin:secret").decode()
    assert seen["authorization"] == expected


def test_sqlmap_wrapper_without_auth_stays_anonymous() -> None:
    wrapper = SqlmapApiWrapper(api_url="http://127.0.0.1:8775")
    assert wrapper._client.auth is None  # noqa: SLF001
    seen: dict[str, str] = {}
    _wrapper_with_mock_transport(wrapper, seen)
    assert wrapper.create_task() == "task-1"
    assert seen["authorization"] == ""

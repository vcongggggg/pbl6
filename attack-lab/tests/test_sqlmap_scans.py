# -*- coding: utf-8 -*-
"""run_sqlmap_scans: URL lành + ghi log (đợt 2.5 mục 4).

URL gửi cho sqlmap phải dùng giá trị lành "1", KHÔNG chứa baseline_payload
(payload tấn công sẵn trong URL sẽ kích hoạt WAF trước khi sqlmap test).
Test dùng fake wrapper + MockTransport — không gọi sqlmapapi thật,
không scan live.
"""
import sys
from pathlib import Path

import httpx

ATTACK_LAB_DIR = Path(__file__).resolve().parents[1]
if str(ATTACK_LAB_DIR) not in sys.path:
    sys.path.insert(0, str(ATTACK_LAB_DIR))

from agent.tools import SqlmapApiWrapper  # noqa: E402
from runner import run_sqlmap_scans  # noqa: E402


class _FakeSqlmapWrapper:
    """Fake SqlmapApiWrapper ghi lại URL mà start_scan nhận được."""

    def __init__(self, api_url: str = "http://127.0.0.1:8775", **_kwargs: object) -> None:
        self.api_url = api_url
        self.started: list[dict[str, object]] = []
        self._n = 0

    def create_task(self) -> str:
        self._n += 1
        return f"fake-task-{self._n}"

    def start_scan(self, task_id, target_url, options=None, tamper=None):  # noqa: ARG002
        self.started.append({"task_id": task_id, "url": target_url, "options": options or {}})
        return True

    def get_scan_status(self, task_id):  # noqa: ARG002
        return {"status": "terminated", "success": True}

    def get_scan_data(self, task_id):  # noqa: ARG002
        return {"data": [{"type": "boolean-based blind", "title": "fake finding"}], "success": True}

    def get_scan_log(self, task_id):  # noqa: ARG002
        return [{"message": "fake log line", "level": "INFO"}]

    def delete_task(self, task_id) -> bool:  # noqa: ARG002
        return True

    def close(self) -> None:
        pass


def _sqli_case() -> dict:
    return {
        "endpoint": "/api/books/search/",
        "method": "GET",
        "family": "SQL_INJECTION",
        "campaign": "sqli",
        "param_name": "q",
        "request_type": "query",
        "baseline_payload": "' OR '1'='1",
        "extra_fields": {},
    }


def test_run_sqlmap_scans_uses_benign_value_not_payload() -> None:
    fake = _FakeSqlmapWrapper()
    results = run_sqlmap_scans([_sqli_case()], "http://127.0.0.1:8000", wrapper_cls=lambda **kw: fake, timeout_s=1.0)
    assert len(results) == 1
    entry = results[0]
    assert entry["status"] == "terminated"
    assert entry["findings"][0]["type"] == "boolean-based blind"
    # URL gửi cho sqlmap dùng giá trị lành "1", không chứa payload tấn công.
    assert entry["url"].endswith("?q=1"), entry["url"]
    assert "OR" not in entry["url"] and "%27" not in entry["url"]
    assert fake.started[0]["url"] == entry["url"]
    # Log sqlmap được ghi vào entry.
    assert entry["log"] == [{"message": "fake log line", "level": "INFO"}]


def test_sqlmap_wrapper_get_scan_log() -> None:
    wrapper = SqlmapApiWrapper(api_url="http://127.0.0.1:8775", username="admin", password="secret")

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/scan/task-1/log"
        return httpx.Response(200, json={"success": True, "log": [{"message": "started", "level": "INFO"}]})

    wrapper._client = httpx.Client(  # noqa: SLF001
        transport=httpx.MockTransport(handler), timeout=5.0, auth=wrapper._client.auth  # noqa: SLF001
    )
    assert wrapper.get_scan_log("task-1") == [{"message": "started", "level": "INFO"}]


def test_sqlmap_wrapper_get_scan_log_failure_returns_empty() -> None:
    wrapper = SqlmapApiWrapper(api_url="http://127.0.0.1:8775")

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(500, json={"success": False})

    wrapper._client = httpx.Client(  # noqa: SLF001
        transport=httpx.MockTransport(handler), timeout=5.0
    )
    assert wrapper.get_scan_log("task-1") == []

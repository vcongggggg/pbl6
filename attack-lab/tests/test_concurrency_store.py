# -*- coding: utf-8 -*-
"""Test cho mục 4 (nâng cấp red team 01/12): retry + concurrency + RunStore + resume.

- Retry: lỗi mạng / 429 / 5xx được gửi lại với backoff, mặc định 0 = hành vi cũ.
- Concurrency: chạy song song cho cùng tập kết quả (đúng thứ tự) như tuần tự.
- Store: lưu/đọc/liệt kê/xóa run (SQLite).
- Resume: chạy tiếp chỉ case chưa có kết quả, gộp đúng thứ tự case gốc.
"""
from __future__ import annotations

import sqlite3
import sys
from pathlib import Path

import httpx
import pytest

ATTACK_LAB_DIR = Path(__file__).resolve().parents[1]
if str(ATTACK_LAB_DIR) not in sys.path:
    sys.path.insert(0, str(ATTACK_LAB_DIR))

from agent.store import RunStore, case_key, result_key  # noqa: E402
from agent.tools import HttpDispatcher  # noqa: E402
from runner import run_campaign  # noqa: E402

BASE = "http://127.0.0.1:8000"


def _client(handler):
    return httpx.Client(transport=httpx.MockTransport(handler), timeout=5.0)


def test_dispatcher_retries_on_transport_error_then_succeeds() -> None:
    calls = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        if calls["n"] == 1:
            raise httpx.ConnectError("connection refused", request=request)
        return httpx.Response(200, json={"ok": True})

    d = HttpDispatcher(base_url=BASE, client=_client(handler), max_retries=2, retry_backoff_s=0.01)
    res = d.dispatch("GET", "/api/v1/books/", {})
    assert res.status_code == 200
    assert calls["n"] == 2


def test_dispatcher_retries_on_429_then_succeeds() -> None:
    calls = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        if calls["n"] == 1:
            return httpx.Response(429, json={"detail": "rate limited"})
        return httpx.Response(200, json={"ok": True})

    d = HttpDispatcher(base_url=BASE, client=_client(handler), max_retries=2, retry_backoff_s=0.01)
    res = d.dispatch("GET", "/api/v1/books/", {})
    assert res.status_code == 200
    assert calls["n"] == 2


def test_dispatcher_no_retry_by_default() -> None:
    calls = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        raise httpx.ConnectError("connection refused", request=request)

    d = HttpDispatcher(base_url=BASE, client=_client(handler))
    res = d.dispatch("GET", "/api/v1/books/", {})
    assert res.status_code == 0
    assert calls["n"] == 1


def test_dispatcher_gives_up_after_retries() -> None:
    calls = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        raise httpx.ConnectError("connection refused", request=request)

    d = HttpDispatcher(base_url=BASE, client=_client(handler), max_retries=2, retry_backoff_s=0.01)
    res = d.dispatch("GET", "/api/v1/books/", {})
    assert res.status_code == 0
    assert calls["n"] == 3  # 1 lần đầu + 2 retry


def _case_sig(results):
    return [(r["endpoint"], r["method"], r["family"], r["target_param"], r["baseline_payload"]) for r in results]


def test_campaign_concurrency_same_results_as_sequential(tmp_path: Path) -> None:
    seq = run_campaign(
        mode="ai_agent", campaign="sqli", dry_run=True, quiet=True,
        output=tmp_path / "seq.json",
    )
    par = run_campaign(
        mode="ai_agent", campaign="sqli", dry_run=True, quiet=True,
        output=tmp_path / "par.json", concurrency=4,
    )
    assert par["concurrency"] == 4
    assert len(par["results"]) == len(seq["results"]) > 0
    assert _case_sig(par["results"]) == _case_sig(seq["results"])
    assert [r["success"] for r in par["results"]] == [r["success"] for r in seq["results"]]


def test_run_store_roundtrip(tmp_path: Path) -> None:
    store = RunStore(tmp_path / "runs.db")
    cases = [
        {"endpoint": "/a", "method": "GET", "family": "SQL_INJECTION", "param_name": "q", "baseline_payload": "' OR 1=1--"},
        {"endpoint": "/b", "method": "POST", "family": "XSS", "param_name": "name", "baseline_payload": "<script>"},
    ]
    report = {
        "campaign": "sqli", "mode": "ai_agent", "target_url": BASE,
        "timestamp": "2026-12-02T00:00:00+00:00",
        "summary": {"total_requests": 3, "blocked_count": 2, "bypass_count": 1},
        "results": [
            {"endpoint": "/a", "method": "GET", "family": "SQL_INJECTION", "target_param": "q",
             "baseline_payload": "' OR 1=1--", "success": True, "rounds": []},
        ],
    }
    run_id = store.save_run(report, cases)
    assert run_id

    loaded = store.load_run(run_id)
    assert loaded is not None
    assert loaded["cases"] == cases
    assert len(loaded["results"]) == 1
    assert loaded["summary"]["bypass_count"] == 1

    runs = store.list_runs()
    assert len(runs) == 1 and runs[0]["run_id"] == run_id and runs[0]["n_results"] == 1

    assert case_key(cases[0]) == result_key(loaded["results"][0])

    assert store.delete_run(run_id) is True
    assert store.load_run(run_id) is None
    assert store.list_runs() == []
    store.close()


def test_campaign_resume_merges_results(tmp_path: Path) -> None:
    out = tmp_path / "report.json"
    first = run_campaign(
        mode="ai_agent", campaign="all", dry_run=True, quiet=True, output=out,
    )
    run_id = first["run_id"]
    assert run_id
    assert len(first["results"]) >= 3, "cần ít nhất 3 case để test resume"

    # Giả lập campaign bị ngắt giữa chừng: xóa mọi kết quả trừ 2 case đầu.
    db_path = tmp_path / "runs.db"
    conn = sqlite3.connect(str(db_path))
    conn.execute("DELETE FROM results WHERE run_id = ? AND case_index >= 2", (run_id,))
    conn.commit()
    conn.close()

    resumed = run_campaign(
        mode="ai_agent", campaign="all", dry_run=True, quiet=True,
        output=tmp_path / "report2.json", resume=run_id,
    )
    assert resumed["resumed_from"] == run_id
    assert resumed["run_id"] != run_id
    assert len(resumed["results"]) == len(first["results"])
    assert _case_sig(resumed["results"]) == _case_sig(first["results"])
    # 2 kết quả đầu là kết quả cũ (giữ nguyên), phần còn lại chạy mới.
    assert [r["success"] for r in resumed["results"]] == [r["success"] for r in first["results"]]


def test_campaign_resume_unknown_run_raises(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="Không tìm thấy run"):
        run_campaign(
            mode="ai_agent", campaign="sqli", dry_run=True, quiet=True,
            output=tmp_path / "report.json", resume="deadbeefcafe",
        )

# -*- coding: utf-8 -*-
"""Lưu trữ campaign run (SQLite stdlib) để xem lại lịch sử và resume.

Mỗi run lưu: metadata (campaign/mode/target/timestamp/summary), danh sách
case đầy đủ và kết quả từng case. Resume (--resume <run_id>) chạy lại CHỈ
các case chưa có kết quả (campaign bị ngắt giữa chừng), rồi gộp kết quả cũ
+ mới thành report hoàn chỉnh theo đúng thứ tự case gốc.
"""
from __future__ import annotations

import json
import sqlite3
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

_SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    run_id TEXT PRIMARY KEY,
    started_at TEXT NOT NULL,
    campaign TEXT NOT NULL,
    mode TEXT NOT NULL,
    target_url TEXT NOT NULL,
    resumed_from TEXT,
    summary_json TEXT NOT NULL,
    cases_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS results (
    run_id TEXT NOT NULL,
    case_index INTEGER NOT NULL,
    endpoint TEXT NOT NULL,
    method TEXT NOT NULL,
    family TEXT NOT NULL,
    target_param TEXT NOT NULL,
    baseline_payload TEXT NOT NULL,
    success INTEGER NOT NULL,
    result_json TEXT NOT NULL,
    PRIMARY KEY (run_id, case_index)
);
"""


def case_key(case: dict[str, Any]) -> tuple[str, str, str, str, str]:
    """Khóa định danh một case (dùng cho resume + dedupe)."""
    return (
        str(case.get("endpoint", "")),
        str(case.get("method", "")).upper(),
        str(case.get("family", "")),
        str(case.get("param_name", "") or case.get("target_param", "")),
        str(case.get("baseline_payload", "")),
    )


def result_key(result: dict[str, Any]) -> tuple[str, str, str, str, str]:
    """Khóa của một kết quả (khớp với case_key)."""
    return (
        str(result.get("endpoint", "")),
        str(result.get("method", "")).upper(),
        str(result.get("family", "")),
        str(result.get("target_param", "")),
        str(result.get("baseline_payload", "")),
    )


class RunStore:
    """SQLite store cho campaign runs (mặc định artifacts/runs.db)."""

    def __init__(self, db_path: str | Path | None = None) -> None:
        if db_path is None:
            db_path = Path(__file__).resolve().parent.parent / "artifacts" / "runs.db"
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        # check_same_thread=False + khóa riêng: campaign chạy song song
        # (--concurrency > 1) ghi kết quả từ nhiều thread qua cùng store.
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._lock = threading.Lock()
        with self._lock:
            self._conn.executescript(_SCHEMA)
            self._conn.commit()

    def close(self) -> None:
        try:
            with self._lock:
                self._conn.close()
        except Exception:
            pass

    def save_run(
        self,
        report: dict[str, Any],
        cases: list[dict[str, Any]],
        resumed_from: str | None = None,
    ) -> str:
        """Lưu một run, trả về run_id (uuid ngắn)."""
        run_id = uuid.uuid4().hex[:12]
        with self._lock:
            self._conn.execute(
                "INSERT INTO runs (run_id, started_at, campaign, mode, target_url, resumed_from, summary_json, cases_json)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    run_id,
                    report.get("timestamp") or datetime.now(timezone.utc).isoformat(),
                    str(report.get("campaign", "")),
                    str(report.get("mode", "")),
                    str(report.get("target_url", "")),
                    resumed_from,
                    json.dumps(report.get("summary", {}), ensure_ascii=False),
                    json.dumps(cases, ensure_ascii=False),
                ),
            )
            for idx, result in enumerate(report.get("results", [])):
                self._conn.execute(
                    "INSERT INTO results (run_id, case_index, endpoint, method, family, target_param, baseline_payload, success, result_json)"
                    " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        run_id,
                        idx,
                        str(result.get("endpoint", "")),
                        str(result.get("method", "")).upper(),
                        str(result.get("family", "")),
                        str(result.get("target_param", "")),
                        str(result.get("baseline_payload", "")),
                        1 if result.get("success") else 0,
                        json.dumps(result, ensure_ascii=False),
                    ),
                )
            self._conn.commit()
        return run_id

    def create_run(
        self,
        report_meta: dict[str, Any],
        cases: list[dict[str, Any]],
        resumed_from: str | None = None,
    ) -> str:
        """Tạo dòng runs TRƯỚC khi campaign chạy (summary rỗng, chưa có
        kết quả) để --resume hoạt động khi campaign bị ngắt giữa chừng
        (Ctrl-C / crash / timeout): các kết quả đã xong được ghi tăng dần
        bằng save_result(), không chờ tới cuối campaign."""
        run_id = uuid.uuid4().hex[:12]
        with self._lock:
            self._conn.execute(
                "INSERT INTO runs (run_id, started_at, campaign, mode, target_url, resumed_from, summary_json, cases_json)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    run_id,
                    report_meta.get("timestamp") or datetime.now(timezone.utc).isoformat(),
                    str(report_meta.get("campaign", "")),
                    str(report_meta.get("mode", "")),
                    str(report_meta.get("target_url", "")),
                    resumed_from,
                    json.dumps({"status": "running"}, ensure_ascii=False),
                    json.dumps(cases, ensure_ascii=False),
                ),
            )
            self._conn.commit()
        return run_id

    def save_result(self, run_id: str, case_index: int, result: dict[str, Any]) -> None:
        """Ghi tăng dần 1 kết quả vào run đã tạo (INSERT OR REPLACE để
        chạy lại cùng case không trùng khóa). An toàn khi nhiều thread gọi
        đồng thời (--concurrency > 1)."""
        with self._lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO results (run_id, case_index, endpoint, method, family, target_param, baseline_payload, success, result_json)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    run_id,
                    int(case_index),
                    str(result.get("endpoint", "")),
                    str(result.get("method", "")).upper(),
                    str(result.get("family", "")),
                    str(result.get("target_param", "")),
                    str(result.get("baseline_payload", "")),
                    1 if result.get("success") else 0,
                    json.dumps(result, ensure_ascii=False),
                ),
            )
            self._conn.commit()

    def update_summary(self, run_id: str, summary: dict[str, Any]) -> None:
        """Cập nhật summary_json của run (dùng trong finally khi campaign
        bị ngắt: để lại tiến độ đã chạy được)."""
        with self._lock:
            self._conn.execute(
                "UPDATE runs SET summary_json = ? WHERE run_id = ?",
                (json.dumps(summary, ensure_ascii=False), run_id),
            )
            self._conn.commit()

    def update_run(self, run_id: str, report: dict[str, Any]) -> None:
        """Hoàn thiện run đã tạo trước: cập nhật summary cuối + upsert toàn
        bộ kết quả (đã gộp cũ+mới khi resume) theo đúng thứ tự case."""
        with self._lock:
            self._conn.execute(
                "UPDATE runs SET summary_json = ? WHERE run_id = ?",
                (json.dumps(report.get("summary", {}), ensure_ascii=False), run_id),
            )
            for idx, result in enumerate(report.get("results", [])):
                self._conn.execute(
                    "INSERT OR REPLACE INTO results (run_id, case_index, endpoint, method, family, target_param, baseline_payload, success, result_json)"
                    " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        run_id,
                        idx,
                        str(result.get("endpoint", "")),
                        str(result.get("method", "")).upper(),
                        str(result.get("family", "")),
                        str(result.get("target_param", "")),
                        str(result.get("baseline_payload", "")),
                        1 if result.get("success") else 0,
                        json.dumps(result, ensure_ascii=False),
                    ),
                )
            self._conn.commit()

    def list_runs(self, limit: int = 20) -> list[dict[str, Any]]:
        """Danh sách run gần nhất (mới nhất trước)."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT run_id, started_at, campaign, mode, target_url, resumed_from,"
                " (SELECT COUNT(*) FROM results r WHERE r.run_id = runs.run_id) AS n_results"
                " FROM runs ORDER BY started_at DESC LIMIT ?",
                (max(1, int(limit)),),
            ).fetchall()
        return [
            {
                "run_id": r[0],
                "started_at": r[1],
                "campaign": r[2],
                "mode": r[3],
                "target_url": r[4],
                "resumed_from": r[5],
                "n_results": r[6],
            }
            for r in rows
        ]

    def load_run(self, run_id: str) -> dict[str, Any] | None:
        """Đọc đầy đủ một run (metadata + cases + results theo thứ tự)."""
        with self._lock:
            row = self._conn.execute(
                "SELECT run_id, started_at, campaign, mode, target_url, resumed_from, summary_json, cases_json"
                " FROM runs WHERE run_id = ?",
                (run_id,),
            ).fetchone()
            if row is None:
                return None
            results = self._conn.execute(
                "SELECT result_json FROM results WHERE run_id = ? ORDER BY case_index",
                (run_id,),
            ).fetchall()
        return {
            "run_id": row[0],
            "started_at": row[1],
            "campaign": row[2],
            "mode": row[3],
            "target_url": row[4],
            "resumed_from": row[5],
            "summary": json.loads(row[6]),
            "cases": json.loads(row[7]),
            "results": [json.loads(r[0]) for r in results],
        }

    def delete_run(self, run_id: str) -> bool:
        """Xóa một run và toàn bộ kết quả của nó."""
        with self._lock:
            cur = self._conn.execute("DELETE FROM runs WHERE run_id = ?", (run_id,))
            self._conn.execute("DELETE FROM results WHERE run_id = ?", (run_id,))
            self._conn.commit()
            return cur.rowcount > 0

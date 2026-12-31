# -*- coding: utf-8 -*-
"""Lưu trữ campaign run (SQLite stdlib) để xem lại lịch sử và resume.

Mỗi run lưu: metadata (campaign/mode/target/timestamp/summary), danh sách
case đầy đủ và kết quả từng case. Resume (--resume <run_id>) chạy lại CHỈ
các case chưa có kết quả (campaign bị ngắt giữa chừng), rồi gộp kết quả cũ
+ mới thành report hoàn chỉnh theo đúng thứ tự case gốc.
"""
from __future__ import annotations

import json
import re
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
CREATE TABLE IF NOT EXISTS steps (
    run_id TEXT NOT NULL,
    step_index INTEGER NOT NULL,
    stage TEXT NOT NULL,
    tool TEXT NOT NULL,
    title TEXT NOT NULL,
    status TEXT NOT NULL,
    started_at TEXT NOT NULL,
    duration_ms REAL NOT NULL DEFAULT 0,
    reasoning TEXT NOT NULL DEFAULT '',
    input_json TEXT NOT NULL DEFAULT '{}',
    output_json TEXT NOT NULL DEFAULT '{}',
    PRIMARY KEY (run_id, step_index)
);
CREATE TABLE IF NOT EXISTS findings (
    run_id TEXT NOT NULL,
    finding_id TEXT NOT NULL,
    family TEXT NOT NULL,
    severity TEXT NOT NULL,
    endpoint TEXT NOT NULL,
    method TEXT NOT NULL,
    verdict TEXT NOT NULL,
    confirmed INTEGER NOT NULL DEFAULT 0,
    title TEXT NOT NULL,
    evidence_json TEXT NOT NULL DEFAULT '{}',
    poc_curl TEXT NOT NULL DEFAULT '',
    remediation TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (run_id, finding_id)
);
"""

_SENSITIVE_KEY_PARTS = (
    "password",
    "passwd",
    "secret",
    "authorization",
    "api_key",
    "apikey",
    "access_token",
    "auth_token",
    "refresh_token",
    "csrf_token",
    "csrfmiddlewaretoken",
    "cookie",
    "set-cookie",
)


def redact_secrets(value: Any, _depth: int = 0) -> Any:
    """Che giá trị nhạy cảm (password, token, cookie, api_key...) trước khi lưu DB / xuất báo cáo."""
    if _depth > 8:
        return "[TRUNCATED]"
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for k, v in value.items():
            kl = str(k).lower()
            if (kl == "token" or any(part in kl for part in _SENSITIVE_KEY_PARTS)) and isinstance(v, str) and v:
                out[k] = "***" + v[-4:] if len(v) > 8 else "[REDACTED]"
            else:
                out[k] = redact_secrets(v, _depth + 1)
        return out
    if isinstance(value, list):
        return [redact_secrets(item, _depth + 1) for item in value]
    if isinstance(value, str):
        return redact_text(value)
    return value


_SECRET_TEXT_PATTERNS = (
    re.compile(r"(?i)(authorization\s*:\s*bearer\s+)[^\s'\"\\,}]+"),
    re.compile(
        r'(?i)((?:password|passwd|api[._-]?key|access_token|auth_token|refresh_token|csrf\w*)(?:\\?["\'])?\s*[=:]\s*(?:\\?["\'])?)[^\s&\'",}\\]+'
    ),
    re.compile(r'(?i)((?:\\?["\'])token(?:\\?["\'])\s*:\s*(?:\\?["\']))[^\s&\'",}\\]+'),
    re.compile(r"(?i)(cookie\s*:\s*)[^\r\n'\"]+"),
)


def redact_text(text: str) -> str:
    """Che secret trong chuỗi tự do (PoC curl, command, log) trước khi lưu/xuất."""
    out = str(text or "")
    for pat in _SECRET_TEXT_PATTERNS:
        out = pat.sub(r"\1<redacted>", out)
    return out


def severity_for_family(family: str, confirmed: bool) -> str:
    """Ước lượng mức độ nghiêm trọng cho báo cáo pentest dựa trên họ lỗi và trạng thái xác nhận."""
    fam = (family or "").upper()
    if any(k in fam for k in ("SQL", "CMD", "COMMAND", "SSTI", "XXE", "UPLOAD", "RCE")):
        return "CRITICAL" if confirmed else "HIGH"
    if any(k in fam for k in ("SSRF", "BOLA", "IDOR", "AUTH", "JWT", "MASS", "TRAVERSAL", "PATH", "LFI")):
        return "HIGH" if confirmed else "MEDIUM"
    if any(k in fam for k in ("XSS", "CSRF", "PRICE", "RACE", "BRUTE")):
        return "MEDIUM" if confirmed else "LOW"
    return "LOW"


def remediation_for_family(family: str) -> str:
    """Gợi ý hướng khắc phục ngắn gọn tiếng Việt để bàn giao cho đội dev/pentest."""
    fam = (family or "").upper()
    if "SQL" in fam:
        return "Dùng parameterized query / ORM binding thay vì nối chuỗi SQL; giới hạn quyền DB user."
    if "XSS" in fam:
        return "Escape/encode dữ liệu đầu ra theo ngữ cảnh HTML/JS và bật Content-Security-Policy (CSP)."
    if any(k in fam for k in ("TRAVERSAL", "PATH", "LFI")):
        return "Chuẩn hóa đường dẫn bằng realpath/allowlist tên tệp, chặn ký tự `../` và null byte."
    if any(k in fam for k in ("CMD", "COMMAND")):
        return "Tránh gọi shell trực tiếp; dùng subprocess dạng list argument và kiểm tra allowlist đầu vào."
    if "SSRF" in fam:
        return "Chỉ cho phép gọi domain trong allowlist, chặn IP nội bộ/link-local (127.0.0.0/8, 169.254.169.254)."
    if "SSTI" in fam:
        return "Không truyền trực tiếp input người dùng vào template string; bật sandbox cho template engine."
    if "XXE" in fam:
        return "Tắt DTD và external entities (defusedxml) khi parse XML."
    if "UPLOAD" in fam:
        return "Kiểm tra MIME/chữ ký file thực tế, đổi tên ngẫu nhiên, lưu ngoài webroot và tắt quyền thực thi."
    if any(k in fam for k in ("BOLA", "IDOR", "AUTH", "JWT")):
        return "Kiểm tra quyền sở hữu đối tượng ở phía server cho mọi request; xác thực chữ ký và hạn token."
    if "BRUTE" in fam:
        return "Áp dụng rate limit, lockout tạm thời và MFA trên endpoint đăng nhập."
    return "Rà soát lại kiểm tra đầu vào ở phía server, áp dụng nguyên tắc đặc quyền tối thiểu và ghi log cảnh báo."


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

    def save_step(self, run_id: str, step: dict[str, Any]) -> None:
        """Lưu 1 bước trong timeline thực thi của AI Red Team Studio."""
        with self._lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO steps"
                " (run_id, step_index, stage, tool, title, status, started_at, duration_ms, reasoning, input_json, output_json)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    run_id,
                    int(step.get("step_index", 0)),
                    str(step.get("stage", "")),
                    str(step.get("tool", "")),
                    str(step.get("title", "")),
                    str(step.get("status", "done")),
                    str(step.get("started_at") or datetime.now(timezone.utc).isoformat()),
                    float(step.get("duration_ms") or 0.0),
                    str(step.get("reasoning", "")),
                    json.dumps(redact_secrets(step.get("input") or {}), ensure_ascii=False),
                    json.dumps(redact_secrets(step.get("output") or {}), ensure_ascii=False),
                ),
            )
            self._conn.commit()

    def save_finding(self, run_id: str, finding: dict[str, Any]) -> None:
        """Lưu 1 phát hiện lỗ hổng/vượt WAF cho báo cáo bàn giao pentest."""
        with self._lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO findings"
                " (run_id, finding_id, family, severity, endpoint, method, verdict, confirmed, title, evidence_json, poc_curl, remediation)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    run_id,
                    str(finding.get("finding_id") or uuid.uuid4().hex[:8]),
                    str(finding.get("family", "")),
                    str(finding.get("severity", "LOW")),
                    str(finding.get("endpoint", "")),
                    str(finding.get("method", "GET")).upper(),
                    str(finding.get("verdict", "")),
                    1 if finding.get("confirmed") else 0,
                    str(finding.get("title", "")),
                    json.dumps(redact_secrets(finding.get("evidence") or {}), ensure_ascii=False),
                    redact_text(str(finding.get("poc_curl", ""))),
                    str(finding.get("remediation") or remediation_for_family(str(finding.get("family", "")))),
                ),
            )
            self._conn.commit()

    def load_steps(self, run_id: str) -> list[dict[str, Any]]:
        """Đọc danh sách bước đã lưu theo thứ tự thực thi."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT step_index, stage, tool, title, status, started_at, duration_ms, reasoning, input_json, output_json"
                " FROM steps WHERE run_id = ? ORDER BY step_index",
                (run_id,),
            ).fetchall()
        return [
            {
                "step_index": r[0],
                "stage": r[1],
                "tool": r[2],
                "title": r[3],
                "status": r[4],
                "started_at": r[5],
                "duration_ms": r[6],
                "reasoning": r[7],
                "input": json.loads(r[8]) if r[8] else {},
                "output": json.loads(r[9]) if r[9] else {},
            }
            for r in rows
        ]

    def load_findings(self, run_id: str) -> list[dict[str, Any]]:
        """Đọc danh sách lỗ hổng/finding của một run."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT finding_id, family, severity, endpoint, method, verdict, confirmed, title, evidence_json, poc_curl, remediation"
                " FROM findings WHERE run_id = ? ORDER BY confirmed DESC, "
                "CASE UPPER(severity) WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1 WHEN 'MEDIUM' THEN 2 WHEN 'LOW' THEN 3 ELSE 4 END, family, endpoint",
                (run_id,),
            ).fetchall()
        return [
            {
                "finding_id": r[0],
                "family": r[1],
                "severity": r[2],
                "endpoint": r[3],
                "method": r[4],
                "verdict": r[5],
                "confirmed": bool(r[6]),
                "title": r[7],
                "evidence": json.loads(r[8]) if r[8] else {},
                "poc_curl": r[9],
                "remediation": r[10],
            }
            for r in rows
        ]

    def list_runs(self, limit: int = 20) -> list[dict[str, Any]]:
        """Danh sách run gần nhất (mới nhất trước)."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT run_id, started_at, campaign, mode, target_url, resumed_from,"
                " (SELECT COUNT(*) FROM results r WHERE r.run_id = runs.run_id) AS n_results,"
                " (SELECT COUNT(*) FROM steps s WHERE s.run_id = runs.run_id) AS n_steps,"
                " (SELECT COUNT(*) FROM findings f WHERE f.run_id = runs.run_id) AS n_findings"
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
                "n_steps": r[7],
                "n_findings": r[8],
            }
            for r in rows
        ]

    def load_run(self, run_id: str) -> dict[str, Any] | None:
        """Đọc đầy đủ một run (metadata + cases + results + steps + findings)."""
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
            "steps": self.load_steps(run_id),
            "findings": self.load_findings(run_id),
        }

    def delete_run(self, run_id: str) -> bool:
        """Xóa một run và toàn bộ kết quả/bước/finding của nó."""
        with self._lock:
            cur = self._conn.execute("DELETE FROM runs WHERE run_id = ?", (run_id,))
            self._conn.execute("DELETE FROM results WHERE run_id = ?", (run_id,))
            self._conn.execute("DELETE FROM steps WHERE run_id = ?", (run_id,))
            self._conn.execute("DELETE FROM findings WHERE run_id = ?", (run_id,))
            self._conn.commit()
            return cur.rowcount > 0


def generate_pentest_report_md(run_data: dict[str, Any]) -> str:
    """Sinh báo cáo pentest tiếng Việt dạng Markdown để bàn giao sau mỗi vòng Red Team."""
    run_id = run_data.get("run_id", "unknown")
    started_at = run_data.get("started_at", "")
    target_url = run_data.get("target_url", "")
    campaign = run_data.get("campaign", "")
    mode = run_data.get("mode", "")
    summary = run_data.get("summary") or {}
    findings = run_data.get("findings") or []
    steps = run_data.get("steps") or []

    lines: list[str] = [
        f"# Báo cáo kiểm thử AI Red Team — `{run_id}`",
        "",
        "## 1. Thông tin chung",
        f"- **Mã vòng chạy:** `{run_id}`",
        f"- **Thời gian:** {started_at}",
        f"- **Mục tiêu:** `{target_url}`",
        f"- **Phạm vi kiểm thử:** `{campaign}`",
        f"- **Chiến lược AI:** `{mode}`",
        "",
        "## 2. Tóm tắt kết quả",
        "| Chỉ số | Giá trị |",
        "| :--- | ---: |",
        f"| Tổng request đã gửi | {summary.get('sent', 0)} |",
        f"| Lỗ hổng xác nhận (EXPLOITED) | {summary.get('exploited', 0)} |",
        f"| Vượt WAF chưa xác nhận (PASSED_WAF) | {summary.get('passed_waf', 0)} |",
        f"| Bị WAF chặn (BLOCKED) | {summary.get('blocked', 0)} |",
        f"| Bị giới hạn tốc độ (429) | {summary.get('rate_limited', 0)} |",
        f"| Độ trễ trung bình | {summary.get('avg_latency_ms', 0)} ms |",
        f"| Tổng số finding ghi nhận | {len(findings)} |",
        "",
        "## 3. Danh sách lỗ hổng & phát hiện",
    ]
    if not findings:
        lines.append("_Chưa ghi nhận lỗ hổng đã xác nhận hoặc điểm vượt WAF đáng chú ý trong vòng này._")
    else:
        lines.extend([
            "| # | Mức độ | Trạng thái | Nhóm lỗi | Endpoint | Xác nhận |",
            "| :---: | :---: | :---: | :--- | :--- | :---: |",
        ])
        for idx, f in enumerate(findings, start=1):
            lines.append(
                f"| {idx} | {f.get('severity', 'LOW')} | `{f.get('verdict', '')}` | "
                f"{f.get('family', '')} | `{f.get('method', 'GET')} {f.get('endpoint', '')}` | "
                f"{'Có' if f.get('confirmed') else 'Chưa'} |"
            )
        lines.append("")
        for idx, f in enumerate(findings, start=1):
            lines.extend([
                f"### 3.{idx}. [{f.get('severity', 'LOW')}] {f.get('title') or f.get('family', 'Finding')}",
                f"- **Endpoint:** `{f.get('method', 'GET')} {f.get('endpoint', '')}`",
                f"- **Trạng thái:** `{f.get('verdict', '')}` ({'đã xác nhận khai thác' if f.get('confirmed') else 'vượt WAF / cần kiểm chứng thêm'})",
                f"- **Khuyến nghị khắc phục:** {f.get('remediation', '')}",
            ])
            ev = f.get("evidence") or {}
            if ev:
                lines.append(f"- **Bằng chứng:** `{json.dumps(redact_secrets(ev), ensure_ascii=False)[:600]}`")
            poc_curl = redact_text(str(f.get("poc_curl") or ""))
            if poc_curl:
                lines.extend(["", "```bash", poc_curl, "```"])
            lines.append("")

    compare = summary.get("discovery_compare") or {}
    if compare:
        lines.extend(["", "## 3b. Đối chiếu trinh sát: thẳng origin vs qua WAF", "",
                      "| Công cụ | Origin | Qua WAF | Chung | Bề mặt bị WAF che |",
                      "| :--- | ---: | ---: | ---: | ---: |"])
        for tool_name, cmp_row in compare.items():
            lines.append(
                f"| {tool_name} | {cmp_row.get('origin_count', 0)} | {cmp_row.get('waf_count', 0)} | "
                f"{cmp_row.get('common_count', 0)} | {cmp_row.get('hidden_by_waf_pct', 0)}% |"
            )
        for tool_name, cmp_row in compare.items():
            only = cmp_row.get("only_origin") or []
            if only:
                lines.append(f"- **{tool_name} — chỉ thấy khi thẳng origin:** " + ", ".join(f"`{e}`" for e in only[:20]))

    lines.extend(["", "## 4. Nhật ký các bước AI đã chạy"])
    if not steps:
        lines.append("_Không có dữ liệu step chi tiết._")
    else:
        lines.extend([
            "| Bước | Giai đoạn | Công cụ | Trạng thái | Thời gian | Ghi chú |",
            "| :---: | :--- | :--- | :---: | ---: | :--- |",
        ])
        for s in steps:
            lines.append(
                f"| {s.get('step_index', 0)} | {s.get('title') or s.get('stage', '')} | "
                f"`{s.get('tool', '')}` | `{s.get('status', '')}` | "
                f"{round(float(s.get('duration_ms') or 0), 1)} ms | {s.get('reasoning', '')} |"
            )
    lines.append("")
    return "\n".join(lines)


def save_report_files(run_data: dict[str, Any], reports_dir: str | Path | None = None) -> dict[str, str]:
    """Lưu báo cáo JSON + Markdown ra attack-lab/artifacts/reports/<run_id>/."""
    run_id = str(run_data.get("run_id") or uuid.uuid4().hex[:12])
    base = Path(reports_dir) if reports_dir is not None else Path(__file__).resolve().parent.parent / "artifacts" / "reports"
    out_dir = base / run_id
    out_dir.mkdir(parents=True, exist_ok=True)
    json_path = out_dir / "report.json"
    md_path = out_dir / "report.md"
    safe_payload = redact_secrets(run_data)
    json_path.write_text(json.dumps(safe_payload, indent=2, ensure_ascii=False), encoding="utf-8")
    md_path.write_text(generate_pentest_report_md(safe_payload), encoding="utf-8")
    return {
        "dir": str(out_dir),
        "json": str(json_path),
        "md": str(md_path),
    }

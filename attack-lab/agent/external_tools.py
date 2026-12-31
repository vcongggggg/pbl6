"""Adapter cho công cụ kiểm thử chuẩn ngành bên ngoài (Nuclei, ffuf, Katana,
Dalfox, Schemathesis, Interactsh) để Red Team Studio gọi như các bước trong
timeline, thay vì người vận hành phải chạy tay từng CLI rồi tự đối chiếu.

Nguyên tắc:
- Chỉ chạy binary đã cài trên máy (PATH hoặc env ``RED_TOOL_<TÊN>_PATH``);
  chưa cài thì trả ``status="missing"`` kèm hướng dẫn cài ngắn, không crash.
- Subprocess dạng list argv, ``shell=False``, timeout cứng, kẹp trần rate.
- Header xác thực được truyền cho công cụ nhưng bị che trong command/report.
- Finding của công cụ ngoài KHÔNG tự tính là bypass/exploited của WAF;
  verdict vẫn do telemetry WAF + ``confirm_exploitation`` của nhóm quyết định.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import shutil
import signal
import socket
import subprocess
import tempfile
import time
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

try:
    from .store import redact_text
except ImportError:  # pragma: no cover
    from agent.store import redact_text

# ---------------------------------------------------------------------------
# Registry
# ---------------------------------------------------------------------------

TOOL_DEFS: dict[str, dict[str, Any]] = {
    "nuclei": {
        "label": "Nuclei — quét template CVE/misconfig/exposure",
        "binaries": ["nuclei"],
        "version_args": ["-version"],
        "install_hint": "go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest",
        "stage": "scan",
    },
    "ffuf": {
        "label": "ffuf — dò endpoint/thư mục ẩn bằng wordlist",
        "binaries": ["ffuf"],
        "version_args": ["-V"],
        "install_hint": "winget install ffuf.ffuf",
        "stage": "recon",
    },
    "katana": {
        "label": "Katana — crawl JS route/form/XHR",
        "binaries": ["katana"],
        "version_args": ["-version"],
        "install_hint": "go install github.com/projectdiscovery/katana/cmd/katana@latest",
        "stage": "recon",
    },
    "dalfox": {
        "label": "Dalfox — quét XSS chuyên sâu",
        "binaries": ["dalfox"],
        "version_args": ["--version"],
        "install_hint": "choco install dalfox (hoặc ZIP windows-x86_64 từ GitHub Releases hahwul/dalfox)",
        "stage": "scan",
    },
    "schemathesis": {
        "label": "Schemathesis — fuzz hợp đồng OpenAPI",
        "binaries": ["st", "schemathesis"],
        "version_args": ["--version"],
        "install_hint": "pipx install schemathesis",
        "stage": "scan",
    },
    "interactsh": {
        "label": "Interactsh — callback OOB DNS/HTTP công khai",
        "binaries": ["interactsh-client"],
        "version_args": ["-version"],
        "install_hint": "go install github.com/projectdiscovery/interactsh/cmd/interactsh-client@latest",
        "stage": "verify",
    },
    "sqlmap": {
        "label": "sqlmap — kiểm chứng sâu SQL Injection",
        "binaries": ["sqlmap"],
        "version_args": ["--version"],
        "install_hint": "python -m pip install sqlmap",
        "stage": "scan",
    },
    "zap": {
        "label": "OWASP ZAP — spider + active scan qua daemon API",
        "binaries": ["zap.bat", "zap.sh", "zaproxy"],
        "version_args": ["-version"],
        "install_hint": "winget install --id ZAP.ZAP -e",
        "stage": "scan",
    },
}

# Trần an toàn cho demo/lab: UI nhập bao nhiêu cũng bị kẹp về các mức này.
MAX_RATE = 50
MAX_CONCURRENCY = 20
MAX_TIMEOUT_S = 600
DEFAULT_TIMEOUT_S = 180
_MAX_OUTPUT_BYTES = 5 * 1024 * 1024

def _env_override(tool: str) -> str | None:
    val = (os.getenv(f"RED_TOOL_{tool.upper()}_PATH") or "").strip()
    return val or None


def find_tool(tool: str) -> str | None:
    """Đường dẫn binary của công cụ, hoặc None nếu chưa cài."""
    override = _env_override(tool)
    if override:
        return override if Path(override).exists() or shutil.which(override) else None
    for name in TOOL_DEFS.get(tool, {}).get("binaries", []):
        found = shutil.which(name)
        if found:
            return found
    if tool == "zap" and os.name == "nt":  # ZAP Windows thường không vào PATH
        for cand in (
            r"C:\Program Files\ZAP\Zed Attack Proxy\zap.bat",
            r"C:\Program Files (x86)\ZAP\Zed Attack Proxy\zap.bat",
            os.path.expandvars(r"%LOCALAPPDATA%\Programs\ZAP\Zed Attack Proxy\zap.bat"),
        ):
            if Path(cand).exists():
                return cand
    return None


_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


def _extract_version_line(stdout: str, stderr: str) -> str:
    """Chọn dòng phiên bản sạch, bỏ qua cảnh báo runtime và ASCII banner."""
    combined = _ANSI_RE.sub("", f"{stdout or ''}\n{stderr or ''}")
    candidates: list[str] = []
    for raw in combined.splitlines():
        line = raw.strip()
        if not line:
            continue
        low = line.lower()
        if low.startswith("warning:") or "projectdiscovery.io" in low or "press enter to continue" in low:
            continue
        alnum = sum(ch.isalnum() for ch in line)
        art = sum(ch in r"/\_|" for ch in line)
        if alnum == 0 or art > alnum:
            continue
        candidates.append(line)
    for line in candidates:
        if "version" in line.lower() or re.search(r"\bv?\d+\.\d+(?:\.\d+)?", line):
            return redact_text(line)[:120]
    return redact_text(candidates[0][:120]) if candidates else ""


def _probe_version(tool: str, binary: str) -> str:
    try:
        # zap.bat expects its install directory as cwd so it can locate zap-*.jar.
        cwd = str(Path(binary).parent) if tool == "zap" and Path(binary).exists() else None
        proc = subprocess.run(
            [binary, *TOOL_DEFS[tool]["version_args"]],
            stdin=subprocess.DEVNULL,
            cwd=cwd,
            capture_output=True, text=True,
            timeout=25 if tool == "zap" else 10, shell=False,
        )
        return _extract_version_line(proc.stdout, proc.stderr)
    except Exception:
        return ""


def tool_statuses(probe_versions: bool = True) -> list[dict[str, Any]]:
    """Trạng thái cài đặt của mọi công cụ cho panel Studio."""
    out: list[dict[str, Any]] = []
    for tool, spec in TOOL_DEFS.items():
        binary = find_tool(tool)
        out.append({
            "tool": tool,
            "label": spec["label"],
            "stage": spec["stage"],
            "installed": binary is not None,
            "path": binary or "",
            "version": _probe_version(tool, binary) if binary and probe_versions else "",
            "install_hint": spec["install_hint"],
            "runnable": True,
        })
    return out


# ---------------------------------------------------------------------------
# Chạy subprocess an toàn
# ---------------------------------------------------------------------------

def _redacted_argv(argv: list[str]) -> list[str]:
    return [redact_text(a) for a in argv]


def _run_argv(argv: list[str], timeout_s: int) -> tuple[int, str, str, bool]:
    """Chạy argv không shell; trả (returncode, stdout, stderr, timed_out)."""
    try:
        proc = subprocess.run(
            argv, stdin=subprocess.DEVNULL, capture_output=True, text=True,
            timeout=max(5, min(int(timeout_s), MAX_TIMEOUT_S)), shell=False,
        )
        return (
            proc.returncode,
            (proc.stdout or "")[:_MAX_OUTPUT_BYTES],
            (proc.stderr or "")[:_MAX_OUTPUT_BYTES],
            False,
        )
    except subprocess.TimeoutExpired as exc:
        out = exc.stdout.decode(errors="ignore") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        err = exc.stderr.decode(errors="ignore") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        return -1, out[:_MAX_OUTPUT_BYTES], err[:_MAX_OUTPUT_BYTES], True


def _base_result(tool: str, argv: list[str]) -> dict[str, Any]:
    return {
        "tool": tool,
        "status": "ok",
        "command_redacted": _redacted_argv(argv),
        "duration_ms": 0.0,
        "findings": [],
        "endpoints": [],
        "raw_tail": "",
        "error": "",
    }


def _missing_result(tool: str) -> dict[str, Any]:
    spec = TOOL_DEFS[tool]
    return {
        "tool": tool,
        "status": "missing",
        "command_redacted": [],
        "duration_ms": 0.0,
        "findings": [],
        "endpoints": [],
        "raw_tail": "",
        "error": f"Chưa cài {tool}. Cài bằng: {spec['install_hint']}",
    }


def _header_args(headers: dict[str, str] | None, flag: str = "-H") -> list[str]:
    args: list[str] = []
    for name, value in (headers or {}).items():
        if value:
            args += [flag, f"{name}: {value}"]
    return args


def _path_of(url: str) -> str:
    try:
        p = urllib.parse.urlsplit(url)
        return p.path + (f"?{p.query}" if p.query else "")
    except Exception:
        return url


def nuclei_templates(profile: str = "safe") -> list[str]:
    """Nhóm template Nuclei theo profile; safe là mặc định demo, full mở thêm
    vulnerabilities/CVE nhưng vẫn giữ trần rate/timeout và loại tag phá hoại."""
    templates = ["http/exposures/", "http/misconfiguration/", "http/technologies/"]
    if profile == "full":
        templates += ["http/vulnerabilities/", "http/cves/", "http/exposed-panels/"]
    return templates


# Tham số thường mang dữ liệu người dùng — ưu tiên khi chọn target quét sâu.
_INTERESTING_PARAMS = {"q", "query", "search", "id", "url", "redirect", "next", "name", "input", "keyword", "page", "file", "path"}
_INTERESTING_PATH_HINTS = ("search", "vulnerable", "login", "admin", "fetch", "upload", "review", "comment", "redirect")


def select_scan_targets(
    target_url: str,
    endpoints: list[str] | None,
    *,
    limit: int = 10,
    fallback_path: str = "/?q=test",
) -> list[str]:
    """Chọn URL có query param/form từ recon để Dalfox/sqlmap quét trúng điểm
    có dữ liệu đầu vào, thay vì URL trần. Chấm điểm: có query > tham số đáng
    ngờ > path gợi ý lỗ hổng; URL trần bị loại nếu đã có URL có tham số."""
    base = target_url.rstrip("/")
    scored: list[tuple[int, str]] = []
    seen: set[str] = set()
    for ep in endpoints or []:
        ep = str(ep or "").strip()
        if not ep:
            continue
        url = ep if ep.startswith("http") else base + "/" + ep.lstrip("/")
        if url in seen:
            continue
        seen.add(url)
        parts = urllib.parse.urlsplit(url)
        params = {k.lower() for k, _ in urllib.parse.parse_qsl(parts.query)}
        score = 0
        if params:
            score += 10 + 3 * len(params & _INTERESTING_PARAMS)
        if any(h in parts.path.lower() for h in _INTERESTING_PATH_HINTS):
            score += 2
        scored.append((score, url))
    with_params = [u for sc, u in sorted(scored, key=lambda x: (-x[0], x[1])) if sc >= 10]
    if with_params:
        return with_params[:limit]
    if scored:
        # Chưa có URL tham số từ recon: gắn param mẫu vào path đáng ngờ nhất.
        best = sorted(scored, key=lambda x: (-x[0], x[1]))[0][1]
        sep = "&" if "?" in best else "?"
        return [best + sep + "q=test"]
    return [base + fallback_path]


def zero_finding_note(tool: str, profile: str, scanned: list[str]) -> str:
    """Giải thích 0 findings để demo không trông như lỗi hiển thị."""
    targets = ", ".join(_path_of(u) for u in scanned[:5]) or "(không có target)"
    return (
        f"{tool} đã chạy thật (profile {profile}) trên {len(scanned)} target: {targets}. "
        "0 findings nghĩa là công cụ không xác nhận được lỗ hổng ở profile/điểm quét này, "
        "không phải lỗi hiển thị và không chứng minh ứng dụng an toàn."
    )


def compare_discovery(origin_endpoints: list[str], waf_endpoints: list[str]) -> dict[str, Any]:
    """So sánh bề mặt endpoint trinh sát được thẳng origin vs qua WAF."""
    origin = sorted(set(origin_endpoints or []))
    waf = sorted(set(waf_endpoints or []))
    only_origin = sorted(set(origin) - set(waf))
    only_waf = sorted(set(waf) - set(origin))
    return {
        "origin_count": len(origin),
        "waf_count": len(waf),
        "common_count": len(set(origin) & set(waf)),
        "only_origin": only_origin[:100],
        "only_waf": only_waf[:100],
        "hidden_by_waf_pct": round(100.0 * len(only_origin) / len(origin), 1) if origin else 0.0,
    }


# ---------------------------------------------------------------------------
# Parser từng công cụ (tách riêng để test bằng fixture)
# ---------------------------------------------------------------------------

def parse_nuclei_jsonl(text: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for line in (text or "").splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            row = json.loads(line)
        except Exception:
            continue
        info = row.get("info") or {}
        matched = str(row.get("matched-at") or row.get("host") or "")
        findings.append({
            "finding_id": f"nuclei-{row.get('template-id', 'tpl')}-{len(findings) + 1}",
            "family": "NUCLEI_" + str((info.get("tags") or ["template"])[0]).upper().replace("-", "_"),
            "severity": str(info.get("severity") or "info").upper(),
            "endpoint": _path_of(matched),
            "method": str(row.get("type") or "GET").upper() if str(row.get("type") or "").isalpha() else "GET",
            "verdict": "EXTERNAL_FINDING",
            "confirmed": False,
            "title": f"[Nuclei] {info.get('name') or row.get('template-id', 'template')}",
            "evidence": {
                "template_id": row.get("template-id", ""),
                "matched_at": matched,
                "matcher": row.get("matcher-name", ""),
                "extracted": row.get("extracted-results") or [],
            },
            "poc_curl": str(row.get("curl-command") or ""),
            "remediation": str(info.get("remediation") or info.get("description") or "")[:400],
        })
    return findings


def parse_ffuf_json(text: str) -> list[str]:
    """Trả danh sách path endpoint ffuf tìm được."""
    try:
        data = json.loads(text or "{}")
    except Exception:
        return []
    endpoints: list[str] = []
    for row in data.get("results") or []:
        url = str(row.get("url") or "")
        if url:
            endpoints.append(_path_of(url))
    return sorted(set(endpoints))


def parse_katana_jsonl(text: str) -> list[str]:
    endpoints: list[str] = []
    for line in (text or "").splitlines():
        line = line.strip()
        if not line:
            continue
        if line.startswith("{"):
            try:
                row = json.loads(line)
            except Exception:
                continue
            req = row.get("request") or {}
            url = str(req.get("endpoint") or row.get("url") or row.get("endpoint") or "")
        else:
            url = line
        if url.startswith("http"):
            endpoints.append(_path_of(url))
    return sorted(set(endpoints))


def parse_dalfox_output(text: str) -> list[dict[str, Any]]:
    """Dalfox v3 xuất jsonl (mỗi dòng 1 finding) hoặc json array."""
    rows: list[dict[str, Any]] = []
    stripped = (text or "").strip()
    if stripped.startswith("["):
        try:
            parsed = json.loads(stripped)
            if isinstance(parsed, list):
                rows = [r for r in parsed if isinstance(r, dict)]
        except Exception:
            rows = []
    if not rows:
        for line in stripped.splitlines():
            line = line.strip()
            if line.startswith("{"):
                try:
                    rows.append(json.loads(line))
                except Exception:
                    continue
    findings: list[dict[str, Any]] = []
    for row in rows:
        url = str(row.get("url") or row.get("target") or row.get("matched_at") or "")
        if not url and not row.get("param"):
            continue
        findings.append({
            "finding_id": f"dalfox-{len(findings) + 1}",
            "family": "XSS",
            "severity": str(row.get("severity") or "MEDIUM").upper(),
            "endpoint": _path_of(url),
            "method": str(row.get("method") or "GET").upper(),
            "verdict": "EXTERNAL_FINDING",
            "confirmed": bool(row.get("verified") or row.get("confirmed")),
            "title": f"[Dalfox] XSS tại tham số {row.get('param', '?')}",
            "evidence": {
                "param": row.get("param", ""),
                "payload": str(row.get("payload") or "")[:300],
                "type": row.get("type") or row.get("xss_type") or "",
            },
            "poc_curl": str(row.get("poc") or row.get("curl") or ""),
            "remediation": "Escape/encode dữ liệu đầu ra theo ngữ cảnh HTML/JS và bật Content-Security-Policy (CSP).",
        })
    return findings


def parse_schemathesis_output(text: str, returncode: int) -> list[dict[str, Any]]:
    """Schemathesis không có JSON ổn định giữa các major version; trích các
    dòng failure chính làm finding, giữ raw_tail cho người vận hành đọc."""
    if returncode == 0:
        return []
    findings: list[dict[str, Any]] = []
    seen: set[str] = set()
    for line in (text or "").splitlines():
        low = line.lower()
        if any(k in low for k in ("failed", "failure", "error", "violates", "undocumented", "server error")):
            clean = redact_text(line.strip())[:300]
            if clean and clean not in seen and len(clean) > 12:
                seen.add(clean)
                findings.append({
                    "finding_id": f"schemathesis-{len(findings) + 1}",
                    "family": "API_CONTRACT",
                    "severity": "MEDIUM",
                    "endpoint": "",
                    "method": "",
                    "verdict": "EXTERNAL_FINDING",
                    "confirmed": False,
                    "title": "[Schemathesis] Vi phạm hợp đồng OpenAPI / lỗi server",
                    "evidence": {"line": clean},
                    "poc_curl": "",
                    "remediation": "Đối chiếu response thực tế với OpenAPI schema; tách lỗi 403 do WAF chặn khỏi lỗi contract của app bằng lượt chạy thẳng API gốc.",
                })
            if len(findings) >= 20:
                break
    return findings


def parse_interactsh_jsonl(text: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for line in (text or "").splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            row = json.loads(line)
        except Exception:
            continue
        proto = str(row.get("protocol") or "oob").upper()
        findings.append({
            "finding_id": f"interactsh-{len(findings) + 1}",
            "family": "OOB_" + proto,
            "severity": "HIGH",
            "endpoint": "",
            "method": "",
            "verdict": "EXTERNAL_FINDING",
            "confirmed": True,
            "title": f"[Interactsh] Callback {proto} từ mục tiêu",
            "evidence": {
                "protocol": proto,
                "remote_address": row.get("remote-address", ""),
                "timestamp": row.get("timestamp", ""),
            },
            "poc_curl": "",
            "remediation": "Chặn SSRF/XXE/blind bằng allowlist domain đích và tắt external entities.",
        })
    return findings


# ---------------------------------------------------------------------------
# Runner từng công cụ
# ---------------------------------------------------------------------------

def _finish(result: dict[str, Any], started: float, rc: int, stdout: str, stderr: str, timed_out: bool) -> dict[str, Any]:
    result["duration_ms"] = round((time.perf_counter() - started) * 1000.0, 2)
    result["raw_tail"] = redact_text((stdout or stderr or "")[-2000:])
    if timed_out:
        result["status"] = "timeout"
        result["error"] = "Công cụ chạy quá thời gian cho phép và đã bị dừng."
    elif rc not in (0, 1) and not result["findings"]:
        # Nhiều scanner trả 1 khi có finding; chỉ coi là lỗi khi mã lạ và không có kết quả.
        result["status"] = "error"
        result["error"] = redact_text((stderr or stdout or f"exit code {rc}").strip()[-500:])
    return result


def run_nuclei(
    target_url: str,
    *,
    endpoints: list[str] | None = None,
    profile: str = "safe",
    headers: dict[str, str] | None = None,
    timeout_s: int = DEFAULT_TIMEOUT_S,
) -> dict[str, Any]:
    binary = find_tool("nuclei")
    if not binary:
        return _missing_result("nuclei")
    base = target_url.rstrip("/")
    extra_urls: list[str] = []
    for ep in endpoints or []:
        full = ep if ep.startswith("http") else base + "/" + ep.lstrip("/")
        if full != base + "/" and full not in extra_urls:
            extra_urls.append(full)
    max_extra = 4 if profile == "full" else 2
    urls = [base + "/", *extra_urls[:max_extra]]
    templates = nuclei_templates(profile)
    with tempfile.TemporaryDirectory(prefix="pbl6-nuclei-") as td:
        targets_file = Path(td) / "targets.txt"
        targets_file.write_text("\n".join(urls), encoding="utf-8")
        out_file = Path(td) / "findings.jsonl"
        argv = [binary, "-l", str(targets_file)]
        for tpl in templates:
            argv += ["-t", tpl]
        if profile != "full":
            argv += ["-tags", "api,swagger,openapi,debug,cors,headers,env,config"]
        argv += [
            "-etags", "dos,fuzz,bruteforce,intrusive",
            "-rl", str(MAX_RATE), "-c", "10", "-bs", "5",
            "-timeout", "5", "-retries", "0",
            "-jsonl", "-o", str(out_file), "-silent", "-nc", "-duc",
        ]
        argv += _header_args(headers)
        result = _base_result("nuclei", argv)
        started = time.perf_counter()
        rc, stdout, stderr, timed_out = _run_argv(argv, timeout_s)
        text = out_file.read_text(encoding="utf-8", errors="ignore") if out_file.exists() else stdout
        result["findings"] = parse_nuclei_jsonl(text)
        # Report the URLs Nuclei actually received, even when no template matched.
        result["endpoints"] = sorted({_path_of(url) for url in urls})
        result["profile"] = profile
        result["templates"] = templates
        result["scanned_targets"] = sorted(set(urls))
        if not result["findings"]:
            result["note"] = zero_finding_note("Nuclei", profile, result["scanned_targets"])
        return _finish(result, started, rc, stdout, stderr, timed_out)


def run_ffuf(
    target_url: str,
    *,
    wordlist: str = "",
    headers: dict[str, str] | None = None,
    timeout_s: int = DEFAULT_TIMEOUT_S,
) -> dict[str, Any]:
    binary = find_tool("ffuf")
    if not binary:
        return _missing_result("ffuf")
    if not wordlist or not Path(wordlist).exists():
        result = _base_result("ffuf", [binary])
        result["status"] = "error"
        result["error"] = "Chưa có wordlist ffuf (đặt đường dẫn trong panel hoặc dùng attack-lab/wordlists/api-common.txt)."
        return result
    base = target_url.rstrip("/")
    with tempfile.TemporaryDirectory(prefix="pbl6-ffuf-") as td:
        out_file = Path(td) / "ffuf.json"
        argv = [
            binary, "-u", base + "/FUZZ", "-w", wordlist,
            "-mc", "200,201,204,301,302,307,401,403,405", "-fc", "404",
            "-t", str(MAX_CONCURRENCY), "-rate", str(MAX_RATE), "-timeout", "5",
            "-o", str(out_file), "-of", "json", "-s",
        ]
        argv += _header_args(headers)
        result = _base_result("ffuf", argv)
        started = time.perf_counter()
        rc, stdout, stderr, timed_out = _run_argv(argv, timeout_s)
        text = out_file.read_text(encoding="utf-8", errors="ignore") if out_file.exists() else ""
        result["endpoints"] = parse_ffuf_json(text)
        return _finish(result, started, rc, stdout, stderr, timed_out)


def run_katana(
    target_url: str,
    *,
    headers: dict[str, str] | None = None,
    timeout_s: int = DEFAULT_TIMEOUT_S,
) -> dict[str, Any]:
    binary = find_tool("katana")
    if not binary:
        return _missing_result("katana")
    with tempfile.TemporaryDirectory(prefix="pbl6-katana-") as td:
        out_file = Path(td) / "katana.jsonl"
        argv = [
            binary, "-u", target_url, "-d", "2", "-jc", "-fx",
            "-c", "5", "-rl", "20", "-timeout", "5",
            "-j", "-o", str(out_file), "-nc", "-duc",
        ]
        argv += _header_args(headers)
        result = _base_result("katana", argv)
        started = time.perf_counter()
        rc, stdout, stderr, timed_out = _run_argv(argv, timeout_s)
        text = out_file.read_text(encoding="utf-8", errors="ignore") if out_file.exists() else stdout
        result["endpoints"] = parse_katana_jsonl(text)
        return _finish(result, started, rc, stdout, stderr, timed_out)


def run_dalfox(
    target_url: str,
    *,
    endpoints: list[str] | None = None,
    headers: dict[str, str] | None = None,
    blind_url: str = "",
    profile: str = "safe",
    timeout_s: int = DEFAULT_TIMEOUT_S,
) -> dict[str, Any]:
    binary = find_tool("dalfox")
    if not binary:
        return _missing_result("dalfox")
    urls = select_scan_targets(target_url, endpoints, limit=10)
    with tempfile.TemporaryDirectory(prefix="pbl6-dalfox-") as td:
        out_file = Path(td) / "dalfox.jsonl"
        argv = [binary, "scan", *urls,
                "-f", "jsonl", "-o", str(out_file),
                "--workers", "10", "--delay", "100"]
        if profile == "full":
            argv += ["--deep-dom", "--follow-redirects"]
        if blind_url:
            argv += ["--blind", blind_url]
        argv += _header_args(headers)
        result = _base_result("dalfox", argv)
        started = time.perf_counter()
        rc, stdout, stderr, timed_out = _run_argv(argv, timeout_s)
        text = out_file.read_text(encoding="utf-8", errors="ignore") if out_file.exists() else stdout
        result["findings"] = parse_dalfox_output(text)
        # Dalfox scans these query-bearing URLs; expose them for DQN planning.
        result["endpoints"] = sorted({_path_of(url) for url in set(urls)})
        result["profile"] = profile
        result["scanned_targets"] = urls
        if not result["findings"]:
            result["note"] = zero_finding_note("Dalfox", profile, urls)
        return _finish(result, started, rc, stdout, stderr, timed_out)


def run_schemathesis(
    target_url: str,
    *,
    spec_path: str = "",
    headers: dict[str, str] | None = None,
    timeout_s: int = DEFAULT_TIMEOUT_S,
) -> dict[str, Any]:
    binary = find_tool("schemathesis")
    if not binary:
        return _missing_result("schemathesis")
    if not spec_path or not Path(spec_path).exists():
        result = _base_result("schemathesis", [binary])
        result["status"] = "error"
        result["error"] = "Không thấy file OpenAPI spec cho Schemathesis."
        return result
    argv = [binary, "run", spec_path, "--url", target_url.rstrip("/"),
            "--checks", "all", "--max-examples", "20"]
    for name, value in (headers or {}).items():
        if value:
            argv += ["--header", f"{name}: {value}"]
    result = _base_result("schemathesis", argv)
    started = time.perf_counter()
    rc, stdout, stderr, timed_out = _run_argv(argv, timeout_s)
    result["findings"] = parse_schemathesis_output(stdout + "\n" + stderr, rc)
    # Schemathesis consumes the OpenAPI paths as its request surface. Return
    # those paths even if the run found no contract violation.
    try:
        if Path(spec_path).is_file():
            raw_spec = Path(spec_path).read_text(encoding="utf-8", errors="ignore")
            try:
                parsed_spec = json.loads(raw_spec)
                result["endpoints"] = sorted(str(path) for path in (parsed_spec.get("paths") or {}))
            except json.JSONDecodeError:
                result["endpoints"] = sorted(set(re.findall(r"^\s{2}(/[\w{}./-]+):\s*$", raw_spec, re.MULTILINE)))
    except OSError:
        result["endpoints"] = []
    return _finish(result, started, rc, stdout, stderr, timed_out)


class InteractshSession:
    """Phiên Interactsh sống suốt campaign: lấy payload domain trước, chèn vào
    probe blind/OOB + Dalfox --blind, cuối campaign thu callback thành findings.
    Trước đây interactsh chỉ chạy chờ ở cuối flow nên không probe nào dùng
    được domain của nó — callback bằng 0 là hệ quả cấu trúc, không phải lỗi."""

    def __init__(self) -> None:
        self._td: tempfile.TemporaryDirectory[str] | None = None
        self._proc: subprocess.Popen[str] | None = None
        self._out_file: Path | None = None
        self.argv: list[str] = []
        self.payload_url: str = ""
        self.error: str = ""

    def start(self, *, wait_payload_s: float = 10.0) -> bool:
        binary = find_tool("interactsh")
        if not binary:
            self.error = _missing_result("interactsh")["error"]
            return False
        self._td = tempfile.TemporaryDirectory(prefix="pbl6-interactsh-")
        td = Path(self._td.name)
        self._out_file = td / "interactions.jsonl"
        payload_file = td / "payload.txt"
        self.argv = [binary, "-json", "-o", str(self._out_file), "-ps", "-psf", str(payload_file), "-pi", "2"]
        self._proc = subprocess.Popen(
            self.argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, shell=False,
            start_new_session=(os.name != "nt"),
        )
        deadline = time.monotonic() + max(1.0, wait_payload_s)
        while time.monotonic() < deadline:
            if payload_file.exists():
                lines = [ln.strip() for ln in payload_file.read_text(errors="ignore").splitlines() if ln.strip()]
                if lines:
                    payload = lines[0]
                    self.payload_url = payload if payload.startswith("http") else "https://" + payload
                    return True
            if self._proc.poll() is not None:
                break
            time.sleep(0.2)
        self.error = "Interactsh không cấp payload domain trong thời gian chờ."
        return False

    def callback_url(self, token: str = "") -> str:
        if not self.payload_url:
            return ""
        return self.payload_url.rstrip("/") + ("/" + token if token else "")

    def collect(self) -> dict[str, Any]:
        """Dừng phiên, parse callback đã nhận thành findings như cũ."""
        started = time.perf_counter()
        stdout = stderr = ""
        if self._proc is not None:
            if os.name != "nt":
                try:
                    os.killpg(os.getpgid(self._proc.pid), signal.SIGTERM)
                except (ProcessLookupError, PermissionError):
                    self._proc.terminate()
            else:
                # Windows: kill the entire process tree so .cmd/.bat children release stdout/stderr pipes.
                subprocess.run(
                    ["taskkill", "/F", "/T", "/PID", str(self._proc.pid)],
                    stdin=subprocess.DEVNULL, capture_output=True, timeout=10, shell=False,
                )
            try:
                stdout, stderr = self._proc.communicate(timeout=10)
            except subprocess.TimeoutExpired:
                if os.name != "nt":
                    try:
                        os.killpg(os.getpgid(self._proc.pid), signal.SIGKILL)
                    except (ProcessLookupError, PermissionError):
                        self._proc.kill()
                else:
                    self._proc.kill()
                stdout, stderr = self._proc.communicate(timeout=10)
        text = ""
        if self._out_file is not None and self._out_file.exists():
            text = self._out_file.read_text(encoding="utf-8", errors="ignore")
        result = _base_result("interactsh", self.argv)
        result["findings"] = parse_interactsh_jsonl(text)
        result["payload_url"] = self.payload_url
        result["scanned_targets"] = [self.payload_url] if self.payload_url else []
        if not result["findings"]:
            result["note"] = (
                "Interactsh đã cấp domain và chờ callback suốt campaign nhưng chưa nhận callback nào; "
                "ứng dụng chưa gọi ra ngoài tới domain OAST trong các probe blind/OOB đã chạy."
            )
        if self._td is not None:
            self._td.cleanup()
            self._td = None
        return _finish(result, started, 0, stdout or "", stderr or "", False)


def run_interactsh(*, wait_s: int = 20, timeout_s: int = DEFAULT_TIMEOUT_S) -> dict[str, Any]:
    """Chạy độc lập: mở phiên, chờ callback rồi dừng (panel chạy riêng)."""
    if not find_tool("interactsh"):
        return _missing_result("interactsh")
    session = InteractshSession()
    if not session.start():
        result = _base_result("interactsh", session.argv)
        result["status"] = "error"
        result["error"] = session.error
        return session.collect() | {"status": "error", "error": session.error}
    time.sleep(max(5, min(int(wait_s), 120)))
    return session.collect()


def parse_sqlmap_output(text: str, url: str = "") -> list[dict[str, Any]]:
    """Parse output sqlmap: moi diem tiem xac nhan thanh mot finding SQLI."""
    findings: list[dict[str, Any]] = []
    dbms = ""
    m = re.search(r"back-end DBMS:\s*(.+)", text or "")
    if m:
        dbms = m.group(1).strip()
    blocks = re.split(r"Parameter:\s*", text or "")
    for block in blocks[1:]:
        head = block.splitlines()[0].strip() if block.splitlines() else ""
        pm = re.match(r"([^\s(]+)\s*\((\w+)\)", head)
        param = pm.group(1) if pm else head
        method = pm.group(2).upper() if pm else "GET"
        types = re.findall(r"Type:\s*(.+)", block)
        titles = re.findall(r"Title:\s*(.+)", block)
        payloads = re.findall(r"Payload:\s*(.+)", block)
        if not types and not titles:
            continue
        findings.append({
            "finding_id": f"sqlmap-{param}-{len(findings) + 1}",
            "family": "SQLI",
            "severity": "HIGH",
            "endpoint": _path_of(url),
            "method": method,
            "verdict": "EXTERNAL_FINDING",
            "confirmed": True,
            "title": f"[sqlmap] SQL Injection tai tham so '{param}'",
            "evidence": {
                "param": param,
                "types": [t.strip() for t in types],
                "titles": [t.strip() for t in titles],
                "payloads": [pl.strip()[:300] for pl in payloads],
                "dbms": dbms,
                "url": url,
            },
            "poc_curl": "",
            "remediation": "Dung parameterized query/ORM, khong noi chuoi SQL tu input nguoi dung.",
        })
    return findings


def run_sqlmap(
    target_url: str,
    *,
    endpoints: list[str] | None = None,
    headers: dict[str, str] | None = None,
    profile: str = "safe",
    timeout_s: int = DEFAULT_TIMEOUT_S,
) -> dict[str, Any]:
    """Chay sqlmap CLI truc tiep (khong can daemon sqlmapapi) tren toi da 3 URL co tham so."""
    binary = find_tool("sqlmap")
    if not binary:
        return _missing_result("sqlmap")
    param_eps = [ep for ep in (endpoints or []) if "?" in str(ep or "")]
    if not param_eps:
        return {
            "tool": "sqlmap",
            "status": "skipped",
            "command_redacted": [],
            "duration_ms": 0.0,
            "findings": [],
            "endpoints": [],
            "raw_tail": "",
            "error": "Không có endpoint có tham số (?param=...) để chạy sqlmap.",
        }
    urls = select_scan_targets(target_url, param_eps, limit=3)
    level, risk = ("2", "2") if profile == "full" else ("1", "1")
    per_url_timeout = max(30, int(timeout_s) // max(1, len(urls)))
    all_findings: list[dict[str, Any]] = []
    last_argv: list[str] = [binary]
    stdouts: list[str] = []
    stderrs: list[str] = []
    started = time.perf_counter()
    first_bad_rc, timed_out = 0, False
    with tempfile.TemporaryDirectory(prefix="pbl6-sqlmap-") as td:
        for url_idx, url in enumerate(urls, start=1):
            argv = [binary, "-u", url, "--batch", "--disable-coloring",
                    "--level", level, "--risk", risk, "--threads", "4",
                    "--timeout", "10", "--retries", "1",
                    "--output-dir", td, "--flush-session"]
            header_blob = "\n".join(f"{k}: {v}" for k, v in (headers or {}).items() if v)
            if header_blob:
                argv += ["--headers", header_blob]
            last_argv = argv
            rc, stdout, stderr, to = _run_argv(argv, per_url_timeout)
            timed_out = timed_out or to
            if rc not in (0, 1) and first_bad_rc == 0:
                first_bad_rc = rc
            stdouts.append(stdout)
            stderrs.append(stderr)
            for finding in parse_sqlmap_output(stdout + "\n" + stderr, url):
                param = finding.get("evidence", {}).get("param", "p")
                finding["finding_id"] = f"sqlmap-{url_idx}-{param}-{len(all_findings) + 1}"
                all_findings.append(finding)
    result = _base_result("sqlmap", last_argv)
    result["findings"] = all_findings
    result["profile"] = profile
    result["scanned_targets"] = urls
    if not all_findings:
        result["note"] = zero_finding_note("sqlmap", profile, urls)
    finished = _finish(result, started, first_bad_rc, "\n".join(stdouts), "\n".join(stderrs), timed_out)
    finished["endpoints"] = [_path_of(u) for u in urls]
    return finished


# ---------------------------------------------------------------------------
# OWASP ZAP qua daemon API
# ---------------------------------------------------------------------------

_ZAP_RISK = {"high": "HIGH", "medium": "MEDIUM", "low": "LOW", "informational": "INFO"}


def parse_zap_alerts(alerts: list[dict[str, Any]]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for row in alerts or []:
        if not isinstance(row, dict):
            continue
        url = str(row.get("url") or "")
        findings.append({
            "finding_id": f"zap-{row.get('pluginId', 'alert')}-{len(findings) + 1}",
            "family": "ZAP_" + str(row.get("pluginId") or "ALERT"),
            "severity": _ZAP_RISK.get(str(row.get("risk") or "").lower(), "INFO"),
            "endpoint": _path_of(url),
            "method": str(row.get("method") or "GET").upper(),
            "verdict": "EXTERNAL_FINDING",
            "confirmed": False,
            "title": f"[ZAP] {row.get('name') or row.get('alert') or 'Alert'}",
            "evidence": {
                "plugin_id": str(row.get("pluginId") or ""),
                "confidence": str(row.get("confidence") or ""),
                "param": str(row.get("param") or ""),
                "evidence": redact_text(str(row.get("evidence") or ""))[:300],
                "url": url,
                "cwe_id": str(row.get("cweid") or ""),
            },
            "poc_curl": "",
            "remediation": redact_text(str(row.get("solution") or ""))[:400],
        })
    return findings


def _zap_api(base: str, api_key: str, path: str, params: dict[str, str] | None = None,
             timeout_s: float = 10.0) -> dict[str, Any]:
    qs = urllib.parse.urlencode(params or {})
    req = urllib.request.Request(
        f"{base}{path}" + (f"?{qs}" if qs else ""),
        headers={"X-ZAP-API-Key": api_key, "Accept": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=timeout_s) as resp:  # noqa: S310 - daemon local do ta khoi dong
        data = json.loads(resp.read(_MAX_OUTPUT_BYTES).decode("utf-8", errors="ignore") or "{}")
    return data if isinstance(data, dict) else {}


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _start_zap_daemon(
    binary: str, port: int, api_key: str, *, home_dir: str | None = None,
) -> subprocess.Popen:
    zap_args = [
        "-daemon", "-port", str(port), "-host", "127.0.0.1",
        "-config", f"api.key={api_key}",
        "-config", "api.addrs.addr.name=127.0.0.1",
        "-config", "api.addrs.addr.regex=false",
        "-config", "start.checkForUpdates=false",
        "-config", f"scanner.threadPerHost={min(5, MAX_CONCURRENCY)}",
    ]
    if home_dir:
        zap_args = ["-dir", home_dir, *zap_args]
    bin_path = Path(binary)
    cwd = str(bin_path.parent) if bin_path.parent != Path(".") else None
    argv = [binary, *zap_args]
    if os.name == "nt" and binary.lower().endswith(".bat"):
        java_bin = shutil.which("java")
        jars = sorted(bin_path.parent.glob("zap-*.jar"))
        if java_bin and jars:
            # Launch JAR directly so cmd.exe doesn't break '=' args or orphan java.exe.
            argv = [java_bin, "-Xmx512m", "-jar", str(jars[-1]), *zap_args]
    # DEVNULL prevents Windows pipe buffer deadlock on ZAP startup logs.
    return subprocess.Popen(
        argv, stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        shell=False, cwd=cwd,
    )


def run_zap(
    target_url: str,
    *,
    headers: dict[str, str] | None = None,
    profile: str = "safe",
    timeout_s: int = DEFAULT_TIMEOUT_S,
    _api=None,
    _starter=None,
    _poll_s: float = 2.0,
) -> dict[str, Any]:
    """Spider + active scan bang ZAP daemon headless, lay alerts qua API.

    ``_api``/``_starter`` chi de test gia lap; live chay tren Windows.
    """
    binary = find_tool("zap")
    if not binary and _starter is None:
        return _missing_result("zap")
    api = _api or _zap_api
    starter = _starter or _start_zap_daemon
    timeout_s = max(10, min(int(timeout_s), MAX_TIMEOUT_S))
    port = _free_port()
    api_key = secrets.token_hex(16)
    base = f"http://127.0.0.1:{port}"
    argv = [binary or "zap", "-daemon", "-port", str(port), "-host", "127.0.0.1",
            "-config", "api.key=<redacted>"]
    result = _base_result("zap", argv)
    started = time.perf_counter()
    deadline = started + timeout_s
    proc = None
    zap_home: tempfile.TemporaryDirectory[str] | None = None
    raw_parts: list[str] = []
    try:
        if _starter is None:
            zap_home = tempfile.TemporaryDirectory(prefix="pbl6-zap-")
            proc = starter(binary or "zap", port, api_key, home_dir=zap_home.name)
        else:
            proc = starter(binary or "zap", port, api_key)
        # Cho API san sang
        ready = False
        while time.perf_counter() < deadline:
            if proc is not None and proc.poll() is not None:
                raise RuntimeError(f"ZAP daemon thoat som (exit {proc.returncode})")
            try:
                ver = api(base, api_key, "/JSON/core/view/version/", timeout_s=5)
                if ver.get("version"):
                    ready = True
                    raw_parts.append(f"ZAP version {ver['version']}")
                    break
            except Exception:
                time.sleep(_poll_s)
        if not ready:
            err = "ZAP daemon khong san sang trong thoi gian cho phep."
            return _finish(result, started, 0, "\n".join(raw_parts), "", True) | {"error": err}
        for name, value in (headers or {}).items():
            if value:
                api(base, api_key, "/JSON/replacer/action/addRule/", {
                    "description": f"studio-{name}", "enabled": "true",
                    "matchType": "REQ_HEADER", "matchRegex": "false",
                    "matchString": name, "replacement": value,
                }, timeout_s=10)
        api(base, api_key, "/JSON/core/action/accessUrl/", {"url": target_url}, timeout_s=15)

        def _poll(scan_path: str, status_path: str, params: dict[str, str]) -> bool:
            scan = api(base, api_key, scan_path, params, timeout_s=15)
            scan_id = str(scan.get("scan") or "")
            if not scan_id:
                raise RuntimeError(f"ZAP khong tra scan id cho {scan_path}: {redact_text(str(scan))[:200]}")
            while time.perf_counter() < deadline:
                st = api(base, api_key, status_path, {"scanId": scan_id}, timeout_s=10)
                if str(st.get("status")) == "100":
                    return True
                time.sleep(_poll_s)
            return False

        if not _poll("/JSON/spider/action/scan/", "/JSON/spider/view/status/",
                     {"url": target_url, "recurse": "true", "maxChildren": "50"}):
            err = "ZAP spider qua thoi gian cho phep."
            return _finish(result, started, 0, "\n".join(raw_parts), "", True) | {"error": err}
        if not _poll("/JSON/ascan/action/scan/", "/JSON/ascan/view/status/",
                     {"url": target_url, "recurse": "true", "inScopeOnly": "false",
                      "scanPolicyName": "", "method": "", "postData": ""}):
            err = "ZAP active scan qua thoi gian cho phep."
            return _finish(result, started, 0, "\n".join(raw_parts), "", True) | {"error": err}
        alerts_data = api(base, api_key, "/JSON/core/view/alerts/",
                          {"baseurl": target_url, "start": "0", "count": "5000"}, timeout_s=20)
        alerts = alerts_data.get("alerts") or []
        result["findings"] = parse_zap_alerts(alerts if isinstance(alerts, list) else [])
        raw_parts.append(f"alerts={len(result['findings'])}")
        return _finish(result, started, 0, "\n".join(raw_parts), "", False)
    except Exception as exc:
        result["status"] = "error"
        result["error"] = redact_text(f"{type(exc).__name__}: {exc}").replace(api_key, "<redacted>")[:500]
        return _finish(result, started, 0, "\n".join(raw_parts), "", False) | {
            "status": "error", "error": result["error"],
        }
    finally:
        try:
            api(base, api_key, "/JSON/core/action/shutdown/", timeout_s=5)
        except Exception:
            pass
        if proc is not None:
            if os.name == "nt" and proc.poll() is None and getattr(proc, "pid", None):
                try:
                    subprocess.run(
                        ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                        stdin=subprocess.DEVNULL, capture_output=True, timeout=10, shell=False,
                    )
                except Exception:
                    pass
            try:
                proc.terminate()
                proc.wait(timeout=10)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
        if zap_home is not None:
            zap_home.cleanup()

_RUNNERS = {
    "nuclei": run_nuclei,
    "ffuf": run_ffuf,
    "katana": run_katana,
    "dalfox": run_dalfox,
    "schemathesis": run_schemathesis,
    "sqlmap": run_sqlmap,
    "zap": run_zap,
}


def run_external_tool(
    tool: str,
    target_url: str,
    *,
    profile: str = "safe",
    wordlist: str = "",
    headers: dict[str, str] | None = None,
    endpoints: list[str] | None = None,
    spec_path: str = "",
    blind_url: str = "",
    timeout_s: int = DEFAULT_TIMEOUT_S,
) -> dict[str, Any]:
    """Điểm vào duy nhất cho Studio/CLI. Không bao giờ raise vì công cụ ngoài."""
    tool = (tool or "").strip().lower()
    if tool == "interactsh":
        return run_interactsh(wait_s=min(30, timeout_s), timeout_s=timeout_s)
    if tool not in _RUNNERS:
        return {
            "tool": tool, "status": "error", "command_redacted": [], "duration_ms": 0.0,
            "findings": [], "endpoints": [], "raw_tail": "",
            "error": f"Công cụ '{tool}' chưa được hỗ trợ chạy tự động trong Studio.",
        }
    try:
        if tool == "nuclei":
            return run_nuclei(target_url, endpoints=endpoints, profile=profile, headers=headers, timeout_s=timeout_s)
        if tool == "ffuf":
            return run_ffuf(target_url, wordlist=wordlist, headers=headers, timeout_s=timeout_s)
        if tool == "katana":
            return run_katana(target_url, headers=headers, timeout_s=timeout_s)
        if tool == "dalfox":
            return run_dalfox(target_url, endpoints=endpoints, headers=headers, blind_url=blind_url, profile=profile, timeout_s=timeout_s)
        if tool == "zap":
            return run_zap(target_url, headers=headers, profile=profile, timeout_s=timeout_s)
        if tool == "sqlmap":
            return run_sqlmap(target_url, endpoints=endpoints, headers=headers, profile=profile, timeout_s=timeout_s)
        return run_schemathesis(target_url, spec_path=spec_path, headers=headers, timeout_s=timeout_s)
    except Exception as exc:  # adapter không được làm sập campaign
        return {
            "tool": tool, "status": "error", "command_redacted": [], "duration_ms": 0.0,
            "findings": [], "endpoints": [], "raw_tail": "",
            "error": redact_text(f"{type(exc).__name__}: {exc}")[:500],
        }

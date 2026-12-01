"""Reproduction Script Generator for Authorized Lab Validation."""

from __future__ import annotations

import json
import shlex
from typing import Any


class PoCGenerator:
    """Generates standalone Python reproduction scripts for verified findings."""

    @staticmethod
    def generate_curl_command(
        method: str,
        url: str,
        payload: Any,
        param_name: str,
        request_type: str,
        extra_fields: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
    ) -> str:
        """Build a copy-pasteable curl command equivalent to generate_python_script.

        Mọi giá trị đều qua ``shlex.quote`` nên an toàn với ký tự đặc biệt.
        Ngữ nghĩa theo request_type, khớp với bản Python:
        - query: ``curl -G <url> --data-urlencode "param=payload"``
        - form: ``--data-urlencode`` từng field (form-urlencoded).
        - json: ``-H 'Content-Type: application/json' --data '{...}'``.
        - path: payload đã nằm trong URL; extra fields (nếu có) gửi dạng JSON.
        """
        method_up = method.upper()
        extras = dict(extra_fields or {})
        req_headers = {"User-Agent": "PBL6-AttackLab-Repro/1.0"}
        if headers:
            req_headers.update(headers)

        parts = ["curl", "-sS", "-X", shlex.quote(method_up)]
        for key, value in req_headers.items():
            parts += ["-H", shlex.quote(f"{key}: {value}")]

        if request_type == "query":
            parts.append("-G")
            parts.append(shlex.quote(url))
            if param_name:
                parts += ["--data-urlencode", shlex.quote(f"{param_name}={payload}")]
            for key, value in extras.items():
                parts += ["--data-urlencode", shlex.quote(f"{key}={value}")]
        elif request_type == "form":
            parts.append(shlex.quote(url))
            fields = dict(extras)
            if param_name:
                fields[param_name] = payload
            for key, value in fields.items():
                parts += ["--data-urlencode", shlex.quote(f"{key}={value}")]
        elif request_type == "json":
            parts += ["-H", shlex.quote("Content-Type: application/json")]
            parts.append(shlex.quote(url))
            fields = dict(extras)
            if param_name:
                fields[param_name] = payload
            if fields:
                parts += ["--data", shlex.quote(json.dumps(fields, ensure_ascii=False))]
        elif request_type == "path":
            parts.append(shlex.quote(url))
            if extras:
                parts += ["-H", shlex.quote("Content-Type: application/json")]
                parts += ["--data", shlex.quote(json.dumps(extras, ensure_ascii=False))]
        else:
            parts.append("-G")
            parts.append(shlex.quote(url))
            if param_name:
                parts += ["--data-urlencode", shlex.quote(f"{param_name}={payload}")]
            for key, value in extras.items():
                parts += ["--data-urlencode", shlex.quote(f"{key}={value}")]
        return " ".join(parts)

    @staticmethod
    def generate_python_script(
        method: str,
        url: str,
        payload: Any,
        param_name: str,
        request_type: str,
        extra_fields: dict[str, Any] | None = None,
    ) -> str:
        """Build a runnable httpx script safely escaping all interpolated values."""
        extras = dict(extra_fields or {})
        return f"""#!/usr/bin/env python3
\"\"\"Auto-generated reproduction script for authorized lab verification.\"\"\"

import httpx

TARGET_URL = {repr(url)}
METHOD = {repr(method.upper())}
PARAM_NAME = {repr(param_name)}
REQUEST_TYPE = {repr(request_type)}
PAYLOAD = {repr(payload)}
EXTRA_FIELDS = {repr(extras)}
HEADERS = {{"User-Agent": "PBL6-AttackLab-Repro/1.0"}}


def run_repro() -> None:
    kwargs: dict[str, object] = {{"headers": HEADERS}}
    fields = dict(EXTRA_FIELDS)
    if PARAM_NAME and REQUEST_TYPE != "path":
        fields[PARAM_NAME] = PAYLOAD

    if REQUEST_TYPE == "json":
        if fields:
            kwargs["json"] = fields
    elif REQUEST_TYPE == "form":
        if fields:
            kwargs["data"] = fields
    elif REQUEST_TYPE == "path":
        if EXTRA_FIELDS:
            kwargs["json"] = dict(EXTRA_FIELDS)
    else:
        if fields:
            kwargs["params"] = fields

    resp = httpx.request(METHOD, TARGET_URL, timeout=10.0, **kwargs)
    print(f"Status Code: {{resp.status_code}}")
    print(f"Response Body: {{resp.text[:500]}}")


if __name__ == "__main__":
    run_repro()
"""

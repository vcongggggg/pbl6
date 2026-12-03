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
        upload_content: str | None = None,
    ) -> str:
        """Build a copy-pasteable curl command equivalent to generate_python_script.

        Mọi giá trị đều qua ``shlex.quote`` nên an toàn với ký tự đặc biệt.
        Ngữ nghĩa theo request_type, khớp với bản Python:
        - query: ``curl -G <url> --data-urlencode "param=payload"``
        - form: ``--data-urlencode`` từng field (form-urlencoded).
        - json: ``-H 'Content-Type: application/json' --data '{...}'``.
        - xml: ``-H 'Content-Type: application/xml' --data '<xml...>'``
          (payload là toàn bộ body XML thô, không đóng gói JSON).
        - graphql: ``-H 'Content-Type: application/json' --data
          '{"query": "<câu query>", "variables": {...}}'``.
        - multipart-form: ``--form-string "field=<giá trị>"`` từng field
          (form multipart tổng quát, khác "multipart" là upload file;
          ``--form-string`` gửi đúng chuỗi gốc kể cả khi giá trị bắt đầu
          bằng ``<`` hoặc ``@`` — ``-F`` sẽ hiểu chúng là đường dẫn file
          trên đĩa và báo lỗi curl (26)).
        - path: payload đã nằm trong URL; extra fields (nếu có) gửi dạng JSON.
        - multipart: ``printf %s '<nội dung file>' | curl ... -F "file=@-;
          filename=<tên file>;type=..."`` — nội dung file đi qua stdin
          (``@-``), KHÔNG dùng ``=<nội dung>`` vì curl hiểu ``<`` sau ``=``
          là đường dẫn file trên đĩa và báo lỗi curl (26). Tên file là
          payload, nội dung file là canary PBL6_UPLOAD mặc định.
        """
        method_up = method.upper()
        extras = dict(extra_fields or {})
        req_headers = {"User-Agent": "PBL6-AttackLab-Repro/1.0"}
        if headers:
            req_headers.update(headers)

        parts = ["curl", "-sS", "-X", shlex.quote(method_up)]
        for key, value in req_headers.items():
            parts += ["-H", shlex.quote(f"{key}: {value}")]

        if request_type == "multipart":
            content = upload_content if upload_content is not None else '<?php echo "PBL6_UPLOAD"; ?>'
            parts.append(shlex.quote(url))
            if param_name:
                parts += [
                    "-F",
                    shlex.quote(f"{param_name}=@-;filename={payload};type=application/octet-stream"),
                ]
            for key, value in extras.items():
                # Field chữ thường đi kèm upload: --form-string gửi đúng
                # chuỗi gốc; -F sẽ hiểu giá trị bắt đầu bằng < hoặc @ là
                # đường dẫn file trên đĩa và báo lỗi curl (26).
                parts += ["--form-string", shlex.quote(f"{key}={value}")]
            # Nội dung file qua stdin (printf | curl -F "file=@-..."): dùng
            # "=<nội dung>" sẽ bị curl hiểu là đường dẫn file trên đĩa.
            return f"printf %s {shlex.quote(content)} | " + " ".join(parts)
        elif request_type == "xml":
            parts += ["-H", shlex.quote("Content-Type: application/xml")]
            parts.append(shlex.quote(url))
            parts += ["--data", shlex.quote(str(payload))]
        elif request_type == "graphql":
            parts += ["-H", shlex.quote("Content-Type: application/json")]
            parts.append(shlex.quote(url))
            gql_body: dict[str, Any] = {"query": str(payload)}
            if extras:
                gql_body["variables"] = dict(extras)
            parts += ["--data", shlex.quote(json.dumps(gql_body, ensure_ascii=False))]
        elif request_type == "multipart-form":
            parts.append(shlex.quote(url))
            if param_name:
                # --form-string thay cho -F: giá trị bắt đầu bằng < hoặc @
                # (vd <hello>, @admin) phải gửi đúng chuỗi gốc, không phải
                # đường dẫn file trên đĩa (curl (26) nếu dùng -F).
                parts += ["--form-string", shlex.quote(f"{param_name}={payload}")]
            for key, value in extras.items():
                parts += ["--form-string", shlex.quote(f"{key}={value}")]
        elif request_type not in ("form", "json", "path"):
            # query (mặc định): payload đi qua --data-urlencode; request_type
            # lạ cũng về nhánh này thay vì lặp lại cùng code ở else.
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
        return " ".join(parts)

    @staticmethod
    def generate_python_script(
        method: str,
        url: str,
        payload: Any,
        param_name: str,
        request_type: str,
        extra_fields: dict[str, Any] | None = None,
        upload_content: str | None = None,
    ) -> str:
        """Build a runnable httpx script safely escaping all interpolated values."""
        extras = dict(extra_fields or {})
        upload = upload_content if upload_content is not None else '<?php echo "PBL6_UPLOAD"; ?>'
        return f"""#!/usr/bin/env python3
\"\"\"Auto-generated reproduction script for authorized lab verification.\"\"\"

import httpx

TARGET_URL = {repr(url)}
METHOD = {repr(method.upper())}
PARAM_NAME = {repr(param_name)}
REQUEST_TYPE = {repr(request_type)}
PAYLOAD = {repr(payload)}
EXTRA_FIELDS = {repr(extras)}
UPLOAD_CONTENT = {repr(upload)}
HEADERS = {{"User-Agent": "PBL6-AttackLab-Repro/1.0"}}


def run_repro() -> None:
    kwargs: dict[str, object] = {{"headers": HEADERS}}
    fields = dict(EXTRA_FIELDS)
    if PARAM_NAME and REQUEST_TYPE != "path":
        fields[PARAM_NAME] = PAYLOAD

    if REQUEST_TYPE == "json":
        if fields:
            kwargs["json"] = fields
    elif REQUEST_TYPE == "xml":
        HEADERS["Content-Type"] = "application/xml"
        kwargs["content"] = PAYLOAD
    elif REQUEST_TYPE == "graphql":
        gql_body = {{"query": PAYLOAD}}
        if EXTRA_FIELDS:
            gql_body["variables"] = dict(EXTRA_FIELDS)
        kwargs["json"] = gql_body
    elif REQUEST_TYPE == "form":
        if fields:
            kwargs["data"] = fields
    elif REQUEST_TYPE == "multipart":
        if PARAM_NAME:
            kwargs["files"] = {{PARAM_NAME: (PAYLOAD, UPLOAD_CONTENT, "application/octet-stream")}}
        if EXTRA_FIELDS:
            kwargs["data"] = dict(EXTRA_FIELDS)
    elif REQUEST_TYPE == "multipart-form":
        if PARAM_NAME:
            kwargs["files"] = {{PARAM_NAME: (None, PAYLOAD)}}
        if EXTRA_FIELDS:
            kwargs["data"] = dict(EXTRA_FIELDS)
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

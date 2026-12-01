"""Reproduction Script Generator for Authorized Lab Validation."""

from __future__ import annotations

from typing import Any


class PoCGenerator:
    """Generates standalone Python reproduction scripts for verified findings."""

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

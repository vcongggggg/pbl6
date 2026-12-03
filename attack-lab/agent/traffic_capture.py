"""Black-box live HTTP traffic capture store & HAR 1.2 importer for Red Team."""

from __future__ import annotations

import json
import threading
import urllib.parse
from datetime import datetime, timezone
from typing import Any

from agent.recon import (
    APIReconAgent,
    EndpointProfile,
    ParameterSpec,
    RequestBodyField,
    RequestBodySpec,
    VulnerabilityIndicator,
)
from agent.synthesizer import OpenAPIPayloadSynthesizer

_STATIC_EXTS = (
    ".css", ".js", ".png", ".jpg", ".jpeg", ".gif", ".svg",
    ".ico", ".woff", ".woff2", ".map", ".webp", ".ttf", ".eot",
)
_STATIC_PREFIXES = ("/static/", "/media/", "/_next/")
_REPLAY_AUTH_HEADERS = ("cookie", "authorization", "x-csrf-token", "x-csrftoken")
_HOP_BY_HOP_NOISE = {"csrfmiddlewaretoken", "_csrf", "csrf_token", "authenticity_token"}


def is_static_path(path: str) -> bool:
    """Return True for static asset URLs that should not pollute attack surface capture."""
    low = (path or "/").lower().split("?", 1)[0]
    if any(low.startswith(pref) for pref in _STATIC_PREFIXES):
        return True
    return any(low.endswith(ext) for ext in _STATIC_EXTS)


class TrafficCaptureStore:
    """Thread-safe ring buffer of captured HTTP requests ready for black-box replay fuzzing."""

    # shortcut: in-memory capture store; replace with SQLite/file if captures must survive process restart
    def __init__(self, max_entries: int = 200) -> None:
        self._max_entries = max_entries
        self._lock = threading.Lock()
        self._entries: dict[tuple[str, str, tuple[str, ...]], dict[str, Any]] = {}

    def record(
        self,
        *,
        method: str,
        path: str,
        query_params: dict[str, str] | None = None,
        request_type: str = "query",
        body_fields: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
        status_code: int = 0,
        source: str = "proxy",
    ) -> dict[str, Any] | None:
        norm_path = "/" + (path or "/").lstrip("/")
        norm_method = (method or "GET").upper()
        if norm_method in ("OPTIONS", "HEAD") or is_static_path(norm_path):
            return None

        clean_query = {
            str(k): str(v)
            for k, v in (query_params or {}).items()
            if k and str(k).lower() not in _HOP_BY_HOP_NOISE
        }
        clean_body = {
            str(k): v
            for k, v in (body_fields or {}).items()
            if k and str(k).lower() not in _HOP_BY_HOP_NOISE
        }
        replay_headers = {
            k.lower(): v
            for k, v in (headers or {}).items()
            if k.lower() in _REPLAY_AUTH_HEADERS and v
        }

        param_keys = tuple(sorted(set(clean_query.keys()) | set(clean_body.keys())))
        dedup_key = (norm_method, norm_path, param_keys)
        entry = {
            "method": norm_method,
            "path": norm_path,
            "query_params": clean_query,
            "request_type": request_type if clean_body else "query",
            "body_fields": clean_body,
            "replay_headers": replay_headers,
            "status_code": int(status_code),
            "source": source,
            "captured_at": datetime.now(timezone.utc).isoformat(),
        }

        with self._lock:
            self._entries.pop(dedup_key, None)
            self._entries[dedup_key] = entry
            while len(self._entries) > self._max_entries:
                oldest = next(iter(self._entries))
                self._entries.pop(oldest, None)
        return entry

    def list_entries(self, redact_secrets: bool = False) -> list[dict[str, Any]]:
        with self._lock:
            entries = list(reversed(self._entries.values()))
        if not redact_secrets:
            return entries
        redacted: list[dict[str, Any]] = []
        for entry in entries:
            copy_entry = dict(entry)
            if copy_entry.get("replay_headers"):
                copy_entry["replay_headers"] = {k: "<redacted>" for k in copy_entry["replay_headers"]}
            redacted.append(copy_entry)
        return redacted

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()

    def import_har(self, har_payload: dict[str, Any], target_origin: str | None = None) -> int:
        """Import HTTP requests from a Chrome/Burp/ZAP HAR 1.2 JSON object."""
        log = har_payload.get("log") if isinstance(har_payload.get("log"), dict) else (
            (har_payload.get("har") or {}).get("log") if isinstance(har_payload.get("har"), dict) else None
        )
        if not isinstance(log, dict):
            raise ValueError("Invalid HAR JSON: missing 'log' object.")

        target_netloc = urllib.parse.urlparse(target_origin).netloc.lower() if target_origin else ""
        imported = 0
        for item in log.get("entries", []):
            if not isinstance(item, dict):
                continue
            req = item.get("request")
            if not isinstance(req, dict):
                continue
            raw_url = str(req.get("url") or "")
            parsed = urllib.parse.urlparse(raw_url)
            if not parsed.scheme.startswith("http"):
                continue
            if target_netloc and parsed.netloc.lower() != target_netloc:
                continue

            q_map: dict[str, str] = {}
            for q_item in req.get("queryString") or []:
                if isinstance(q_item, dict) and q_item.get("name"):
                    q_map[str(q_item["name"])] = str(q_item.get("value") or "")
            if not q_map and parsed.query:
                for k, vals in urllib.parse.parse_qs(parsed.query, keep_blank_values=True).items():
                    q_map[k] = vals[0] if vals else ""

            req_type = "query"
            body_fields: dict[str, Any] = {}
            post_data = req.get("postData") or {}
            if isinstance(post_data, dict):
                mime = str(post_data.get("mimeType") or "").lower()
                text = str(post_data.get("text") or "")
                if "json" in mime and text.strip():
                    try:
                        parsed_json = json.loads(text)
                        if isinstance(parsed_json, dict):
                            req_type = "json"
                            body_fields = parsed_json
                    except Exception:
                        pass
                elif isinstance(post_data.get("params"), list) and post_data["params"]:
                    req_type = "form"
                    for p in post_data["params"]:
                        if isinstance(p, dict) and p.get("name"):
                            body_fields[str(p["name"])] = p.get("value") or ""
                elif "form" in mime and text.strip():
                    req_type = "form"
                    for k, vals in urllib.parse.parse_qs(text, keep_blank_values=True).items():
                        body_fields[k] = vals[0] if vals else ""

            hdrs = {
                str(h.get("name")): str(h.get("value") or "")
                for h in (req.get("headers") or [])
                if isinstance(h, dict) and h.get("name")
            }
            resp_status = int((item.get("response") or {}).get("status") or 0)
            if self.record(
                method=str(req.get("method") or "GET"),
                path=parsed.path or "/",
                query_params=q_map,
                request_type=req_type,
                body_fields=body_fields,
                headers=hdrs,
                status_code=resp_status,
                source="har_import",
            ):
                imported += 1
        return imported

    def to_test_cases(self, target_url: str, campaign: str = "all") -> list[dict[str, Any]]:
        """Synthesize fuzz/evasion test cases directly from captured traffic + cookies/tokens."""
        entries = self.list_entries()
        if not entries:
            return []

        recon = APIReconAgent(target_base_url=target_url)
        profiles: list[dict[str, Any]] = []
        replay_map: dict[tuple[str, str], dict[str, str]] = {}

        for entry in entries:
            method = entry["method"]
            path = entry["path"]
            q_params = entry.get("query_params") or {}
            body_fields = entry.get("body_fields") or {}
            req_type = entry.get("request_type") or "query"

            if entry.get("replay_headers"):
                replay_map.setdefault((method, path), entry["replay_headers"])

            parameters = [
                ParameterSpec(name=k, location="query", param_type="string", example=v)
                for k, v in q_params.items()
            ]
            req_body: RequestBodySpec | None = None
            if body_fields:
                ct = "application/x-www-form-urlencoded" if req_type == "form" else "application/json"
                req_body = RequestBodySpec(
                    content_type=ct,
                    required=True,
                    fields=[
                        RequestBodyField(name=k, field_type="string", required=True, example=v)
                        for k, v in body_fields.items()
                    ],
                )

            indicators = recon._evaluate_vulnerability_indicators(
                path=path,
                method=method,
                summary=f"Captured from {entry.get('source', 'proxy')}",
                description="",
                parameters=parameters,
                request_body=req_body,
            )
            all_input_names = [p.name for p in parameters] + ([f.name for f in req_body.fields] if req_body else [])
            if not indicators:
                first_param = all_input_names[0] if all_input_names else "q"
                if not parameters and not req_body and method == "GET":
                    parameters = [ParameterSpec(name="q", location="query", param_type="string")]
                indicators = [
                    VulnerabilityIndicator("SQL_INJECTION", "MEDIUM", "Captured traffic target.", [first_param]),
                    VulnerabilityIndicator("XSS", "MEDIUM", "Captured traffic target.", [first_param]),
                ]

            primary_category = recon._determine_primary_category(indicators, path, method)
            profile = EndpointProfile(
                path=path,
                method=method,
                summary=f"Captured ({entry.get('source', 'proxy')})",
                parameters=parameters,
                request_body=req_body,
                potential_vulnerabilities=indicators,
                primary_category=primary_category,
            )
            profiles.append(
                {
                    "path": profile.path,
                    "method": profile.method,
                    "primary_category": profile.primary_category,
                    "parameters": [
                        {"name": p.name, "location": p.location, "param_type": p.param_type, "example": p.example}
                        for p in profile.parameters
                    ],
                    "request_body": (
                        {
                            "content_type": profile.request_body.content_type,
                            "required": profile.request_body.required,
                            "fields": [
                                {"name": f.name, "field_type": f.field_type, "example": f.example}
                                for f in profile.request_body.fields
                            ],
                        }
                        if profile.request_body
                        else None
                    ),
                    "potential_vulnerabilities": [
                        {"vuln_type": ind.vuln_type, "confidence": ind.confidence, "target_params": ind.target_params}
                        for ind in profile.potential_vulnerabilities
                    ],
                }
            )

        synth = OpenAPIPayloadSynthesizer({"endpoints": profiles})
        cases = synth.synthesize_test_cases(campaign=campaign or "all")
        for c in cases:
            hdrs = replay_map.get((c.get("method", "GET"), c.get("endpoint", "")))
            if hdrs:
                c["replay_headers"] = dict(hdrs)
        return cases

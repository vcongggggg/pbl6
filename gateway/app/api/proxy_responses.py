"""HTML/JSON block and rate-limit response builders split from proxy.py (A-40)."""

from __future__ import annotations

import html
import json
import time
from typing import Any

from fastapi import Request, Response

from app.core.config import Settings
from app.security.protocol_detector import ApiProtocol


def is_browser_html_request(request: Request) -> bool:
    """Return True only for direct browser page navigations expecting HTML (never API/XHR/curl)."""
    if request.url.path.startswith("/api/"):
        return False
    if request.headers.get("x-requested-with", "").lower() == "xmlhttprequest":
        return False
    accept = request.headers.get("accept", "").lower()
    return "text/html" in accept and "application/json" not in accept


def render_waf_block_html(
    *,
    status_code: int,
    title: str,
    attack_type: str,
    risk_score: float,
    matched_rules: list[str],
    request_id: str,
    reason: str,
    path_display: str,
) -> bytes:
    """Render a self-contained dark-themed [SHIELD] WAF HTML block page with escaped fields."""
    safe_title = html.escape(title)
    safe_attack = html.escape(attack_type or "THREAT")
    safe_rules = html.escape(", ".join(matched_rules) if matched_rules else "AI / Behavioral Policy")
    safe_req_id = html.escape(request_id or "N/A")
    safe_reason = html.escape(reason or "Request blocked by Web Application Firewall policy.")
    safe_path = html.escape(path_display or "/")
    badge_label = "HTTP 429 TOO MANY REQUESTS" if status_code == 429 else "HTTP 403 FORBIDDEN"

    page = f"""<!DOCTYPE html>
<html lang="vi">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>{badge_label} - [SHIELD] WAF</title>
  <style>
    :root {{
      --bg: #070b14;
      --card: #0f172a;
      --border: rgba(248, 113, 113, 0.35);
      --text: #f1f5f9;
      --muted: #94a3b8;
      --danger: #f87171;
      --danger-bg: rgba(239, 68, 68, 0.14);
      --accent: #38bdf8;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      min-height: 100vh;
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 24px;
      background: radial-gradient(circle at top, #1e1b4b 0%, var(--bg) 55%);
      color: var(--text);
      font-family: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
    }}
    .card {{
      width: 100%;
      max-width: 720px;
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 16px;
      padding: 28px 32px;
      box-shadow: 0 24px 60px rgba(0, 0, 0, 0.55);
    }}
    .badge {{
      display: inline-flex;
      align-items: center;
      gap: 8px;
      padding: 6px 12px;
      border-radius: 999px;
      background: var(--danger-bg);
      border: 1px solid var(--border);
      color: var(--danger);
      font-size: 12px;
      font-weight: 700;
      letter-spacing: 0.05em;
    }}
    h1 {{
      margin: 16px 0 6px;
      font-size: 24px;
      line-height: 1.3;
    }}
    .subtitle {{
      margin: 0 0 22px;
      color: var(--muted);
      font-size: 14px;
    }}
    .grid {{
      display: grid;
      grid-template-columns: repeat(2, minmax(0, 1fr));
      gap: 12px;
      margin-bottom: 18px;
    }}
    @media (max-width: 600px) {{
      .grid {{ grid-template-columns: 1fr; }}
    }}
    .item {{
      background: rgba(15, 23, 42, 0.7);
      border: 1px solid rgba(148, 163, 184, 0.16);
      border-radius: 10px;
      padding: 12px 14px;
    }}
    .item.full {{ grid-column: 1 / -1; }}
    .label {{
      font-size: 11px;
      text-transform: uppercase;
      letter-spacing: 0.06em;
      color: var(--muted);
      margin-bottom: 4px;
    }}
    .value {{
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 13px;
      color: var(--text);
      word-break: break-word;
    }}
    .value.danger {{ color: var(--danger); font-weight: 700; }}
    .actions {{
      display: flex;
      flex-wrap: wrap;
      gap: 12px;
      margin-top: 22px;
    }}
    .btn {{
      display: inline-flex;
      align-items: center;
      justify-content: center;
      padding: 10px 18px;
      border-radius: 10px;
      font-size: 14px;
      font-weight: 600;
      text-decoration: none;
      cursor: pointer;
      border: 1px solid rgba(148, 163, 184, 0.25);
      background: rgba(30, 41, 59, 0.85);
      color: var(--text);
    }}
    .btn-primary {{
      background: #dc2626;
      border-color: #ef4444;
      color: #fff;
    }}
  </style>
</head>
<body>
  <main class="card">
    <span class="badge">🛡️ {badge_label}</span>
    <h1>Yêu cầu đã bị chặn bởi [SHIELD] WAF</h1>
    <p class="subtitle">{safe_title} — Access blocked by Web API Security Platform.</p>
    <section class="grid">
      <div class="item">
        <div class="label">Attack Type</div>
        <div class="value danger">{safe_attack}</div>
      </div>
      <div class="item">
        <div class="label">Risk Score</div>
        <div class="value danger">{risk_score:.1f} / 100</div>
      </div>
      <div class="item">
        <div class="label">Matched Rules</div>
        <div class="value">{safe_rules}</div>
      </div>
      <div class="item">
        <div class="label">Request ID</div>
        <div class="value">{safe_req_id}</div>
      </div>
      <div class="item full">
        <div class="label">Blocked Path</div>
        <div class="value">{safe_path}</div>
      </div>
      <div class="item full">
        <div class="label">Reason</div>
        <div class="value">{safe_reason}</div>
      </div>
    </section>
    <div class="actions">
      <button type="button" class="btn btn-primary" onclick="if (history.length > 1) {{ history.back(); }} else {{ window.location.href = '/'; }}">← Quay lại Bookie</button>
      <a class="btn" href="/">Trang chủ Bookie</a>
    </div>
  </main>
</body>
</html>"""
    return page.encode("utf-8")


def attach_debug_waf_headers(
    headers: Any,
    *,
    settings: Settings,
    action_label: str,
    decision_action: str,
    risk_score: float,
    rule_score: float,
    active_waf_mode: str,
    api_protocol: ApiProtocol,
    ml_result: Any = None,
    anomaly_result: Any = None,
) -> None:
    """Attach internal WAF telemetry headers only when expose_debug_headers=True."""
    if not getattr(settings, "expose_debug_headers", False):
        return
    headers["X-WAF-Action"] = action_label
    headers["X-WAF-Decision"] = decision_action
    headers["X-WAF-Risk-Score"] = str(risk_score)
    headers["X-WAF-Rule-Score"] = str(round(rule_score, 2))
    headers["X-WAF-Mode"] = active_waf_mode
    headers["X-WAF-API-Protocol"] = api_protocol.value
    if ml_result and ml_result.model_loaded:
        headers["X-WAF-ML-Score"] = str(ml_result.risk_score)
        headers["X-WAF-ML-Type"] = ml_result.attack_type
        headers["X-WAF-ML-Latency"] = f"{ml_result.latency_ms}ms"
    if anomaly_result and anomaly_result.model_loaded:
        headers["X-WAF-Anomaly-Score"] = str(anomaly_result.anomaly_score)
        headers["X-WAF-Anomaly-Latency"] = f"{anomaly_result.latency_ms}ms"


def build_block_response(
    request: Request,
    *,
    settings: Settings,
    request_id: str,
    path: str,
    path_norm: str,
    primary_family: str,
    matched_rules: list[str],
    decision_action: str,
    decision_risk_score: float,
    decision_reason: str,
    rule_score: float,
    active_waf_mode: str,
    api_protocol: ApiProtocol,
    ml_result: Any,
    anomaly_result: Any,
    breakdown_dict: dict[str, Any],
) -> tuple[Response, int]:
    """Build 403 Forbidden HTML or RFC-style JSON response with optional debug headers."""
    debug_exposed = bool(getattr(settings, "expose_debug_headers", False))
    is_html = is_browser_html_request(request)
    if is_html:
        block_content = render_waf_block_html(
            status_code=403,
            title="Forbidden by Web Application Firewall",
            attack_type=primary_family if debug_exposed else "SECURITY_POLICY",
            risk_score=decision_risk_score if debug_exposed else 0.0,
            matched_rules=matched_rules if debug_exposed else [],
            request_id=request_id,
            reason=decision_reason if debug_exposed else "Request blocked by Web Application Firewall policy.",
            path_display=path_norm,
        )
    else:
        block_payload: dict[str, Any] = {
            "type": "https://api.bookie.local/errors/waf-forbidden",
            "title": "Forbidden by Web Application Firewall",
            "blocked": True,
            "status": 403,
            "error": "WAF_ACCESS_DENIED",
            "message": "Access blocked by [SHIELD] Web API Security Platform (WAF).",
            "request_id": request_id,
        }
        if debug_exposed:
            block_payload.update({
                "detail": decision_reason,
                "instance": f"/api/proxy/{path}",
                "decision": decision_action,
                "action": "BLOCKED",
                "attack_type": primary_family,
                "risk_score": decision_risk_score,
                "threat_score": decision_risk_score,
                "matched_rules": matched_rules,
                "breakdown": breakdown_dict,
                "reason": decision_reason,
            })
        block_content = json.dumps(block_payload).encode("utf-8")

    block_headers: dict[str, str] = {"X-Request-ID": request_id}
    attach_debug_waf_headers(
        block_headers,
        settings=settings,
        action_label="BLOCKED",
        decision_action=decision_action,
        risk_score=decision_risk_score,
        rule_score=rule_score,
        active_waf_mode=active_waf_mode,
        api_protocol=api_protocol,
        ml_result=ml_result,
        anomaly_result=anomaly_result,
    )
    response = Response(
        content=block_content,
        status_code=403,
        media_type="text/html; charset=utf-8" if is_html else "application/json",
        headers=block_headers,
    )
    return response, len(block_content)


def build_risk_rate_limit_response(
    request: Request,
    *,
    settings: Settings,
    request_id: str,
    path: str,
    path_norm: str,
    client_ip: str,
    scope: str,
    quota_limit: int,
    quota_current: int,
    retry_after_sec: int,
    risk_score: float,
    active_waf_mode: str,
    api_protocol: ApiProtocol,
) -> tuple[Response, int]:
    """Build HTTP 429 response for risk-triggered throttling without double-counting."""
    is_html = is_browser_html_request(request)
    debug_exposed = bool(getattr(settings, "expose_debug_headers", False))
    rate_limit_detail = (
        f"Request throttled due to elevated risk score ({risk_score:.1f}). "
        f"Quota restricted for scope '{scope}'. Please retry after {retry_after_sec} seconds."
    )
    if is_html:
        rate_limit_body = render_waf_block_html(
            status_code=429,
            title="Too Many Requests: Elevated Risk Throttled",
            attack_type="RATE_LIMIT_THROTTLED",
            risk_score=risk_score if debug_exposed else 0.0,
            matched_rules=[f"scope:{scope}"] if debug_exposed else [],
            request_id=request_id,
            reason=rate_limit_detail if debug_exposed else f"Request throttled. Please retry after {retry_after_sec}s.",
            path_display=path_norm,
        )
    else:
        risk_rl_payload: dict[str, Any] = {
            "type": "https://api.bookie.local/errors/risk-rate-limit-exceeded",
            "title": "Too Many Requests: Elevated Risk Throttled",
            "status": 429,
            "blocked": True,
            "error": "RISK_RATE_LIMIT_EXCEEDED",
            "message": "Elevated risk traffic throttled by [SHIELD] Multi-Tier Policy Engine.",
            "request_id": request_id,
            "retry_after": retry_after_sec,
        }
        if debug_exposed:
            risk_rl_payload.update({
                "detail": rate_limit_detail,
                "instance": f"/api/proxy/{path}",
                "client_ip": client_ip,
                "scope": scope,
                "limit": quota_limit,
                "current_count": quota_current,
                "risk_score": risk_score,
            })
        rate_limit_body = json.dumps(risk_rl_payload).encode("utf-8")

    risk_rl_headers = {
        "Retry-After": str(retry_after_sec),
        "X-RateLimit-Limit": str(quota_limit),
        "X-RateLimit-Remaining": "0",
        "X-RateLimit-Reset": str(int(time.time()) + int(retry_after_sec)),
        "X-Request-ID": request_id,
    }
    if debug_exposed:
        risk_rl_headers.update({
            "X-WAF-Action": "RATE_LIMIT",
            "X-WAF-Decision": "RATE_LIMIT",
            "X-WAF-Risk-Score": str(risk_score),
            "X-WAF-Mode": active_waf_mode,
            "X-WAF-API-Protocol": api_protocol.value,
        })
    response = Response(
        content=rate_limit_body,
        status_code=429,
        media_type="text/html; charset=utf-8" if is_html else "application/json",
        headers=risk_rl_headers,
    )
    return response, len(rate_limit_body)


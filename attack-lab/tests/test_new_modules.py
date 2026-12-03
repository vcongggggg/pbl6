"""Unit tests for reproduction generator, chained mutations, logic engine, and recon fast-fail."""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest

ATTACK_LAB_DIR = Path(__file__).resolve().parents[1]
if str(ATTACK_LAB_DIR) not in sys.path:
    sys.path.insert(0, str(ATTACK_LAB_DIR))

from agent.evasion import EvasionEngine, chain_mutations  # noqa: E402
from agent.exploits import LogicExploitEngine  # noqa: E402
from agent.poc_generator import PoCGenerator  # noqa: E402
from agent.recon import APIReconAgent  # noqa: E402


def test_poc_generator_escapes_special_chars_and_handles_request_types() -> None:
    tricky_value = "a'b\"c\nd\\e"
    for req_type in ("query", "form", "json", "path"):
        src = PoCGenerator.generate_python_script(
            method="post",
            url='http://127.0.0.1:8000/api/proxy/test?x="1"',
            payload=tricky_value,
            param_name="q",
            request_type=req_type,
            extra_fields={"mode": "safe"},
        )
        compile(src, f"<repro_{req_type}>", "exec")
        assert "httpx.request" in src
        assert f'REQUEST_TYPE = {repr(req_type)}' in src


def test_chain_mutations_applies_sequence_and_skips_unknown() -> None:
    mutated, label = chain_mutations(
        "hello world (test)",
        "SQL_INJECTION",
        ["inline_comment", "unknown_tech", "double_url_encode"],
    )
    assert label == "inline_comment+double_url_encode"
    assert mutated == "hello/**/world/**/%2528test%2529"

    engine = EvasionEngine()
    mutated2, label2 = engine.mutate_chained("hello world", "SQL_INJECTION", ["inline_comment"])
    assert label2 == "inline_comment"
    assert mutated2 == "hello/**/world"


def test_logic_exploit_engine_accepts_any_host_and_mocked_race() -> None:
    # Giới hạn lab cũ đã gỡ (01/12/2026): engine chấp nhận mọi host, chỉ còn
    # chặn URL sai định dạng (scheme khác http/https, thiếu hostname).
    engine_any = LogicExploitEngine(base_url="https://example.com", timeout=2.0)
    assert engine_any.base_url == "https://example.com"
    with pytest.raises(ValueError, match="Invalid base_url"):
        LogicExploitEngine(base_url="ftp://example.com")
    with pytest.raises(ValueError, match="Invalid base_url"):
        LogicExploitEngine(base_url="http://")

    engine = LogicExploitEngine(base_url="http://127.0.0.1:8000", timeout=2.0)

    mock_client = AsyncMock()
    mock_client.__aenter__.return_value = mock_client
    mock_client.__aexit__.return_value = False
    mock_client.request.side_effect = [
        httpx.Response(200),
        httpx.Response(409),
        httpx.ConnectError("refused"),
    ]

    with patch("agent.exploits.httpx.AsyncClient", return_value=mock_client):
        codes = asyncio.run(engine.run_race_condition("/api/proxy/orders/1", concurrency=3))

    assert codes == [200, 409]


def test_recon_fetch_spec_fast_fails_on_transport_error() -> None:
    agent = APIReconAgent(target_base_url="http://127.0.0.1:59999", timeout=1.0)
    mock_get_json = MagicMock(side_effect=httpx.ConnectError("connection refused"))

    with patch.object(agent, "_http_get_json", mock_get_json):
        with pytest.raises(ConnectionError, match="Failed to retrieve OpenAPI specification"):
            agent.fetch_spec_from_network()

    assert mock_get_json.call_count == 1

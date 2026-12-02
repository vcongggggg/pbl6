# -*- coding: utf-8 -*-
"""Tests cho transports đợt 2.5 mục 6: XML / multipart-form / GraphQL / WebSocket.

- Builder console (web_ui._build_http_request_parts, 8-tuple) và builder
  runner (_request_parts_for_payload, 7-tuple) phải đóng gói payload theo
  đúng request_type: xml = body XML thô + Content-Type application/xml;
  graphql = JSON {"query": payload}; multipart-form = multipart với
  payload là giá trị 1 field thường (khác multipart upload: payload =
  tên file).
- Synthesizer: endpoint /graphql (POST) sinh case introspection;
  endpoint body multipart/form-data (không phải FILE_UPLOAD) sinh case
  request_type "multipart-form".
- probe_websocket (agent/tools.py): bắt tay + gửi payload text + đọc
  phản hồi, test với server echo local (không chạm mạng ngoài).
"""

from __future__ import annotations

import asyncio
import socket
import sys
import threading
from pathlib import Path

import pytest

ATTACK_LAB_DIR = Path(__file__).resolve().parents[1]
if str(ATTACK_LAB_DIR) not in sys.path:
    sys.path.insert(0, str(ATTACK_LAB_DIR))

import web_ui  # noqa: E402
from agent.synthesizer import OpenAPIPayloadSynthesizer  # noqa: E402
from agent.tools import probe_websocket, probe_websocket_sync  # noqa: E402
from runner import _request_parts_for_payload  # noqa: E402

XML_PAYLOAD = '<?xml version="1.0"?><!DOCTYPE r [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><r>&xxe;</r>'
GQL_PAYLOAD = "{ __schema { queryType { name } } }"


def _case(endpoint: str, method: str, request_type: str, param: str = "q") -> dict:
    return {
        "endpoint": endpoint,
        "method": method,
        "family": "SQL_INJECTION",
        "param_name": param,
        "request_type": request_type,
        "extra_fields": {},
    }


# --- Console builder: xml / graphql / multipart-form ----------------------


def test_console_builder_xml_raw_body() -> None:
    method, url, params, json_data, form_data, files, content, headers = web_ui._build_http_request_parts(
        "http://127.0.0.1:18081", _case("/api/v1/vulnerable/xml/", "POST", "xml", "data"), XML_PAYLOAD
    )
    assert method == "POST"
    assert url == "http://127.0.0.1:18081/api/v1/vulnerable/xml/"
    assert params is None and json_data is None and form_data is None and files is None
    assert content == XML_PAYLOAD
    assert headers == {"Content-Type": "application/xml"}
    # Body XML không bị đóng gói JSON.
    assert "xml" not in str(json_data)


def test_console_builder_graphql_query_json() -> None:
    method, url, params, json_data, form_data, files, content, headers = web_ui._build_http_request_parts(
        "http://127.0.0.1:18081", _case("/graphql", "POST", "graphql", "query"), GQL_PAYLOAD
    )
    assert method == "POST"
    assert url == "http://127.0.0.1:18081/graphql"
    assert params is None and form_data is None and files is None
    assert content is None and headers is None
    assert json_data == {"query": GQL_PAYLOAD}


def test_console_builder_multipart_form_field_value() -> None:
    method, url, params, json_data, form_data, files, content, headers = web_ui._build_http_request_parts(
        "http://127.0.0.1:18081", _case("/api/form/", "POST", "multipart-form", "q"), "' OR 1=1--"
    )
    assert method == "POST"
    assert params is None and json_data is None
    assert content is None and headers is None
    # Payload là giá trị field thường (tuple filename None), không phải tên file.
    assert files == {"q": (None, "' OR 1=1--")}
    assert form_data is None


def test_console_builder_multipart_upload_unchanged() -> None:
    case = _case("/api/v1/vulnerable/files/upload/", "POST", "multipart", "file")
    case["upload_content"] = '<?php echo "PBL6_UPLOAD"; ?>'
    method, url, params, json_data, form_data, files, content, headers = web_ui._build_http_request_parts(
        "http://127.0.0.1:18081", case, "pbl6_shell.php"
    )
    assert method == "POST"
    assert files == {"file": ("pbl6_shell.php", '<?php echo "PBL6_UPLOAD"; ?>', "application/octet-stream")}
    assert content is None and headers is None


# --- Runner builder: graphql / multipart-form -----------------------------


def test_runner_builder_graphql_query_json() -> None:
    path, params, json_data, form_data, files, content, headers = _request_parts_for_payload(
        _case("/graphql", "POST", "graphql", "query"), GQL_PAYLOAD
    )
    assert path == "/graphql"
    assert params is None and form_data is None and files is None
    assert content is None and headers is None
    assert json_data == {"query": GQL_PAYLOAD}


def test_runner_builder_multipart_form_field_value() -> None:
    path, params, json_data, form_data, files, content, headers = _request_parts_for_payload(
        _case("/api/form/", "POST", "multipart-form", "q"), "' OR 1=1--"
    )
    assert path == "/api/form/"
    assert params is None and json_data is None
    assert content is None and headers is None
    assert files == {"q": (None, "' OR 1=1--")}


# --- Synthesizer: GraphQL introspection + multipart-form -------------------


def test_synthesizer_graphql_introspection_case() -> None:
    surface = {
        "endpoints": [
            {
                "path": "/graphql",
                "method": "POST",
                "parameters": [],
                "request_body": {
                    "content_type": "application/json",
                    "fields": [{"name": "query", "field_type": "string"}],
                },
            }
        ]
    }
    cases = OpenAPIPayloadSynthesizer(surface).synthesize_test_cases(campaign="all")
    gql = [c for c in cases if c["request_type"] == "graphql"]
    assert gql, f"không có case graphql nào trong {cases}"
    case = gql[0]
    assert case["endpoint"] == "/graphql"
    assert case["method"] == "POST"
    assert case["family"] == "EXCESSIVE_DATA_EXPOSURE"
    assert "__schema" in case["baseline_payload"]


def test_synthesizer_multipart_form_case() -> None:
    surface = {
        "endpoints": [
            {
                "path": "/api/form/",
                "method": "POST",
                "potential_vulnerabilities": [{"vuln_type": "SQL_INJECTION", "target_params": ["q"]}],
                "parameters": [],
                "request_body": {
                    "content_type": "multipart/form-data",
                    "fields": [{"name": "q", "field_type": "string"}],
                },
            }
        ]
    }
    cases = OpenAPIPayloadSynthesizer(surface).synthesize_test_cases(campaign="sqli")
    assert len(cases) == 1
    assert cases[0]["request_type"] == "multipart-form"
    assert cases[0]["param_name"] == "q"


# --- WebSocket probe (server local, không chạm mạng ngoài) -----------------


async def _echo_handler(websocket) -> None:
    async for message in websocket:
        await websocket.send(message)


async def _fixed_handler(websocket) -> None:
    async for _message in websocket:
        await websocket.send("fixed-response")


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


@pytest.mark.asyncio
async def test_probe_websocket_echo_server() -> None:
    from websockets.asyncio.server import serve

    async with serve(_echo_handler, "127.0.0.1", 0) as server:
        port = int(server.sockets[0].getsockname()[1])
        result = await probe_websocket(f"ws://127.0.0.1:{port}/", "PBL6_WS_TEST")
    assert result["connected"] is True
    assert result["echoed"] is True
    assert result["response"] == "PBL6_WS_TEST"
    assert result["error"] is None


@pytest.mark.asyncio
async def test_probe_websocket_non_echo_server() -> None:
    from websockets.asyncio.server import serve

    async with serve(_fixed_handler, "127.0.0.1", 0) as server:
        port = int(server.sockets[0].getsockname()[1])
        result = await probe_websocket(f"ws://127.0.0.1:{port}/", "PBL6_WS_TEST")
    assert result["connected"] is True
    assert result["echoed"] is False
    assert result["response"] == "fixed-response"


@pytest.mark.asyncio
async def test_probe_websocket_connection_refused() -> None:
    result = await probe_websocket(f"ws://127.0.0.1:{_free_port()}/", "x", timeout=2.0)
    assert result["connected"] is False
    assert result["echoed"] is False
    assert result["response"] is None
    assert result["error"]


def test_probe_websocket_sync_echo_server() -> None:
    from websockets.asyncio.server import serve

    port_holder: dict[str, int] = {}
    started = threading.Event()
    stop = threading.Event()

    async def _serve_forever() -> None:
        async with serve(_echo_handler, "127.0.0.1", 0) as server:
            port_holder["port"] = int(server.sockets[0].getsockname()[1])
            started.set()
            while not stop.is_set():
                await asyncio.sleep(0.05)

    thread = threading.Thread(target=lambda: asyncio.run(_serve_forever()), daemon=True)
    thread.start()
    assert started.wait(timeout=5)
    try:
        result = probe_websocket_sync(f"ws://127.0.0.1:{port_holder['port']}/", "SYNC_ECHO")
    finally:
        stop.set()
        thread.join(timeout=5)
    assert result["connected"] is True
    assert result["echoed"] is True
    assert result["response"] == "SYNC_ECHO"

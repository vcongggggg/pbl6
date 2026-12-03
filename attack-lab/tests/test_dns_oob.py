# -*- coding: utf-8 -*-
"""Test cho mục 5 (nâng cấp red team 01/12): DNS OOB.

Gửi gói DNS thật (UDP) tới listener và kiểm tra token được ghi nhận;
kiểm tra builder payload theo họ tấn công; kiểm tra runner ghi đúng
trường oob_dns trong report (dry-run: probe bị bỏ qua, dns_oob=None).
"""
from __future__ import annotations

import shutil
import socket
import struct
import subprocess
import sys
import time
from pathlib import Path

import pytest

ATTACK_LAB_DIR = Path(__file__).resolve().parents[1]
if str(ATTACK_LAB_DIR) not in sys.path:
    sys.path.insert(0, str(ATTACK_LAB_DIR))

from agent.oob import DNSCallbackServer, build_dns_oob_payload  # noqa: E402
from runner import run_campaign  # noqa: E402


def _dns_query_packet(qname: str, txid: int = 0x1234, qtype: int = 1) -> bytes:
    header = struct.pack(">HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    labels = b"".join(
        bytes([len(part)]) + part.encode("utf-8") for part in qname.split(".") if part
    ) + b"\x00"
    return header + labels + struct.pack(">HH", qtype, 1)


def _send_query(port: int, qname: str) -> bytes:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(2.0)
    try:
        sock.sendto(_dns_query_packet(qname), ("127.0.0.1", port))
        return sock.recv(2048)
    finally:
        sock.close()


class _FakeSocket:
    """Socket giả chỉ để gọi _handle trực tiếp (VM này chặn sendto UDP thật)."""

    def __init__(self) -> None:
        self.sent: list[tuple[bytes, tuple[str, int]]] = []

    def sendto(self, data: bytes, addr: tuple[str, int]) -> int:
        self.sent.append((data, addr))
        return len(data)


def _deliver(server: DNSCallbackServer, qname: str) -> bytes:
    """Đưa gói DNS vào listener mà không cần UDP thật; trả về response."""
    fake = _FakeSocket()
    server._handle(_dns_query_packet(qname), ("127.0.0.1", 53535), fake)  # noqa: SLF001
    assert fake.sent, "server phải trả lời query hợp lệ"
    return fake.sent[0][0]


def test_dns_server_records_query_by_token() -> None:
    server = DNSCallbackServer(host="127.0.0.1", port=0, domain="oob.pbl6.lab")
    server.start()
    try:
        token = server.new_token("ssrf")
        name = server.dns_name(token)
        resp = _deliver(server, name)
        # Response: cùng txid, flags 0x8180, QDCOUNT=1, ANCOUNT=1.
        txid, flags, qd, an, _ns, _ar = struct.unpack(">HHHHHH", resp[:12])
        assert txid == 0x1234
        assert flags == 0x8180
        assert (qd, an) == (1, 1)
        hits = server.wait_for_hit(token, timeout=2.0)
        assert len(hits) == 1
        assert hits[0]["qname"] == name
        assert hits[0]["qtype"] == 1
    finally:
        server.stop()


def test_dns_server_ignores_other_domains() -> None:
    server = DNSCallbackServer(host="127.0.0.1", port=0, domain="oob.pbl6.lab")
    server.start()
    try:
        token = server.new_token("ssrf")
        fake_other = _FakeSocket()
        server._handle(_dns_query_packet("abc123.other-domain.example"), ("127.0.0.1", 53535), fake_other)  # noqa: SLF001
        fake_root = _FakeSocket()
        server._handle(_dns_query_packet("oob.pbl6.lab"), ("127.0.0.1", 53535), fake_root)  # noqa: SLF001
        time.sleep(0.1)
        assert fake_other.sent == []
        assert fake_root.sent == []
        assert server.hits(token) == []
    finally:
        server.stop()


def test_dns_token_is_label_safe() -> None:
    server = DNSCallbackServer(host="127.0.0.1", port=0, domain="oob.pbl6.lab")
    for _ in range(20):
        token = server.new_token("SSRF_Test")
        assert all(ch.isalnum() or ch == "-" for ch in token), token
        assert len(token) <= 63
        assert server.dns_name(token).endswith(".oob.pbl6.lab")


def test_dns_payload_builder() -> None:
    assert build_dns_oob_payload("SSRF", "abc.oob.pbl6.lab") == "http://abc.oob.pbl6.lab/"
    xxe = build_dns_oob_payload("XXE", "abc.oob.pbl6.lab")
    assert "abc.oob.pbl6.lab" in xxe and xxe.startswith("<!ENTITY")
    assert build_dns_oob_payload("SQL_INJECTION", "abc.oob.pbl6.lab") == "abc.oob.pbl6.lab"


def test_dns_servers_are_independent() -> None:
    a = DNSCallbackServer(host="127.0.0.1", port=0, domain="a.oob.lab")
    b = DNSCallbackServer(host="127.0.0.1", port=0, domain="b.oob.lab")
    a.start()
    b.start()
    try:
        token_a = a.new_token("ssrf")
        _deliver(a, a.dns_name(token_a))
        assert len(a.wait_for_hit(token_a, timeout=2.0)) == 1
        assert b.hits(token_a) == []
    finally:
        a.stop()
        b.stop()


def test_runner_dns_oob_report_field(tmp_path: Path) -> None:
    report = run_campaign(
        mode="ai_agent", campaign="ssrf", dry_run=True, quiet=True,
        output=tmp_path / "report.json",
        oob_dns_domain="oob.pbl6.lab", oob_dns_port=15353,
    )
    assert report["oob_dns"] == {"domain": "oob.pbl6.lab", "port": 15353, "host": "127.0.0.1"}
    # Dry-run: probe DNS bị bỏ qua (dns_server không khởi động) nhưng key có mặt.
    assert all("dns_oob" in r for r in report["results"])
    assert all(r["dns_oob"] is None for r in report["results"])


def test_dns_listener_survives_malformed_packets() -> None:
    server = DNSCallbackServer(host="127.0.0.1", port=0, domain="oob.pbl6.lab")
    server.start()
    try:
        fake = _FakeSocket()
        for junk in (b"", b"\x00\x01", b"garbagegarbagegarbage"):
            server._handle(junk, ("127.0.0.1", 53535), fake)  # noqa: SLF001
        time.sleep(0.2)
        # Listener vẫn sống: query thật sau đó vẫn được ghi nhận.
        token = server.new_token("ssrf")
        _deliver(server, server.dns_name(token))
        assert len(server.wait_for_hit(token, timeout=2.0)) == 1
    finally:
        server.stop()


def test_dns_real_udp_roundtrip() -> None:
    """Đường UDP thật end-to-end — skip trên VM chặn sendto (chạy được trên Windows)."""
    server = DNSCallbackServer(host="127.0.0.1", port=0, domain="oob.pbl6.lab")
    server.start()
    try:
        token = server.new_token("ssrf")
        try:
            _send_query(server.port, server.dns_name(token))
        except PermissionError:
            pytest.skip("VM chặn sendto UDP — test logic đã cover bằng _deliver")
        assert len(server.wait_for_hit(token, timeout=2.0)) == 1
    finally:
        server.stop()


def test_dns_real_query_recorded_via_dig() -> None:
    """Listener ghi nhận query DNS thật (qua `dig`).

    Trên VM này sendto UDP từ Python bị chặn (PermissionError) nên
    test_dns_real_udp_roundtrip phải skip — nhưng `dig` gửi được query
    tới listener và listener ghi nhận hit. Với DNS OOB, chỉ phía ghi
    nhận mới quan trọng (runner chờ hit, không cần câu trả lời DNS);
    `dig` sẽ timeout vì listener không trả lời được (sendto từ Python
    cũng bị chặn) — test chỉ assert phía ghi nhận, bỏ qua exit code
    và output của dig. Skip khi không có `dig` trên máy.
    """
    dig = shutil.which("dig")
    if dig is None:
        pytest.skip("không có dig trên máy")
    server = DNSCallbackServer(host="127.0.0.1", port=0, domain="oob.pbl6.lab")
    server.start()
    try:
        token = server.new_token("ssrf")
        subprocess.run(
            [dig, "@127.0.0.1", "-p", str(server.port), server.dns_name(token), "+time=2", "+tries=1"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15,
        )
        assert len(server.wait_for_hit(token, timeout=5.0)) >= 1
    finally:
        server.stop()


def test_dns_ignores_unminted_tokens_and_caps_hits_per_token() -> None:
    server = DNSCallbackServer(host="127.0.0.1", port=0, domain="oob.pbl6.lab")
    unminted_sock = _FakeSocket()
    server._handle(_dns_query_packet("stray-token.oob.pbl6.lab"), ("127.0.0.1", 53535), unminted_sock)  # noqa: SLF001
    assert unminted_sock.sent == []

    token = server.new_token("ssrf")
    valid_sock = _FakeSocket()
    for _ in range(server.MAX_HITS_PER_TOKEN + 3):
        server._handle(_dns_query_packet(server.dns_name(token)), ("127.0.0.1", 53535), valid_sock)  # noqa: SLF001
    assert len(server.hits(token)) == server.MAX_HITS_PER_TOKEN

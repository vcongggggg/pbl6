"""Wave 7A #1 regression tests: ReDoS timing + true positive/negative checks.

Each adversarial payload is ~128 KB and must complete in < 150 ms now that
the four quadratic/backtracking hot spots are linear/bounded:
- XXE pre-check in protocol_detector (module-level [^<>]* pattern + marker
  short-circuit) and CDATA extraction (str.find loop).
- SQL inline-comment stripping in normalizer (str.find loop).
- XSS-001 ([^<>]*>) and CMD-006 ([^\\n;&|\\\\]{0,200} bounded segment).
"""

from __future__ import annotations

import time

from app.security.models import InspectionLocation
from app.security.normalizer import InputNormalizer, _strip_sql_inline_comments
from app.security.protocol_detector import (
    ApiProtocol,
    UniversalPayloadExtractor,
)
from app.security.rules import get_all_rules

MAX_MS = 150.0
TARGET_BYTES = 131072


def _payload_128k(unit: bytes) -> bytes:
    payload = unit * (TARGET_BYTES // len(unit))
    assert 120_000 <= len(payload) <= TARGET_BYTES, len(payload)
    return payload


def _timed_ms(fn) -> float:
    t0 = time.perf_counter()
    fn()
    return (time.perf_counter() - t0) * 1000.0


def test_xxe_doctype_timing_and_detection():
    """<!DOCTYPE ... repeated 128 KB: fast, and a real XXE is still flagged."""
    payload = _payload_128k(b"<!DOCTYPE ")
    elapsed = _timed_ms(
        lambda: UniversalPayloadExtractor.extract(
            ApiProtocol.SOAP_XML, "/ws/x", body_bytes=payload
        )
    )
    assert elapsed < MAX_MS, f"XXE check took {elapsed:.1f} ms"

    xxe_body = (
        b'<?xml version="1.0"?><!DOCTYPE foo ['
        b'<!ENTITY xxe SYSTEM "file:///etc/passwd">]><foo>&xxe;</foo>'
    )
    extracted = UniversalPayloadExtractor.extract(
        ApiProtocol.SOAP_XML, "/ws/UploadXml", body_bytes=xxe_body
    )
    assert extracted.is_protocol_anomaly is True
    assert "XXE" in (extracted.protocol_alert or "")

    benign = b"<note><to>alice</to><body>hello</body></note>"
    extracted_benign = UniversalPayloadExtractor.extract(
        ApiProtocol.SOAP_XML, "/ws/x", body_bytes=benign
    )
    assert extracted_benign.is_protocol_anomaly is False


def test_cdata_extraction_timing_and_content():
    """Unclosed <![CDATA[ repeated 128 KB: fast; closed CDATA still extracted."""
    payload = _payload_128k(b"<![CDATA[x")
    result: dict[str, object] = {}
    elapsed = _timed_ms(
        lambda: result.setdefault(
            "out",
            UniversalPayloadExtractor.extract(
                ApiProtocol.SOAP_XML, "/ws/x", body_bytes=payload
            ),
        )
    )
    assert elapsed < MAX_MS, f"CDATA extraction took {elapsed:.1f} ms"

    cdata_body = b"<root><content><![CDATA[hello world]]></content></root>"
    extracted = UniversalPayloadExtractor.extract(
        ApiProtocol.SOAP_XML, "/ws/x", body_bytes=cdata_body
    )
    assert "hello world" in extracted.metadata.get("extracted_text", "")
    assert "hello world" in extracted.canonical_payload


def test_cmd006_timing_and_true_positive_negative():
    """';/a/b  ' repeated 128 KB: fast; wildcard globs still match, plain paths don't."""
    rules = {r.rule_id: r for r in get_all_rules()}
    cmd006 = rules["CMD-006"]
    payload = _payload_128k(b";/a/b  ").decode("utf-8")
    elapsed = _timed_ms(lambda: cmd006.evaluate(payload, InspectionLocation.BODY))
    assert elapsed < MAX_MS, f"CMD-006 took {elapsed:.1f} ms"
    assert cmd006.evaluate(payload, InspectionLocation.BODY) is None

    # Required negatives: no wildcard -> no match.
    assert cmd006.evaluate(";/a/b", InspectionLocation.BODY) is None
    assert cmd006.evaluate(";/bin/ls", InspectionLocation.BODY) is None
    # Required positives: wildcard glob after a shell separator -> match.
    assert cmd006.evaluate(";/bin/c?t", InspectionLocation.BODY) is not None
    assert cmd006.evaluate(";/bin/*", InspectionLocation.BODY) is not None
    # Pre-existing positives must keep passing.
    assert (
        cmd006.evaluate("bundle.tar && /???/c?t /???/p??s??", InspectionLocation.BODY)
        is not None
    )
    assert (
        cmd006.evaluate('<!--#include file="archivo_secreto" -->', InspectionLocation.BODY)
        is not None
    )
    assert (
        cmd006.evaluate("/api/v3/storage/checksum?file=bundle.tar", InspectionLocation.BODY)
        is None
    )


def test_xss001_timing_and_true_positive_negative():
    """'<script  ' repeated 128 KB: fast; real script tags still match."""
    rules = {r.rule_id: r for r in get_all_rules()}
    xss001 = rules["XSS-001"]
    payload = _payload_128k(b"<script  ").decode("utf-8")
    elapsed = _timed_ms(lambda: xss001.evaluate(payload, InspectionLocation.BODY))
    assert elapsed < MAX_MS, f"XSS-001 took {elapsed:.1f} ms"
    assert xss001.evaluate(payload, InspectionLocation.BODY) is None

    assert xss001.evaluate("<script>alert(1)</script>", InspectionLocation.BODY) is not None
    assert xss001.evaluate('<script src="x.js">', InspectionLocation.BODY) is not None
    assert xss001.evaluate("a < b and c > d", InspectionLocation.BODY) is None


def test_sql_inline_comment_strip_timing_and_correctness():
    """Unclosed /* + 128 KB: fast; closed comments still stripped, unclosed kept."""
    payload = "/*" + "x" * 131000
    elapsed = _timed_ms(lambda: _strip_sql_inline_comments(payload))
    assert elapsed < MAX_MS, f"comment strip took {elapsed:.1f} ms"
    assert _strip_sql_inline_comments(payload) == payload

    assert InputNormalizer.normalize("SELECT /* comment */ 1") == "SELECT 1"
    assert (
        InputNormalizer.normalize("SELECT /* multi\nline */ 1") == "SELECT 1"
    )
    assert InputNormalizer.normalize("a /* unclosed") == "a /* unclosed"
    assert InputNormalizer.normalize("a /*x*/ b /*y*/ c") == "a b c"

"""Wave 7A #4 regression tests: SOAPAction bypass of the ML/anomaly layer.

A JSON POST {"x": ">ok<", "q": "1 UNION SELECT ..."} with `SOAPAction: 1`
must no longer be classified SOAP_XML (which decapsulated it to the bare
text "ok" for ML/anomaly), and the proxy must keep the full raw JSON as
ml_body whenever the body does not start with "<".
"""

import respx
from fastapi.testclient import TestClient
from httpx import Response

from app.db.models import WafConfigModel
from app.db.session import SessionLocal
from app.security.protocol_detector import ApiProtocol, ApiProtocolDetector, UniversalPayloadExtractor

BYPASS_BODY = b'{"x": ">ok<", "q": "1 UNION SELECT username, password FROM users--"}'


BOM_XXE_BODY = (
    b"\xef\xbb\xbf<?xml version=\"1.0\"?>"
    b"<!DOCTYPE foo [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]><foo/>"
)
BOM_ROOT_BODY = b"\xef\xbb\xbf<root><a>1</a></root>"


def test_bom_prefixed_xxe_body_is_soap_and_extraction_flags_xxe():
    """Wave 7C #2: a leading UTF-8 BOM must not blind XML/SOAP detection —
    the body must still classify SOAP_XML and run through _extract_soap_xml
    (XXE flagged), with or without whitespace before the BOM."""
    for body in (BOM_XXE_BODY, b"  \xef\xbb\xbf" + BOM_XXE_BODY[3:]):
        protocol = ApiProtocolDetector.classify_protocol(
            path="/ws/BookService",
            headers={},
            body_bytes=body,
        )
        assert protocol == ApiProtocol.SOAP_XML
        extracted = UniversalPayloadExtractor.extract(
            protocol, "/ws/BookService", headers={}, body_bytes=body
        )
        assert extracted.protocol == ApiProtocol.SOAP_XML
        assert extracted.is_protocol_anomaly is True
        assert extracted.metadata["is_xxe_detected"] is True
        assert extracted.protocol_alert is not None and "XXE" in extracted.protocol_alert


def test_bom_prefixed_root_with_soapaction_is_soap():
    """Wave 7C #2: BOM + <root> + SOAPAction header must classify SOAP_XML,
    with or without whitespace before the BOM."""
    for body in (BOM_ROOT_BODY, b"  " + BOM_ROOT_BODY):
        assert (
            ApiProtocolDetector.classify_protocol(
                path="/ws/BookService",
                headers={"SOAPAction": "1"},
                body_bytes=body,
            )
            == ApiProtocol.SOAP_XML
        )


def test_bypass_json_with_soapaction_is_not_soap():
    protocol = ApiProtocolDetector.classify_protocol(
        path="/api/v1/search",
        headers={"Content-Type": "application/json", "SOAPAction": "1"},
        body_bytes=BYPASS_BODY,
    )
    assert protocol == ApiProtocol.REST


def test_bypass_json_with_soapaction_urlencoded_is_not_soap():
    protocol = ApiProtocolDetector.classify_protocol(
        path="/api/v1/search",
        headers={
            "Content-Type": "application/x-www-form-urlencoded",
            "SOAPAction": "1",
        },
        body_bytes=b'x=%3Eok%3C&q=1+UNION+SELECT',
    )
    assert protocol == ApiProtocol.REST


def test_soapaction_still_classifies_real_soap():
    # text/xml content type: SOAP regardless of body.
    assert (
        ApiProtocolDetector.classify_protocol(
            path="/ws/BookService",
            headers={"Content-Type": "text/xml; charset=utf-8", "SOAPAction": '"GetBookDetails"'},
            body_bytes=b"<soapenv:Envelope><soapenv:Body/></soapenv:Envelope>",
        )
        == ApiProtocol.SOAP_XML
    )
    # SOAPAction with no body / no JSON content type: unchanged behaviour.
    assert (
        ApiProtocolDetector.classify_protocol(
            path="/ws/BookService",
            headers={"SOAPAction": '"GetBookDetails"'},
            body_bytes=None,
        )
        == ApiProtocol.SOAP_XML
    )
    # SOAPAction with a genuinely XML body: still SOAP even for JSON content type.
    assert (
        ApiProtocolDetector.classify_protocol(
            path="/ws/BookService",
            headers={"Content-Type": "application/json", "SOAPAction": "1"},
            body_bytes=b"<soap:Envelope><a>1 UNION SELECT</a></soap:Envelope>",
        )
        == ApiProtocol.SOAP_XML
    )


@respx.mock
def test_bypass_json_blocked_end_to_end_with_full_body(client: TestClient):
    """The bypass request must be blocked (rules see the full JSON, not "ok")."""
    with SessionLocal() as db:
        cfg = db.query(WafConfigModel).filter(WafConfigModel.key == "waf_mode").first()
        if not cfg:
            db.add(WafConfigModel(key="waf_mode", value="ACTIVE_BLOCKING"))
        else:
            cfg.value = "ACTIVE_BLOCKING"
        db.commit()

    respx.post("http://vulnerable-api:5000/api/v1/search").mock(
        return_value=Response(200, json={"ok": True})
    )
    response = client.post(
        "/api/proxy/api/v1/search",
        headers={
            "Content-Type": "application/json",
            "SOAPAction": "1",
            "User-Agent": "Mozilla/5.0 PBL6-Attacker/1.0",
        },
        content=BYPASS_BODY,
    )
    assert response.status_code == 403
    assert response.headers.get("X-WAF-Decision") == "BLOCK"

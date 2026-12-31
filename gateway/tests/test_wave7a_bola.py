"""Wave 7A #5 regression tests: BOLA on nested multi-ID paths & case variation."""

from __future__ import annotations

from app.security.bola_detector import BOLADetector, extract_resource_object_id


def test_nested_idor_distinct_ids_grow():
    detector = BOLADetector(enumeration_threshold=4)
    results = [
        detector.inspect(
            "10.0.0.1", f"/api/v1/users/1/orders/{oid}",
            session_id="s1",
        )
        for oid in range(101, 109)
    ]
    assert [r.distinct_ids_in_window for r in results[:3]] == [1, 2, 3]
    assert results[2].is_bola is False
    assert results[3].is_bola is True  # 4th distinct id hits the threshold
    assert results[3].rule_match is not None
    assert results[3].rule_match.rule_id == "BOLA-002"
    assert results[-1].distinct_ids_in_window == 8
    assert results[-1].resource_template == "/api/v1/users/{id}/orders/{id}"
    assert results[-1].object_id == "108"


def test_nested_sentinel_zero_triggers_bola001():
    detector = BOLADetector()
    res = detector.inspect("10.0.0.1", "/api/v1/users/1/orders/0", session_id="s1")
    assert res.is_bola is True
    assert res.rule_match is not None
    assert res.rule_match.rule_id == "BOLA-001"
    assert res.object_id == "0"

    # Sentinel in a non-final segment must trigger too.
    res2 = detector.inspect("10.0.0.2", "/api/v1/users/0/orders/5", session_id="s2")
    assert res2.is_bola is True
    assert res2.rule_match is not None
    assert res2.rule_match.rule_id == "BOLA-001"


def test_flat_sentinel_still_triggers():
    detector = BOLADetector()
    res = detector.inspect("10.0.0.1", "/orders/0", session_id="s1")
    assert res.is_bola is True
    assert res.rule_match is not None
    assert res.rule_match.rule_id == "BOLA-001"
    res_neg = detector.inspect("10.0.0.1", "/orders/-1", session_id="s1")
    assert res_neg.is_bola is True


def test_case_variation_shares_one_bucket():
    assert extract_resource_object_id("/orders/1") == ("/orders/{id}", "1")
    assert extract_resource_object_id("/Orders/2") == ("/orders/{id}", "2")
    assert extract_resource_object_id("/oRders/3") == ("/orders/{id}", "3")

    detector = BOLADetector(enumeration_threshold=4)
    detector.inspect("10.0.0.1", "/orders/1", session_id="s1")
    detector.inspect("10.0.0.1", "/Orders/2", session_id="s1")
    detector.inspect("10.0.0.1", "/oRders/3", session_id="s1")
    res = detector.inspect("10.0.0.1", "/ORDERS/4", session_id="s1")
    assert res.is_bola is True  # 4 distinct ids in the SAME lowercased bucket
    assert res.distinct_ids_in_window == 4
    assert res.resource_template == "/orders/{id}"


def test_nested_uuid_and_public_catalog():
    assert extract_resource_object_id(
        "/api/v1/users/11111111-1111-1111-1111-111111111111/orders/"
        "22222222-2222-2222-2222-222222222222"
    ) == (
        "/api/v1/users/{id}/orders/{id}",
        "22222222-2222-2222-2222-222222222222",
    )
    # Public catalog collections are not tracked.
    assert extract_resource_object_id("/api/v1/books/123") is None
    assert extract_resource_object_id("/api/v1/users/1") == (
        "/api/v1/users/{id}",
        "1",
    )

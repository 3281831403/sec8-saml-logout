"""Public smoke tests for SAML single logout."""

from __future__ import annotations

import hashlib
import hmac
import json

import pytest

from samlout import (
    check_message,
    digest_event,
    parse_message,
    process,
    session_status,
    verify_signature,
)


def canonical(value):
    return "|".join(
        (
            str(value.get("id")),
            str(value.get("type")),
            str(value.get("issuer")),
            str(value.get("destination")),
            str(value.get("not_on_or_after")),
            ",".join(sorted(value.get("session_indexes", ()))),
        )
    )


def signed(value):
    body = dict(value)
    body["key"] = "k1"
    body["signature"] = hmac.new(
        b"secret", canonical(body).encode("utf-8"), hashlib.sha256
    ).hexdigest()
    return body


def request(**overrides):
    value = {
        "type": "LogoutRequest",
        "id": "r-1",
        "issuer": "https://idp.example.test",
        "destination": "https://sp.example.test/slo",
        "session_indexes": ["s1", "s2"],
        "not_on_or_after": 1100,
        "audiences": ["sp-entity"],
    }
    value.update(overrides)
    return signed(value)


def response(**overrides):
    value = {
        "type": "LogoutResponse",
        "id": "p-1",
        "issuer": "https://idp.example.test",
        "destination": "https://sp.example.test/slo",
        "session_indexes": [],
        "not_on_or_after": 1100,
        "audiences": ["sp-entity"],
        "in_response_to": "r-1",
    }
    value.update(overrides)
    return signed(value)


def policy(**overrides):
    value = {
        "endpoint": "https://sp.example.test/slo",
        "issuers": ["https://idp.example.test"],
        "audience": "sp-entity",
        "now": 1000,
        "keys": {"k1": "secret"},
    }
    value.update(overrides)
    return value


def test_request_needs_a_session_index():
    assert parse_message(request())["session_indexes"] == ["s1", "s2"]
    with pytest.raises(ValueError):
        parse_message(request(session_indexes=[]))
    with pytest.raises(ValueError):
        parse_message(request(type="LogoutRequest", issuer=""))
    assert parse_message(response())["session_indexes"] == []


def test_destination_and_audience():
    assert check_message(parse_message(request()), policy())["ok"] is True
    slash = parse_message(request(destination="https://sp.example.test/slo/"))
    assert check_message(slash, policy())["ok"] is True
    wrong = parse_message(request(destination="https://other.example.test/slo"))
    assert check_message(wrong, policy())["reason"] == "destination"
    second = parse_message(request(audiences=["other", "sp-entity"]))
    assert check_message(second, policy())["ok"] is True


def test_freshness_boundary():
    at_edge = parse_message(request(not_on_or_after=1000))
    assert check_message(at_edge, policy())["reason"] == "expired"
    fresh = parse_message(request(not_on_or_after=1001))
    assert check_message(fresh, policy())["ok"] is True


def test_signature_covers_sorted_session_indexes():
    shuffled = parse_message(request(session_indexes=["s2", "s1"]))
    assert verify_signature(shuffled, policy()["keys"])["ok"] is True
    tampered = dict(shuffled)
    tampered["signature"] = "00" * 32
    assert verify_signature(tampered, policy()["keys"])["reason"] == "signature"


def test_process_completes_the_logout():
    state = {}
    assert process(request(), policy(), state)["status"] == "pending"
    done = process(response(), policy(), state)
    assert done["status"] == "complete"
    assert state["pending"] == {}
    assert session_status(state, "s1")["terminated"] is True
    manual = hashlib.sha256(
        json.dumps(
            {"id": "p-1", "type": "LogoutResponse", "outcome": "complete"},
            sort_keys=True,
            separators=(",", ":"),
        ).encode()
    ).hexdigest()[:32]
    assert done["digest"] == manual
    assert state["stats"] == {"requests": 1, "responses": 1, "refused": 0}
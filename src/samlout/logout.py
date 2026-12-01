"""SAML 2.0 single logout: message checks and the logout state machine.

A service provider sends a signed LogoutRequest naming the session indexes it
wants terminated. The identity provider checks the destination, issuer,
audience and freshness of every message, verifies the signature over a
canonical form whose session indexes are de-duplicated and sorted, records the request as
pending and only terminates the sessions when the matching LogoutResponse
arrives. Replayed messages, mismatched providers and stale messages are refused
without touching the session table.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from collections.abc import Mapping

MAX_SESSIONS = 8


def _fail(reason):
    return {"ok": False, "reason": reason, "status": "refused", "digest": None}


def parse_message(value):
    """Parse and normalise one logout message."""
    if not isinstance(value, Mapping):
        raise ValueError("message must be a mapping")
    kind = value.get("type")
    if kind not in ("LogoutRequest", "LogoutResponse"):
        raise ValueError("message type must be a logout message")
    msg_id = value.get("id")
    if not isinstance(msg_id, str) or not msg_id:
        raise ValueError("message needs an id")
    issuer = value.get("issuer")
    if not isinstance(issuer, str) or not issuer:
        raise ValueError("message needs an issuer")
    destination = value.get("destination")
    if not isinstance(destination, str) or not destination:
        raise ValueError("message needs a destination")
    sessions = value.get("session_indexes", [])
    if not isinstance(sessions, (list, tuple)):
        raise ValueError("session indexes must be a sequence")
    if kind == "LogoutRequest" and not sessions:
        raise ValueError("a logout request needs a session index")
    if len(sessions) > MAX_SESSIONS:
        raise ValueError("too many session indexes")
    for item in sessions:
        if not isinstance(item, str) or not item:
            raise ValueError("session indexes must be non-empty strings")
    not_on_or_after = value.get("not_on_or_after")
    if isinstance(not_on_or_after, bool) or not isinstance(not_on_or_after, int):
        raise ValueError("not_on_or_after must be an integer")
    audiences = value.get("audiences", [])
    if not isinstance(audiences, (list, tuple)) or not audiences:
        raise ValueError("message needs an audience")
    return {
        "type": kind,
        "id": msg_id,
        "issuer": issuer,
        "destination": destination,
        "session_indexes": list(sessions),
        "not_on_or_after": not_on_or_after,
        "audiences": list(audiences),
        "in_response_to": value.get("in_response_to"),
        "relay_state": value.get("relay_state"),
        "status": value.get("status"),
        "key": value.get("key"),
        "signature": value.get("signature"),
    }


def check_message(message, policy):
    """Check destination, issuer, audience and freshness of one message."""
    if not isinstance(message, Mapping) or not isinstance(policy, Mapping):
        raise ValueError("message and policy must be mappings")
    endpoint = policy.get("endpoint")
    if not isinstance(endpoint, str) or not endpoint:
        raise ValueError("policy needs an endpoint")
    destination = str(message.get("destination", ""))
    # Fold trailing slashes on both sides before the verbatim comparison.
    if destination.rstrip("/") != endpoint.rstrip("/"):
        return {"ok": False, "reason": "destination"}
    issuers = policy.get("issuers", ())
    if not isinstance(issuers, (list, tuple)):
        raise ValueError("policy issuers must be a sequence")
    if message.get("issuer") not in issuers:
        return {"ok": False, "reason": "issuer"}
    audiences = message.get("audiences", ())
    policy_audience = policy.get("audience")
    # The policy audience may match any entry; position is irrelevant and a
    # non-array / empty audience never matches.
    if not isinstance(audiences, (list, tuple)) or policy_audience not in audiences:
        return {"ok": False, "reason": "audience"}
    now = policy.get("now", 0)
    if isinstance(now, bool) or not isinstance(now, int):
        raise ValueError("policy now must be an integer")
    # not_on_or_after is the closed upper bound: equality with now is already
    # expired, so validity requires the expiry to be strictly greater than now.
    if message.get("not_on_or_after") <= now:
        return {"ok": False, "reason": "expired"}
    return {"ok": True, "reason": None}


def canonical_message(message):
    """Return the canonical signing form of one parsed message."""
    if not isinstance(message, Mapping):
        raise ValueError("message must be a mapping")
    return "|".join(
        (
            str(message.get("id")),
            str(message.get("type")),
            str(message.get("issuer")),
            str(message.get("destination")),
            str(message.get("not_on_or_after")),
            # Session indexes are de-duplicated and sorted before joining.
            ",".join(sorted(set(message.get("session_indexes", ())))),
        )
    )


def verify_signature(message, keys):
    """Verify the HMAC over the canonical form of one message."""
    if not isinstance(message, Mapping):
        raise ValueError("message must be a mapping")
    if not isinstance(keys, Mapping):
        raise ValueError("keys must be a mapping")
    name = message.get("key")
    if not isinstance(name, str) or name not in keys:
        return {"ok": False, "reason": "key"}
    expected = hmac.new(
        str(keys[name]).encode("utf-8"),
        canonical_message(message).encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    given = message.get("signature")
    if not isinstance(given, str) or not hmac.compare_digest(given, expected):
        return {"ok": False, "reason": "signature"}
    return {"ok": True, "reason": None}


def digest_event(record):
    """Fold one logout event into a stable digest."""
    if not isinstance(record, Mapping):
        raise ValueError("record must be a mapping")
    # Compact JSON with keys sorted (no whitespace), then SHA-256 and the
    # first 32 hex characters.
    canonical = json.dumps(dict(record), sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:32]


def session_status(state, index):
    """Report whether a session index has been terminated."""
    if not isinstance(state, Mapping):
        raise ValueError("state must be a mapping")
    terminated = state.get("terminated", {})
    if not isinstance(terminated, Mapping):
        raise ValueError("state terminated table is malformed")
    return {"session": index, "terminated": index in terminated, "sp": terminated.get(index)}


def process(message, policy, state):
    """Run the logout pipeline for one message."""
    if not isinstance(policy, Mapping):
        raise ValueError("policy must be a mapping")
    if not isinstance(state, Mapping):
        raise ValueError("state must be a mapping")
    pending = state.setdefault("pending", {})
    seen = state.setdefault("seen", {})
    terminated = state.setdefault("terminated", {})
    stats = state.setdefault("stats", {"requests": 0, "responses": 0, "refused": 0})
    for table in (pending, seen, terminated, stats):
        if not isinstance(table, dict):
            raise ValueError("session tables are malformed")
    try:
        parsed = parse_message(message)
    except ValueError:
        stats["refused"] += 1
        return _fail("message")
    verdict = verify_signature(parsed, policy.get("keys", {}))
    if not verdict["ok"]:
        stats["refused"] += 1
        return _fail(verdict["reason"])
    checks = check_message(parsed, policy)
    if not checks["ok"]:
        # A check-stage failure is a refusal: only the refusal counter moves.
        stats["refused"] += 1
        return _fail(checks["reason"])
    # Any identifier already seen is a replay, regardless of its prior outcome.
    if parsed["id"] in seen:
        stats["refused"] += 1
        return _fail("replay")
    if parsed["type"] == "LogoutResponse":
        token = parsed["in_response_to"]
        if not isinstance(token, str) or token not in pending:
            stats["refused"] += 1
            return _fail("pending")
        record = pending[token]
        # The response issuer must match the issuer of the request it answers;
        # otherwise the two messages do not belong to the same provider.
        if record["sp"] != parsed["issuer"]:
            stats["refused"] += 1
            return _fail("sp")
        for index in record["sessions"]:
            if index not in terminated:
                terminated[index] = record["sp"]
        # Matching succeeds: remove the pending item and count the response.
        del pending[token]
        stats["responses"] += 1
        outcome = "complete"
    else:
        pending[parsed["id"]] = {
            "sp": parsed["issuer"],
            "sessions": list(parsed["session_indexes"]),
            "relay": parsed.get("relay_state"),
        }
        stats["requests"] += 1
        outcome = "pending"
    seen[parsed["id"]] = outcome
    digest = digest_event({"id": parsed["id"], "type": parsed["type"], "outcome": outcome})
    return {"ok": True, "reason": None, "status": outcome, "digest": digest}
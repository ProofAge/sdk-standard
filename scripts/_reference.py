"""Reference implementations the fixtures are re-derived with. Python standard library only."""
from __future__ import annotations

import hashlib
import hmac
import json
import urllib.parse


def hmac_hex(secret: str, message: bytes) -> str:
    return hmac.new(secret.encode("utf-8"), message, hashlib.sha256).hexdigest()


def webhook_signature(secret: str, timestamp, body: bytes) -> str:
    """HMAC-SHA256 of b"<timestamp>." + body."""
    return hmac_hex(secret, str(timestamp).encode("ascii") + b"." + body)


def canonical_json(body: bytes):
    """The compact, unescaped re-encoding of a JSON body, or None when the body is not JSON.

    This is PHP's json_encode(..., JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE) for portable JSON.
    """
    try:
        value = json.loads(body)
    except ValueError:
        return None
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def _headers(case: dict) -> dict:
    return {k.lower(): v for k, v in case["headers"].items()}


def webhook_failures(case: dict, secret: str, api_key: str, default_tolerance: int) -> set:
    """Every check the request fails, as reason codes. An empty set means valid."""
    headers = _headers(case)
    failures = set()
    signature = headers.get("x-hmac-signature", "")
    timestamp = headers.get("x-timestamp", "")
    client = headers.get("x-auth-client", "")
    if not signature:
        failures.add("MISSING_SIGNATURE")
    if not timestamp:
        failures.add("MISSING_TIMESTAMP")
    if not client:
        failures.add("MISSING_AUTH_CLIENT")
    elif client != api_key:
        failures.add("INVALID_AUTH_CLIENT")
    tolerance = case.get("tolerance", default_tolerance)
    if timestamp and abs(case["now"] - int(timestamp)) > tolerance:
        failures.add("TIMESTAMP_TOO_OLD")
    if signature and timestamp and _via(case, secret) is None:
        failures.add("INVALID_SIGNATURE")
    return failures


def _via(case: dict, secret: str):
    headers = _headers(case)
    signature = headers.get("x-hmac-signature", "")
    timestamp = headers.get("x-timestamp", "")
    body = case["body"].encode("utf-8")
    if hmac.compare_digest(webhook_signature(secret, timestamp, body), signature):
        return "raw"
    canonical = canonical_json(body)
    if canonical is not None and hmac.compare_digest(webhook_signature(secret, timestamp, canonical), signature):
        return "canonical"
    return None


def webhook_via(case: dict, secret: str) -> str:
    """"raw" or "canonical": which bytes the signature of a valid case was made over."""
    via = _via(case, secret)
    if via is None:
        raise ValueError("the signature matches neither the raw body nor its canonical form")
    return via


ERROR_KINDS = ("bad_request", "authentication", "payment_required", "permission", "not_found", "conflict",
               "validation", "rate_limit", "server", "network", "webhook_verification", "base")
_KIND_BY_STATUS = {400: "bad_request", 401: "authentication", 402: "payment_required", 403: "permission",
                   404: "not_found", 409: "conflict", 422: "validation", 429: "rate_limit"}


def error_kind_for_status(status: int) -> str:
    """The error kind of a non-2xx status; 5xx is `server`, anything unlisted is `base`."""
    if status in _KIND_BY_STATUS:
        return _KIND_BY_STATUS[status]
    return "server" if 500 <= status <= 599 else "base"


def parse_error_body(text: str):
    """(code, field errors) of an error body. Not JSON, or not an object, gives (None, {})."""
    try:
        value = json.loads(text)
    except ValueError:
        return None, {}
    if not isinstance(value, dict):
        return None, {}
    nested = value.get("error")
    code = nested.get("code") if isinstance(nested, dict) else value.get("code")
    errors = value.get("errors")
    return (code if isinstance(code, str) else None), (errors if isinstance(errors, dict) else {})


def encode_segment(value: str) -> str:
    """Percent-encode one path segment: everything but A-Z a-z 0-9 - . _ ~ is encoded as UTF-8, upper-case hex."""
    return urllib.parse.quote(value, safe="")


def is_dot_segment(value: str) -> bool:
    return value in (".", "..")

"""Reference implementations the fixtures are re-derived with. Python standard library only."""
from __future__ import annotations

import hashlib
import hmac
import json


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

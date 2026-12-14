"""One check function per fixture file. Each returns a list of error strings."""
from __future__ import annotations

import base64
import hashlib
import json
from typing import Callable

import _reference as ref

HMAC_KINDS = {"json": "hmac.request", "multipart": "hmac.multipart", "timestamped": "hmac.timestamped", "webhook": "hmac.webhook"}


def check_hmac_vectors(data: dict) -> list[str]:
    errors: list[str] = []
    secret = data["secret"]
    for group, kind in HMAC_KINDS.items():
        for vector in data[group]:
            where = "hmac-vectors.json %s %r" % (group, vector.get("name"))
            if vector.get("kind") != kind:
                errors.append("%s: kind is %r, expected %r" % (where, vector.get("kind"), kind))
            if list(vector)[:1] != ["kind"]:
                errors.append("%s: kind is not the first key" % where)
            if group != "webhook":
                if ref.hmac_hex(secret, vector["canonical"].encode()) != vector["expected"]:
                    errors.append("%s: expected is not the HMAC of canonical" % where)
            for file in vector.get("files", []):
                digest = hashlib.sha256(base64.b64decode(file["content_base64"])).hexdigest()
                if digest != file["sha256"]:
                    errors.append("%s: file %r sha256 does not match its content" % (where, file["filename"]))
                elif digest not in vector["canonical"]:
                    errors.append("%s: file hash of %r is missing from canonical" % (where, file["filename"]))
    legacy = {g: {v["name"]: v for v in data[g]} for g in ("json", "multipart")}
    for vector in data["timestamped"]:
        where = "hmac-vectors.json timestamped %r" % vector["name"]
        prefix = vector["timestamp"] + "."
        base = legacy.get(vector["form"], {}).get(vector["name"])
        if not vector["canonical"].startswith(prefix):
            errors.append("%s: canonical does not start with the timestamp and a dot" % where)
        elif base is None or vector["canonical"][len(prefix):] != base["canonical"]:
            errors.append("%s: canonical after the timestamp is not the legacy string" % where)
    for vector in data["webhook"]:
        where = "hmac-vectors.json webhook %r" % vector["name"]
        body = vector["payload"].encode()
        if ref.webhook_signature(secret, vector["timestamp"], body) != vector["expected"]:
            errors.append("%s: expected is not the HMAC of timestamp.payload" % where)
        if "expected_canonical" in vector:
            canonical = ref.canonical_json(body)
            if canonical is None or canonical == body:
                errors.append("%s: canonical re-encoding does not differ from payload" % where)
            elif ref.webhook_signature(secret, vector["timestamp"], canonical) != vector["expected_canonical"]:
                errors.append("%s: expected_canonical is not the HMAC of the re-encoded payload" % where)
    return errors


def check_webhook_vectors(data: dict) -> list[str]:
    errors: list[str] = []
    names = set()
    for case in data["cases"]:
        where = "webhook-vectors.json %r" % case["name"]
        if case["name"] in names:
            errors.append("%s: duplicate name" % where)
        names.add(case["name"])
        if case["kind"] != "webhook.verify":
            if "method" in case["payload"]:
                errors.append("%s: the payload has a method key" % where)
            continue
        expect = case["expect"]
        if "method" in json.loads(case["body"]):
            errors.append("%s: the body has a method key" % where)
        failures = ref.webhook_failures(case, data["secret"], data["api_key"], data["tolerance"])
        if expect["valid"]:
            if failures:
                errors.append("%s: expected valid but fails %s" % (where, sorted(failures)))
                continue
            if "via" not in expect or "event" not in expect or "code" in expect:
                errors.append("%s: a valid case carries via and event, and no code" % where)
            elif ref.webhook_via(case, data["secret"]) != expect["via"]:
                errors.append("%s: via is not %s" % (where, expect["via"]))
        else:
            if "code" not in expect or "via" in expect or "event" in expect:
                errors.append("%s: an invalid case carries a code, and no via or event" % where)
            elif failures != {expect["code"]}:
                errors.append("%s: expected exactly %s but fails %s" % (where, expect["code"], sorted(failures)))
    return errors


def _retry_after(headers: dict):
    for name, value in headers.items():
        if name.lower() == "retry-after":
            return int(value)
    return None


def check_errors(data: dict) -> list[str]:
    errors: list[str] = []
    seen = set()
    for case in data["cases"]:
        where = "errors.json %r" % case["name"]
        if case["name"] in seen:
            errors.append("%s: duplicate name" % where)
        seen.add(case["name"])
        if case["kind"] != "error.response":
            continue
        response, expect = case["response"], case["expect"]
        if expect["error_kind"] != ref.error_kind_for_status(response["status"]):
            errors.append("%s: error_kind %s does not follow status %d" % (where, expect["error_kind"], response["status"]))
        if expect["status"] != response["status"]:
            errors.append("%s: expect.status differs from the response status" % where)
        code, field_errors = ref.parse_error_body(response["body"])
        if expect["code"] != code:
            errors.append("%s: expect.code is %r, the body says %r" % (where, expect["code"], code))
        if "field_errors" in expect and expect["field_errors"] != field_errors:
            errors.append("%s: expect.field_errors differs from the body" % where)
        if expect["error_kind"] == "rate_limit" and "retry_after" not in expect:
            errors.append("%s: a rate_limit case must state retry_after" % where)
        if "retry_after" in expect and expect["retry_after"] != _retry_after(response["headers"]):
            errors.append("%s: retry_after is not the Retry-After header" % where)
        if any(c in json.dumps(case) for c in ("REPLAYED_REQUEST", "TIMESTAMP_OUT_OF_RANGE")):
            errors.append("%s: uses a code several SDKs resend after" % where)
    return errors


CHECKS: dict[str, Callable[[dict], list[str]]] = {
    "hmac-vectors.json": check_hmac_vectors,
    "webhook-vectors.json": check_webhook_vectors,
    "errors.json": check_errors,
}

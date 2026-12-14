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


def _header(headers: dict, name: str):
    for key, value in headers.items():
        if key.lower() == name.lower():
            return value
    return None


RESEND_CODES = ("REPLAYED_REQUEST", "TIMESTAMP_OUT_OF_RANGE")


def _resend_indexes(steps: list, method: str) -> set:
    """Steps that are answered by the one uncounted resend: the first 401 of each resend code, not the last step."""
    found, seen = set(), set()
    for i, step in enumerate(steps[:-1]):
        response = step.get("response")
        if not response or response["status"] != 401:
            continue
        code, _ = ref.parse_error_body(response["body"])
        if code in RESEND_CODES and code not in seen and not (code == "REPLAYED_REQUEST" and method == "GET"):
            seen.add(code)
            found.add(i)
    return found


def _retryable(step: dict, operation: dict, op_name: str, cap: int) -> bool:
    """Whether the standard retries after this step (a resend is handled apart)."""
    idempotent = operation["method"] in ("GET", "HEAD") or (operation["keyed"] and op_name != "erasePersonalData")
    if "success" in step:
        return False
    if "transport" in step:
        return step["transport"] == "not_sent" or idempotent
    response = step["response"]
    status = response["status"]
    retry_after = _header(response["headers"], "Retry-After")
    code, _ = ref.parse_error_body(response["body"])
    if status == 429:
        if code == "REAUTH_RATE_LIMITED":
            return False
        return retry_after is None or (retry_after.isdigit() and int(retry_after) <= cap)
    if status == 409:
        return operation["keyed"] and code == "IDEMPOTENCY_KEY_IN_PROGRESS" and (
            retry_after is None or (retry_after.isdigit() and int(retry_after) <= cap))
    if status == 408 or 500 <= status <= 599:
        return idempotent
    return False


def check_retry(data: dict) -> list[str]:
    """Rules R1 to R9 of the retry fixture; see STANDARD.md."""
    errors: list[str] = []
    defaults = data["defaults"]
    names = set()
    for case in data["cases"]:
        where = "retry.json %r" % case["name"]
        if case["name"] in names:
            errors.append("%s: duplicate name" % where)
        names.add(case["name"])
        steps, expect = case["steps"], case["expect"]
        config = dict(defaults, **case.get("config", {}))
        operation = data["operations"].get(case["operation"])
        if operation is None:
            errors.append("%s: R7: operation %r is not in operations" % (where, case["operation"]))
            continue
        if "idempotency_key" in case and not operation["keyed"]:
            errors.append("%s: R7: idempotency_key on an operation that is not keyed" % where)
        resends = _resend_indexes(steps, operation["method"])
        attempts, waits = expect["attempts"], expect["waits"]
        counted = attempts - len(resends)
        if len(waits) != counted - 1:
            errors.append("%s: R1: %d waits for %d counted attempts (%d requests, %d resends)" % (where, len(waits), counted, attempts, len(resends)))
        if len(steps) != attempts or counted > config["max_attempts"]:
            errors.append("%s: R2: %d steps, %d counted attempts, at most %d allowed" % (where, len(steps), counted, config["max_attempts"]))
        wait_index = 0
        for i, step in enumerate(steps):
            response = step.get("response")
            retry_after = _header(response["headers"], "Retry-After") if response else None
            if retry_after is not None and (not retry_after.isdigit() or int(retry_after) < 1):
                errors.append("%s: R6: Retry-After %r is not a whole number of seconds, at least 1" % (where, retry_after))
            if response and any(c in response["body"] for c in RESEND_CODES):
                code, _ = ref.parse_error_body(response["body"])
                if response["status"] != 401 or code not in RESEND_CODES:
                    errors.append("%s: R6: a resend code appears outside a 401 answer" % where)
                elif code == "TIMESTAMP_OUT_OF_RANGE" and i in resends and _header(response["headers"], "Date") is None:
                    errors.append("%s: R6: a TIMESTAMP_OUT_OF_RANGE answer that starts a resend carries a Date header" % where)
            if i == len(steps) - 1:
                break
            if i in resends:
                continue   # the resend follows at once: no wait is recorded for it
            if wait_index < len(waits):
                honoured = response and response["status"] in (429, 409) and retry_after is not None
                if honoured:
                    wanted = int(retry_after) if retry_after.isdigit() else None
                    if waits[wait_index] != wanted or (wanted is not None and wanted > config["retry_after_cap"]):
                        errors.append("%s: R3: wait %d is %r, expected the Retry-After %r within the cap %d" % (where, wait_index, waits[wait_index], retry_after, config["retry_after_cap"]))
                elif waits[wait_index] != "backoff":
                    errors.append("%s: R3: wait %d is %r, expected \"backoff\"" % (where, wait_index, waits[wait_index]))
            else:
                errors.append("%s: R3: step %d is followed by another step but has no wait" % (where, i))
            wait_index += 1
            if response and response["status"] == 429 and ref.parse_error_body(response["body"])[0] == "REAUTH_RATE_LIMITED":
                errors.append("%s: R8: REAUTH_RATE_LIMITED is raised at once, no request follows it" % where)
            elif not _retryable(step, operation, case["operation"], config["retry_after_cap"]):
                errors.append("%s: R9: step %d is not retried by the standard, yet another request follows" % (where, i))
        last = steps[-1]
        if "success" not in last and counted < config["max_attempts"] and (len(steps) - 1) not in resends:
            if _retryable(last, operation, case["operation"], config["retry_after_cap"]) and _resend_indexes(steps, operation["method"]) == resends:
                errors.append("%s: R9: the last step is retried by the standard and attempts are left, yet the case stops" % where)
        outcome = expect["outcome"]
        if ("success" in last) != (outcome["result"] == "success"):
            errors.append("%s: R4: the outcome does not follow the last step" % where)
        elif outcome["result"] == "error":
            if "transport" in last:
                if outcome["error_kind"] != "network" or outcome["status"] is not None:
                    errors.append("%s: R4: a transport failure ends as network with a null status" % where)
            else:
                response = last["response"]
                if outcome["status"] != response["status"]:
                    errors.append("%s: R4: outcome status %r is not the last status %d" % (where, outcome["status"], response["status"]))
                if outcome["error_kind"] != ref.error_kind_for_status(response["status"]):
                    errors.append("%s: R5: error_kind %s does not follow status %d" % (where, outcome["error_kind"], response["status"]))
                code, _ = ref.parse_error_body(response["body"])
                if outcome["code"] != code:
                    errors.append("%s: R5: code %r, the body says %r" % (where, outcome["code"], code))
                header = _header(response["headers"], "Retry-After")
                if outcome["error_kind"] == "rate_limit":
                    if "retry_after" not in outcome or outcome["retry_after"] != (int(header) if header else None):
                        errors.append("%s: R5: a rate_limit outcome states the Retry-After header or null" % where)
    return errors


def check_pagination(data: dict) -> list[str]:
    errors: list[str] = []
    for case in data["cases"]:
        where = "pagination.json %r" % case["name"]
        ids, requests, seen = [], 0, 0
        take = case["take"]
        for page in case["pages"]:
            requests += 1
            for i in page["ids"]:
                if take is None or len(ids) < take:
                    ids.append(i)
            seen += len(page["ids"])
            if page["next_cursor"] is None or (take is not None and seen >= take):
                break
        if case["expect"]["ids"] != ids:
            errors.append("%s: expect.ids is not the pages cut at take" % where)
        queries = case["expect"]["queries"]
        if len(queries) != requests:
            errors.append("%s: %d queries, %d requests needed" % (where, len(queries), requests))
        for i, query in enumerate(queries):
            wanted = dict(case["params"])
            if i > 0:
                wanted["cursor"] = case["pages"][i - 1]["next_cursor"]
            if query != wanted:
                errors.append("%s: query %d is not the params plus the previous cursor" % (where, i))
        if case["pages"] and case["pages"][-1]["next_cursor"] is not None and take is None:
            errors.append("%s: the last page must end with a null next_cursor" % where)
    return errors


PLAIN_ID = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")
UNRESERVED = PLAIN_ID | set(".~")


def check_path_encoding(data: dict) -> list[str]:
    errors: list[str] = []
    for case in data["cases"]:
        where = "path-encoding.json %r" % case["name"]
        operation = data["operations"].get(case["operation"])
        if operation is None:
            errors.append("%s: unknown operation" % where)
            continue
        for value in case["args"].values():
            for ch in value:
                if not (ch in UNRESERVED or ch in "/ ?#%" or ord(ch) > 127):
                    errors.append("%s: %r is outside the agreed alphabet" % (where, ch))
        expect = case["expect"]
        if expect.get("rejected"):
            if not any(ref.is_dot_segment(v) for v in case["args"].values()):
                errors.append("%s: rejected is only for dot segments" % where)
            continue
        path = operation["template"]
        for name, value in case["args"].items():
            path = path.replace("{" + name + "}", ref.encode_segment(value))
        if expect["path"] != path:
            errors.append("%s: path is %r, the reference encoder gives %r" % (where, expect["path"], path))
        outside = any(ch not in PLAIN_ID for v in case["args"].values() for ch in v)
        if expect["may_reject"] != outside:
            errors.append("%s: may_reject must be %s" % (where, str(outside).lower()))
    return errors


CHECKS: dict[str, Callable[[dict], list[str]]] = {
    "hmac-vectors.json": check_hmac_vectors,
    "webhook-vectors.json": check_webhook_vectors,
    "errors.json": check_errors,
    "retry.json": check_retry,
    "pagination.json": check_pagination,
    "path-encoding.json": check_path_encoding,
}

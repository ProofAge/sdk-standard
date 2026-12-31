import base64
import hashlib
import json
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "scripts"))

import _reference as ref  # noqa: E402


def load(name):
    return json.loads((REPO / "fixtures" / name).read_text(encoding="utf-8"))


GROUPS = {"json": "hmac.request", "multipart": "hmac.multipart", "timestamped": "hmac.timestamped", "webhook": "hmac.webhook"}
RELEASED_WITHOUT_KIND = "b75461b7abb9ca81a12916372de4f8b976d3ddaec01c39b4a8a7ec1a9bd40e6f"


class HmacVectorsTest(unittest.TestCase):
    def test_vectors_equal_the_released_ones_without_kind(self):
        data = load("hmac-vectors.json")
        for group in GROUPS:
            for vector in data[group]:
                del vector["kind"]
        canonical = json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
        self.assertEqual(hashlib.sha256(canonical).hexdigest(), RELEASED_WITHOUT_KIND)

    def test_group_sizes_are_the_ones_the_server_test_expects(self):
        data = load("hmac-vectors.json")
        self.assertEqual([len(data[g]) for g in GROUPS], [6, 6, 12, 3])
        self.assertEqual((data["version"], data["secret"]), (1, "vector-secret-2026"))

    def test_every_vector_has_the_kind_of_its_group(self):
        data = load("hmac-vectors.json")
        for group, kind in GROUPS.items():
            for vector in data[group]:
                self.assertEqual(vector["kind"], kind)
                self.assertEqual(next(iter(vector)), "kind")

    def test_every_expected_is_the_hmac_of_its_canonical_string(self):
        data = load("hmac-vectors.json")
        for group in ("json", "multipart", "timestamped"):
            for vector in data[group]:
                self.assertEqual(ref.hmac_hex(data["secret"], vector["canonical"].encode()), vector["expected"], vector["name"])

    def test_timestamped_canonical_is_the_timestamp_then_the_legacy_string(self):
        data = load("hmac-vectors.json")
        for vector in data["timestamped"]:
            self.assertIsInstance(vector["timestamp"], str)
            prefix = vector["timestamp"] + "."
            self.assertTrue(vector["canonical"].startswith(prefix))
            legacy = [v for v in data[vector["form"]] if v["name"] == vector["name"]]
            self.assertEqual(len(legacy), 1, vector["name"])
            self.assertEqual(vector["canonical"][len(prefix):], legacy[0]["canonical"])

    def test_webhook_expected_is_the_hmac_of_timestamp_dot_payload(self):
        data = load("hmac-vectors.json")
        for vector in data["webhook"]:
            payload = vector["payload"].encode()
            self.assertEqual(ref.webhook_signature(data["secret"], vector["timestamp"], payload), vector["expected"])
            if "expected_canonical" in vector:
                canonical = ref.canonical_json(payload)
                self.assertNotEqual(canonical, payload)
                self.assertEqual(ref.webhook_signature(data["secret"], vector["timestamp"], canonical), vector["expected_canonical"])

    def test_multipart_file_hashes_match_their_content(self):
        data = load("hmac-vectors.json")
        for group in ("multipart", "timestamped"):
            for vector in data[group]:
                for file in vector.get("files", []):
                    digest = hashlib.sha256(base64.b64decode(file["content_base64"])).hexdigest()
                    self.assertEqual(digest, file["sha256"])
                    self.assertIn(digest, vector["canonical"])


if __name__ == "__main__":
    unittest.main()


def walk(value):
    yield value
    if isinstance(value, dict):
        for v in value.values():
            yield from walk(v)
    elif isinstance(value, list):
        for v in value:
            yield from walk(v)


def parse_strict(text):
    """json.loads that reports duplicate keys, floats and huge integers."""
    problems = []

    def pairs(items):
        keys = [k for k, _ in items]
        if len(keys) != len(set(keys)):
            problems.append("duplicate key in " + repr(keys))
        return dict(items)

    def flt(s):
        problems.append("float " + s)
        return float(s)

    value = json.loads(text, object_pairs_hook=pairs, parse_float=flt)
    return value, problems


RE_SERIALISED = "re-serialised body is refused"
DUPLICATED_KEY = "a duplicated key added after signing is refused"


class WebhookVectorsTest(unittest.TestCase):
    def setUp(self):
        self.data = load("webhook-vectors.json")
        self.verify = [c for c in self.data["cases"] if c["kind"] == "webhook.verify"]
        self.sign = [c for c in self.data["cases"] if c["kind"] == "webhook.sign"]

    def failures(self, case):
        return ref.webhook_failures(case, self.data["secret"], self.data["api_key"], self.data["tolerance"])

    def test_header(self):
        self.assertEqual((self.data["version"], self.data["secret"], self.data["api_key"], self.data["tolerance"]),
                         (1, "vector-secret-2026", "vector-api-key-2026", 300))
        self.assertEqual((len(self.verify), len(self.sign)), (29, 3))

    def test_every_verify_case_has_the_verdict_the_reference_verifier_gives(self):
        for case in self.verify:
            valid = self.failures(case) == set()
            self.assertEqual(case["expect"]["valid"], valid, case["name"])

    def test_every_invalid_case_fails_exactly_one_check(self):
        for case in self.verify:
            if not case["expect"]["valid"]:
                self.assertEqual(self.failures(case), {case["expect"]["code"]}, case["name"])

    def test_expected_event_fields_are_the_ones_in_the_body_and_headers(self):
        for case in self.verify:
            if not case["expect"]["valid"]:
                continue
            body = json.loads(case["body"])
            headers = {k.lower(): v for k, v in case["headers"].items()}
            expected = {
                "verification_id": body["verification_id"],
                "event": body.get("event", "status.updated"),
                "status": body["status"],
                "reason": body["reason"],
                "delivery_id": headers.get("x-proofage-webhook-delivery-id"),
            }
            self.assertEqual(case["expect"]["event"], expected, case["name"])

    def test_bodies_use_portable_json(self):
        bodies = [c["body"] for c in self.verify if c["name"] != DUPLICATED_KEY] + [json.dumps(c["payload"]) for c in self.sign]
        for body in bodies:
            value, problems = parse_strict(body)
            self.assertEqual(problems, [], body)
            for node in walk(value):
                if isinstance(node, int) and not isinstance(node, bool):
                    self.assertLessEqual(abs(node), 2 ** 53, body)
                if isinstance(node, dict):
                    self.assertTrue(node, "empty object in " + body)
                    for key in node:
                        self.assertFalse(key.isdigit(), "integer-like key in " + body)
            for ch in body:
                self.assertLessEqual(ord(ch), 0xFFFF, body)
                self.assertNotIn(ch, "  ", body)
                self.assertGreaterEqual(ord(ch), 0x20, body)
            for node in walk(value):
                for ch in (node if isinstance(node, str) else ""):
                    self.assertGreaterEqual(ord(ch), 0x20)
                    self.assertNotIn(ch, "  ")
                    self.assertLessEqual(ord(ch), 0xFFFF)

    def test_the_signature_of_a_re_encoding_is_refused(self):
        cases = {c["name"]: c for c in self.verify}
        for name in (RE_SERIALISED, DUPLICATED_KEY):
            case = cases[name]
            body = case["body"].encode()
            canonical = ref.canonical_json(body)
            self.assertNotEqual(canonical, body, name)
            # The signature is right for the re-encoding, so an SDK with a fallback would accept the case.
            headers = {k.lower(): v for k, v in case["headers"].items()}
            self.assertEqual(ref.webhook_signature(self.data["secret"], headers["x-timestamp"], canonical), headers["x-hmac-signature"], name)
            self.assertEqual(case["expect"], {"valid": False, "code": "INVALID_SIGNATURE"}, name)

    def test_no_payload_has_a_method_key(self):
        bodies = [json.loads(c["body"]) for c in self.verify] + [c["payload"] for c in self.sign]
        bodies += [json.loads(v["payload"]) for v in load("hmac-vectors.json")["webhook"] if v["payload"]]
        for body in bodies:
            self.assertNotIn("method", body)

    def test_window_edges_are_covered(self):
        tolerance = self.data["tolerance"]
        edge_valid = edge_invalid = False
        for case in self.verify:
            if case.get("tolerance") is not None:
                continue
            headers = {k.lower(): v for k, v in case["headers"].items()}
            if "x-timestamp" not in headers:
                continue
            delta = case["now"] - int(headers["x-timestamp"])
            edge_valid |= delta == tolerance and case["expect"]["valid"]
            edge_invalid |= delta == tolerance + 1 and not case["expect"]["valid"]
        self.assertTrue(edge_valid and edge_invalid)

    def test_sign_cases_carry_a_payload_and_a_timestamp(self):
        for case in self.sign:
            self.assertIsInstance(case["payload"], dict)
            self.assertIsInstance(case["timestamp"], int)


class ErrorsTest(unittest.TestCase):
    def setUp(self):
        self.data = load("errors.json")
        self.responses = [c for c in self.data["cases"] if c["kind"] == "error.response"]
        self.transports = [c for c in self.data["cases"] if c["kind"] == "error.transport"]

    def test_header(self):
        self.assertEqual(self.data["operation"], "getVerification")
        self.assertEqual(self.data["args"], {"verification": "0192a3b4-c5d6-7e8f-9a0b-1c2d3e4f5a6b"})
        self.assertEqual((len(self.responses), len(self.transports)), (22, 2))

    def test_error_kind_follows_the_status(self):
        for case in self.responses:
            self.assertEqual(case["expect"]["error_kind"], ref.error_kind_for_status(case["response"]["status"]), case["name"])
            self.assertEqual(case["expect"]["status"], case["response"]["status"], case["name"])

    def test_expected_code_and_field_errors_are_what_the_body_says(self):
        for case in self.responses:
            code, errors = ref.parse_error_body(case["response"]["body"])
            self.assertEqual(case["expect"]["code"], code, case["name"])
            if "field_errors" in case["expect"]:
                self.assertEqual(case["expect"]["field_errors"], errors, case["name"])

    def test_rate_limit_cases_state_retry_after_and_it_is_the_header(self):
        for case in self.responses:
            expect = case["expect"]
            if expect["error_kind"] == "rate_limit":
                self.assertIn("retry_after", expect)
            if "retry_after" in expect:
                header = case["response"]["headers"].get("Retry-After")
                self.assertEqual(expect["retry_after"], int(header) if header else None, case["name"])

    def test_all_four_body_shapes_and_a_non_json_body_are_covered(self):
        shapes = set()
        for case in self.responses:
            body = case["response"]["body"]
            try:
                value = json.loads(body)
            except ValueError:
                shapes.add("not json")
                continue
            if isinstance(value.get("error"), dict):
                shapes.add("nested")
            elif "code" in value:
                shapes.add("flat")
            elif "errors" in value:
                shapes.add("laravel")
            else:
                shapes.add("message")
        self.assertEqual(shapes, {"nested", "flat", "laravel", "message", "not json"})

    def test_every_error_kind_but_webhook_verification_is_covered(self):
        kinds = {c["expect"]["error_kind"] for c in self.data["cases"]}
        self.assertEqual(kinds, {"bad_request", "authentication", "payment_required", "permission", "not_found",
                                 "conflict", "validation", "rate_limit", "server", "network", "base"})

    def test_both_transport_failures_are_covered(self):
        self.assertEqual({c["transport"] for c in self.transports}, {"not_sent", "sent"})

    def test_the_resend_codes_are_not_used(self):
        text = (REPO / "fixtures" / "errors.json").read_text()
        self.assertNotIn("REPLAYED_REQUEST", text)
        self.assertNotIn("TIMESTAMP_OUT_OF_RANGE", text)


import copy  # noqa: E402

import _semantics as sem  # noqa: E402


class RetryTest(unittest.TestCase):
    def setUp(self):
        self.data = load("retry.json")
        self.cases = {c["name"]: c for c in self.data["cases"]}

    def mutated(self, name, fn):
        data = copy.deepcopy(self.data)
        for case in data["cases"]:
            if case["name"] == name:
                fn(case)
        return sem.check_retry(data)

    def test_the_fixture_as_written_is_consistent(self):
        self.assertEqual(sem.check_retry(self.data), [])
        self.assertEqual(len(self.data["cases"]), 41)
        self.assertEqual(self.data["defaults"], {"max_attempts": 3, "retry_after_cap": 60})

    def test_r1_waits_are_one_fewer_than_attempts(self):
        errors = self.mutated("GET is retried after a 5xx", lambda c: c["expect"]["waits"].append("backoff"))
        self.assertTrue(any(e.startswith("R1") or "R1:" in e for e in errors), errors)

    def test_r2_steps_match_attempts_and_stay_within_max(self):
        errors = self.mutated("GET is retried after a 5xx", lambda c: c["steps"].append({"success": True}))
        self.assertTrue(any("R2:" in e for e in errors), errors)
        errors = self.mutated("GET is retried after a 5xx", lambda c: c.update(config={"max_attempts": 1}))
        self.assertTrue(any("R2:" in e for e in errors), errors)

    def test_r3_a_wait_follows_its_step(self):
        errors = self.mutated("GET waits out Retry-After", lambda c: c["expect"]["waits"].__setitem__(0, "backoff"))
        self.assertTrue(any("R3:" in e for e in errors), errors)
        errors = self.mutated("GET is retried after a 5xx", lambda c: c["expect"]["waits"].__setitem__(0, 2))
        self.assertTrue(any("R3:" in e for e in errors), errors)
        errors = self.mutated("Retry-After equal to the cap is waited out", lambda c: c["expect"]["waits"].__setitem__(0, 61))
        self.assertTrue(any("R3:" in e for e in errors), errors)

    def test_r4_the_outcome_follows_the_last_step(self):
        errors = self.mutated("GET is retried after a 5xx", lambda c: c["expect"].update(outcome={"result": "error", "error_kind": "server", "status": 503, "code": None}))
        self.assertTrue(any("R4:" in e for e in errors), errors)
        errors = self.mutated("GET gives up after the last attempt", lambda c: c["expect"]["outcome"].update(status=500))
        self.assertTrue(any("R4:" in e for e in errors), errors)

    def test_r5_the_error_kind_code_and_retry_after_are_derived(self):
        errors = self.mutated("a 404 is not retried", lambda c: c["expect"]["outcome"].update(error_kind="server"))
        self.assertTrue(any("R5:" in e for e in errors), errors)
        errors = self.mutated("a 404 is not retried", lambda c: c["expect"]["outcome"].update(code="X"))
        self.assertTrue(any("R5:" in e for e in errors), errors)
        errors = self.mutated("a 429 on every attempt ends as the rate-limit error", lambda c: c["expect"]["outcome"].pop("retry_after"))
        self.assertTrue(any("R5:" in e for e in errors), errors)

    def test_r6_no_resend_codes_and_whole_second_retry_after(self):
        for case in self.data["cases"]:   # the two resend codes appear only as 401 answers that start a resend
            for step in case["steps"]:
                if "response" in step and ("REPLAYED_REQUEST" in step["response"]["body"] or "TIMESTAMP_OUT_OF_RANGE" in step["response"]["body"]):
                    self.assertEqual(step["response"]["status"], 401)
        errors = self.mutated("GET is retried after a 5xx", lambda c: c["steps"][0]["response"].update(body='{"error":{"code":"REPLAYED_REQUEST","message":"x"}}'))
        self.assertTrue(any("R6:" in e for e in errors), errors)
        errors = self.mutated("GET is retried after a 5xx", lambda c: c["steps"][0]["response"]["headers"].update({"Retry-After": "Wed, 21 Oct 2026 07:28:00 GMT"}))
        self.assertTrue(any("R6:" in e for e in errors), errors)

    def test_r8_a_reauth_limit_is_never_followed_by_another_request(self):
        errors = self.mutated("REAUTH_RATE_LIMITED is raised at once", lambda c: (c["steps"].append({"success": True}), c["expect"].update(attempts=2, waits=["backoff"], outcome={"result": "success"})))
        self.assertTrue(any("R8:" in e for e in errors), errors)

    def test_r9_a_step_is_followed_only_when_the_standard_retries_it(self):
        errors = self.mutated("a 404 is not retried", lambda c: (c["steps"].append({"success": True}), c["expect"].update(attempts=2, waits=["backoff"], outcome={"result": "success"})))
        self.assertTrue(any("R9:" in e for e in errors), errors)
        errors = self.mutated("POST without a key is not retried after a 5xx", lambda c: (c["steps"].append({"success": True}), c["expect"].update(attempts=2, waits=["backoff"], outcome={"result": "success"})))
        self.assertTrue(any("R9:" in e for e in errors), errors)
        errors = self.mutated("GET is retried after a 5xx", lambda c: c.update(config={"max_attempts": 5}) or c.update(steps=c["steps"][:1]) or c["expect"].update(attempts=1, waits=[], outcome={"result": "error", "error_kind": "server", "status": 503, "code": None}))
        self.assertTrue(any("R9:" in e for e in errors), errors)

    def test_a_resend_counts_no_attempt_and_waits_for_nothing(self):
        for name, code in (("a replayed request is signed again and sent once more", "REPLAYED_REQUEST"),
                           ("a timestamp out of range is signed again and sent once more", "TIMESTAMP_OUT_OF_RANGE")):
            case = self.cases[name]
            self.assertEqual(case["config"], {"max_attempts": 1})
            self.assertEqual((case["expect"]["attempts"], case["expect"]["waits"], case["expect"]["outcome"]), (2, [], {"result": "success"}))
            self.assertIn(code, case["steps"][0]["response"]["body"])
        tor = self.cases["a timestamp out of range is signed again and sent once more"]["steps"][0]["response"]
        self.assertIn("Date", tor["headers"])
        errors = self.mutated("a timestamp out of range is signed again and sent once more", lambda c: c["steps"][0]["response"]["headers"].pop("Date"))
        self.assertTrue(any("R6:" in e for e in errors), errors)

    def test_a_timestamp_out_of_range_without_date_is_raised_after_one_request(self):
        case = self.cases["a timestamp out of range without a Date header is raised"]
        self.assertEqual(case["expect"]["attempts"], 1)
        self.assertNotIn("Date", case["steps"][0]["response"]["headers"])
        self.assertEqual(case["expect"]["outcome"]["code"], "TIMESTAMP_OUT_OF_RANGE")

    def test_synthetic_cases_say_so_in_a_note(self):
        for name in ("GET is retried after a 429 without Retry-After", "POST is retried after a 429 without Retry-After",
                     "a timestamp out of range is signed again and sent once more"):
            self.assertIn("Synthetic", self.cases[name]["note"], name)

    def test_a_second_replay_and_a_replayed_get_are_not_resent(self):
        self.assertEqual(self.cases["a second replay is raised, not resent again"]["expect"]["attempts"], 2)
        self.assertEqual(self.cases["a replayed GET is not resent"]["expect"]["attempts"], 1)

    def test_rate_limit_cases_carry_no_x_ratelimit_headers_that_could_disagree(self):
        for case in self.data["cases"]:
            for step in case["steps"]:
                for name in step.get("response", {}).get("headers", {}):
                    self.assertFalse(name.lower().startswith("x-ratelimit"), case["name"])

    def test_new_pins(self):
        n = self.cases
        self.assertEqual(n["GET is retried after a 429 without Retry-After"]["expect"]["waits"], ["backoff"])
        self.assertEqual(n["POST is retried after a 429 without Retry-After"]["expect"]["waits"], ["backoff"])
        self.assertEqual(n["a lower max_attempts stops sooner"]["config"], {"max_attempts": 2})
        self.assertEqual(n["a higher max_attempts keeps going"]["expect"]["attempts"], 5)
        self.assertEqual(n["an erasure waits out a 429 with Retry-After"]["expect"]["waits"], [2])
        self.assertEqual(n["an erasure is retried when the request never left"]["expect"]["attempts"], 2)

    def test_r7_operation_exists_and_key_only_on_keyed_operations(self):
        errors = self.mutated("GET is retried after a 5xx", lambda c: c.update(operation="nope"))
        self.assertTrue(any("R7:" in e for e in errors), errors)
        errors = self.mutated("GET is retried after a 5xx", lambda c: c.update(idempotency_key="k"))
        self.assertTrue(any("R7:" in e for e in errors), errors)

    def test_each_rule_of_the_standard_has_a_case(self):
        n = self.cases
        def outcome(name): return n[name]["expect"]["outcome"]
        def attempts(name): return n[name]["expect"]["attempts"]
        self.assertEqual(attempts("GET is retried after a 5xx"), 2)
        self.assertEqual(attempts("GET is retried after a 408"), 2)
        self.assertEqual(n["GET waits out Retry-After"]["expect"]["waits"], [2])
        self.assertEqual(attempts("GET is retried after a transport failure"), 2)
        self.assertEqual(attempts("POST without a key is not retried after a 5xx"), 1)
        self.assertEqual(attempts("POST without a key is not retried after a request that may have arrived"), 1)
        self.assertEqual(attempts("POST is retried when the request never left"), 2)
        self.assertEqual(n["POST waits out a 429 with Retry-After"]["expect"]["waits"], [3])
        self.assertEqual(attempts("a keyed create is retried after a 5xx with the same key"), 2)
        self.assertEqual(attempts("a keyed create is retried after a request that may have arrived"), 2)
        self.assertEqual(n["a key still in progress waits its Retry-After"]["expect"]["waits"], [1])
        self.assertEqual(attempts("DELETE is not retried after a 5xx"), 1)
        self.assertEqual(attempts("an erasure that is still processing is not retried"), 1)
        self.assertEqual(attempts("a failed erasure is not retried"), 1)
        self.assertEqual(attempts("an erasure that may have arrived is not retried"), 1)
        self.assertEqual(n["Retry-After equal to the cap is waited out"]["expect"]["waits"], [60])
        self.assertEqual(attempts("Retry-After above the cap is raised at once"), 1)
        self.assertEqual(n["a lower cap raises sooner"]["config"], {"retry_after_cap": 5})
        self.assertEqual(n["a higher cap waits longer"]["config"], {"retry_after_cap": 120})
        self.assertEqual(outcome("REAUTH_RATE_LIMITED is raised at once")["code"], "REAUTH_RATE_LIMITED")
        self.assertEqual(n["the caller's key is sent on every attempt"]["idempotency_key"], "order-7781")

    def test_operation_methods_and_paths_are_the_public_ones(self):
        u = "0192a3b4-c5d6-7e8f-9a0b-1c2d3e4f5a6b"
        s = "0199c4b2-7d1e-7a3f-9c0e-5b6a7c8d9e0f"
        got = {k: (v["method"], v["path"], v["keyed"], v["success"]["status"]) for k, v in self.data["operations"].items()}
        self.assertEqual(got, {
            "getVerification": ("GET", "/v1/verifications/" + u, False, 200),
            "createVerification": ("POST", "/v1/verifications", True, 201),
            "submitVerification": ("POST", "/v1/verifications/" + u + "/submit", False, 200),
            "deleteWebhookSubscription": ("DELETE", "/v1/webhook-subscriptions/" + s, False, 204),
            "erasePersonalData": ("DELETE", "/v1/verifications/" + u + "/personal-data", False, 200),
        })

    def test_error_responses_repeat_the_ones_in_errors_json(self):
        errors = {c["name"]: c["response"] for c in load("errors.json")["cases"] if c["kind"] == "error.response"}
        for case in self.data["cases"]:
            for step in case["steps"]:
                if "response" in step and step["response"]["body"].startswith('{"error"'):
                    code, _ = ref.parse_error_body(step["response"]["body"])
                    known = [r for r in errors.values() if ref.parse_error_body(r["body"])[0] == code]
                    if known:
                        self.assertEqual(step["response"]["body"], known[0]["body"], case["name"])


class PaginationTest(unittest.TestCase):
    def setUp(self):
        self.data = load("pagination.json")

    def consumed(self, case):
        ids = []
        for page in case["pages"]:
            for i in page["ids"]:
                if case["take"] is not None and len(ids) >= case["take"]:
                    return ids
                ids.append(i)
        return ids

    def test_header(self):
        self.assertEqual(self.data["operation"], "listVerifications")
        self.assertEqual(len(self.data["cases"]), 7)
        self.assertIn("id", self.data["item_template"])

    def test_yielded_ids_are_the_pages_in_order_cut_at_take(self):
        for case in self.data["cases"]:
            self.assertEqual(case["expect"]["ids"], self.consumed(case), case["name"])

    def test_queries_repeat_the_params_and_add_the_previous_cursor(self):
        for case in self.data["cases"]:
            queries = case["expect"]["queries"]
            for i, query in enumerate(queries):
                expected = dict(case["params"])
                if i > 0:
                    expected["cursor"] = case["pages"][i - 1]["next_cursor"]
                self.assertEqual(query, expected, case["name"])

    def test_no_request_follows_a_null_cursor_or_a_satisfied_take(self):
        for case in self.data["cases"]:
            requests, seen = 0, 0
            for page in case["pages"]:
                requests += 1
                seen += len(page["ids"])
                if page["next_cursor"] is None or (case["take"] is not None and seen >= case["take"]):
                    break
            self.assertEqual(len(case["expect"]["queries"]), requests, case["name"])

    def test_the_item_template_has_the_keys_of_the_spec_example_shape(self):
        for key in ("id", "status", "reason", "created_at"):
            self.assertIn(key, self.data["item_template"])


class PathEncodingTest(unittest.TestCase):
    PLAIN = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")
    UNRESERVED = PLAIN | set(".~")

    def setUp(self):
        self.data = load("path-encoding.json")

    def test_header(self):
        self.assertEqual(self.data["secret"], "vector-secret-2026")
        self.assertEqual(len(self.data["cases"]), 14)
        self.assertEqual({k: (v["method"], v["template"]) for k, v in self.data["operations"].items()}, {
            "getVerification": ("GET", "/v1/verifications/{verification}"),
            "submitVerification": ("POST", "/v1/verifications/{verification}/submit"),
            "downloadVerificationMedia": ("GET", "/v1/verifications/{verification}/media/{media}"),
            "deleteWebhookSubscription": ("DELETE", "/v1/webhook-subscriptions/{subscription}"),
        })

    def test_expected_path_is_the_template_with_reference_encoded_args(self):
        for case in self.data["cases"]:
            expect = case["expect"]
            if "path" not in expect:
                continue
            path = self.data["operations"][case["operation"]]["template"]
            for name, value in case["args"].items():
                path = path.replace("{" + name + "}", ref.encode_segment(value))
            self.assertEqual(expect["path"], path, case["name"])

    def test_path_inputs_stay_inside_the_agreed_alphabet(self):
        for case in self.data["cases"]:
            for value in case["args"].values():
                for ch in value:
                    self.assertTrue(ch in self.UNRESERVED or ch in "/ ?#%" or ord(ch) > 127, (case["name"], ch))

    def test_may_reject_is_true_exactly_when_the_id_leaves_the_plain_alphabet(self):
        for case in self.data["cases"]:
            expect = case["expect"]
            if "path" not in expect:
                continue
            outside = any(ch not in self.PLAIN for v in case["args"].values() for ch in v)
            self.assertEqual(expect["may_reject"], outside, case["name"])

    def test_dot_segments_are_rejected_cases(self):
        rejected = [c for c in self.data["cases"] if c["expect"].get("rejected")]
        self.assertEqual(sorted(c["args"]["verification"] for c in rejected), [".", ".."])
        for case in rejected:
            self.assertTrue(ref.is_dot_segment(case["args"]["verification"]))
            self.assertNotIn("path", case["expect"])

    def test_the_reference_encoder_agrees_with_the_known_answers(self):
        self.assertEqual(ref.encode_segment("a/b c?#%é"), "a%2Fb%20c%3F%23%25%C3%A9")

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
        self.assertEqual((len(self.verify), len(self.sign)), (27, 3))

    def test_every_verify_case_has_the_verdict_the_reference_verifier_gives(self):
        for case in self.verify:
            valid = self.failures(case) == set()
            self.assertEqual(case["expect"]["valid"], valid, case["name"])
            if valid:
                self.assertEqual(case["expect"]["via"], ref.webhook_via(case, self.data["secret"]), case["name"])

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

    def test_fallback_bodies_use_portable_json(self):
        bodies = [c["body"] for c in self.verify] + [json.dumps(c["payload"]) for c in self.sign]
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

    def test_canonical_case_really_differs_from_its_body(self):
        canonical_cases = [c for c in self.verify if c["expect"].get("via") == "canonical"]
        self.assertTrue(canonical_cases)
        for case in canonical_cases:
            self.assertNotEqual(ref.canonical_json(case["body"].encode()), case["body"].encode())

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

"""Opt-in check of the fixtures against a copy of the published openapi.json.

    PROOFAGE_OPENAPI_SRC=/path/to/openapi.json python3 -m unittest tests.test_against_spec -v

Skipped unless the variable points at a file, so the default run stays offline.
"""
import json
import os
import re
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SPEC_PATH = os.environ.get("PROOFAGE_OPENAPI_SRC")

# Documented on the public error handling page rather than in openapi.json (the first five), plus a code made up on purpose.
NOT_IN_THE_SPEC = {"INVALID_SIGNATURE", "INVALID_API_KEY", "WORKSPACE_SUSPENDED", "REPLAYED_REQUEST", "TIMESTAMP_OUT_OF_RANGE",
                   "A_CODE_ADDED_LATER"}


def load(name):
    return json.loads((REPO / "fixtures" / name).read_text(encoding="utf-8"))


@unittest.skipUnless(SPEC_PATH and Path(SPEC_PATH).is_file(), "set PROOFAGE_OPENAPI_SRC to an openapi.json to run")
class AgainstSpecTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = Path(SPEC_PATH).read_text(encoding="utf-8")
        cls.spec = json.loads(cls.text)
        cls.prefix = "/" + cls.spec["servers"][0]["url"].rstrip("/").split("/")[-1]   # "/v1"
        cls.operations = {}
        for path, methods in cls.spec["paths"].items():
            for method, op in methods.items():
                if isinstance(op, dict) and "operationId" in op:
                    cls.operations[op["operationId"]] = (method.upper(), cls.prefix + path)

    def pattern(self, template):
        return re.compile("^" + re.sub(r"\\\{[^}]+\\\}", "[^/]+", re.escape(template)) + "$")

    def test_every_operation_exists_with_that_method_and_path(self):
        checked = 0
        for op, entry in load("retry.json")["operations"].items():
            method, template = self.operations[op]
            self.assertEqual(entry["method"], method, op)
            self.assertRegex(entry["path"], self.pattern(template), op)
            checked += 1
        for op, entry in load("path-encoding.json")["operations"].items():
            self.assertEqual(self.operations[op], (entry["method"], entry["template"]), op)
            checked += 1
        for name in ("errors.json", "pagination.json"):
            self.assertIn(load(name)["operation"], self.operations)
            checked += 1
        self.assertEqual(self.operations["listVerifications"][0], "GET")
        self.assertGreater(checked, 8)

    def test_every_error_code_is_in_the_spec(self):
        bodies = []
        for case in load("errors.json")["cases"]:
            if case["kind"] == "error.response":
                bodies.append(case["response"]["body"])
        for case in load("retry.json")["cases"]:
            for step in case["steps"]:
                if "response" in step:
                    bodies.append(step["response"]["body"])
        codes = set()
        for body in bodies:
            try:
                value = json.loads(body)
            except ValueError:
                continue
            nested = value.get("error")
            code = nested.get("code") if isinstance(nested, dict) else value.get("code")
            if code:
                codes.add(code)
        self.assertGreater(len(codes), 10)
        for code in sorted(codes - NOT_IN_THE_SPEC):
            self.assertIn(code, self.text, code)

    def webhook_bodies(self):
        data = load("webhook-vectors.json")
        for case in data["cases"]:
            if case["kind"] == "webhook.verify":
                yield case, json.loads(case["body"]), set(case["expect"].get("unknown", []))
            else:
                yield case, case["payload"], set()

    def test_every_reason_is_published_or_declared_unknown(self):
        published = {r["code"] for r in self.spec["x-proofage"]["reasons"]}
        seen = 0
        for case, body, unknown in self.webhook_bodies():
            reason = body.get("reason")
            if reason is not None and "reason" not in unknown:
                self.assertIn(reason, published, case["name"])
                seen += 1
            if "reason" in unknown:
                self.assertNotIn(reason, published, case["name"])
        self.assertGreater(seen, 2)

    def test_every_status_is_published_or_declared_unknown(self):
        published = {s["value"] for s in self.spec["x-proofage"]["statuses"]}
        for case, body, unknown in self.webhook_bodies():
            if "status" in unknown:
                self.assertNotIn(body["status"], published, case["name"])
            else:
                self.assertIn(body["status"], published, case["name"])

    def test_webhook_payload_keys_are_in_the_webhook_schema(self):
        schema = self.spec["webhooks"]["verificationDecision"]["post"]["requestBody"]["content"]["application/json"]["schema"]
        properties = set(schema["properties"])
        for case, body, _ in self.webhook_bodies():
            self.assertLessEqual(set(body), properties, case["name"])
        events = set(schema["properties"]["event"]["enum"])
        for case, body, unknown in self.webhook_bodies():
            if "event" not in unknown:
                self.assertIn(body.get("event", "status.updated"), events, case["name"])

    def example(self, path, method, status):
        schema = self.spec["paths"][path][method]["responses"][status]["content"]["application/json"]["schema"]
        return schema["examples"][0]

    def test_success_bodies_and_the_item_template_come_from_the_spec_examples(self):
        operations = load("retry.json")["operations"]
        wanted = {
            "getVerification": ("/verifications/{verification}", "get", "200"),
            "createVerification": ("/verifications", "post", "201"),
            "erasePersonalData": ("/verifications/{verification}/personal-data", "delete", "200"),
        }
        for op, (path, method, status) in wanted.items():
            body = json.loads(operations[op]["success"]["body"])
            self.assertEqual(list(body), list(self.example(path, method, status)), op)
        for op in ("submitVerification", "deleteWebhookSubscription"):
            self.assertEqual(operations[op]["success"]["body"], "")
        template = load("pagination.json")["item_template"]
        self.assertEqual(list(template), list(self.example("/verifications", "get", "200")["data"][0]))


if __name__ == "__main__":
    unittest.main()

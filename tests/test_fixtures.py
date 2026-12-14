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

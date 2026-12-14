import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "scripts"))

import check  # noqa: E402


class ManifestTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        (self.root / "fixtures").mkdir()
        (self.root / "shared").mkdir()
        (self.root / "schemas").mkdir()
        shutil.copy(REPO / "schemas" / "manifest.schema.json", self.root / "schemas")
        cases = {"version": 1, "cases": [{"kind": "b.two", "name": "x"}, {"kind": "a.one", "name": "y"}]}
        (self.root / "fixtures" / "x.json").write_bytes((json.dumps(cases) + "\n").encode())
        (self.root / "shared" / "y.md").write_bytes(b"text\n")

    def write_manifest(self):
        (self.root / "manifest.json").write_text(json.dumps(check.compute_manifest(self.root), indent=2) + "\n")

    def test_compute_manifest_lists_sha256_and_sorted_kinds(self):
        import hashlib
        manifest = check.compute_manifest(self.root)
        sha = lambda p: hashlib.sha256((self.root / p).read_bytes()).hexdigest()
        self.assertEqual(manifest, {"standard": "1", "files": {
            "fixtures/x.json": {"sha256": sha("fixtures/x.json"), "kinds": ["a.one", "b.two"]},
            "schemas/manifest.schema.json": {"sha256": sha("schemas/manifest.schema.json")},
            "shared/y.md": {"sha256": sha("shared/y.md")},
        }})

    def test_check_manifest_passes_when_written_by_write_manifest(self):
        self.write_manifest()
        self.assertEqual(check.check_manifest(self.root), [])

    def test_check_manifest_reports_a_changed_byte(self):
        self.write_manifest()
        (self.root / "fixtures" / "x.json").write_bytes(b'{"version": 1, "cases": []}\n')
        self.assertIn("fixtures/x.json: sha256 differs from manifest.json", check.check_manifest(self.root))

    def test_check_manifest_reports_a_file_missing_from_the_manifest(self):
        self.write_manifest()
        (self.root / "shared" / "z.md").write_bytes(b"new\n")
        self.assertIn("shared/z.md: not listed in manifest.json", check.check_manifest(self.root))

    def test_check_manifest_reports_a_manifest_entry_without_a_file(self):
        self.write_manifest()
        (self.root / "shared" / "y.md").unlink()
        self.assertIn("shared/y.md: listed in manifest.json but the file does not exist", check.check_manifest(self.root))

    def test_check_manifest_reports_a_kind_not_in_the_manifest(self):
        self.write_manifest()
        data = json.loads((self.root / "manifest.json").read_text())
        data["files"]["fixtures/x.json"]["kinds"] = ["a.one"]
        (self.root / "manifest.json").write_text(json.dumps(data))
        errors = check.check_manifest(self.root)
        self.assertTrue(any("fixtures/x.json" in e and "kinds" in e for e in errors), errors)

    def test_a_crlf_line_ending_changes_the_hash(self):
        before = check.compute_manifest(self.root)["files"]["shared/y.md"]["sha256"]
        (self.root / "shared" / "y.md").write_bytes(b"text\r\n")
        self.assertNotEqual(check.compute_manifest(self.root)["files"]["shared/y.md"]["sha256"], before)

    def test_schemas_are_vendored_and_listed(self):
        self.assertIn("schemas/manifest.schema.json", check.vendored_files(self.root))

    def test_the_kinds_a_schema_allows_equal_the_kinds_the_fixture_uses(self):
        schema = {"type": "object", "properties": {"cases": {"type": "array", "items": {"oneOf": [
            {"properties": {"kind": {"const": "a.one"}}}, {"properties": {"kind": {"const": "b.two"}}}]}}}}
        (self.root / "schemas" / "x.schema.json").write_text(json.dumps(schema))
        self.assertEqual(check.check_kinds(self.root), [])
        schema["properties"]["cases"]["items"]["oneOf"].append({"properties": {"kind": {"const": "c.three"}}})
        (self.root / "schemas" / "x.schema.json").write_text(json.dumps(schema))
        self.assertTrue(any("c.three" in e for e in check.check_kinds(self.root)))
        (self.root / "fixtures" / "x.json").write_text(json.dumps({"cases": [{"kind": "z.other"}]}))
        errors = "\n".join(check.check_kinds(self.root))
        self.assertIn("z.other", errors)

    def test_kinds_in_reads_the_four_hmac_arrays(self):
        data = {"json": [{"kind": "hmac.request"}], "multipart": [{"kind": "hmac.multipart"}]}
        self.assertEqual(check.kinds_in(data), ["hmac.multipart", "hmac.request"])


if __name__ == "__main__":
    unittest.main()

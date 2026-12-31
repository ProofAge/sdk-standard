import json
import re
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "scripts"))

import check  # noqa: E402


def tracked_text_files():
    skip_dirs = {".git", "__pycache__"}
    for path in sorted(REPO.rglob("*")):
        if path.is_dir() or any(part in skip_dirs for part in path.relative_to(REPO).parts):
            continue
        rel = path.relative_to(REPO).as_posix()
        if rel.startswith("tests/") or rel == "scripts/check.py":
            continue
        if path.suffix in (".pyc",):
            continue
        yield rel, path.read_text(encoding="utf-8")


class HygieneTest(unittest.TestCase):
    def test_no_internal_host_or_address_appears(self):
        files = list(tracked_text_files())
        self.assertGreater(len(files), 10)
        self.assertEqual(check.check_hygiene(REPO), [])
        for rel, text in files:
            for needle in ("localhost", "127.0.0.1", ".test/", ".xyz"):
                self.assertNotIn(needle, text, rel)
            self.assertIsNone(re.search(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", text), rel)
            for host in re.findall(r"(?:[A-Za-z0-9-]+\.)*proofage\.net", text):
                allowed = ("api.proofage.net", "docs.proofage.net") + (("proofage.net",) if rel == "README.md" else ())
                self.assertIn(host, allowed, rel)

    def test_the_hygiene_check_catches_what_it_should(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "fixtures").mkdir()
            (root / "shared").mkdir()
            (root / "STANDARD.md").write_text("see https://idv.proofage.net and 10.0.0.1 and localhost\n")
            (root / "README.md").write_text("[ProofAge](https://proofage.net)\n")
            (root / "shared" / "x.md").write_text("[ProofAge](https://proofage.net)\n")
            (root / "fixtures" / "webhook-vectors.json").write_text(json.dumps({"cases": [
                {"kind": "webhook.verify", "body": json.dumps({"method": "x"})}]}))
            errors = check.check_hygiene(root)
            joined = "\n".join(errors)
            self.assertIn("idv.proofage.net", joined)
            self.assertIn("shared/x.md: names the host proofage.net", joined)
            self.assertNotIn("README.md", joined)
            self.assertIn("10.0.0.1", joined)
            self.assertIn("localhost", joined)
            self.assertIn("method", joined)

    def test_untracked_and_binary_files_are_skipped_in_a_git_checkout(self):
        import subprocess
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "fixtures").mkdir()
            (root / "shared").mkdir()
            (root / "README.md").write_text("clean\n")
            (root / "logo.bin").write_bytes(b"\xff\xfe localhost 10.0.0.1")
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            subprocess.run(["git", "-C", str(root), "add", "README.md", "logo.bin"], check=True)
            (root / "scratch.txt").write_text("localhost 10.0.0.1\n")   # untracked: not part of the repository
            self.assertEqual(check.check_hygiene(root), [])
            (root / "NOTES.md").write_text("localhost\n")
            subprocess.run(["git", "-C", str(root), "add", "NOTES.md"], check=True)
            self.assertTrue(any("NOTES.md" in e for e in check.check_hygiene(root)))

    def test_no_webhook_payload_has_a_method_key(self):
        for name in ("webhook-vectors.json", "hmac-vectors.json"):
            data = json.loads((REPO / "fixtures" / name).read_text(encoding="utf-8"))
            for case in data.get("cases", []) + data.get("webhook", []):
                for raw in (case.get("body"), case.get("payload")):
                    if isinstance(raw, str) and raw:
                        self.assertNotIn("method", json.loads(raw))
                    if isinstance(raw, dict):
                        self.assertNotIn("method", raw)

    def test_standard_names_every_kind_in_the_manifest(self):
        text = (REPO / "STANDARD.md").read_text(encoding="utf-8")
        manifest = json.loads((REPO / "manifest.json").read_text(encoding="utf-8"))
        kinds = {k for entry in manifest["files"].values() for k in entry.get("kinds", [])}
        self.assertEqual(len(kinds), 11)
        for kind in kinds:
            self.assertIn("`" + kind + "`", text)

    def test_standard_links_each_shared_file_and_does_not_copy_it(self):
        text = (REPO / "STANDARD.md").read_text(encoding="utf-8")
        for path in sorted((REPO / "shared").glob("*.md")):
            self.assertIn("(shared/%s)" % path.name, text)
            body = path.read_text(encoding="utf-8")
            for paragraph in body.strip().split("\n\n"):
                self.assertNotIn(paragraph.strip(), text, path.name)

    def test_shared_files_are_plain_paragraphs(self):
        for path in sorted((REPO / "shared").glob("*.md")):
            text = path.read_text(encoding="utf-8")
            self.assertTrue(text.endswith("\n") and not text.endswith("\n\n"))
            self.assertNotRegex(text, r"(?m)^#")
            self.assertNotRegex(text, r"<[A-Za-z/]")
            for url in re.findall(r"\]\(([^)]*)\)|https?://\S+", text):
                self.assertTrue(not url or "docs.proofage.net" in url, path.name)

    def test_readme_states_the_version_and_the_draft_rule(self):
        text = (REPO / "README.md").read_text(encoding="utf-8")
        self.assertIn("standard v3", text)
        self.assertIn("until the tag `v3` exists", text)

    def test_standard_carries_the_rules_the_spec_was_corrected_to(self):
        text = (REPO / "STANDARD.md").read_text(encoding="utf-8")
        for needle in ("REPLAYED_REQUEST", "TIMESTAMP_OUT_OF_RANGE", "`..`", "instead of encoding", "does not count as an attempt",
                       "`README.md` and `AGENTS.md`", "`CLAUDE.md`", "Idempotency-Key",
                       "MUST be read as `status.updated`", "x.unknown-kind", "git ls-remote --tags", "percent-decoded",
                       "REAUTH_RATE_LIMITED", "n + 1.1", "schemas/manifest.schema.json"):
            self.assertIn(needle, text)


if __name__ == "__main__":
    unittest.main()

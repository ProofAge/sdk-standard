import contextlib
import hashlib
import io
import json
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "scripts"))

import audit  # noqa: E402


def git(path, *args, date=None):
    env = None
    if date:
        import os
        env = dict(os.environ, GIT_COMMITTER_DATE=date, GIT_AUTHOR_DATE=date)
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.com", "-C", str(path), *args],
                   check=True, capture_output=True, env=env)


def make_checkout(root, dirname, remote_url, files, date=None):
    path = Path(root) / dirname
    path.mkdir(parents=True)
    git(path, "init", "-q", "-b", "main")
    git(path, "remote", "add", "origin", remote_url)
    for rel, content in files.items():
        target = path / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    git(path, "add", "-A")
    git(path, "commit", "-q", "-m", "init", date=date)
    return path


def run_main(argv):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = audit.main(argv)
    return code, out.getvalue()


MANIFEST = json.loads((REPO / "manifest.json").read_text(encoding="utf-8"))


def vendor_files(vendor_dir="vendor/sdk-standard"):
    files = {vendor_dir + "/manifest.json": (REPO / "manifest.json").read_text(encoding="utf-8")}
    for rel in MANIFEST["files"]:
        files[vendor_dir + "/" + rel] = (REPO / rel).read_text(encoding="utf-8")
    return files


class AuditTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)

    def sdk(self, name):
        return next(s for s in audit.SDKS if s["name"] == name)

    def test_normalize_remote_reads_ssh_and_https_and_ignores_case(self):
        self.assertEqual(audit.normalize_remote("git@github.com:ProofAge/php-sdk.git"), "proofage/php-sdk")
        self.assertEqual(audit.normalize_remote("https://github.com/ProofAge/php-sdk"), "proofage/php-sdk")
        self.assertEqual(audit.normalize_remote("https://github.com/PROOFAGE/Php-SDK.git"), "proofage/php-sdk")
        self.assertIsNone(audit.normalize_remote("git@gitlab.com:ProofAge/php-sdk.git"))
        self.assertIsNone(audit.normalize_remote(""))

    def test_checkouts_are_found_by_remote_not_by_directory_name(self):
        make_checkout(self.root, "whatever", "git@github.com:ProofAge/go-sdk.git", {"a.txt": "x"})
        make_checkout(self.root, "other", "git@github.com:Someone/else.git", {"a.txt": "x"})
        found = audit.find_checkouts(self.root)
        self.assertEqual(list(found), ["proofage/go-sdk", "someone/else"])
        self.assertEqual(found["proofage/go-sdk"][0].name, "whatever")

    def test_a_missing_checkout_is_a_row_not_an_error(self):
        code, out = run_main(["--root", str(self.root), "--offline", "--json"])
        self.assertEqual(code, 0)
        rows = json.loads(out)
        self.assertEqual([r["sdk"] for r in rows], ["node", "php", "python", "go", "ruby", "laravel"])
        for row in rows:
            self.assertIsNone(row["checkout"])
            self.assertEqual(row["weekly"]["state"], "missing")

    def test_the_newest_of_two_checkouts_is_inspected_and_the_other_reported(self):
        make_checkout(self.root, "old", "git@github.com:ProofAge/go-sdk.git", {"a": "1"}, date="2020-01-01T00:00:00")
        make_checkout(self.root, "new", "git@github.com:ProofAge/go-sdk.git", {"a": "1"})
        code, out = run_main(["--root", str(self.root), "--offline", "--json"])
        row = next(r for r in json.loads(out) if r["sdk"] == "go")
        self.assertTrue(row["checkout"].endswith("/new"))
        self.assertEqual([Path(p).name for p in row["stale_checkouts"]], ["old"])

    def test_spec_state_is_current_behind_or_unknown(self):
        spec = '{"openapi":"3.1.0"}'
        sha = hashlib.sha256(spec.encode()).hexdigest()
        path = make_checkout(self.root, "n", "git@github.com:ProofAge/node-client.git", {"openapi.json": spec})
        sdk = self.sdk("node")
        for live, state in ((sha, "current"), ("0" * 64, "behind"), (None, "unknown")):
            row = audit.inspect(sdk, path, [], MANIFEST, live, None)
            self.assertEqual(row["spec"]["state"], state)
            self.assertEqual(row["spec"]["bundled_sha256"], sha)
        other = make_checkout(self.root, "g", "git@github.com:ProofAge/go-sdk.git", {"a": "1"})
        self.assertEqual(audit.inspect(self.sdk("go"), other, [], MANIFEST, sha, None)["spec"]["state"], "missing")

    def test_declared_version_is_read_from_readme_and_claude_md(self):
        path = make_checkout(self.root, "n", "git@github.com:ProofAge/node-client.git", {
            "README.md": "# x\n\nImplements ProofAge SDK standard v1 (link).\n", "CLAUDE.md": "Implements ProofAge SDK standard v2\n"})
        row = audit.inspect(self.sdk("node"), path, [], MANIFEST, None, None)
        self.assertEqual(row["standard"], {"readme": "1", "agents_md": None, "claude_md": "2", "claude_md_present": True})
        bare = make_checkout(self.root, "p", "git@github.com:ProofAge/php-sdk.git",
                             {"README.md": "nothing\n", "AGENTS.md": "Implements ProofAge SDK standard v1\n"})
        self.assertEqual(audit.inspect(self.sdk("php"), bare, [], MANIFEST, None, None)["standard"],
                         {"readme": None, "agents_md": "1", "claude_md": None, "claude_md_present": False})

    def current_row(self, **overrides):
        row = {"checkout": "/x", "spec": {"state": "current"}, "vendored": {"state": "match", "standard": "1"},
               "weekly": {"state": "active"},
               "standard": {"readme": "1", "agents_md": "1", "claude_md": None, "claude_md_present": False}}
        for key, value in overrides.items():
            row[key] = dict(row[key], **value)
        return row

    def test_a_row_is_current_only_when_readme_and_agents_md_declare_the_manifest_version(self):
        self.assertTrue(audit._is_current(self.current_row(), "1"))
        self.assertFalse(audit._is_current(self.current_row(standard={"agents_md": None}), "1"))
        self.assertFalse(audit._is_current(self.current_row(standard={"readme": None}), "1"))
        self.assertFalse(audit._is_current(self.current_row(standard={"agents_md": "2"}), "1"))

    def test_claude_md_counts_only_where_it_exists(self):
        self.assertTrue(audit._is_current(self.current_row(), "1"))
        self.assertFalse(audit._is_current(self.current_row(standard={"claude_md_present": True}), "1"))
        self.assertTrue(audit._is_current(self.current_row(standard={"claude_md_present": True, "claude_md": "1"}), "1"))

    def test_the_declared_version_must_equal_the_vendored_manifests(self):
        self.assertFalse(audit._is_current(self.current_row(vendored={"standard": "2"}), "1"))
        self.assertTrue(audit._is_current(self.current_row(vendored={"state": "n/a", "standard": None}), "1"))

    def test_vendored_files_match_differ_or_are_missing(self):
        path = make_checkout(self.root, "n", "git@github.com:ProofAge/node-client.git", vendor_files())
        row = audit.inspect(self.sdk("node"), path, [], MANIFEST, None, None)
        self.assertEqual(row["vendored"], {"root": "vendor/sdk-standard", "standard": "1", "state": "match", "differing": []})
        (path / "vendor/sdk-standard/fixtures/retry.json").write_bytes(b"{}\n")
        row = audit.inspect(self.sdk("node"), path, [], MANIFEST, None, None)
        self.assertEqual(row["vendored"]["state"], "differs")
        self.assertEqual(row["vendored"]["differing"], ["fixtures/retry.json"])
        empty = make_checkout(self.root, "e", "git@github.com:ProofAge/ruby-sdk.git", {"a": "1"})
        row = audit.inspect(self.sdk("ruby"), empty, [], MANIFEST, None, None)
        self.assertEqual(row["vendored"], {"root": None, "standard": None, "state": "missing", "differing": []})

    def test_weekly_workflow_is_found_by_its_schedule_trigger(self):
        files = {".github/workflows/ci.yml": "on:\n  push:\n", ".github/workflows/weekly.yml": "on:\n  schedule:\n    - cron: '0 6 * * 1'\n"}
        path = make_checkout(self.root, "n", "git@github.com:ProofAge/node-client.git", files)
        sdk = self.sdk("node")
        row = audit.inspect(sdk, path, [], MANIFEST, None, None)
        self.assertEqual(row["weekly"], {"workflow": ".github/workflows/weekly.yml", "state": "unknown"})
        states = {".github/workflows/weekly.yml": "active"}
        self.assertEqual(audit.inspect(sdk, path, [], MANIFEST, None, states)["weekly"]["state"], "active")
        states = {".github/workflows/weekly.yml": "disabled_inactivity"}
        self.assertEqual(audit.inspect(sdk, path, [], MANIFEST, None, states)["weekly"]["state"], "disabled")
        none = make_checkout(self.root, "g", "git@github.com:ProofAge/go-sdk.git", {".github/workflows/ci.yml": "on:\n  push:\n"})
        self.assertEqual(audit.inspect(self.sdk("go"), none, [], MANIFEST, None, None)["weekly"], {"workflow": None, "state": "missing"})

    def test_laravel_reports_its_php_sdk_constraint(self):
        path = make_checkout(self.root, "l", "git@github.com:ProofAge/laravel-client.git",
                             {"composer.json": json.dumps({"require": {"proofage/php-sdk": "^0.9", "php": "^8.2"}})})
        row = audit.inspect(self.sdk("laravel"), path, [], MANIFEST, "0" * 64, None)
        self.assertEqual(row["requires_php_sdk"], "^0.9")
        self.assertEqual((row["spec"]["state"], row["vendored"]["state"]), ("n/a", "n/a"))

    def test_strict_exits_1_when_an_sdk_is_behind(self):
        spec = '{"openapi":"3.1.0"}'
        make_checkout(self.root, "n", "git@github.com:ProofAge/node-client.git", {"openapi.json": spec})
        live = self.root / "live.json"
        live.write_text('{"openapi":"3.1.1"}')
        code, _ = run_main(["--root", str(self.root), "--offline", "--spec", str(live), "--strict"])
        self.assertEqual(code, 1)
        code, _ = run_main(["--root", str(self.root), "--offline", "--spec", str(live)])
        self.assertEqual(code, 0)

    def test_offline_makes_no_network_call(self):
        with mock.patch("urllib.request.urlopen", side_effect=AssertionError("network used")):
            code, out = run_main(["--root", str(self.root), "--offline"])
        self.assertEqual(code, 0)
        self.assertIn("node", out)

    def test_a_failing_network_call_gives_unknown(self):
        spec = '{"openapi":"3.1.0"}'
        make_checkout(self.root, "n", "git@github.com:ProofAge/node-client.git",
                      {"openapi.json": spec, ".github/workflows/w.yml": "on:\n  schedule:\n    - cron: '0 6 * * 1'\n"})
        with mock.patch("urllib.request.urlopen", side_effect=OSError("down")):
            code, out = run_main(["--root", str(self.root), "--json"])
        self.assertEqual(code, 0)
        row = next(r for r in json.loads(out) if r["sdk"] == "node")
        self.assertEqual(row["spec"]["state"], "unknown")
        self.assertEqual(row["weekly"]["state"], "unknown")

    def test_only_the_six_public_sdks_are_named(self):
        text = (REPO / "scripts" / "audit.py").read_text(encoding="utf-8")
        allowed = {"proofage/node-client", "proofage/php-sdk", "proofage/python-sdk", "proofage/go-sdk",
                   "proofage/ruby-sdk", "proofage/laravel-client", "proofage/sdk-standard"}
        named = {m.lower() for m in re.findall(r"(?<![\w/.-])ProofAge/[A-Za-z0-9._-]+", text, flags=re.I)}
        self.assertLessEqual({n.rstrip(".") for n in named}, allowed)
        self.assertEqual([s["remote"] for s in audit.SDKS], [
            "proofage/node-client", "proofage/php-sdk", "proofage/python-sdk", "proofage/go-sdk", "proofage/ruby-sdk", "proofage/laravel-client"])
        self.assertEqual([s["spec"] for s in audit.SDKS], [
            "openapi.json", "resources/openapi.json", "src/proofage/openapi.json", "openapi.json", "openapi.json", None])


if __name__ == "__main__":
    unittest.main()

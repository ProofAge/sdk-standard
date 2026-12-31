#!/usr/bin/env python3
"""The repository's own gate: schemas, semantics, manifest and hygiene. Python standard library only."""
from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import _schema  # noqa: E402
import _semantics  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
STANDARD_VERSION = "3"
HMAC_ARRAYS = ("json", "multipart", "timestamped", "webhook")


def vendored_files(root: Path) -> list[str]:
    """Sorted relative paths of fixtures/*.json, schemas/*.json and shared/*.md."""
    paths = ([p for p in (root / "fixtures").glob("*.json")] + [p for p in (root / "schemas").glob("*.json")]
             + [p for p in (root / "shared").glob("*.md")])
    return sorted(p.relative_to(root).as_posix() for p in paths)


def kinds_in(data: dict) -> list[str]:
    """Sorted distinct `kind` values of a fixture's cases (`cases`, or the four HMAC arrays)."""
    cases = list(data.get("cases", []))
    for group in HMAC_ARRAYS:
        cases += data.get(group, [])
    return sorted({c["kind"] for c in cases if isinstance(c, dict) and "kind" in c})


def compute_manifest(root: Path) -> dict:
    files = {}
    for rel in vendored_files(root):
        raw = (root / rel).read_bytes()
        entry = {"sha256": hashlib.sha256(raw).hexdigest()}
        if rel.startswith("fixtures/"):
            entry["kinds"] = kinds_in(json.loads(raw))
        files[rel] = entry
    return {"standard": STANDARD_VERSION, "files": dict(sorted(files.items()))}


def check_manifest(root: Path) -> list[str]:
    path = root / "manifest.json"
    if not path.exists():
        return ["manifest.json: missing"]
    try:
        recorded = json.loads(path.read_text(encoding="utf-8"))
    except ValueError as e:
        return ["manifest.json: not JSON (%s)" % e]
    actual = compute_manifest(root)
    errors = []
    if recorded.get("standard") != actual["standard"]:
        errors.append("manifest.json: standard is %r, expected %r" % (recorded.get("standard"), actual["standard"]))
    listed = recorded.get("files", {})
    for rel, entry in actual["files"].items():
        if rel not in listed:
            errors.append("%s: not listed in manifest.json" % rel)
            continue
        if listed[rel].get("sha256") != entry["sha256"]:
            errors.append("%s: sha256 differs from manifest.json" % rel)
        if listed[rel].get("kinds") != entry.get("kinds"):
            errors.append("%s: kinds differ from manifest.json (file has %r)" % (rel, entry.get("kinds")))
    for rel in listed:
        if rel not in actual["files"]:
            errors.append("%s: listed in manifest.json but the file does not exist" % rel)
    return errors


def _load(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def check_schemas(root: Path) -> list[str]:
    errors = []
    pairs = []
    if (root / "manifest.json").exists():
        pairs.append(("manifest.json", root / "schemas" / "manifest.schema.json"))
    for rel in vendored_files(root):
        if rel.startswith("schemas/") and not rel.endswith(".schema.json"):
            errors.append("%s: schema files are named <fixture>.schema.json" % rel)
    for rel in vendored_files(root):
        if rel.startswith("fixtures/"):
            pairs.append((rel, root / "schemas" / (Path(rel).stem + ".schema.json")))
    for rel, schema_path in pairs:
        if not schema_path.exists():
            errors.append("%s: no schema at %s" % (rel, schema_path.relative_to(root).as_posix()))
            continue
        try:
            problems = _schema.validate(_load(root / rel), _load(schema_path))
        except (ValueError, _schema.SchemaError) as e:
            errors.append("%s: %s" % (rel, e))
            continue
        errors += ["%s: %s" % (rel, p) for p in problems]
    return errors


def check_semantics(root: Path) -> list[str]:
    errors = []
    for rel in vendored_files(root):
        if not rel.startswith("fixtures/"):
            continue
        name = Path(rel).name
        check = _semantics.CHECKS.get(name)
        if check is None:
            errors.append("%s: no semantic check registered" % rel)
            continue
        try:
            errors += ["%s: %s" % (rel, e) if not e.startswith(name) else e for e in check(_load(root / rel))]
        except (KeyError, TypeError, ValueError) as e:
            errors.append("%s: cannot be checked (%s: %s)" % (rel, type(e).__name__, e))
    return errors


def _repository_files(root: Path) -> list[str]:
    """The files of the repository: `git ls-files` in a work tree, else every file but caches."""
    try:
        result = subprocess.run(["git", "-C", str(root), "ls-files", "-z"], capture_output=True, check=True)
        listed = [n for n in result.stdout.decode("utf-8").split("\0") if n]
        if listed and (root / ".git").exists():
            return sorted(listed)
    except (OSError, subprocess.CalledProcessError):
        pass
    skip = {".git", "__pycache__"}
    return sorted(p.relative_to(root).as_posix() for p in root.rglob("*")
                  if p.is_file() and not any(part in skip for part in p.relative_to(root).parts) and p.suffix != ".pyc")


def _schema_kinds(node) -> set:
    found = set()
    if isinstance(node, dict):
        kind = node.get("properties", {}).get("kind") if isinstance(node.get("properties"), dict) else None
        if isinstance(kind, dict) and "const" in kind:
            found.add(kind["const"])
        for value in node.values():
            found |= _schema_kinds(value)
    elif isinstance(node, list):
        for value in node:
            found |= _schema_kinds(value)
    return found


def check_kinds(root: Path) -> list[str]:
    """The kinds a fixture's schema allows are exactly the kinds the fixture uses."""
    errors = []
    for rel in vendored_files(root):
        if not rel.startswith("fixtures/"):
            continue
        schema_path = root / "schemas" / (Path(rel).stem + ".schema.json")
        if not schema_path.exists():
            continue
        allowed = _schema_kinds(_load(schema_path))
        used = set(kinds_in(_load(root / rel)))
        for kind in sorted(allowed - used):
            errors.append("%s: the schema allows the kind %s but no case uses it" % (rel, kind))
        for kind in sorted(used - allowed):
            errors.append("%s: the kind %s is not allowed by the schema" % (rel, kind))
    return errors


def check_hygiene(root: Path) -> list[str]:
    """This repository is public: no internal host, address or webhook `method` key."""
    errors = []
    for name in _repository_files(root):
        path = root / name
        if name.startswith("tests/") or name == "scripts/check.py" or not path.is_file():
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue   # a binary file holds no host names
        for needle in ("localhost", "127.0.0.1", ".test/", ".xyz"):
            if needle in text:
                errors.append("%s: contains %r" % (name, needle))
        for address in re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", text):
            errors.append("%s: contains the address %s" % (name, address))
        for host in sorted(set(re.findall(r"(?:[A-Za-z0-9-]+\.)*proofage\.net", text))):
            if host == "proofage.net" and name == "README.md":
                continue   # the README links the product's own site
            if host not in ("api.proofage.net", "docs.proofage.net"):
                errors.append("%s: names the host %s (only api. and docs. may appear)" % (name, host))
    for rel in vendored_files(root):
        if rel != "fixtures/webhook-vectors.json" and rel != "fixtures/hmac-vectors.json":
            continue
        data = _load(root / rel)
        for case in data.get("cases", []) + data.get("webhook", []):
            for raw in (case.get("body"), case.get("payload")):
                value = json.loads(raw) if isinstance(raw, str) and raw else raw
                if isinstance(value, dict) and "method" in value:
                    errors.append("%s: %r has a webhook payload with a method key" % (rel, case.get("name")))
    return errors


def count_cases(root: Path) -> int:
    total = 0
    for rel in vendored_files(root):
        if rel.startswith("fixtures/"):
            data = _load(root / rel)
            total += len(data.get("cases", [])) + sum(len(data.get(g, [])) for g in HMAC_ARRAYS)
    return total


def main(argv: list[str]) -> int:
    if "--write-manifest" in argv:
        (ROOT / "manifest.json").write_text(json.dumps(compute_manifest(ROOT), indent=2) + "\n", encoding="utf-8")
        return 0
    errors = check_schemas(ROOT)
    if not errors:
        errors += check_semantics(ROOT)
    errors += check_kinds(ROOT) + check_manifest(ROOT) + check_hygiene(ROOT)
    for e in errors:
        print(e)
    if errors:
        return 1
    manifest = _load(ROOT / "manifest.json")
    print("OK: %d files, %d cases, standard %s" % (len(manifest["files"]), count_cases(ROOT), manifest["standard"]))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

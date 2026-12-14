#!/usr/bin/env python3
"""Report how far each public SDK checkout beside this repository lags the standard and the API spec.

Python standard library only. Reads checkouts, writes nothing. The only network calls are
anonymous GETs of the live openapi.json and GitHub's public workflow list; --offline makes none.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LIVE_SPEC_URL = "https://docs.proofage.net/openapi.json"
USER_AGENT = "proofage-sdk-standard-audit"
TIMEOUT = 10

SDKS = [
    {"name": "node", "remote": "proofage/node-client", "spec": "openapi.json"},
    {"name": "php", "remote": "proofage/php-sdk", "spec": "resources/openapi.json"},
    {"name": "python", "remote": "proofage/python-sdk", "spec": "src/proofage/openapi.json"},
    {"name": "go", "remote": "proofage/go-sdk", "spec": "openapi.json"},
    {"name": "ruby", "remote": "proofage/ruby-sdk", "spec": "openapi.json"},
    {"name": "laravel", "remote": "proofage/laravel-client", "spec": None},
]

_REMOTE = re.compile(r"^(?:git@github\.com:|https?://github\.com/|ssh://git@github\.com/)([^/\s]+)/([^/\s]+?)(?:\.git)?/?$", re.I)
_DECLARED = re.compile(r"Implements ProofAge SDK standard v(\d+)")


def normalize_remote(url: str):
    match = _REMOTE.match(url.strip())
    return (match.group(1) + "/" + match.group(2)).lower() if match else None


def _git(path: Path, *args: str):
    result = subprocess.run(["git", "-C", str(path), *args], capture_output=True, text=True)
    return result.stdout if result.returncode == 0 else None


def find_checkouts(root: Path) -> dict:
    """Git work trees directly under `root`, keyed by normalised origin, newest commit first."""
    found: dict = {}
    for path in sorted(p for p in root.iterdir() if p.is_dir()) if root.is_dir() else []:
        if not (path / ".git").exists():
            continue
        remote = _git(path, "remote", "get-url", "origin")
        key = normalize_remote(remote) if remote else None
        if key is None:
            continue
        stamp = _git(path, "log", "-1", "--format=%ct")
        found.setdefault(key, []).append((int(stamp) if stamp and stamp.strip().isdigit() else 0, path))
    return {key: [p for _, p in sorted(items, key=lambda item: -item[0])] for key, items in sorted(found.items())}


def _sha256(path: Path):
    return hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else None


def _declared(path: Path):
    try:
        match = _DECLARED.search(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError):
        return None
    return match.group(1) if match else None


def _tracked(checkout: Path) -> list:
    out = _git(checkout, "ls-files")
    return out.splitlines() if out else []


def _vendored(checkout: Path, manifest: dict) -> dict:
    for rel in sorted(_tracked(checkout)):
        if Path(rel).name != "manifest.json":
            continue
        try:
            candidate = json.loads((checkout / rel).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if not isinstance(candidate, dict) or "standard" not in candidate or "files" not in candidate:
            continue
        directory = Path(rel).parent
        differing = []
        for name, entry in sorted(manifest["files"].items()):
            if _sha256(checkout / directory / name) != entry["sha256"]:
                differing.append(name)
        if candidate != manifest:
            differing.append("manifest.json")
        return {"root": directory.as_posix(), "standard": str(candidate["standard"]),
                "state": "differs" if differing else "match", "differing": differing}
    return {"root": None, "standard": None, "state": "missing", "differing": []}


def _weekly(checkout: Path, workflow_states):
    workflows = checkout / ".github" / "workflows"
    candidates = sorted(workflows.glob("*.y*ml")) if workflows.is_dir() else []
    for path in candidates:
        text = path.read_text(encoding="utf-8", errors="replace")
        if re.search(r"^\s*schedule\s*:", text, re.M):
            rel = path.relative_to(checkout).as_posix()
            state = (workflow_states or {}).get(rel)
            if state is None:
                return {"workflow": rel, "state": "unknown"}
            return {"workflow": rel, "state": "active" if state == "active" else "disabled" if state.startswith("disabled") else "unknown"}
    return {"workflow": None, "state": "missing"}


def inspect(sdk: dict, checkout, stale: list, manifest: dict, live_spec_sha256, workflow_states) -> dict:
    """One report row."""
    wrapper = sdk["spec"] is None
    row = {"sdk": sdk["name"], "checkout": str(checkout) if checkout else None,
           "stale_checkouts": [str(p) for p in stale],
           "spec": {"bundled_sha256": None, "live_sha256": live_spec_sha256, "state": "n/a" if wrapper else "missing"},
           "standard": {"readme": None, "agents_md": None, "claude_md": None, "claude_md_present": False},
           "vendored": {"root": None, "standard": None, "state": "n/a" if wrapper else "missing", "differing": []},
           "weekly": {"workflow": None, "state": "missing"}}
    if wrapper:
        row["spec"]["live_sha256"] = None
        row["requires_php_sdk"] = None
    if checkout is None:
        return row
    row["standard"] = {"readme": _declared(checkout / "README.md"), "agents_md": _declared(checkout / "AGENTS.md"),
                       "claude_md": _declared(checkout / "CLAUDE.md"), "claude_md_present": (checkout / "CLAUDE.md").is_file()}
    row["weekly"] = _weekly(checkout, workflow_states)
    if wrapper:
        try:
            composer = json.loads((checkout / "composer.json").read_text(encoding="utf-8"))
            row["requires_php_sdk"] = composer.get("require", {}).get("proofage/php-sdk")
        except (OSError, ValueError):
            row["requires_php_sdk"] = None
        return row
    bundled = _sha256(checkout / sdk["spec"])
    row["spec"]["bundled_sha256"] = bundled
    if bundled is None:
        row["spec"]["state"] = "missing"
    elif live_spec_sha256 is None:
        row["spec"]["state"] = "unknown"
    else:
        row["spec"]["state"] = "current" if bundled == live_spec_sha256 else "behind"
    row["vendored"] = _vendored(checkout, manifest)
    return row


def _fetch(url: str):
    try:
        request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
        with urllib.request.urlopen(request, timeout=TIMEOUT) as response:
            return response.read()
    except Exception:  # any network, TLS or HTTP error is "unknown", never a traceback
        return None


def _workflow_states(remote: str):
    repo = "ProofAge/" + remote.split("/", 1)[1]
    raw = _fetch("https://api.github.com/repos/%s/actions/workflows" % repo)
    if raw is None:
        return None
    try:
        return {w["path"]: w["state"] for w in json.loads(raw)["workflows"]}
    except (ValueError, KeyError, TypeError):
        return None


def _is_current(row: dict, standard: str) -> bool:
    """Fully current: spec, vendored files and weekly job are in order, and README.md and AGENTS.md
    (CLAUDE.md only where it exists) declare the manifest's standard version, which is also the vendored one."""
    declared = row["standard"]
    if declared["readme"] != standard or declared["agents_md"] != standard:
        return False
    if declared["claude_md_present"] and declared["claude_md"] != standard:
        return False
    vendored = row["vendored"]
    if vendored["state"] == "match" and vendored["standard"] != declared["readme"]:
        return False
    return (row["checkout"] is not None
            and row["spec"]["state"] in ("current", "n/a")
            and vendored["state"] in ("match", "n/a")
            and row["weekly"]["state"] == "active")


def _table(rows: list) -> str:
    header = ["sdk", "checkout", "spec", "declares", "vendored", "weekly"]
    lines = []
    for r in rows:
        declared = r["standard"]["readme"] or r["standard"]["agents_md"] or r["standard"]["claude_md"] or "-"
        extra = "  (requires php-sdk %s)" % r["requires_php_sdk"] if r.get("requires_php_sdk") else ""
        lines.append([r["sdk"], r["checkout"] or "-", r["spec"]["state"], "v" + declared if declared != "-" else "-",
                      r["vendored"]["state"] + (" (%s)" % ", ".join(r["vendored"]["differing"]) if r["vendored"]["differing"] else ""),
                      r["weekly"]["state"] + extra])
        if r["stale_checkouts"]:
            lines.append(["", "stale: " + ", ".join(r["stale_checkouts"]), "", "", "", ""])
    widths = [max(len(str(x[i])) for x in lines + [header]) for i in range(len(header))]
    return "\n".join("  ".join(str(c).ljust(w) for c, w in zip(line, widths)).rstrip() for line in [header] + lines)


def main(argv: list) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--root", default=str(ROOT.parent), help="directory that holds the SDK checkouts")
    parser.add_argument("--offline", action="store_true", help="make no network call")
    parser.add_argument("--spec", help="compare the bundled specs with this file instead of the live one")
    parser.add_argument("--json", action="store_true", help="print the rows as JSON")
    parser.add_argument("--strict", action="store_true", help="exit 1 when any SDK is not fully current")
    args = parser.parse_args(argv)

    manifest = json.loads((ROOT / "manifest.json").read_text(encoding="utf-8"))
    live = None
    if args.spec:
        live = _sha256(Path(args.spec))
    elif not args.offline:
        raw = _fetch(LIVE_SPEC_URL)
        live = hashlib.sha256(raw).hexdigest() if raw is not None else None
    checkouts = find_checkouts(Path(args.root))
    rows = []
    for sdk in SDKS:
        found = checkouts.get(sdk["remote"], [])
        states = None if args.offline else _workflow_states(sdk["remote"]) if found else None
        rows.append(inspect(sdk, found[0] if found else None, found[1:], manifest, live, states))
    print(json.dumps(rows, indent=2) if args.json else _table(rows))
    if args.strict and not all(_is_current(r, manifest["standard"]) for r in rows):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

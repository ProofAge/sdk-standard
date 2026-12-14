#!/usr/bin/env python3
"""Print a signature, for writing new vectors.

    sign.py webhook <secret> <timestamp> <body-file>
    sign.py raw <secret> <message-file>

A file of "-" reads standard input. The body is signed exactly as given (no newline is added).
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import _reference as ref  # noqa: E402


def read(path: str) -> bytes:
    return sys.stdin.buffer.read() if path == "-" else Path(path).read_bytes()


def main(argv: list[str]) -> int:
    if len(argv) == 4 and argv[0] == "webhook":
        print(ref.webhook_signature(argv[1], argv[2], read(argv[3])))
        return 0
    if len(argv) == 3 and argv[0] == "raw":
        print(ref.hmac_hex(argv[1], read(argv[2])))
        return 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

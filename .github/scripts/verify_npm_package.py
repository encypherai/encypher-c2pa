#!/usr/bin/env python3
# Copyright 2026 Encypher Corporation
# SPDX-License-Identifier: Apache-2.0

"""Compare one local npm tarball with `npm view <name>@<version> --json`."""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import sys
from pathlib import Path
from typing import Any


def published_version(metadata: Any) -> dict[str, Any]:
    """Return the single version record from an `npm view --json` answer.

    npm 12 answers an exact `name@version` query with a one-element array.
    Earlier majors answered with the record itself.
    """
    if isinstance(metadata, list):
        if len(metadata) != 1:
            raise ValueError(f"npm returned {len(metadata)} version records, expected 1")
        metadata = metadata[0]
    if not isinstance(metadata, dict):
        raise ValueError(f"npm returned {type(metadata).__name__}, expected a version record")
    return metadata


def verify_package(metadata: Any, tarball: bytes, version: str) -> None:
    record = published_version(metadata)
    if record.get("version") != version:
        raise ValueError(f"npm returned unexpected version: {record.get('version')!r}")
    dist = record.get("dist")
    dist = dist if isinstance(dist, dict) else {}
    integrity = "sha512-" + base64.b64encode(hashlib.sha512(tarball).digest()).decode("ascii")
    shasum = hashlib.sha1(tarball).hexdigest()
    remote_integrity = dist.get("integrity")
    remote_shasum = dist.get("shasum")
    if not remote_integrity and not remote_shasum:
        raise ValueError("npm returned neither dist.integrity nor dist.shasum")
    if remote_integrity and remote_integrity != integrity:
        raise ValueError(f"npm integrity mismatch: {remote_integrity} != {integrity}")
    if remote_shasum and remote_shasum != shasum:
        raise ValueError(f"npm shasum mismatch: {remote_shasum} != {shasum}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tarball", type=Path, required=True)
    parser.add_argument("--version", required=True)
    args = parser.parse_args()
    verify_package(json.load(sys.stdin), args.tarball.read_bytes(), args.version)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, json.JSONDecodeError) as error:
        raise SystemExit(f"npm package comparison failed: {error}")

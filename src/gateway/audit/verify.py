#!/usr/bin/env python3
"""Independent verifier for the gateway's audit log.

This file deliberately imports nothing from the gateway. It can be copied to
another machine and run on its own with any Python 3.10+:

    python verify.py audit.jsonl --expect-head <hex>

Format. One record per line, UTF-8, LF-terminated:

    {"seq":N,"ts":"...","event":"...","data":{...},"prev":"<hex>","hash":"<hex>"}

``hash`` is always the last key. It is the SHA-256 of the line's bytes with
the trailing ``,"hash":"<hex>"`` removed, that is, of the JSON object without
its hash. ``prev`` is the hash of the previous record, or 64 zeros for the
first. Verification works on raw bytes, so it does not depend on how any JSON
library formats numbers.

What this detects: any edit, insertion, deletion or reordering of records
below the head. What it cannot detect without ``--expect-head``: removal of
the newest records, or replacement of the whole file by another valid chain.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

GENESIS = "0" * 64
_SUFFIX = re.compile(rb',"hash":"([0-9a-f]{64})"\}$')
_REQUIRED = ("seq", "ts", "event", "data", "prev")


@dataclass
class Report:
    records: int = 0
    head: str = GENESIS
    errors: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.errors


def verify_bytes(
    content: bytes, *, expect_head: str | None = None, expect_count: int | None = None
) -> Report:
    report = Report()
    if content and not content.endswith(b"\n"):
        report.errors.append("file does not end with a newline: last record is incomplete")
    lines = content.split(b"\n")[:-1] if content else []
    previous = GENESIS
    for index, line in enumerate(lines):
        where = f"line {index + 1}"
        match = _SUFFIX.search(line)
        if match is None:
            report.errors.append(f"{where}: no trailing hash field")
            break
        claimed = match.group(1).decode("ascii")
        body = line[: match.start()] + b"}"
        if hashlib.sha256(body).hexdigest() != claimed:
            report.errors.append(f"{where}: content does not match its hash")
            break
        try:
            record = json.loads(body)
        except ValueError:
            report.errors.append(f"{where}: not valid JSON")
            break
        if not isinstance(record, dict) or any(key not in record for key in _REQUIRED):
            report.errors.append(f"{where}: missing required fields")
            break
        if record["seq"] != index:
            report.errors.append(f"{where}: sequence number {record['seq']!r}, expected {index}")
            break
        if record["prev"] != previous:
            report.errors.append(f"{where}: does not chain to the previous record")
            break
        previous = claimed
        report.records += 1
    report.head = previous
    if report.ok:
        if expect_head is not None and report.head != expect_head.lower():
            report.errors.append(
                f"head is {report.head}, expected {expect_head}: the log was truncated or replaced"
            )
        if expect_count is not None and report.records != expect_count:
            report.errors.append(f"{report.records} records, expected {expect_count}")
    return report


def verify_file(
    path: Path, *, expect_head: str | None = None, expect_count: int | None = None
) -> Report:
    return verify_bytes(path.read_bytes(), expect_head=expect_head, expect_count=expect_count)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify a gateway audit log.")
    parser.add_argument("path", type=Path)
    parser.add_argument("--expect-head", help="head hash recorded somewhere the host cannot alter")
    parser.add_argument("--expect-count", type=int)
    args = parser.parse_args(argv)
    try:
        report = verify_file(
            args.path, expect_head=args.expect_head, expect_count=args.expect_count
        )
    except OSError as exc:
        print(f"FAIL  cannot read {args.path}: {exc}")
        return 1
    if report.ok:
        print(f"OK    {report.records} records, head {report.head}")
        return 0
    for error in report.errors:
        print(f"FAIL  {error}")
    print(f"      {report.records} records verified before the failure")
    return 1


if __name__ == "__main__":
    sys.exit(main())

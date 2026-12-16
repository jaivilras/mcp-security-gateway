"""Append-only, hash-chained audit log. See ``verify.py`` for the format."""

from __future__ import annotations

import hashlib
import json
import os
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from gateway.audit.verify import GENESIS, verify_file


class AuditError(RuntimeError):
    pass


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="microseconds")


class AuditLog:
    """Writes records and keeps the head in memory.

    Opening an existing file verifies its whole chain first and refuses to
    continue a log that does not verify. Every append is flushed (and synced
    to disk unless ``fsync`` is off) before it returns, and raises if that
    fails; the caller treats a failed append as a reason to deny.
    """

    def __init__(self, path: Path, *, fsync: bool = True, clock: Callable[[], str] = _now) -> None:
        self.path = path
        self._fsync = fsync
        self._clock = clock
        self.count = 0
        self.head = GENESIS
        if path.exists():
            report = verify_file(path)
            if not report.ok:
                raise AuditError(f"existing audit log does not verify: {report.errors[0]}")
            self.count, self.head = report.records, report.head
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
        self._handle = path.open("ab")

    def append(self, event: str, data: Mapping[str, Any]) -> None:
        body = json.dumps(
            {
                "seq": self.count,
                "ts": self._clock(),
                "event": event,
                "data": data,
                "prev": self.head,
            },
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        ).encode("ascii")
        digest = hashlib.sha256(body).hexdigest()
        self._handle.write(body[:-1] + b',"hash":"' + digest.encode("ascii") + b'"}\n')
        self._handle.flush()
        if self._fsync:
            os.fsync(self._handle.fileno())
        self.count += 1
        self.head = digest

    def close(self) -> None:
        self._handle.close()

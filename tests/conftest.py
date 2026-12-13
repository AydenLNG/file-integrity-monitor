"""Shared helpers for building FileRecords by hand."""

from __future__ import annotations

import hashlib

import pytest

from monitor.baseline import Baseline
from monitor.records import FileRecord

T0 = 1_760_000_000.0          # a fixed point in time, ~Oct 2025


def rec(path: str = "etc/app.conf", content: str = "a", *, mode: int = 0o644,
        uid: int = 0, gid: int = 0, mtime: float = T0, ctime: float | None = None,
        is_symlink: bool = False, link_target: str = "",
        posix: bool = True) -> FileRecord:
    """
    One FileRecord. Defaults are a plain, unremarkable file.

    ctime defaults to mtime, which is what a file that has only ever been
    written looks like.
    """
    return FileRecord(
        path=path,
        size=len(content),
        sha256=hashlib.sha256(content.encode()).hexdigest(),
        mode=mode, uid=uid, gid=gid,
        mtime=mtime, ctime=mtime if ctime is None else ctime,
        is_symlink=is_symlink, link_target=link_target, posix=posix,
    )


def base_of(*records: FileRecord) -> Baseline:
    return Baseline.build("/monitored", {r.path: r for r in records})


def current_of(*records: FileRecord) -> dict[str, FileRecord]:
    return {r.path: r for r in records}


@pytest.fixture
def key() -> bytes:
    return b"test-key-not-a-real-one"

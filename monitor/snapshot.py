"""
Walking a directory tree and recording what is there.

Three decisions in here are worth understanding, because each one is a place
where a naive implementation produces either wrong results or a security hole.

1. SYMLINKS ARE NOT FOLLOWED.

   If you follow symlinks while walking, an attacker plants a link to / inside
   the monitored directory and your tool happily walks the entire filesystem,
   hashing everything, for hours. That is a denial of service you built for
   them. It also means a link pointing at a file outside the tree gets recorded
   as though it were inside, so editing the real file shows up as a change to a
   path that does not explain it.

   Instead the link itself is recorded: where it points is part of its identity,
   and a link that gets repointed is a change worth reporting.

2. THE HASH IS READ IN CHUNKS.

   `f.read()` on a 4 GB log file puts 4 GB in memory. Chunked reading is three
   extra lines and removes the failure mode entirely.

3. A FILE THAT CANNOT BE READ IS RECORDED AS AN ERROR, NOT SKIPPED.

   Permission denied on a file that was readable yesterday is itself a finding.
   Silently skipping it means the tool reports nothing about a file someone just
   locked you out of.

4. ONLY REGULAR FILES ARE OPENED.

   A named pipe (`mkfifo`) blocks open() until a writer appears, which may be
   never, and a device node like a copy of /dev/zero never reaches end of file.
   Either one, planted in the tree, would hang the monitor forever. Those are
   recorded by type, never read, and the file is opened with O_NOFOLLOW and
   re-checked with fstat so it cannot be swapped for one between the lstat and
   the open.

5. EXCLUDES ARE ANCHORED WHERE IT MATTERS.

   A plain name ("node_modules") is skipped at any depth. A name starting with
   "/" ("/proc") is skipped only directly under the monitored root. Matching
   "run" or "dev" at any depth would let anyone hide a file in www/uploads/run/
   just by choosing the folder name - an exclude list is a list of blind spots,
   and the attacker must not get to place them.
"""

from __future__ import annotations

import errno
import hashlib
import os
import stat
from dataclasses import dataclass, field
from pathlib import Path

from monitor.records import POSIX, FileRecord

CHUNK = 1024 * 1024

# Skipped by default. Plain names are directories whose contents change
# constantly by design, at any depth. "/name" entries are the system
# pseudo-filesystems, skipped only at the top of the monitored root.
DEFAULT_EXCLUDES = (
    "__pycache__", ".git", ".svn", "node_modules", ".pytest_cache",
    ".venv", "venv", "/proc", "/sys", "/dev", "/run",
)


@dataclass
class SnapshotResult:
    records: dict[str, FileRecord]
    unreadable: dict[str, str] = field(default_factory=dict)
    skipped_dirs: int = 0

    @property
    def count(self) -> int:
        return len(self.records)


def file_type_of(mode: int) -> str:
    if stat.S_ISLNK(mode):
        return "symlink"
    if stat.S_ISREG(mode):
        return "file"
    if stat.S_ISFIFO(mode):
        return "fifo"
    if stat.S_ISSOCK(mode):
        return "socket"
    if stat.S_ISCHR(mode) or stat.S_ISBLK(mode):
        return "device"
    return "other"


def sha256_file(path: Path, expect: os.stat_result | None = None) -> str:
    """
    Hash a regular file in chunks, so size does not matter.

    Refuses anything that is not a regular file once opened, and with `expect`
    (the lstat taken a moment earlier) refuses a file that was replaced in
    between. O_NONBLOCK means a FIFO swapped in at the last moment fails the
    fstat check instead of blocking the open.
    """
    flags = (os.O_RDONLY | getattr(os, "O_BINARY", 0)
             | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    fd = os.open(path, flags)
    with os.fdopen(fd, "rb") as fh:
        st = os.fstat(fh.fileno())
        if not stat.S_ISREG(st.st_mode):
            raise OSError(errno.EINVAL, "not a regular file")
        if (POSIX and expect is not None
                and (st.st_dev, st.st_ino) != (expect.st_dev, expect.st_ino)):
            raise OSError(errno.EAGAIN, "file was replaced while being recorded")
        h = hashlib.sha256()
        while True:
            block = fh.read(CHUNK)
            if not block:
                break
            h.update(block)
    return h.hexdigest()


def _relpath(path: Path, root: Path) -> str:
    """
    Store paths relative to the root, with forward slashes.

    Absolute paths would mean a baseline taken at /opt/app could not be compared
    against the same tree checked out at D:\\app, and forward slashes mean a
    baseline taken on Linux is comparable on Windows. Both matter for a tool that
    is developed on one platform and run on another.
    """
    return path.relative_to(root).as_posix()


def _split_excludes(excludes: tuple[str, ...]) -> tuple[set[str], set[str]]:
    """("node_modules", "/proc", "/a/b") -> ({"node_modules"}, {"proc", "a/b"})."""
    names, anchored = set(), set()
    for e in excludes:
        e = e.replace("\\", "/").strip()
        if e.startswith("/"):
            anchored.add(e.strip("/"))
        elif e:
            names.add(e.strip("/"))
    return names, anchored


def snapshot(root: str | Path,
             excludes: tuple[str, ...] = DEFAULT_EXCLUDES,
             skip_files: tuple[str | Path, ...] = ()) -> SnapshotResult:
    """
    Record every file under `root`.

    `skip_files` are this tool's own files (the baseline, a report written with
    --out). If they sit inside the tree they would otherwise show up as a
    change on every single run.
    """
    root = Path(root).resolve()
    if not root.is_dir():
        raise NotADirectoryError(f"not a directory: {root}")

    names, anchored = _split_excludes(excludes)
    skip_rel: set[str] = set()
    for f in skip_files:
        try:
            skip_rel.add(Path(f).resolve().relative_to(root).as_posix())
        except ValueError:
            pass                                   # outside the tree

    records: dict[str, FileRecord] = {}
    unreadable: dict[str, str] = {}
    skipped = 0

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        here = Path(dirpath)
        rel_here = "" if here == root else _relpath(here, root)

        # Prune in place. Filtering after the walk would still descend into them.
        before = len(dirnames)
        dirnames[:] = [d for d in dirnames
                       if d not in names
                       and (f"{rel_here}/{d}" if rel_here else d) not in anchored]
        skipped += before - len(dirnames)

        for name in filenames:
            full = here / name
            rel = _relpath(full, root)
            if rel in skip_rel:
                continue
            try:
                records[rel] = record_file(full, rel)
            except OSError as exc:
                unreadable[rel] = exc.strerror or str(exc)

        # Symlinked directories appear in dirnames, not filenames, and os.walk
        # with followlinks=False will not descend into them. Record them anyway:
        # a directory link repointed at /etc is exactly the kind of change this
        # tool exists to notice.
        for name in list(dirnames):
            full = here / name
            if full.is_symlink():
                dirnames.remove(name)
                rel = _relpath(full, root)
                try:
                    records[rel] = record_file(full, rel)
                except OSError as exc:
                    unreadable[rel] = exc.strerror or str(exc)

    return SnapshotResult(records, unreadable, skipped)


def record_file(path: Path, rel: str) -> FileRecord:
    """
    One file to one FileRecord.

    os.lstat, not os.stat: lstat describes the link itself, stat follows it. For
    a monitor, the link is the thing in the tree.
    """
    st = os.lstat(path)
    ftype = file_type_of(st.st_mode)
    is_link = ftype == "symlink"

    if is_link:
        # A link has no contents to hash. Hash where it points instead, so that
        # repointing it registers as a content change rather than being invisible.
        target = os.readlink(path)
        digest = hashlib.sha256(target.encode("utf-8", "replace")).hexdigest()
        size = len(target)
    elif ftype == "file":
        target = ""
        digest = sha256_file(path, expect=st)
        size = st.st_size
    else:
        # FIFO, socket or device node. Never opened: see point 4 above.
        target, digest, size = "", "", 0

    return FileRecord(
        path=rel,
        size=size,
        sha256=digest,
        mode=stat.S_IMODE(st.st_mode) if POSIX else 0,
        uid=st.st_uid if POSIX else 0,
        gid=st.st_gid if POSIX else 0,
        mtime=st.st_mtime,
        # On Windows st_ctime is CREATION time, a different thing entirely from
        # Linux's inode change time. Recorded either way, but only trusted for
        # detection when posix is True. See records.FileRecord.
        ctime=st.st_ctime,
        is_symlink=is_link,
        link_target=target,
        posix=POSIX,
        file_type=ftype,
    )

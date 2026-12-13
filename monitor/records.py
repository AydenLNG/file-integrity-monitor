"""
What we record about a file, and what kinds of change we distinguish.

THE IDEA THE WHOLE PROJECT RESTS ON.

A file integrity monitor that only compares hashes answers one question: did the
contents change. That is useful but shallow, because it treats three very
different events as identical:

    an admin edited a config file
    someone chmod'ed a binary to setuid root
    someone modified a file and then put the timestamp back

The third one is an attacker covering their tracks. A hash-only monitor reports
all three as "changed" and leaves a human to work out which is which, and a human
looking at 400 "changed" lines works out nothing.

So we record content, permissions and timestamps SEPARATELY, and classify a change
by which of them moved. That classification is the product.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from enum import Enum

# On Windows, st_uid and st_gid are always 0 and st_mode carries only a read-only
# bit rather than real POSIX permissions. Detection degrades rather than lying
# about it - see snapshot.py and the README.
POSIX = os.name != "nt"


class ChangeKind(str, Enum):
    """
    Why these categories and not just "changed".

    Each one implies a different next action for whoever reads the report, which
    is the test for whether a category earns its place.
    """

    ADDED = "added"
    REMOVED = "removed"
    CONTENT = "content"                  # hash differs, timestamp moved too - a normal edit
    PERMISSION = "permission"            # mode / owner / group changed, content identical
    TIMESTAMP_ONLY = "timestamp_only"    # nothing but the timestamps moved
    SILENT_EDIT = "silent_edit"          # content changed and mtime did NOT - timestomping
    MTIME_REGRESSION = "mtime_regression"  # mtime moved BACKWARDS since the baseline
    CTIME_SKEW = "ctime_skew"            # inode touched more recently than the content
    TYPE_CHANGED = "type_changed"        # file replaced by a symlink, or similar
    UNREADABLE = "unreadable"            # still exists, but can no longer be read

    @property
    def is_suspicious(self) -> bool:
        """
        The three that have no innocent explanation worth assuming.

        Normal administration produces CONTENT, PERMISSION, ADDED and REMOVED all
        day long. It does not produce a file whose contents changed while its
        timestamp stood still.
        """
        return self in (ChangeKind.SILENT_EDIT,
                        ChangeKind.MTIME_REGRESSION,
                        ChangeKind.CTIME_SKEW)


@dataclass(frozen=True)
class FileRecord:
    """
    One file as it was at snapshot time.

    Frozen for the same reason Event was in the SSH project: it records a past
    observation and nothing downstream should edit it.

    WHY BOTH mtime AND ctime, and why the difference matters so much here:

        mtime   when the CONTENTS last changed.
                Settable by anyone who can write the file, via utimes().
                This is what an attacker rewrites to hide an edit.

        ctime   on Linux, when the INODE last changed - which includes content
                writes, permission changes, ownership changes and renames.
                There is no system call to set it directly. It updates whether
                you want it to or not.

    That asymmetry is the single most useful fact in this project. An attacker can
    put mtime back. Putting ctime back requires changing the system clock or
    writing to the raw device, both of which are far noisier.

    WINDOWS WARNING, and this is a real trap rather than a detail: on Windows
    st_ctime is the file's CREATION time, which is a completely different thing
    from Linux's inode change time. Treating them as the same field would produce
    confident nonsense, so the ctime-based rule is disabled on Windows and the
    report says it was.
    """

    path: str                     # relative to the monitored root, forward slashes
    size: int
    sha256: str                   # "" for FIFOs, sockets and devices - never read
    mode: int                     # S_IMODE: permission bits plus setuid/setgid/sticky (0o7777)
    uid: int
    gid: int
    mtime: float
    ctime: float
    is_symlink: bool = False
    link_target: str = ""
    posix: bool = POSIX           # was this recorded on a system with real POSIX metadata
    # "file", "symlink", "fifo", "socket", "device" or "other". A regular file
    # replaced by a named pipe or device node is a type change, and such files
    # are never opened for hashing - see snapshot.record_file.
    file_type: str = "file"

    @property
    def mode_str(self) -> str:
        # f"{:04o}", not oct()[-4:]: oct(0o644) is "0o644", whose last four
        # characters are "o644".
        return f"{self.mode:04o}" if self.posix else "n/a"

    def same_content(self, other: FileRecord) -> bool:
        return self.sha256 == other.sha256 and self.size == other.size

    def same_permissions(self, other: FileRecord) -> bool:
        """
        Only meaningful when BOTH records came from a POSIX system.

        Comparing a Linux baseline against a Windows snapshot would report every
        file as permission-changed, which is noise dressed up as a finding.
        """
        if not (self.posix and other.posix):
            return True
        return (self.mode, self.uid, self.gid) == (other.mode, other.uid, other.gid)

    def same_type(self, other: FileRecord) -> bool:
        return ((self.is_symlink, self.link_target, self.file_type)
                == (other.is_symlink, other.link_target, other.file_type))

    @property
    def type_desc(self) -> str:
        if self.is_symlink:
            return f"symlink -> {self.link_target}"
        return {"file": "regular file"}.get(self.file_type, self.file_type)

    def to_dict(self) -> dict:
        return {
            "path": self.path, "size": self.size, "sha256": self.sha256,
            "mode": self.mode, "uid": self.uid, "gid": self.gid,
            "mtime": self.mtime, "ctime": self.ctime,
            "is_symlink": self.is_symlink, "link_target": self.link_target,
            "posix": self.posix, "file_type": self.file_type,
        }

    @classmethod
    def from_dict(cls, d: dict) -> FileRecord:
        return cls(**d)


@dataclass
class Change:
    """
    One classified difference between baseline and current state.

    `detail` holds the numbers behind it. Anything a reader might want to check
    goes there rather than into the prose, which is the same discipline the SSH
    project's Finding used.
    """

    kind: ChangeKind
    path: str
    summary: str
    severity: str = "medium"              # low | medium | high
    detail: dict = field(default_factory=dict)

    @property
    def is_suspicious(self) -> bool:
        return self.kind.is_suspicious

    def __str__(self) -> str:
        return f"[{self.severity.upper():<6}] {self.kind.value:<16} {self.path}"


SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2}


def sort_changes(changes: list[Change]) -> list[Change]:
    """
    Highest severity first, then by path.

    Same reasoning as the SSH report: a list in whatever order the comparison
    happened to produce buries the one finding that matters under forty that
    do not.
    """
    return sorted(changes, key=lambda c: (SEVERITY_ORDER.get(c.severity, 9), c.path))

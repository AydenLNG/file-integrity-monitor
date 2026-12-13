"""
Classifying what changed. The classification is the project.

The tests in tests/test_compare.py are the specification.

THE IDEA, ONE MORE TIME, BECAUSE EVERYTHING DEPENDS ON IT

An attacker who modifies a file wants it to look untouched. The one thing they
reliably reach for is the timestamp: edit the file, then put mtime back to what
it was. On Linux that is a single call to `touch -r reference_file target`.

What they usually cannot fix is ctime, the inode change time, because there is
no system call to set it. So the combinations tell you different stories:

    content changed, mtime moved        a normal edit
    content changed, mtime DID NOT      someone put the clock back  <-- the point
    content same, mtime moved backwards timestamps do not do that by themselves
    content same, ctime moved alone     the inode was touched without the content

The first is administration. The other three are the reason this tool exists.
"""

from __future__ import annotations

import stat
from dataclasses import dataclass
from datetime import datetime, timezone

from monitor.baseline import Baseline
from monitor.records import Change, ChangeKind, FileRecord, sort_changes

# ---------------------------------------------------------------------------
# Settings
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class CompareConfig:
    """
    time_tolerance
        Seconds of difference below which two timestamps count as equal.

        Not pedantry. Filesystems disagree about resolution: ext4 stores
        nanoseconds, FAT32 rounds mtime to two seconds, and some network shares
        round to one. Copying a tree between them shifts every timestamp
        slightly, and a tool that reports 4,000 timestamp changes after a
        backup restore is a tool nobody runs twice.

        One second is the smallest value that survives the common cases.

    ignore_timestamp_only
        TIMESTAMP_ONLY on its own is usually noise - a backup tool touching
        files, an editor rewriting atime. Off by default in the report, but
        still produced, because the classification is what makes SILENT_EDIT
        meaningful by contrast.
    """

    time_tolerance: float = 1.0
    ignore_timestamp_only: bool = False


DEFAULTS = CompareConfig()

# Mode bits that make a permission change worth escalating.
#   S_ISUID / S_ISGID - the file now runs as its owner or group. The classic
#                       privilege escalation backdoor: a setuid-root copy of
#                       bash left somewhere quiet.
#   S_IWOTH           - world-writable. Anyone on the box can now edit it.
DANGEROUS_BITS = stat.S_ISUID | stat.S_ISGID | stat.S_IWOTH


# ---------------------------------------------------------------------------
# Helpers - implemented for you
# ---------------------------------------------------------------------------

def moved(a: float, b: float, tol: float) -> bool:
    """Did a timestamp change by more than the tolerance?"""
    return abs(a - b) > tol


def went_backwards(old: float, new: float, tol: float) -> bool:
    """
    Is the new timestamp EARLIER than the old one?

    Nothing in normal operation moves a timestamp backwards. Files are edited,
    which moves mtime forward. A backwards move means somebody set it
    deliberately, or the system clock was wound back - and both are worth a look.
    """
    return new < old - tol


def dangerous_bits_gained(old: FileRecord, new: FileRecord) -> int:
    """Which of setuid / setgid / world-writable are newly present."""
    if not (old.posix and new.posix):
        return 0
    return (new.mode & DANGEROUS_BITS) & ~(old.mode & DANGEROUS_BITS)


def describe_bits(bits: int) -> str:
    names = []
    if bits & stat.S_ISUID:
        names.append("setuid")
    if bits & stat.S_ISGID:
        names.append("setgid")
    if bits & stat.S_IWOTH:
        names.append("world-writable")
    return ", ".join(names)


def ctime_trustworthy(old: FileRecord, new: FileRecord) -> bool:
    """
    Only Linux ctime means 'inode last changed'.

    On Windows st_ctime is the CREATION time, which never updates on edit. Using
    it for the skew rule there would produce confident nonsense, so the rule is
    simply not run, and the report says it was not run rather than implying the
    check passed.
    """
    return old.posix and new.posix


def _iso(ts: float) -> str:
    """A timestamp a person can read, in UTC so it means the same everywhere."""
    try:
        return datetime.fromtimestamp(ts, timezone.utc).isoformat(timespec="seconds")
    except (OverflowError, OSError, ValueError):
        return str(ts)


def _duration(seconds: float) -> str:
    if seconds >= 86400:
        return f"{seconds / 86400:.1f} days"
    if seconds >= 3600:
        return f"{seconds / 3600:.1f} hours"
    return f"{seconds:.0f} seconds"


# ---------------------------------------------------------------------------
# The classifier
# ---------------------------------------------------------------------------

def compare(baseline: Baseline,
            current: dict[str, FileRecord],
            cfg: CompareConfig = DEFAULTS,
            unreadable: dict[str, str] | None = None) -> list[Change]:
    """
    Produce one Change per differing path.

    `unreadable` is SnapshotResult.unreadable. A baselined path that is missing
    from `current` because it could not be read is reported as UNREADABLE, not
    REMOVED: the file is still there, someone locked you out of it, and that is
    a different event with a different next step.

    ALGORITHM

      1. REMOVED - in the baseline, not in current.
             kind REMOVED, severity "medium"
             summary e.g. "deleted (was 2048 bytes)"

      2. ADDED - in current, not in the baseline.
             kind ADDED, severity "medium"
             summary e.g. "new file, 412 bytes"
             detail must include sha256 and size, because an added file is the
             one case where the reader has no previous state to compare against
             and the hash is all they get.

      3. PRESENT IN BOTH - classify by WHICH attributes moved, in this order.
         The order is not arbitrary; read the note under it.

             a. type changed (same_type is False)
                    TYPE_CHANGED, "high"
                    A file replaced by a symlink is a classic trick: the path
                    looks the same, the contents come from somewhere else.

             b. content changed (same_content is False):
                    mtime went backwards   -> MTIME_REGRESSION, "high"
                    mtime did not move     -> SILENT_EDIT,      "high"
                    otherwise              -> CONTENT,          "medium"

             c. content unchanged:
                    mtime went backwards   -> MTIME_REGRESSION, "high"
                    permissions differ     -> PERMISSION, "medium",
                                              or "high" if dangerous_bits_gained
                    ctime moved but mtime did not, and ctime is trustworthy
                                           -> CTIME_SKEW, "medium"
                    mtime moved            -> TIMESTAMP_ONLY, "low"
                    nothing moved          -> no Change at all

      4. Sort with records.sort_changes before returning.

    WHY THE ORDER MATTERS, and this is worth getting right rather than guessing:

      Permissions must be checked BEFORE ctime skew. Changing a file's mode
      updates ctime by definition, so every permission change would otherwise
      also look like skew, and you would emit two findings for one event.

      Content must be checked before everything except type, because a content
      change is the most informative thing that can have happened and the other
      categories are only interesting in its absence.

    DETAIL FIELDS. Put the evidence in `detail`, not in the prose. At minimum:
      SILENT_EDIT        old_sha256, new_sha256, mtime (unchanged value),
                         ctime_moved (bool)
      MTIME_REGRESSION   old_mtime, new_mtime, seconds_back
      PERMISSION         old_mode, new_mode, old_uid, new_uid, old_gid, new_gid
      CTIME_SKEW         old_ctime, new_ctime
      CONTENT            old_sha256, new_sha256, old_size, new_size

    """
    unreadable = unreadable or {}
    base = baseline.records
    tol = cfg.time_tolerance
    changes: list[Change] = []

    for path in base.keys() - current.keys():
        old = base[path]
        if path in unreadable:
            changes.append(Change(
                kind=ChangeKind.UNREADABLE, path=path, severity="medium",
                summary=f"still present but can no longer be read ({unreadable[path]})",
                detail={"error": unreadable[path], "old_sha256": old.sha256,
                        "old_size": old.size}))
        else:
            changes.append(Change(
                kind=ChangeKind.REMOVED, path=path, severity="medium",
                summary=f"deleted (was {old.size} bytes)",
                detail={"old_sha256": old.sha256, "old_size": old.size}))

    for path in current.keys() - base.keys():
        new = current[path]
        changes.append(Change(
            kind=ChangeKind.ADDED, path=path, severity="medium",
            summary=(f"new file, {new.size} bytes" if new.file_type == "file"
                     else f"new {new.type_desc}"),
            # The hash is all the reader gets for an added file: there is no
            # previous state to compare it against.
            detail={"sha256": new.sha256, "size": new.size,
                    "type": new.type_desc, "mode": new.mode_str,
                    "mtime": _iso(new.mtime)}))

    for path in base.keys() & current.keys():
        change = _classify(path, base[path], current[path], tol)
        if change is not None:
            changes.append(change)

    return sort_changes(changes)


def _classify(path: str, old: FileRecord, new: FileRecord,
              tol: float) -> Change | None:
    """One path present on both sides. The first matching rule wins."""

    # a. Type first: a file swapped for a symlink (or a FIFO, or a device) has
    #    contents that come from somewhere else entirely.
    if not old.same_type(new):
        return Change(
            kind=ChangeKind.TYPE_CHANGED, path=path, severity="high",
            summary=f"type changed: {old.type_desc} -> {new.type_desc}",
            detail={"old_type": old.type_desc, "new_type": new.type_desc,
                    "old_sha256": old.sha256, "new_sha256": new.sha256})

    mtime_moved = moved(old.mtime, new.mtime, tol)
    backwards = went_backwards(old.mtime, new.mtime, tol)
    ctime_moved = ctime_trustworthy(old, new) and moved(old.ctime, new.ctime, tol)

    # b. Content changed. The most informative event, so it is classified
    #    before everything except type.
    if not old.same_content(new):
        if backwards:
            return _regression(path, old, new, content_changed=True)
        if not mtime_moved:
            # `not moved(...)` rather than ==: a timestomp copied to a filesystem
            # that rounds timestamps must still be caught. ctime is recorded as
            # corroboration, never required - on Windows it is not available.
            return Change(
                kind=ChangeKind.SILENT_EDIT, path=path, severity="high",
                summary=("content changed but the modification time did not - "
                         "consistent with the timestamp being put back"),
                detail={"old_sha256": old.sha256, "new_sha256": new.sha256,
                        "old_size": old.size, "new_size": new.size,
                        "mtime": _iso(new.mtime), "ctime_moved": ctime_moved})
        return Change(
            kind=ChangeKind.CONTENT, path=path, severity="medium",
            summary=f"content changed ({old.size} -> {new.size} bytes)",
            detail={"old_sha256": old.sha256, "new_sha256": new.sha256,
                    "old_size": old.size, "new_size": new.size,
                    "old_mtime": _iso(old.mtime), "new_mtime": _iso(new.mtime)})

    # c. Content identical.
    if backwards:
        return _regression(path, old, new, content_changed=False)

    # Permissions BEFORE ctime skew: changing a mode updates ctime by
    # definition, so the other order would report every chmod twice.
    if not old.same_permissions(new):
        gained = dangerous_bits_gained(old, new)
        parts = []
        if old.mode != new.mode:
            parts.append(f"mode {old.mode_str} -> {new.mode_str}")
        if (old.uid, old.gid) != (new.uid, new.gid):
            parts.append(f"owner {old.uid}:{old.gid} -> {new.uid}:{new.gid}")
        summary = ", ".join(parts)
        if gained:
            summary += f" (gained {describe_bits(gained)})"
        return Change(
            kind=ChangeKind.PERMISSION, path=path,
            severity="high" if gained else "medium", summary=summary,
            detail={"old_mode": old.mode, "new_mode": new.mode,
                    "old_perm": old.mode_str, "new_perm": new.mode_str,
                    "old_uid": old.uid, "new_uid": new.uid,
                    "old_gid": old.gid, "new_gid": new.gid,
                    "gained": describe_bits(gained) if gained else ""})

    if ctime_moved and not mtime_moved:
        return Change(
            kind=ChangeKind.CTIME_SKEW, path=path, severity="medium",
            summary=("inode changed while contents, permissions and modification "
                     "time did not - e.g. replaced by a copy that preserved mtime"),
            detail={"old_ctime": _iso(old.ctime), "new_ctime": _iso(new.ctime)})

    if mtime_moved:
        return Change(
            kind=ChangeKind.TIMESTAMP_ONLY, path=path, severity="low",
            summary="touched: timestamps moved, contents identical",
            detail={"old_mtime": _iso(old.mtime), "new_mtime": _iso(new.mtime)})

    return None


def _regression(path: str, old: FileRecord, new: FileRecord,
                content_changed: bool) -> Change:
    """
    mtime moved BACKWARDS. Ranked above SILENT_EDIT because it is the stronger
    statement: it rules out the clock simply not having ticked.
    """
    back = old.mtime - new.mtime
    detail = {"old_mtime": _iso(old.mtime), "new_mtime": _iso(new.mtime),
              "seconds_back": back, "content_changed": content_changed}
    if content_changed:
        detail.update(old_sha256=old.sha256, new_sha256=new.sha256)
    return Change(
        kind=ChangeKind.MTIME_REGRESSION, path=path, severity="high",
        summary=(f"modification time moved {_duration(back)} backwards"
                 + (" and the content changed" if content_changed else "")),
        detail=detail)


# ---------------------------------------------------------------------------
# Summary - implemented for you
# ---------------------------------------------------------------------------

def summarise(changes: list[Change]) -> dict:
    """Counts by kind and severity, for the report header."""
    by_kind: dict[str, int] = {}
    by_sev: dict[str, int] = {}
    for c in changes:
        by_kind[c.kind.value] = by_kind.get(c.kind.value, 0) + 1
        by_sev[c.severity] = by_sev.get(c.severity, 0) + 1
    return {
        "total": len(changes),
        "suspicious": sum(1 for c in changes if c.is_suspicious),
        "by_kind": by_kind,
        "by_severity": by_sev,
    }

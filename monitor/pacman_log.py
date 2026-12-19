"""
Reading /var/log/pacman.log: what changed, and when.

WHY THE LOG AS WELL AS THE DATABASE

pacman_db.py answers "what should this file contain right now". It cannot
answer "did that change since my baseline", because the database only holds
the current state. Upgrade a package and the old mtree is simply gone.

The log is the missing half. It records every install, upgrade and removal
with a timestamp, so a change to a package-owned file can be checked against
whether that package was actually touched since the baseline was taken.

That distinction is the whole point of the feature:

    file changed + package upgraded after the baseline + hash matches mtree
        -> an update. Explained.

    file changed + package NOT touched since the baseline
        -> pacman did not do this. Something else did.

Without the log, the second case is invisible: the hash would match whatever
the database says today, and a change made at any time would look current.

FORMAT, AND THE VERSION SPLIT THAT BITES PEOPLE

pacman 5.1 (2018) changed the timestamp format, and logs rotate slowly, so
both appear on real systems and a parser has to read both:

    [2026-12-19T10:02:11+0800] [ALPM] upgraded mesa (1:26.3.1-3 -> 1:26.3.2-1)
    [2018-04-01 10:02] [ALPM] upgraded mesa (18.0.0-1 -> 18.0.1-1)

The older form has no timezone and no seconds. We keep timestamps NAIVE and
local, matching the FIM's FileRecord, so comparisons against file mtimes are
like-for-like. A timezone-aware log line compared against a naive file mtime
raises TypeError in Python, which is a loud failure, but the quieter danger is
"fixing" it by stripping the offset and silently shifting every event by eight
hours.

Lines come from several sources and only [ALPM] carries package transactions:

    [ALPM]            installed / upgraded / removed / downgraded / reinstalled
    [PACMAN]          the command line that was run
    [ALPM-SCRIPTLET]  output from a package's .install script
    [ALPM]            "transaction started" / "transaction completed"
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

DEFAULT_LOG = Path("/var/log/pacman.log")

# [2026-12-19T10:02:11+0800] [ALPM] upgraded mesa (1:26.3.1-3 -> 1:26.3.2-1)
_LINE = re.compile(
    r"^\[(?P<ts>[^\]]+)\]\s+\[(?P<source>[^\]]+)\]\s+(?P<message>.*)$")

# "upgraded mesa (1:26.3.1-3 -> 1:26.3.2-1)" / "installed foo (1.0-1)"
_EVENT = re.compile(
    r"^(?P<action>installed|upgraded|downgraded|removed|reinstalled)\s+"
    r"(?P<name>\S+)\s+"
    r"\((?P<versions>[^)]*)\)\s*$")

_VERSION_ARROW = re.compile(r"^(?P<old>.+?)\s*->\s*(?P<new>.+)$")

_RUNNING = re.compile(r"^Running\s+'(?P<command>.*)'\s*$")

ACTIONS_THAT_WRITE = frozenset({"installed", "upgraded",
                                "downgraded", "reinstalled"})


@dataclass(frozen=True)
class PackageEvent:
    """One package transaction from the log."""

    timestamp: datetime
    action: str                 # installed | upgraded | downgraded | removed | reinstalled
    package: str
    old_version: str = ""
    new_version: str = ""
    raw: str = ""

    @property
    def writes_files(self) -> bool:
        """
        Did this event put files on disk?

        `removed` is the only one that does not, and it needs opposite
        treatment: it explains a file DISAPPEARING, not a file changing.
        """
        return self.action in ACTIONS_THAT_WRITE

    def __str__(self) -> str:
        versions = (f"{self.old_version} -> {self.new_version}"
                    if self.old_version else self.new_version)
        return (f"{self.timestamp:%Y-%m-%d %H:%M:%S} {self.action} "
                f"{self.package} ({versions})")


@dataclass
class LogHistory:
    """Every package event read from the log, newest last."""

    events: list[PackageEvent] = field(default_factory=list)
    commands: list[tuple[datetime, str]] = field(default_factory=list)
    skipped: int = 0
    unparsed_samples: list[str] = field(default_factory=list)

    def since(self, when: datetime | None) -> list[PackageEvent]:
        """Events at or after `when`. All of them if `when` is None."""
        if when is None:
            return list(self.events)
        return [e for e in self.events if e.timestamp >= when]

    def packages_touched_since(self, when: datetime | None) -> dict[str, PackageEvent]:
        """
        {package: most recent event} for packages changed since `when`.

        The MOST RECENT one, because a package upgraded twice between two
        checks is explained by the later upgrade, and reporting the earlier
        one would point a reader at the wrong version's mtree.
        """
        latest: dict[str, PackageEvent] = {}
        for event in self.since(when):
            latest[event.package] = event      # events are in time order
        return latest

    def last_event_for(self, package: str) -> PackageEvent | None:
        for event in reversed(self.events):
            if event.package == package:
                return event
        return None


# ---------------------------------------------------------------------------
# Timestamps
# ---------------------------------------------------------------------------

_TIMESTAMP_FORMATS = (
    "%Y-%m-%dT%H:%M:%S%z",     # 2026-12-19T10:02:11+0800   pacman >= 5.1
    "%Y-%m-%d %H:%M",          # 2018-04-01 10:02           pacman <  5.1
    "%Y-%m-%dT%H:%M:%S",       # no offset, seen in some containers
)


def parse_timestamp(text: str) -> datetime | None:
    """
    Parse either log timestamp format, returning a NAIVE local datetime.

    The offset is parsed and then dropped with astimezone().replace(tzinfo=None),
    not simply truncated. The difference matters on a machine whose log was
    written in another timezone: truncating keeps the wall-clock digits and
    silently misplaces the event, converting puts it on the same timeline as
    the file mtimes it will be compared against.
    """
    text = text.strip()
    # "+08:00" is valid ISO but %z historically wanted "+0800". Normalise.
    normalised = re.sub(r"([+-]\d{2}):(\d{2})$", r"\1\2", text)

    for fmt in _TIMESTAMP_FORMATS:
        try:
            parsed = datetime.strptime(normalised, fmt)
        except ValueError:
            continue
        if parsed.tzinfo is not None:
            return parsed.astimezone().replace(tzinfo=None)
        return parsed
    return None


# ---------------------------------------------------------------------------
# Parsing
# ---------------------------------------------------------------------------

def parse_line(line: str) -> PackageEvent | None:
    """One log line to a PackageEvent, or None if it is not a transaction."""
    m = _LINE.match(line.rstrip("\r\n"))
    if not m or m.group("source") != "ALPM":
        return None

    event = _EVENT.match(m.group("message").strip())
    if not event:
        return None                 # "transaction started", scriptlet output

    timestamp = parse_timestamp(m.group("ts"))
    if timestamp is None:
        return None

    versions = event.group("versions").strip()
    arrow = _VERSION_ARROW.match(versions)
    old, new = (arrow.group("old"), arrow.group("new")) if arrow else ("", versions)

    return PackageEvent(
        timestamp=timestamp,
        action=event.group("action"),
        package=event.group("name"),
        old_version=old.strip(),
        new_version=new.strip(),
        raw=line.rstrip("\r\n"),
    )


def read_log(path: str | Path = DEFAULT_LOG) -> LogHistory:
    """
    Read the whole log.

    Lines that are not transactions are counted, not discarded silently. The
    count is how you tell "this log contains no package events" from "this
    file is not a pacman log", and those two must never look the same - the
    same rule the FIM applies to a parse that produces nothing.

    No size guard: pacman.log on a long-lived desktop is a few tens of MB, read
    once per check. If that ever becomes a problem the fix is to read backwards
    from the end until the baseline timestamp, which is more code than the
    problem currently justifies.
    """
    path = Path(path)
    if not path.is_file():
        raise FileNotFoundError(f"no pacman log at {path}")

    history = LogHistory()
    with open(path, encoding="utf-8", errors="replace") as fh:
        for raw in fh:
            line = raw.rstrip("\r\n")
            if not line.strip():
                continue

            event = parse_line(line)
            if event is not None:
                history.events.append(event)
                continue

            m = _LINE.match(line)
            if m and m.group("source") == "PACMAN":
                command = _RUNNING.match(m.group("message").strip())
                timestamp = parse_timestamp(m.group("ts"))
                if command and timestamp:
                    history.commands.append((timestamp, command.group("command")))
                    continue

            history.skipped += 1
            if len(history.unparsed_samples) < 5:
                history.unparsed_samples.append(line)

    # Sorted rather than assumed: a log that has been concatenated after a
    # rotation can be out of order, and packages_touched_since depends on the
    # ordering being real.
    history.events.sort(key=lambda e: e.timestamp)
    return history


if __name__ == "__main__":
    import argparse

    ap = argparse.ArgumentParser(description="Summarise the pacman log.")
    ap.add_argument("--log", default=str(DEFAULT_LOG))
    ap.add_argument("--since", help="ISO date, e.g. 2026-12-01")
    ap.add_argument("--limit", type=int, default=20)
    args = ap.parse_args()

    hist = read_log(args.log)
    since = datetime.fromisoformat(args.since) if args.since else None
    events = hist.since(since)

    print(f"{len(hist.events)} package event(s), "
          f"{len(hist.commands)} command(s), {hist.skipped} other line(s)")
    if since:
        print(f"{len(events)} since {since:%Y-%m-%d %H:%M:%S}, "
              f"across {len(hist.packages_touched_since(since))} package(s)")
    print()
    for event in events[-args.limit:]:
        print(f"  {event}")

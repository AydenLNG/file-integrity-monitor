#!/usr/bin/env python3
"""
File Integrity Monitor - command line entry point.

    set FIM_KEY first. The tool will not invent one. See monitor/baseline.py.

    python fim.py baseline ./samples/tree            record the current state
    python fim.py check    ./samples/tree            compare against it
    python fim.py check    ./samples/tree --json
    python fim.py check    ./samples/tree --out report.txt

Exit codes, so it composes with cron:

    0   no changes
    1   changes, none indicating concealment
    2   concealment indicators, or a possible webshell
    3   could not run: no baseline, no key, unreadable root
    4   THE BASELINE SIGNATURE DID NOT VERIFY

4 is separate from 3 deliberately. "I could not find the baseline" and "the
baseline has been tampered with" are completely different events, and a script
that treats them the same will page you for a missing file and ignore an attack.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from monitor import baseline as bl
from monitor import report as rp
from monitor import webshell
from monitor.compare import DEFAULTS, CompareConfig, compare
from monitor.records import ChangeKind, sort_changes
from monitor.snapshot import DEFAULT_EXCLUDES, snapshot

DEFAULT_BASELINE = "baseline.json"


def own_files(args: argparse.Namespace) -> tuple[Path, ...]:
    """
    The tool's own output. Skipped by the snapshot if it lands inside the tree,
    or it would be reported as a change on every run.
    """
    b = Path(args.baseline)
    files = [b, b.with_suffix(b.suffix + ".tmp")]
    if getattr(args, "out", None):
        files.append(Path(args.out))
    return tuple(files)


def merged_excludes(extra: list[str]) -> tuple[str, ...]:
    """Defaults PLUS anything given with --exclude, never instead of them."""
    out = list(DEFAULT_EXCLUDES)
    for e in extra:
        if e not in out:
            out.append(e)
    return tuple(out)


def _inside(path: Path, root: Path) -> bool:
    try:
        path.resolve().relative_to(root.resolve())
        return True
    except ValueError:
        return False


def cmd_baseline(args: argparse.Namespace) -> int:
    key = bl.get_key()
    root = Path(args.root)
    excludes = merged_excludes(args.exclude)
    snap = snapshot(root, excludes=excludes, skip_files=own_files(args))

    if not snap.records:
        print(f"error: no files found under {root}", file=sys.stderr)
        return 3

    base = bl.Baseline.build(root.resolve(), snap.records, excludes=excludes)
    bl.save(base, args.baseline, key)

    if _inside(Path(args.baseline), root):
        print(f"warning: the baseline is inside the monitored tree. It is excluded "
              f"from the scan, but anyone who can edit the monitored files can\n"
              f"also delete it. Keep it on another machine or removable media.",
              file=sys.stderr)

    print(f"baselined {snap.count} file(s) under {root.resolve()}")
    print(f"signed and written to {args.baseline}")
    if snap.unreadable:
        print(f"\n{len(snap.unreadable)} file(s) could not be read and are NOT in "
              f"the baseline:", file=sys.stderr)
        for p, err in list(snap.unreadable.items())[:10]:
            print(f"  {p}: {err}", file=sys.stderr)
        print("A file missing from the baseline is a file this tool will never "
              "check.", file=sys.stderr)
    if not base.posix:
        print("\nnote: taken on Windows, so file mode, owner and group were not "
              "recorded.\nPermission changes cannot be detected from this baseline.",
              file=sys.stderr)
    return 0


def cmd_check(args: argparse.Namespace) -> int:
    key = bl.get_key()
    root = Path(args.root)

    try:
        base = bl.load(args.baseline, key)
    except bl.TamperError as exc:
        print(f"\n{'!' * 70}\n{exc}\n{'!' * 70}", file=sys.stderr)
        return 4
    except bl.BaselineError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 3

    # Scan with the excludes recorded IN the signed baseline, so both runs look
    # at the same set of files. A different set would turn every file in the
    # difference into a false ADDED or REMOVED.
    if base.excludes is not None:
        excludes = base.excludes
        if args.exclude and merged_excludes(args.exclude) != excludes:
            print("error: --exclude differs from the excludes recorded in the "
                  "baseline:\n"
                  f"  baseline  {', '.join(excludes)}\n"
                  "Excludes are fixed when the baseline is taken. Re-baseline with "
                  "the new --exclude if the change is intended.", file=sys.stderr)
            return 3
    else:
        excludes = merged_excludes(args.exclude)    # version 1 baseline

    snap = snapshot(root, excludes=excludes, skip_files=own_files(args))
    cfg = CompareConfig(time_tolerance=args.tolerance,
                        ignore_timestamp_only=args.ignore_timestamps)

    changes = compare(base, snap.records, cfg, unreadable=snap.unreadable)

    if cfg.ignore_timestamp_only:
        changes = [c for c in changes if c.kind is not ChangeKind.TIMESTAMP_ONLY]

    if not args.no_webshell:
        added = [c.path for c in changes if c.kind is ChangeKind.ADDED]
        shells = {c.path: c for c in webshell.scan_added(root, added)}
        # Replace the plain ADDED entry with the webshell one, rather than
        # reporting the same file twice.
        changes = [shells.get(c.path, c) for c in changes]

    changes = sort_changes(changes)

    text = (rp.to_json(changes, base, snap, str(root.resolve())) if args.json
            else rp.render(changes, base, snap, str(root.resolve()), args.evidence))
    print(text)

    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
        print(f"\nwritten to {args.out}", file=sys.stderr)

    if any(c.is_suspicious or c.detail.get("webshell") for c in changes):
        return 2
    return 1 if changes else 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Detect file changes, permission changes and timestamp "
                    "manipulation against a signed baseline.",
        epilog="Exit: 0 clean, 1 changes, 2 concealment or webshell, "
               "3 cannot run, 4 BASELINE TAMPERED.")
    sub = ap.add_subparsers(dest="command", required=True)

    for name, fn, helptext in (("baseline", cmd_baseline, "record the current state"),
                               ("check", cmd_check, "compare against the baseline")):
        s = sub.add_parser(name, help=helptext)
        s.add_argument("root", help="directory to monitor")
        s.add_argument("--baseline", default=DEFAULT_BASELINE)
        s.add_argument("--exclude", action="append", default=[],
                       help="directory to skip, added to the defaults (repeatable). "
                            "A plain name matches at any depth; a leading / "
                            "matches only under the root, e.g. /cache")
        s.set_defaults(func=fn)
        if name == "check":
            s.add_argument("--json", action="store_true")
            s.add_argument("--out")
            s.add_argument("--evidence", type=int, default=12)
            s.add_argument("--tolerance", type=float, default=DEFAULTS.time_tolerance,
                           help="seconds of timestamp difference treated as equal")
            s.add_argument("--ignore-timestamps", action="store_true",
                           help="hide timestamp-only changes (concealment "
                                "indicators are still reported)")
            s.add_argument("--no-webshell", action="store_true")

    args = ap.parse_args(argv)

    try:
        return args.func(args)
    except bl.BaselineError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 3
    except (NotADirectoryError, FileNotFoundError, PermissionError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 3
    except Exception as exc:  # noqa: BLE001 - deliberate last resort
        # An uncaught exception exits with code 1, which this tool defines as
        # "changes found, nothing suspicious". A crash must never be readable
        # as a routine result by the cron job watching the exit code.
        print(f"error: unexpected failure, nothing was checked: "
              f"{type(exc).__name__}: {exc}", file=sys.stderr)
        return 3


if __name__ == "__main__":
    sys.exit(main())

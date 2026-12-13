"""
Turning a list of changes into something a person acts on.

Same discipline as the SSH project's report: lead with the verdict, never claim
more than the data supports, and show the evidence so the reader can check you
rather than trust you.
"""

from __future__ import annotations

import json
from datetime import datetime

from monitor.baseline import Baseline
from monitor.compare import summarise
from monitor.records import Change, ChangeKind
from monitor.snapshot import SnapshotResult

LINE = "=" * 78
THIN = "-" * 78


def verdict(changes: list[Change]) -> tuple[str, str]:
    """
    Three outcomes, because the reader is making one decision.

    Note what the suspicious verdict does NOT say. Timestamp manipulation is
    strong evidence of deliberate concealment, but a clock change, a restored
    backup or a filesystem copied between machines can produce the same
    readings. The report says what was observed and what it is consistent with.
    """
    if any(c.is_suspicious for c in changes):
        return ("TIMESTAMP MANIPULATION OBSERVED",
                "One or more files changed in a way that normal operation does not "
                "produce. Consistent with deliberate concealment, though a clock "
                "change or a restored backup can look the same. Investigate before "
                "re-baselining.")
    if any(c.detail.get("webshell") for c in changes):
        return ("POSSIBLE WEBSHELL ADDED",
                "A new file in a web-servable location reads untrusted input and "
                "executes commands. Review it before the web server serves it again.")
    if changes:
        return ("CHANGES DETECTED",
                "Files differ from the baseline, with nothing indicating concealment.")
    return ("NO CHANGES",
            "Every monitored file matches the baseline exactly.")


def render(changes: list[Change], baseline: Baseline, snap: SnapshotResult,
           root: str, evidence: int = 12) -> str:
    label, explanation = verdict(changes)
    stats = summarise(changes)
    out: list[str] = []

    out += [LINE, "FILE INTEGRITY REPORT", LINE,
            f"Generated      {datetime.now():%Y-%m-%d %H:%M:%S}",
            f"Monitored      {root}",
            f"Baseline taken {baseline.created}",
            f"Files checked  {snap.count}"
            + (f"  ({len(snap.unreadable)} unreadable)" if snap.unreadable else ""),
            # The excludes are blind spots. Printed so the reader knows exactly
            # what this report does not cover.
            f"Not monitored  {snap.skipped_dirs} excluded director"
            f"{'y' if snap.skipped_dirs == 1 else 'ies'}"
            + (f"  (rules: {', '.join(baseline.excludes)})"
               if baseline.excludes else ""),
            "",
            f"VERDICT        {label}",
            f"               {explanation}", ""]

    if changes:
        out += [f"Changes        {stats['total']}"
                f"  ({stats['suspicious']} indicating concealment)", ""]

    if not baseline.posix:
        out += ["  NOTE: the baseline was taken on a non-POSIX system, so file mode,",
                "  owner and group were not recorded and permission changes cannot be",
                "  detected. The inode-change-time rule is also disabled there, because",
                "  Windows st_ctime is creation time rather than inode change time.", ""]

    if not changes:
        out += [THIN, "NO CHANGES", THIN,
                "  This is a result, not an absence of one. Every file matched.",
                "  It does not cover files outside the monitored tree, or a change",
                "  made and reverted between two runs.", ""]
    else:
        # Suspicious first and separated, because burying the one finding that
        # matters among forty routine ones is how reports get ignored.
        suspicious = [c for c in changes if c.is_suspicious]
        shells = [c for c in changes if c.detail.get("webshell")]
        routine = [c for c in changes if c not in suspicious and c not in shells]

        for title, group in (("CONCEALMENT INDICATORS", suspicious),
                             ("POSSIBLE WEBSHELLS", shells),
                             ("OTHER CHANGES", routine)):
            if not group:
                continue
            out += [THIN, title, THIN, ""]
            for c in group[:200]:
                out += [f"  [{c.severity.upper():<6}] {c.kind.value}",
                        f"     {c.path}",
                        f"     {c.summary}"]
                for k, v in list(c.detail.items())[:evidence]:
                    if isinstance(v, (dict, list)):
                        v = json.dumps(v, default=str)[:90]
                    out += [f"     {k:<16} {v}"]
                out += [""]
            if len(group) > 200:
                out += [f"  ... {len(group) - 200} more", ""]

        out += recommendations(changes)

    if snap.unreadable:
        out += [THIN, "UNREADABLE FILES", THIN,
                "  A file that was readable when the baseline was taken and is not",
                "  now is itself a change worth explaining.", ""]
        for path, err in list(snap.unreadable.items())[:20]:
            out += [f"  {path}: {err}"]
        out += [""]

    out += [THIN, "LIMITATIONS", THIN,
            "  - Point-in-time. A file changed and changed back between two runs",
            "    leaves no trace here.",
            "  - The baseline is only as trustworthy as its signing key. If an",
            "    attacker can read the key, they can re-sign an edited baseline.",
            "  - Webshell flags are candidates for a human to read, not verdicts.",
            "    Legitimate code shells out too.",
            "  - Only ADDED files are scanned for webshell patterns. Malicious code",
            "    appended to an existing file is reported as a content change and",
            "    not inspected.", "", LINE]
    return "\n".join(out)


def recommendations(changes: list[Change]) -> list[str]:
    out = [THIN, "RECOMMENDED ACTIONS", THIN]
    susp = [c for c in changes if c.is_suspicious]
    shells = [c for c in changes if c.detail.get("webshell")]

    if susp:
        out += ["  IMMEDIATE",
                "  1. Do NOT re-baseline yet. Re-baselining overwrites the only record",
                "     of what these files looked like before, which is the evidence.",
                "  2. Copy the affected files off the host before touching them.",
                "  3. Check whether the system clock was changed around that time, and",
                "     whether a backup was restored. Both produce similar readings and",
                "     ruling them out is what turns an indicator into a finding.", ""]
    if shells:
        out += ["  WEB",
                "  1. Take the file out of the web root before reading it; do not",
                "     request it in a browser.",
                "  2. Check the web server access log for requests to that path. A",
                "     shell that has been used will have been requested.",
                "  3. Find how it was written: upload handling, a vulnerable plugin,",
                "     or an existing shell that dropped it.", ""]

    out += ["  ROUTINE",
            "  - For expected changes, re-run the baseline so the next report is",
            "    about what happened since, not about what you already know.",
            "  - Keep the baseline and its key off the monitored host.", ""]
    return out


def to_json(changes: list[Change], baseline: Baseline,
            snap: SnapshotResult, root: str) -> str:
    label, explanation = verdict(changes)
    return json.dumps({
        "root": root,
        "generated": datetime.now().isoformat(timespec="seconds"),
        "baseline_created": baseline.created,
        "files_checked": snap.count,
        "excluded_directories": snap.skipped_dirs,
        "exclude_rules": list(baseline.excludes or []),
        "verdict": label,
        "verdict_detail": explanation,
        "summary": summarise(changes),
        "changes": [{"kind": c.kind.value, "path": c.path, "severity": c.severity,
                     "summary": c.summary, "detail": c.detail} for c in changes],
        "unreadable": snap.unreadable,
    }, indent=2, default=str)

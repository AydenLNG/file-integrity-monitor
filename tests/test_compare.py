"""
THE SPECIFICATION for compare(). If these pass, your classifier is correct.

    python -m pytest tests/test_compare.py -v
    python -m pytest tests/test_compare.py -k silent -v

Read this file before writing any code in compare.py.

THE MOST IMPORTANT TEST HERE is test_identical_tree_produces_no_changes. Every
other test asks "does it catch the change". That one asks "does it stay quiet
when nothing happened", and a monitor that fails it floods you on every run and
gets switched off within a week.
"""

from __future__ import annotations

import stat

import pytest

from monitor.compare import DEFAULTS, CompareConfig, compare
from monitor.records import ChangeKind
from tests.conftest import T0, base_of, current_of, rec


def kinds(changes) -> list[str]:
    return [c.kind.value for c in changes]


def only(changes):
    assert len(changes) == 1, f"expected exactly one change, got {kinds(changes)}"
    return changes[0]


# ---------------------------------------------------------------------------
# The quiet case
# ---------------------------------------------------------------------------

class TestNoChange:

    def test_identical_tree_produces_no_changes(self):
        """
        THE FALSE POSITIVE TEST. If this fails, fix the classifier, not the test.
        """
        a = rec("etc/app.conf", "config")
        b = rec("lib/util.py", "code")
        assert compare(base_of(a, b), current_of(a, b)) == []

    def test_sub_tolerance_timestamp_drift_is_ignored(self):
        """
        Filesystems disagree about timestamp resolution. FAT32 rounds mtime to
        two seconds; copying a tree between filesystems shifts everything
        slightly. Reporting that as thousands of changes makes the tool useless.
        """
        old = rec("etc/app.conf", "config", mtime=T0)
        new = rec("etc/app.conf", "config", mtime=T0 + 0.4)
        assert compare(base_of(old), current_of(new)) == []

    def test_empty_baseline_and_empty_current(self):
        assert compare(base_of(), current_of()) == []


# ---------------------------------------------------------------------------
# Added and removed
# ---------------------------------------------------------------------------

class TestAddedRemoved:

    def test_added(self):
        old = rec("etc/app.conf", "config")
        new = rec("www/x.txt", "hello")
        c = [x for x in compare(base_of(old), current_of(old, new))]
        assert kinds(c) == ["added"]
        assert c[0].path == "www/x.txt"
        assert c[0].detail["sha256"] == new.sha256
        assert c[0].detail["size"] == new.size

    def test_removed(self):
        a = rec("etc/app.conf", "config")
        b = rec("etc/users.conf", "users")
        c = only(compare(base_of(a, b), current_of(a)))
        assert c.kind is ChangeKind.REMOVED
        assert c.path == "etc/users.conf"

    def test_added_and_removed_together(self):
        old = rec("a.txt", "one")
        new = rec("b.txt", "two")
        assert sorted(kinds(compare(base_of(old), current_of(new)))) == \
            ["added", "removed"]


# ---------------------------------------------------------------------------
# Ordinary content change
# ---------------------------------------------------------------------------

class TestContent:

    def test_edit_with_a_moving_timestamp_is_routine(self):
        old = rec("etc/app.conf", "config", mtime=T0)
        new = rec("etc/app.conf", "config v2", mtime=T0 + 500)
        c = only(compare(base_of(old), current_of(new)))
        assert c.kind is ChangeKind.CONTENT
        assert c.severity == "medium"
        assert not c.is_suspicious
        assert c.detail["old_sha256"] == old.sha256
        assert c.detail["new_sha256"] == new.sha256

    def test_size_is_recorded(self):
        old = rec("f", "short", mtime=T0)
        new = rec("f", "much longer content", mtime=T0 + 500)
        c = only(compare(base_of(old), current_of(new)))
        assert c.detail["old_size"] == 5
        assert c.detail["new_size"] == 19


# ---------------------------------------------------------------------------
# Concealment - the point of the project
# ---------------------------------------------------------------------------

class TestSilentEdit:

    def test_content_changed_but_mtime_did_not(self):
        """
        THE HEADLINE CASE. `touch -r` after an edit. A hash-only monitor calls
        this an ordinary change; the whole value of the tool is that it does not.
        """
        old = rec("lib/db.py", "code", mtime=T0, ctime=T0)
        new = rec("lib/db.py", "code + backdoor", mtime=T0, ctime=T0 + 9000)
        c = only(compare(base_of(old), current_of(new)))
        assert c.kind is ChangeKind.SILENT_EDIT
        assert c.severity == "high"
        assert c.is_suspicious

    def test_silent_edit_records_the_ctime_evidence(self):
        """
        ctime moving while mtime stood still is the corroborating detail. An
        attacker can set mtime; there is no syscall to set ctime.
        """
        old = rec("lib/db.py", "code", mtime=T0, ctime=T0)
        new = rec("lib/db.py", "backdoored", mtime=T0, ctime=T0 + 9000)
        c = only(compare(base_of(old), current_of(new)))
        assert c.detail["ctime_moved"] is True
        assert c.detail["old_sha256"] == old.sha256
        assert c.detail["new_sha256"] == new.sha256

    def test_silent_edit_still_flagged_without_ctime_evidence(self):
        """
        On Windows, or if ctime happens to match, the mtime fact alone is still
        enough. Requiring corroboration would mean missing it on half the
        platforms the tool runs on.
        """
        old = rec("lib/db.py", "code", mtime=T0, ctime=T0, posix=False)
        new = rec("lib/db.py", "backdoored", mtime=T0, ctime=T0, posix=False)
        c = only(compare(base_of(old), current_of(new)))
        assert c.kind is ChangeKind.SILENT_EDIT


class TestMtimeRegression:

    def test_mtime_moved_backwards(self):
        old = rec("docs/README.md", "doc", mtime=T0)
        new = rec("docs/README.md", "doc edited", mtime=T0 - 86400 * 30)
        c = only(compare(base_of(old), current_of(new)))
        assert c.kind is ChangeKind.MTIME_REGRESSION
        assert c.severity == "high"
        assert c.detail["seconds_back"] == pytest.approx(86400 * 30, rel=1e-6)

    def test_regression_beats_silent_edit(self):
        """
        Both could be argued. A backwards jump is the stronger statement,
        because it rules out the clock simply not having ticked.
        """
        old = rec("f", "a", mtime=T0)
        new = rec("f", "b", mtime=T0 - 5000)
        assert only(compare(base_of(old), current_of(new))).kind is \
            ChangeKind.MTIME_REGRESSION

    def test_regression_detected_without_a_content_change(self):
        old = rec("f", "a", mtime=T0)
        new = rec("f", "a", mtime=T0 - 5000)
        assert only(compare(base_of(old), current_of(new))).kind is \
            ChangeKind.MTIME_REGRESSION


class TestCtimeSkew:

    def test_ctime_moved_alone(self):
        """
        Content, permissions and mtime all identical, but the inode was touched.
        A file replaced by a copy that preserved mtime looks exactly like this.
        """
        old = rec("f", "a", mtime=T0, ctime=T0)
        new = rec("f", "a", mtime=T0, ctime=T0 + 7200)
        c = only(compare(base_of(old), current_of(new)))
        assert c.kind is ChangeKind.CTIME_SKEW
        assert c.is_suspicious

    def test_not_run_on_windows_records(self):
        """
        Windows st_ctime is CREATION time, not inode change time. Applying the
        rule there would produce confident nonsense.
        """
        old = rec("f", "a", mtime=T0, ctime=T0, posix=False)
        new = rec("f", "a", mtime=T0, ctime=T0 + 7200, posix=False)
        assert compare(base_of(old), current_of(new)) == []


# ---------------------------------------------------------------------------
# Permissions
# ---------------------------------------------------------------------------

class TestPermissions:

    def test_mode_change(self):
        old = rec("bin/x.sh", "s", mode=0o644, mtime=T0, ctime=T0)
        new = rec("bin/x.sh", "s", mode=0o755, mtime=T0, ctime=T0 + 60)
        c = only(compare(base_of(old), current_of(new)))
        assert c.kind is ChangeKind.PERMISSION
        assert c.severity == "medium"
        assert c.detail["old_mode"] == 0o644
        assert c.detail["new_mode"] == 0o755

    def test_setuid_is_high_severity(self):
        """
        A setuid-root copy of a shell script is the classic quiet backdoor. It
        is a permission change, but not an ordinary one.
        """
        old = rec("bin/backup.sh", "s", mode=0o755, mtime=T0, ctime=T0)
        new = rec("bin/backup.sh", "s", mode=0o4755, mtime=T0, ctime=T0 + 60)
        c = only(compare(base_of(old), current_of(new)))
        assert c.kind is ChangeKind.PERMISSION
        assert c.severity == "high"

    def test_world_writable_is_high_severity(self):
        old = rec("etc/app.conf", "c", mode=0o644, mtime=T0, ctime=T0)
        new = rec("etc/app.conf", "c", mode=0o666, mtime=T0, ctime=T0 + 60)
        assert only(compare(base_of(old), current_of(new))).severity == "high"

    def test_losing_a_dangerous_bit_is_not_escalated(self):
        """Removing setuid is someone fixing a problem, not creating one."""
        old = rec("bin/x", "s", mode=0o4755, mtime=T0, ctime=T0)
        new = rec("bin/x", "s", mode=0o755, mtime=T0, ctime=T0 + 60)
        assert only(compare(base_of(old), current_of(new))).severity == "medium"

    def test_ownership_change(self):
        old = rec("f", "a", uid=1000, gid=1000, mtime=T0, ctime=T0)
        new = rec("f", "a", uid=0, gid=0, mtime=T0, ctime=T0 + 60)
        c = only(compare(base_of(old), current_of(new)))
        assert c.kind is ChangeKind.PERMISSION
        assert c.detail["old_uid"] == 1000 and c.detail["new_uid"] == 0

    def test_permission_beats_ctime_skew(self):
        """
        Changing a mode updates ctime by definition. Reporting both would be two
        findings for one event, and the ctime one would be the less informative.
        """
        old = rec("f", "a", mode=0o644, mtime=T0, ctime=T0)
        new = rec("f", "a", mode=0o600, mtime=T0, ctime=T0 + 60)
        assert only(compare(base_of(old), current_of(new))).kind is \
            ChangeKind.PERMISSION

    def test_not_compared_when_either_side_is_non_posix(self):
        """
        A Linux baseline checked from Windows would otherwise report every
        single file as permission-changed.
        """
        old = rec("f", "a", mode=0o644, posix=True)
        new = rec("f", "a", mode=0, posix=False)
        assert compare(base_of(old), current_of(new)) == []


# ---------------------------------------------------------------------------
# Type changes and timestamps
# ---------------------------------------------------------------------------

class TestTypeAndTimestamps:

    def test_file_replaced_by_symlink(self):
        old = rec("etc/app.conf", "config")
        new = rec("etc/app.conf", "config", is_symlink=True, link_target="/tmp/evil")
        c = only(compare(base_of(old), current_of(new)))
        assert c.kind is ChangeKind.TYPE_CHANGED
        assert c.severity == "high"

    def test_symlink_repointed(self):
        old = rec("link", "x", is_symlink=True, link_target="/etc/hosts")
        new = rec("link", "x", is_symlink=True, link_target="/tmp/evil")
        assert only(compare(base_of(old), current_of(new))).kind is \
            ChangeKind.TYPE_CHANGED

    def test_touched_but_not_edited_is_low(self):
        """
        Backup tools do this constantly. It must be visible but must not be
        confused with concealment.
        """
        old = rec("lib/util.py", "code", mtime=T0, ctime=T0)
        new = rec("lib/util.py", "code", mtime=T0 + 5000, ctime=T0 + 5000)
        c = only(compare(base_of(old), current_of(new)))
        assert c.kind is ChangeKind.TIMESTAMP_ONLY
        assert c.severity == "low"
        assert not c.is_suspicious


# ---------------------------------------------------------------------------
# Properties
# ---------------------------------------------------------------------------

class TestProperties:

    def test_one_change_per_path_at_most(self):
        old = [rec(f"f{i}", "a", mtime=T0, ctime=T0) for i in range(5)]
        new = [rec(f"f{i}", "b", mtime=T0, ctime=T0 + 99) for i in range(5)]
        changes = compare(base_of(*old), current_of(*new))
        assert len(changes) == len({c.path for c in changes}) == 5

    def test_sorted_high_severity_first(self):
        old = [rec("a", "x", mtime=T0, ctime=T0), rec("b", "x", mtime=T0, ctime=T0)]
        new = [rec("a", "x", mtime=T0 + 5000, ctime=T0 + 5000),   # low
               rec("b", "y", mtime=T0, ctime=T0 + 5000)]           # high
        changes = compare(base_of(*old), current_of(*new))
        assert changes[0].severity == "high"

    def test_every_change_has_a_summary(self):
        old = rec("f", "a", mtime=T0)
        new = rec("f", "b", mtime=T0 + 500)
        for c in compare(base_of(old), current_of(new)):
            assert c.summary and c.severity in ("low", "medium", "high")

    def test_custom_tolerance_is_respected(self):
        old = rec("f", "a", mtime=T0, ctime=T0)
        new = rec("f", "a", mtime=T0 + 3, ctime=T0 + 3)
        assert compare(base_of(old), current_of(new))        # default tol 1.0
        loose = CompareConfig(time_tolerance=10.0)
        assert compare(base_of(old), current_of(new), loose) == []

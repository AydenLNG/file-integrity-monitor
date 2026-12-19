"""
Tests for the pacman log reader.
"""

from __future__ import annotations

from datetime import datetime

import pytest

from monitor.pacman_log import (LogHistory, PackageEvent, parse_line,
                                parse_timestamp, read_log)
from tests.fixtures import pacman_fixture as fx


@pytest.fixture
def log(tmp_path):
    fx.build(tmp_path)
    return fx.log_path(tmp_path)


@pytest.fixture
def history(log):
    return read_log(log)


# ---------------------------------------------------------------------------
# Timestamps
# ---------------------------------------------------------------------------

class TestTimestamps:

    def test_modern_format_with_offset(self):
        ts = parse_timestamp("2026-12-19T10:02:11+0800")
        assert ts is not None and ts.tzinfo is None     # naive, like file mtimes

    def test_colon_in_the_offset(self):
        """Valid ISO 8601, and strptime's %z historically wanted +0800."""
        assert parse_timestamp("2026-12-19T10:02:11+08:00") is not None

    def test_old_format_without_seconds(self):
        """pacman < 5.1, which still appears in logs that have not rotated."""
        assert parse_timestamp("2018-04-01 10:02") == datetime(2018, 4, 1, 10, 2)

    def test_no_offset(self):
        assert parse_timestamp("2026-12-19T10:02:11") == \
            datetime(2026, 12, 19, 10, 2, 11)

    def test_offset_is_converted_not_truncated(self):
        """
        Truncating keeps the wall-clock digits and silently misplaces an event
        logged in another timezone. Converting puts it on the same timeline as
        the file mtimes it will be compared against.
        """
        utc = parse_timestamp("2026-12-19T00:00:00+0000")
        plus8 = parse_timestamp("2026-12-19T08:00:00+0800")
        assert utc == plus8

    def test_garbage_returns_none(self):
        assert parse_timestamp("not a date") is None
        assert parse_timestamp("") is None


# ---------------------------------------------------------------------------
# Single lines
# ---------------------------------------------------------------------------

class TestParseLine:

    def test_upgrade(self):
        e = parse_line("[2026-12-18T22:40:13+0800] [ALPM] upgraded lib32-mesa "
                       "(1:26.3.1-3 -> 1:26.3.2-1)")
        assert e.action == "upgraded"
        assert e.package == "lib32-mesa"
        assert e.old_version == "1:26.3.1-3"
        assert e.new_version == "1:26.3.2-1"
        assert e.writes_files

    def test_install_has_no_old_version(self):
        e = parse_line("[2026-12-10T09:15:03+0800] [ALPM] installed nginx (1.27.3-1)")
        assert e.old_version == ""
        assert e.new_version == "1.27.3-1"

    def test_remove_does_not_write_files(self):
        """
        It explains a file DISAPPEARING, not a file changing. Treating the two
        the same would let a removal excuse an edit.
        """
        e = parse_line("[2026-12-18T22:40:14+0800] [ALPM] removed oldfont (2.1-4)")
        assert e.action == "removed"
        assert not e.writes_files

    def test_downgrade_and_reinstall_write_files(self):
        for action in ("downgraded nginx (1.27.3-1 -> 1.27.2-1)",
                       "reinstalled filesystem (2026.12-1)"):
            e = parse_line(f"[2026-12-19T08:00:01+0800] [ALPM] {action}")
            assert e.writes_files

    def test_epoch_in_the_version_survives(self):
        e = parse_line("[2026-12-18T22:40:13+0800] [ALPM] upgraded foo "
                       "(1:2.0-1 -> 2:3.0-1)")
        assert e.old_version == "1:2.0-1" and e.new_version == "2:3.0-1"

    def test_non_alpm_sources_are_not_events(self):
        assert parse_line("[2026-12-10T09:15:02+0800] [PACMAN] Running 'pacman -Syu'") is None
        assert parse_line("[2026-12-10T09:15:03+0800] [ALPM-SCRIPTLET] output") is None

    def test_transaction_markers_are_not_events(self):
        assert parse_line("[2026-12-10T09:15:02+0800] [ALPM] transaction started") is None

    def test_garbage_is_not_an_event(self):
        assert parse_line("") is None
        assert parse_line("random text") is None

    def test_raw_line_is_kept(self):
        line = "[2026-12-10T09:15:03+0800] [ALPM] installed nginx (1.27.3-1)"
        assert parse_line(line).raw == line


# ---------------------------------------------------------------------------
# Whole log
# ---------------------------------------------------------------------------

class TestReadLog:

    def test_event_count(self, history):
        # 7 ALPM transactions in the fixture; everything else is noise.
        assert len(history.events) == 7

    def test_both_timestamp_formats_in_one_file(self, history):
        years = {e.timestamp.year for e in history.events}
        assert 2018 in years and 2026 in years

    def test_commands_captured(self, history):
        commands = [c for _, c in history.commands]
        assert "pacman -Syu" in commands
        assert len(history.commands) == 4

    def test_noise_is_counted_not_silently_dropped(self, history):
        """
        'no package events' and 'this is not a pacman log' must never look the
        same, which is the rule the FIM's own parsers follow.
        """
        assert history.skipped > 0

    def test_events_are_in_time_order(self, history):
        times = [e.timestamp for e in history.events]
        assert times == sorted(times)

    def test_missing_file_raises(self, tmp_path):
        with pytest.raises(FileNotFoundError):
            read_log(tmp_path / "nope.log")

    def test_empty_log_is_readable_and_empty(self, tmp_path):
        p = tmp_path / "pacman.log"
        p.write_text("")
        h = read_log(p)
        assert h.events == [] and h.skipped == 0


# ---------------------------------------------------------------------------
# Queries - what attribution will actually use
# ---------------------------------------------------------------------------

class TestQueries:

    def test_since_filters_by_time(self, history):
        after = history.since(datetime(2026, 12, 15))
        assert all(e.timestamp >= datetime(2026, 12, 15) for e in after)
        assert len(after) < len(history.events)

    def test_since_none_returns_everything(self, history):
        assert len(history.since(None)) == len(history.events)

    def test_packages_touched_since(self, history):
        touched = history.packages_touched_since(datetime(2026, 12, 15))
        assert set(touched) == {"coreutils", "lib32-mesa", "oldfont",
                                "filesystem", "nginx"}

    def test_touched_returns_the_most_recent_event_per_package(self, history):
        """
        nginx is installed on the 10th and downgraded on the 19th. A change to
        an nginx file is explained by the DOWNGRADE, and pointing a reader at
        the install would send them to the wrong version's mtree.
        """
        touched = history.packages_touched_since(datetime(2026, 12, 1))
        assert touched["nginx"].action == "downgraded"
        assert touched["nginx"].new_version == "1.27.2-1"

    def test_untouched_package_is_absent(self, history):
        """
        The signal that matters. A file changed, its package is NOT in this
        dict, so pacman did not do it.
        """
        assert "coreutils" not in history.packages_touched_since(
            datetime(2026, 12, 19))

    def test_last_event_for(self, history):
        assert history.last_event_for("oldfont").action == "removed"
        assert history.last_event_for("neverinstalled") is None


class TestConstruction:

    def test_history_defaults_are_independent(self):
        """A mutable default shared between instances is a classic bug."""
        a, b = LogHistory(), LogHistory()
        a.events.append(PackageEvent(datetime.now(), "installed", "x"))
        assert b.events == []

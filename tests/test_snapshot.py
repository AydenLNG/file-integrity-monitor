"""
Snapshot tests. These already pass - snapshot.py is written.

The symlink tests matter most. Following links while walking a tree is both a
correctness bug and a denial of service an attacker can trigger.
"""

from __future__ import annotations

import hashlib
import os
import stat

import pytest

from monitor.snapshot import record_file, sha256_file, snapshot

POSIX = os.name != "nt"


@pytest.fixture
def tree(tmp_path):
    (tmp_path / "etc").mkdir()
    (tmp_path / "www" / "uploads").mkdir(parents=True)
    (tmp_path / "etc" / "app.conf").write_text("listen = 8080\n")
    (tmp_path / "www" / "index.php").write_text("<?php echo 1; ?>")
    (tmp_path / "www" / "uploads" / "a.txt").write_text("x")
    return tmp_path


class TestWalking:

    def test_finds_every_file(self, tree):
        r = snapshot(tree)
        assert set(r.records) == {"etc/app.conf", "www/index.php",
                                  "www/uploads/a.txt"}

    def test_paths_are_relative_with_forward_slashes(self, tree):
        """
        So a baseline taken at /opt/app is comparable to the same tree at
        D:\\app, and one taken on Linux is comparable on Windows.
        """
        for path in snapshot(tree).records:
            assert not path.startswith("/")
            assert "\\" not in path

    def test_excluded_directories_are_pruned(self, tree):
        (tree / "__pycache__").mkdir()
        (tree / "__pycache__" / "x.pyc").write_bytes(b"\x00")
        assert "__pycache__/x.pyc" not in snapshot(tree).records

    def test_custom_excludes(self, tree):
        assert "www/index.php" not in snapshot(tree, excludes=("www",)).records

    def test_not_a_directory_raises(self, tree):
        with pytest.raises(NotADirectoryError):
            snapshot(tree / "etc" / "app.conf")

    def test_empty_directory(self, tmp_path):
        assert snapshot(tmp_path).records == {}


class TestHashing:

    def test_hash_matches_hashlib(self, tree):
        p = tree / "etc" / "app.conf"
        assert sha256_file(p) == hashlib.sha256(p.read_bytes()).hexdigest()

    def test_large_file_is_chunked_not_slurped(self, tmp_path):
        """
        Three extra lines removes 'this tool cannot hash a file bigger than
        memory' as a failure mode.
        """
        p = tmp_path / "big.bin"
        p.write_bytes(b"\xa5" * (3 * 1024 * 1024 + 7))
        assert sha256_file(p) == hashlib.sha256(p.read_bytes()).hexdigest()

    def test_empty_file_hashes(self, tmp_path):
        p = tmp_path / "e"
        p.write_bytes(b"")
        assert len(sha256_file(p)) == 64


@pytest.mark.skipif(not POSIX, reason="symlinks need POSIX or admin on Windows")
class TestSymlinks:

    def test_link_is_recorded_not_followed(self, tree):
        (tree / "etc" / "link.conf").symlink_to(tree / "etc" / "app.conf")
        r = snapshot(tree).records["etc/link.conf"]
        assert r.is_symlink
        assert r.link_target.endswith("app.conf")

    def test_link_hash_is_of_the_target_path(self, tree):
        """
        So repointing a link registers as a content change rather than being
        invisible.
        """
        link = tree / "etc" / "link.conf"
        link.symlink_to("/etc/hosts")
        r = snapshot(tree).records["etc/link.conf"]
        assert r.sha256 == hashlib.sha256(b"/etc/hosts").hexdigest()

    def test_a_link_to_the_root_does_not_cause_infinite_recursion(self, tree):
        """
        THE DENIAL OF SERVICE. Following links means an attacker plants a link
        to / and the tool walks the whole filesystem.
        """
        (tree / "www" / "loop").symlink_to(tree)
        r = snapshot(tree)
        assert all("loop/" not in p for p in r.records)
        assert r.records["www/loop"].is_symlink

    def test_broken_link_is_still_recorded(self, tree):
        (tree / "etc" / "dangling").symlink_to(tree / "etc" / "nothing-here")
        assert "etc/dangling" in snapshot(tree).records


@pytest.mark.skipif(not POSIX, reason="POSIX metadata only")
class TestMetadata:

    def test_mode_uid_gid_recorded(self, tree):
        p = tree / "etc" / "app.conf"
        os.chmod(p, 0o640)
        r = snapshot(tree).records["etc/app.conf"]
        assert r.mode == 0o640
        assert r.uid == os.getuid()
        assert r.posix is True

    def test_mode_excludes_the_file_type_bits(self, tree):
        """S_IMODE, so a regular file and a symlink with the same permissions
        compare equal on mode."""
        r = snapshot(tree).records["etc/app.conf"]
        assert r.mode < 0o10000

    def test_setuid_bit_is_preserved(self, tree):
        p = tree / "etc" / "app.conf"
        os.chmod(p, 0o4755)
        assert snapshot(tree).records["etc/app.conf"].mode & stat.S_ISUID


class TestUnreadable:

    @pytest.mark.skipif(not POSIX or os.geteuid() == 0,
                        reason="root can read anything")
    def test_unreadable_file_is_reported_not_skipped(self, tree):
        """
        Permission denied on a file that was readable yesterday is itself a
        finding. Silently skipping it hides exactly that.
        """
        p = tree / "etc" / "secret.conf"
        p.write_text("x")
        os.chmod(p, 0o000)
        r = snapshot(tree)
        assert "etc/secret.conf" in r.unreadable
        assert "etc/secret.conf" not in r.records

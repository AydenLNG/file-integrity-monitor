"""
Tests for the pacman database reader.

Ground truth comes from tests/fixtures/pacman_fixture.py, which built the
fixture and therefore knows exactly what is in it.
"""

from __future__ import annotations

import gzip

import pytest

from monitor.pacman_db import (METADATA_FILES, PacmanDBError, backup_paths,
                               load_index, load_package, parse_desc,
                               parse_mtree, unescape)
from tests.fixtures import pacman_fixture as fx


@pytest.fixture
def db(tmp_path):
    fx.build(tmp_path)
    return fx.db_path(tmp_path)


@pytest.fixture
def index(db):
    return load_index(db, strict=True)


# ---------------------------------------------------------------------------
# Path escaping
# ---------------------------------------------------------------------------

class TestUnescape:

    def test_plain_path_untouched(self):
        assert unescape("usr/bin/ls") == "usr/bin/ls"

    def test_space(self):
        r"""\040 is a space. Fonts and firmware packages really do ship these."""
        assert unescape(r"usr/lib/firmware\040blob.bin") == \
            "usr/lib/firmware blob.bin"

    def test_backslash(self):
        assert unescape(r"weird\\name") == r"weird\name"

    def test_backslash_before_digits_is_not_an_octal_escape(self):
        r"""
        `\\040` is an escaped backslash followed by the literal text 040, not
        a space. Decoding the backslash first is what gets this right.
        """
        assert unescape(r"a\\040b") == r"a\040b"

    def test_multiple_escapes(self):
        assert unescape(r"a\040b\040c") == "a b c"

    def test_incomplete_escape_is_left_alone(self):
        assert unescape(r"a\04b") == r"a\04b"


# ---------------------------------------------------------------------------
# desc
# ---------------------------------------------------------------------------

class TestDesc:

    def test_sections(self):
        s = parse_desc("%NAME%\nmesa\n\n%VERSION%\n1:26.3.2-1\n")
        assert s["NAME"] == ["mesa"]
        assert s["VERSION"] == ["1:26.3.2-1"]

    def test_multi_value_section(self):
        s = parse_desc("%DEPENDS%\nglibc\nzlib\nlibdrm\n")
        assert s["DEPENDS"] == ["glibc", "zlib", "libdrm"]

    def test_empty_section_is_present_but_empty(self):
        assert parse_desc("%VALIDATION%\n\n%NAME%\nfoo\n")["VALIDATION"] == []

    def test_backup_keeps_the_path_and_drops_the_hash(self):
        """
        The hash algorithm pacman writes here has varied across versions, and
        mtree carries an authoritative SHA-256 for the same file, so parsing
        it would be tracking a moving format for no benefit.
        """
        s = parse_desc("%BACKUP%\netc/nginx/nginx.conf\tdeadbeef\n")
        assert backup_paths(s) == {"etc/nginx/nginx.conf"}

    def test_backup_leading_slash_stripped(self):
        s = parse_desc("%BACKUP%\n/etc/foo.conf\tabc\n")
        assert backup_paths(s) == {"etc/foo.conf"}

    def test_no_backup_section(self):
        assert backup_paths(parse_desc("%NAME%\nfoo\n")) == frozenset()


# ---------------------------------------------------------------------------
# mtree
# ---------------------------------------------------------------------------

class TestMtree:

    def test_basic_entry(self):
        e = parse_mtree("#mtree\n./usr/bin/ls size=10 sha256digest=abc123\n")
        assert len(e) == 1
        assert e[0]["path"] == "usr/bin/ls"
        assert e[0]["sha256digest"] == "abc123"

    def test_set_applies_defaults_to_later_lines(self):
        e = parse_mtree("/set type=file uid=0 mode=644\n./a\n./b mode=755\n")
        assert e[0]["mode"] == "644"
        assert e[1]["mode"] == "755"       # per-line value wins
        assert e[1]["uid"] == "0"          # default still applies

    def test_unset_removes_a_default(self):
        e = parse_mtree("/set mode=644\n./a\n/unset mode\n./b\n")
        assert e[0]["mode"] == "644"
        assert "mode" not in e[1]

    def test_comments_and_blank_lines_ignored(self):
        assert len(parse_mtree("#mtree\n\n# a comment\n./a\n\n")) == 1

    def test_octal_escape_decoded_in_the_path(self):
        e = parse_mtree(r"./usr/share/f\040b.bin size=1")
        assert e[0]["path"] == "usr/share/f b.bin"

    def test_unknown_keyword_warns_once_and_does_not_crash(self):
        warnings: list[str] = []
        e = parse_mtree("./a flags=none\n./b flags=none\n", warnings)
        assert len(e) == 2
        assert len(warnings) == 1          # warned once, not per line
        assert "flags" in warnings[0]

    def test_relative_entry_descends_into_directories(self):
        """
        Arch emits full paths only, so this never fires in practice. It is
        implemented because the format allows it, and a parser that silently
        mangles valid input is worse than one that refuses it.
        """
        e = parse_mtree("usr type=dir\nbin type=dir\nls size=1\n")
        assert [x["path"] for x in e] == ["usr", "usr/bin", "usr/bin/ls"]

    def test_dot_dot_returns_to_the_parent(self):
        e = parse_mtree("usr type=dir\nls size=1\n..\nother size=1\n")
        assert [x["path"] for x in e] == ["usr", "usr/ls", "other"]

    def test_dotfile_at_the_package_root_keeps_its_dot(self):
        """
        Regression. `lstrip("./")` strips any run of "." and "/" characters,
        so "./.BUILDINFO" became "BUILDINFO" and stopped matching the
        metadata exclusion list. It would have mangled every dotfile a
        package ships, not just the metadata.
        """
        e = parse_mtree("./.BUILDINFO size=1\n./etc/.hidden size=1\n")
        assert [x["path"] for x in e] == [".BUILDINFO", "etc/.hidden"]

    def test_type_and_link_captured(self):
        e = parse_mtree("./lib/libGL.so type=link link=libGL.so.1\n")
        assert e[0]["type"] == "link"
        assert e[0]["link"] == "libGL.so.1"


# ---------------------------------------------------------------------------
# Loading a package
# ---------------------------------------------------------------------------

class TestLoadPackage:

    def test_name_and_version_come_from_desc_not_the_directory(self, db):
        """
        THE DIRECTORY-NAME TRAP. `lib32-mesa-1:26.3.2-1` has hyphens in both
        halves, so splitting the directory name gives the wrong answer no
        matter which hyphen you pick.
        """
        pkg = load_package(db / "lib32-mesa-1:26.3.2-1")
        assert pkg.name == "lib32-mesa"
        assert pkg.version == "1:26.3.2-1"

    def test_metadata_files_are_excluded(self, db):
        """
        Every real mtree lists .BUILDINFO, .PKGINFO and .MTREE, and none of
        them is installed. Counting them invents phantom missing files.
        """
        pkg = load_package(db / "coreutils-9.5-1")
        assert not (set(pkg.files) & METADATA_FILES)
        assert set(pkg.files) == {"usr", "usr/bin", "usr/bin/ls", "usr/bin/cat"}

    def test_hashes_match_the_fixture(self, db):
        pkg = load_package(db / "coreutils-9.5-1")
        assert pkg.files["usr/bin/ls"].sha256 == fx.sha("#!/bin/sh\n# pretend ls\n")

    def test_mode_parsed_as_octal(self, db):
        pkg = load_package(db / "coreutils-9.5-1")
        assert pkg.files["usr/bin/ls"].mode == 0o755
        assert pkg.files["usr"].mode == 0o755

    def test_directories_and_links_are_typed(self, db):
        pkg = load_package(db / "lib32-mesa-1:26.3.2-1")
        assert pkg.files["usr/lib32"].entry_type == "dir"
        link = pkg.files["usr/lib32/libGL.so"]
        assert link.entry_type == "link"
        assert link.link_target == "libGL.so.1.2.0"
        assert not link.is_regular

    def test_escaped_path_is_decoded(self, db):
        pkg = load_package(db / "lib32-mesa-1:26.3.2-1")
        assert "usr/lib/firmware/firmware blob.bin" in pkg.files

    def test_backup_flag_set_from_desc(self, db):
        pkg = load_package(db / "nginx-1.27.3-1")
        assert pkg.files["etc/nginx/nginx.conf"].is_backup
        assert not pkg.files["usr/bin/nginx"].is_backup

    def test_install_reason(self, db):
        assert load_package(db / "lib32-mesa-1:26.3.2-1").reason == "dependency"
        assert load_package(db / "coreutils-9.5-1").reason == "explicit"

    def test_missing_desc_raises(self, tmp_path):
        (tmp_path / "broken-1.0-1").mkdir()
        with pytest.raises(PacmanDBError, match="no desc"):
            load_package(tmp_path / "broken-1.0-1")

    def test_missing_mtree_raises_with_an_explanation(self, db):
        (db / "coreutils-9.5-1" / "mtree").unlink()
        with pytest.raises(PacmanDBError, match="no mtree"):
            load_package(db / "coreutils-9.5-1")

    def test_truncated_mtree_is_refused_not_half_read(self, db):
        """
        A partial package list silently becomes a partial check, which is the
        failure mode this whole project exists to avoid.
        """
        target = db / "coreutils-9.5-1" / "mtree"
        target.write_bytes(gzip.compress(b"#mtree\n./usr/bin/ls size=1\n")[:12])
        with pytest.raises(PacmanDBError):
            load_package(db / "coreutils-9.5-1")


# ---------------------------------------------------------------------------
# The index
# ---------------------------------------------------------------------------

class TestIndex:

    def test_all_packages_loaded(self, index):
        assert set(index.packages) == {"coreutils", "nginx", "lib32-mesa"}

    def test_non_directory_entries_are_skipped(self, index):
        """ALPM_DB_VERSION sits in the database root and is not a package."""
        assert "ALPM_DB_VERSION" not in index.packages
        assert not index.unreadable

    def test_owner_lookup(self, index):
        assert index.owner("usr/bin/nginx").package == "nginx"
        assert index.owner("/usr/bin/nginx").package == "nginx"   # leading slash
        assert index.owner("usr/local/bin/mine") is None

    def test_owns(self, index):
        assert index.owns("usr/bin/ls")
        assert not index.owns("home/ayden/notes.txt")

    def test_counts(self, index):
        assert index.file_count == len(index.by_path)
        assert index.regular_file_count < index.file_count    # dirs and a link

    def test_unknown_keyword_recorded_as_a_warning(self, index):
        assert any("flags" in w for w in index.warnings)

    def test_conflicting_owners_warn(self, db):
        """
        pacman refuses conflicting files at install time, so this should never
        happen on a healthy system - which is exactly why it is worth saying
        out loud rather than resolving quietly.
        """
        import shutil
        shutil.copytree(db / "coreutils-9.5-1", db / "impostor-1.0-1")
        (db / "impostor-1.0-1" / "desc").write_text(
            "%NAME%\nimpostor\n\n%VERSION%\n1.0-1\n", encoding="utf-8")
        idx = load_index(db, strict=True)
        assert any("usr/bin/ls" in w for w in idx.warnings)

    def test_broken_package_does_not_blind_the_rest(self, db):
        """
        strict=False: one unreadable package must not stop the other two being
        checked. It is recorded, not swallowed.
        """
        (db / "nginx-1.27.3-1" / "mtree").unlink()
        idx = load_index(db, strict=False)
        assert "nginx-1.27.3-1" in idx.unreadable
        assert "coreutils" in idx.packages

    def test_strict_mode_raises_instead(self, db):
        (db / "nginx-1.27.3-1" / "mtree").unlink()
        with pytest.raises(PacmanDBError):
            load_index(db, strict=True)

    def test_missing_database_raises_with_an_arch_note(self, tmp_path):
        with pytest.raises(PacmanDBError, match="Arch-only"):
            load_index(tmp_path / "nope")


# ---------------------------------------------------------------------------
# Against a real filesystem
# ---------------------------------------------------------------------------

class TestAgainstInstalledFiles:
    """
    The fixture can write its files onto a fake root, so hashes can be checked
    against bytes actually on disk rather than against another hardcoded
    string.
    """

    def test_installed_files_match_their_mtree_hashes(self, tmp_path):
        fx.build(tmp_path)
        fx.install_files(tmp_path)
        index = load_index(fx.db_path(tmp_path), strict=True)

        from monitor.snapshot import sha256_file
        checked = 0
        for owned in index.by_path.values():
            if not owned.is_regular:
                continue
            on_disk = tmp_path / owned.path
            if not on_disk.is_file():
                continue
            assert sha256_file(on_disk) == owned.sha256, owned.path
            checked += 1
        assert checked >= 5

    def test_an_edited_file_no_longer_matches(self, tmp_path):
        """The package_mismatch signal, before attribution exists to name it."""
        fx.build(tmp_path)
        fx.install_files(tmp_path)
        index = load_index(fx.db_path(tmp_path), strict=True)

        target = tmp_path / "usr/bin/ls"
        target.write_text("#!/bin/sh\n# backdoored\n")

        from monitor.snapshot import sha256_file
        assert sha256_file(target) != index.owner("usr/bin/ls").sha256

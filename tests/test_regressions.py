"""
Regression tests, one group per bug fixed. Each test failed (or hung, or crashed)
before its fix.
"""

from __future__ import annotations

import json
import os
import threading

import pytest

import fim
from monitor import baseline as bl
from monitor import webshell
from monitor.compare import compare
from monitor.records import ChangeKind
from monitor.snapshot import DEFAULT_EXCLUDES, snapshot
from tests.conftest import T0, base_of, current_of, rec

POSIX = os.name != "nt"


@pytest.fixture
def tree(tmp_path):
    root = tmp_path / "site"
    (root / "www" / "uploads").mkdir(parents=True)
    (root / "etc").mkdir()
    (root / "www" / "index.php").write_text("<?php echo 1; ?>")
    (root / "etc" / "app.conf").write_text("listen = 8080\n")
    return root


# ---------------------------------------------------------------------------
# Bug 3 - FIFOs and devices must never be opened
# ---------------------------------------------------------------------------

@pytest.mark.skipif(not POSIX or not hasattr(os, "mkfifo"), reason="needs mkfifo")
class TestSpecialFiles:

    def test_fifo_does_not_hang_the_snapshot(self, tree):
        os.mkfifo(tree / "www" / "uploads" / "pipe")
        result = {}
        t = threading.Thread(target=lambda: result.update(r=snapshot(tree)), daemon=True)
        t.start()
        t.join(timeout=5)
        assert not t.is_alive(), "snapshot hung on a named pipe"
        r = result["r"].records["www/uploads/pipe"]
        assert r.file_type == "fifo" and r.sha256 == ""

    def test_file_replaced_by_fifo_is_a_type_change(self):
        old = rec("www/x", "a")
        new = rec("www/x", "")
        new = type(new)(**{**new.to_dict(), "file_type": "fifo", "sha256": ""})
        c = compare(base_of(old), current_of(new))
        assert c[0].kind is ChangeKind.TYPE_CHANGED and c[0].severity == "high"


# ---------------------------------------------------------------------------
# Bug 4 - system excludes are anchored at the root
# ---------------------------------------------------------------------------

class TestAnchoredExcludes:

    def test_run_and_dev_deep_in_the_tree_are_still_monitored(self, tree):
        for d in ("run", "dev", "proc", "sys"):
            (tree / "www" / "uploads" / d).mkdir()
            (tree / "www" / "uploads" / d / "x.php").write_text("<?php ?>")
        recs = snapshot(tree).records
        for d in ("run", "dev", "proc", "sys"):
            assert f"www/uploads/{d}/x.php" in recs

    def test_run_at_the_root_is_excluded(self, tree):
        (tree / "run").mkdir()
        (tree / "run" / "pid").write_text("1")
        r = snapshot(tree)
        assert "run/pid" not in r.records
        assert r.skipped_dirs == 1

    def test_name_excludes_still_match_at_any_depth(self, tree):
        (tree / "www" / "node_modules").mkdir()
        (tree / "www" / "node_modules" / "a.js").write_text("x")
        assert "www/node_modules/a.js" not in snapshot(tree).records


# ---------------------------------------------------------------------------
# Bug 5 - --exclude adds to the defaults; excludes are signed and reused
# ---------------------------------------------------------------------------

class TestExcludes:

    def test_exclude_adds_to_defaults_instead_of_replacing_them(self):
        merged = fim.merged_excludes(["logs"])
        assert set(DEFAULT_EXCLUDES) <= set(merged) and "logs" in merged

    def test_excludes_are_signed(self, tmp_path, key):
        path = tmp_path / "b.json"
        bl.save(bl.Baseline.build(tmp_path, {}, excludes=("/cache",)), path, key)
        assert bl.load(path, key).excludes == ("/cache",)
        doc = json.loads(path.read_text())
        doc["payload"]["excludes"].append("www")       # widen the blind spots
        path.write_text(json.dumps(doc))
        with pytest.raises(bl.TamperError):
            bl.load(path, key)

    def test_version_1_baseline_without_excludes_still_loads(self, tmp_path, key):
        payload = {"version": 1, "root": "/x", "created": "now", "posix": True,
                   "records": [rec("f", "a").to_dict() | {}]}
        del payload["records"][0]["file_type"]           # v1 records lack it
        path = tmp_path / "b.json"
        path.write_text(json.dumps({"payload": payload,
                                    "hmac_sha256": bl.sign(payload, key)}))
        b = bl.load(path, key)
        assert b.excludes is None and b.records["f"].file_type == "file"


# ---------------------------------------------------------------------------
# Bug 6 - the tool's own files are not reported as changes
# ---------------------------------------------------------------------------

class TestOwnFiles:

    def test_skip_files_inside_the_tree(self, tree):
        (tree / "baseline.json").write_text("{}")
        assert "baseline.json" not in snapshot(tree, skip_files=(tree / "baseline.json",)).records

    def test_skip_files_outside_the_tree_are_ignored(self, tree, tmp_path):
        assert snapshot(tree, skip_files=(tmp_path / "elsewhere.json",)).records


# ---------------------------------------------------------------------------
# Bug 7 - unreadable is not "deleted"; crashes are exit 3, not exit 1
# ---------------------------------------------------------------------------

class TestUnreadableAndCrashes:

    def test_unreadable_file_is_not_reported_as_removed(self):
        old = rec("etc/shadow", "secret")
        c = compare(base_of(old), current_of(), unreadable={"etc/shadow": "Permission denied"})
        assert [x.kind for x in c] == [ChangeKind.UNREADABLE]
        assert "Permission denied" in c[0].summary

    def test_a_crash_exits_3_not_1(self, tree, tmp_path, monkeypatch):
        monkeypatch.setenv(bl.KEY_ENV, "k")
        b = str(tmp_path / "b.json")
        assert fim.main(["baseline", str(tree), "--baseline", b]) == 0

        def boom(*a, **k):
            raise RuntimeError("simulated bug")
        monkeypatch.setattr(fim, "compare", boom)
        assert fim.main(["check", str(tree), "--baseline", b]) == 3


# ---------------------------------------------------------------------------
# Bug 8 - malformed tags are tampering, not a crash
# ---------------------------------------------------------------------------

class TestMalformedTag:

    @pytest.mark.parametrize("tag", [None, 123, "é" * 64, "0" * 63, ["x"]])
    def test_malformed_tag_is_tamper_error(self, tmp_path, key, tag):
        path = tmp_path / "b.json"
        bl.save(bl.Baseline.build(tmp_path, {"f": rec("f", "a")}), path, key)
        doc = json.loads(path.read_text())
        doc["hmac_sha256"] = tag
        path.write_text(json.dumps(doc))
        with pytest.raises(bl.TamperError):
            bl.load(path, key)

    def test_unsupported_version_is_refused(self, tmp_path, key):
        payload = {"version": 99, "root": "/x", "created": "now", "records": []}
        path = tmp_path / "b.json"
        path.write_text(json.dumps({"payload": payload,
                                    "hmac_sha256": bl.sign(payload, key)}))
        with pytest.raises(bl.BaselineError, match="version 99"):
            bl.load(path, key)


# ---------------------------------------------------------------------------
# Bug 9 - mode_str
# ---------------------------------------------------------------------------

class TestModeStr:

    def test_plain_mode(self):
        assert rec(mode=0o644).mode_str == "0644"

    def test_setuid_mode(self):
        assert rec(mode=0o4755).mode_str == "4755"

    def test_permission_summary_is_readable(self):
        old = rec("f", "a", mode=0o644, mtime=T0, ctime=T0)
        new = rec("f", "a", mode=0o666, mtime=T0, ctime=T0 + 60)
        c = compare(base_of(old), current_of(new))[0]
        assert "0644 -> 0666" in c.summary and "world-writable" in c.summary


# ---------------------------------------------------------------------------
# Bug 10 - scan_added reads a bounded amount, regular files only
# ---------------------------------------------------------------------------

class TestScanAdded:

    def test_reads_at_most_max_scan_bytes(self, tmp_path, monkeypatch):
        monkeypatch.setattr(webshell, "MAX_SCAN_BYTES", 64)
        (tmp_path / "www").mkdir()
        # The shell code sits past the scan limit, so it must not be seen.
        (tmp_path / "www" / "big.php").write_text("<?php // " + "x" * 200
                                                  + " system($_GET['c']); ?>")
        assert webshell.scan_added(tmp_path, ["www/big.php"]) == []

    @pytest.mark.skipif(not POSIX, reason="symlinks need POSIX")
    def test_added_symlink_is_not_followed(self, tmp_path):
        (tmp_path / "www").mkdir()
        target = tmp_path / "outside.php"
        target.write_text("<?php system($_GET['c']); ?>")
        (tmp_path / "www" / "link.php").symlink_to(target)
        assert webshell.scan_added(tmp_path, ["www/link.php"]) == []


# ---------------------------------------------------------------------------
# Webshell pattern false positives
# ---------------------------------------------------------------------------

class TestWebshellFalsePositives:

    def test_inline_js_template_literal_is_not_a_shell_operator(self):
        body = ("<?php $m = $_SERVER['REQUEST_METHOD']; ?>\n"
                "<script>const g = `Hello ${name}`;</script>")
        assert not webshell.assess("www/page.php", body.encode()).flagged

    def test_ordinary_server_keys_are_not_untrusted_input(self):
        v = webshell.assess("www/a.php", b"<?php echo $_SERVER['DOCUMENT_ROOT']; ?>")
        assert not v.signals["req"]

    def test_client_controlled_server_keys_are_untrusted_input(self):
        v = webshell.assess("www/a.php",
                            b"<?php system($_SERVER['HTTP_X_CMD']); ?>")
        assert v.flagged and v.severity == "high"

    def test_backticks_in_php_code_are_still_caught(self):
        assert webshell.assess("www/x.php", b"<?php echo `id`; ?>").flagged


# ---------------------------------------------------------------------------
# End to end through the CLI
# ---------------------------------------------------------------------------

class TestCli:

    def test_full_cycle_and_baseline_inside_the_tree(self, tree, monkeypatch, capsys):
        monkeypatch.setenv(bl.KEY_ENV, "k")
        b = str(tree / "baseline.json")                   # deliberately inside
        assert fim.main(["baseline", str(tree), "--baseline", b]) == 0
        assert "inside the monitored tree" in capsys.readouterr().err
        assert fim.main(["check", str(tree), "--baseline", b]) == 0   # not "added"

        (tree / "etc" / "app.conf").write_text("listen = 9090\n")
        os.utime(tree / "etc" / "app.conf", (T0 * 2, T0 * 2))
        assert fim.main(["check", str(tree), "--baseline", b]) == 1

    def test_check_refuses_different_excludes(self, tree, tmp_path, monkeypatch):
        monkeypatch.setenv(bl.KEY_ENV, "k")
        b = str(tmp_path / "b.json")
        assert fim.main(["baseline", str(tree), "--baseline", b]) == 0
        assert fim.main(["check", str(tree), "--baseline", b, "--exclude", "www"]) == 3

    def test_tampered_tag_exits_4(self, tree, tmp_path, monkeypatch):
        monkeypatch.setenv(bl.KEY_ENV, "k")
        b = tmp_path / "b.json"
        assert fim.main(["baseline", str(tree), "--baseline", str(b)]) == 0
        doc = json.loads(b.read_text())
        doc["hmac_sha256"] = None
        b.write_text(json.dumps(doc))
        assert fim.main(["check", str(tree), "--baseline", str(b)]) == 4

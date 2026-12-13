"""
THE SPECIFICATION for assess(). The webshell heuristic.

    python -m pytest tests/test_webshell.py -v

The tests split into two halves and the SECOND half is the hard one. Anyone can
write a rule that catches `system($_GET['c'])`. The difficulty is not flagging
login.php, deploy.py and every framework file that happens to call exec.
"""

from __future__ import annotations

from monitor.webshell import assess, has_script_ext, in_web_dir, scan_added


def v(path: str, body: str):
    return assess(path, body.encode())


# ---------------------------------------------------------------------------
# Should flag
# ---------------------------------------------------------------------------

class TestCatchesShells:

    def test_classic_php_one_liner(self):
        r = v("www/uploads/x.php", "<?php system($_GET['cmd']); ?>")
        assert r.flagged
        assert r.severity == "high"
        assert r.signals["req"] and r.signals["sink"]

    def test_post_variant(self):
        assert v("www/a.php", "<?php passthru($_POST['c']); ?>").flagged

    def test_request_variant(self):
        assert v("public/b.php", "<?php echo shell_exec($_REQUEST['x']); ?>").flagged

    def test_eval_on_request_data(self):
        assert v("htdocs/c.php", "<?php eval($_POST['code']); ?>").flagged

    def test_obfuscated_shell_with_no_visible_request_variable(self):
        """
        The decoder chain is the tell by itself. You do not need to decode the
        blob to know that legitimate code does not evaluate base64.
        """
        r = v("www/cache.php",
              "<?php eval(base64_decode('c3lzdGVtKCRfR0VUWydjJ10pOw==')); ?>")
        assert r.flagged
        assert r.signals["obf"]
        assert r.severity == "high"

    def test_gzinflate_rot13_chain(self):
        assert v("www/x.php", "<?php eval(gzinflate(str_rot13($x))); ?>").flagged

    def test_jsp_shell(self):
        r = v("webroot/s.jsp",
              '<% Runtime.getRuntime().exec(request.getParameter("c")); %>')
        assert r.flagged and r.severity == "high"

    def test_asp_shell(self):
        r = v("wwwroot/s.asp",
              '<% Set o = Server.CreateObject("WScript.Shell") '
              ': o.Run(Request.QueryString("c")) %>')
        assert r.flagged

    def test_backtick_operator(self):
        assert v("www/x.php", "<?php echo `ls -la /`; ?>").flagged

    def test_long_base64_blob(self):
        body = "<?php $x='" + "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=" * 8 + "'; ?>"
        assert v("www/blob.php", body).signals["obf"]

    def test_sink_in_web_dir_without_a_request_variable(self):
        """
        Medium, not high. Suspicious enough to look at, not conclusive: the
        input may be obfuscated, or it may be a legitimate admin script.
        """
        r = v("www/tools/run.php", "<?php system('uptime'); ?>")
        assert r.flagged
        assert r.severity == "medium"

    def test_shell_code_in_an_inert_extension_is_flagged_but_only_medium(self):
        """
        A .txt in an uploads directory containing shell code is worth a look:
        servers get misconfigured to execute unexpected extensions, and
        renaming the file is one request away. But it cannot run as it stands,
        so it is a staged payload rather than a live shell, and the severity
        says so.
        """
        r = v("www/uploads/payload.txt", "<?php system($_GET['c']); ?>")
        assert r.flagged
        assert r.severity == "medium"
        assert r.signals["req"] and r.signals["sink"] and not r.signals["ext"]


# ---------------------------------------------------------------------------
# Must stay quiet - the half that actually matters
# ---------------------------------------------------------------------------

class TestStaysQuiet:

    def test_ordinary_php_page(self):
        assert not v("www/index.php", "<?php echo '<h1>Welcome</h1>'; ?>").flagged

    def test_request_variable_with_no_execution(self):
        """
        login.php reads $_POST. Half of every PHP application does. Flagging
        this makes the tool useless.
        """
        body = ("<?php session_start();\n$u = $_POST['user'] ?? '';\n"
                "echo htmlspecialchars($u);\n")
        r = v("www/login.php", body)
        assert not r.flagged
        assert r.signals["req"] and not r.signals["sink"]

    def test_execution_with_no_untrusted_input_outside_a_web_dir(self):
        """
        deploy.py shells out to git with a fixed command and lives in bin/.
        That is a build tool, not a shell.
        """
        body = ("import subprocess\n"
                "def deploy(tag):\n"
                "    subprocess.run(['git', 'checkout', tag], check=True)\n")
        assert not v("bin/deploy.py", body).flagged

    def test_harmless_text_file_in_a_web_dir(self):
        assert not v("www/notes.txt", "Deployment notes. Ask Ayden for access.").flagged

    def test_script_outside_a_web_dir_with_nothing_suspicious(self):
        assert not v("lib/util.py", "def slug(s):\n    return s.lower()\n").flagged

    def test_markdown_is_never_flagged(self):
        assert not v("docs/README.md", "Run `system($_GET['c'])` to exploit.").flagged

    def test_empty_file(self):
        assert not v("www/empty.php", "").flagged


# ---------------------------------------------------------------------------
# Signals are always reported
# ---------------------------------------------------------------------------

class TestSignalsAndReasons:

    def test_all_five_signals_present_even_when_not_flagged(self):
        """A reader needs to see what did not match, not only what did."""
        r = v("www/login.php", "<?php echo $_POST['u']; ?>")
        assert set(r.signals) == {"web", "ext", "req", "sink", "obf"}

    def test_flagged_results_carry_human_reasons(self):
        r = v("www/uploads/x.php", "<?php system($_GET['c']); ?>")
        assert r.reasons
        assert all(isinstance(s, str) and len(s) > 10 for s in r.reasons)

    def test_gate_short_circuits_before_reading_patterns(self):
        """A .txt outside a web dir is not scanned at all."""
        r = v("etc/notes.txt", "<?php system($_GET['c']); ?>")
        assert not r.flagged

    def test_binary_content_does_not_raise(self):
        assert assess("www/x.php", b"\xff\xfe\x00\x01 system($_GET['c'])") is not None


# ---------------------------------------------------------------------------
# Helpers and driver
# ---------------------------------------------------------------------------

class TestHelpers:

    def test_in_web_dir(self):
        assert in_web_dir("www/uploads/x.php")
        assert in_web_dir("var/wwwroot/a/b.php")
        assert not in_web_dir("etc/x.php")
        assert not in_web_dir("x.php")

    def test_has_script_ext(self):
        assert has_script_ext("a.PHP")
        assert has_script_ext("b.jsp")
        assert not has_script_ext("c.txt")
        assert not has_script_ext("d")


class TestScanAdded:

    def test_scan_flags_only_the_shell(self, tmp_path):
        (tmp_path / "www").mkdir()
        (tmp_path / "www" / "shell.php").write_text("<?php system($_GET['c']); ?>")
        (tmp_path / "www" / "index.php").write_text("<?php echo 'hi'; ?>")
        changes = scan_added(tmp_path, ["www/shell.php", "www/index.php"])
        assert [c.path for c in changes] == ["www/shell.php"]
        assert changes[0].detail["webshell"] is True

    def test_missing_file_is_skipped_not_fatal(self, tmp_path):
        assert scan_added(tmp_path, ["gone.php"]) == []

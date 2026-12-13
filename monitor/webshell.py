"""
Flagging newly added files that look like webshells.

WHAT A WEBSHELL IS, briefly, because the detection only makes sense with this.

A webshell is a small script dropped into a web-servable directory that lets an
attacker run commands by visiting a URL. The classic PHP one-liner is:

    <?php system($_GET['cmd']); ?>

Request it as `/uploads/x.php?cmd=id` and the server runs `id` and prints the
output. That is a full remote shell in 30 characters, surviving reboots, needing
no open port, and looking like an ordinary file.

It arrives through a file upload that was not validated, or a vulnerable plugin,
or an existing compromise. So "a new script appeared in a directory the web
server will execute" is a genuinely high-value event.

THE MISTAKE EVERY NAIVE DETECTOR MAKES

Grepping for `eval` or `system`. Real code uses those functions constantly -
frameworks, template engines, build tools, admin utilities. A rule that flags
every file containing `eval(` produces hundreds of hits on any real application
and gets switched off on day one.

The signal is not any single function. It is the COMBINATION:

    untrusted input   ($_GET, $_POST, $_REQUEST, Request.Form, request.getParameter)
          reaching
    an execution sink (system, exec, shell_exec, passthru, eval, Runtime.exec)
          inside
    a newly created file in a web-servable directory

Each part is innocent alone. Together they are a remote shell. That composition
is the whole idea, and it is what you should be able to explain.

The second signal is OBFUSCATION. Legitimate code has no reason to
base64-decode a blob and evaluate the result. `eval(base64_decode(...))` and
`eval(gzinflate(str_rot13(...)))` are the standard way shells hide from exactly
this kind of grep, and the presence of the decoder chain is itself the tell -
you do not need to decode it to know something is wrong.
"""

from __future__ import annotations

import os
import re
import stat
from dataclasses import dataclass, field
from pathlib import Path

from monitor.records import Change, ChangeKind

# Directories a web server typically serves or executes from. Upload directories
# are listed because "writable by the application" plus "executed by the server"
# is the combination that lets a webshell land in the first place.
WEB_DIRS = (
    "www", "html", "public", "public_html", "htdocs", "webroot", "wwwroot",
    "web", "static", "uploads", "upload", "media", "files", "assets",
    "wp-content", "wp-includes", "cgi-bin",
)

# Extensions a web server will execute rather than serve as text.
SCRIPT_EXTS = (
    ".php", ".php3", ".php4", ".php5", ".php7", ".phtml", ".phar",
    ".jsp", ".jspx", ".jsw", ".asp", ".aspx", ".ashx", ".asmx",
    ".cgi", ".pl", ".py", ".sh", ".rb",
)

# Where untrusted input enters. PHP, ASP/.NET and JSP respectively.
#
# $_SERVER only for the keys a client controls (headers, query string, path).
# Almost every PHP file reads $_SERVER['REQUEST_METHOD'] or ['DOCUMENT_ROOT'],
# and counting those as untrusted input made ordinary pages look like shells.
REQUEST_VARS = re.compile(
    r"\$_(?:GET|POST|REQUEST|COOKIE|FILES)\b"
    r"|\$_SERVER\s*\[\s*['\"](?:HTTP_\w+|QUERY_STRING|REQUEST_URI|PATH_INFO|"
    r"PHP_SELF|ARGV)['\"]"
    r"|Request\s*(?:\.\s*(?:Form|QueryString|Params|Item)|\[)"
    r"|getParameter\s*\(|getHeader\s*\(",
    re.IGNORECASE)

# Where it ends up. Anything that runs a command or evaluates code.
EXEC_SINKS = re.compile(
    r"\b(?:system|shell_exec|passthru|popen|proc_open|pcntl_exec|exec)\s*\("
    r"|\beval\s*\(|\bassert\s*\("
    r"|\bcreate_function\s*\("
    r"|Runtime\s*\.\s*getRuntime\s*\(\s*\)\s*\.\s*exec"
    r"|new\s+ProcessBuilder"
    r"|WScript\.Shell|Scripting\.FileSystemObject"
    r"|\bos\.system\s*\(|\bsubprocess\.(?:call|run|Popen)\s*\("
    r"|`[^`\n]{1,200}`",                       # PHP backtick operator
    re.IGNORECASE)

# Decoder chains. Legitimate code does not evaluate decoded blobs.
OBFUSCATION = re.compile(
    r"\b(?:base64_decode|gzinflate|gzuncompress|str_rot13|hex2bin|"
    r"convert_uudecode)\s*\("
    r"|preg_replace\s*\(\s*['\"][^'\"]*/\w*e\w*['\"]"   # the /e modifier
    r"|FromBase64String",
    re.IGNORECASE)

# A long run of base64-looking characters on one line. Shells are often a single
# enormous encoded string; normal source code is not.
LONG_BLOB = re.compile(r"[A-Za-z0-9+/=]{200,}")

# Inline client-side JavaScript. It runs in the visitor's browser, never on the
# server, so nothing inside it is an execution sink - but JS template literals
# use backticks, which EXEC_SINKS reads as PHP's shell operator. Blanked out
# before looking for sinks.
INLINE_SCRIPT = re.compile(r"<script\b[^>]*>.*?</script\s*>", re.IGNORECASE | re.DOTALL)

MAX_SCAN_BYTES = 512 * 1024


@dataclass
class Verdict:
    """The outcome of inspecting one file."""

    flagged: bool = False
    severity: str = "medium"
    signals: dict = field(default_factory=dict)
    reasons: list[str] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Helpers - implemented for you
# ---------------------------------------------------------------------------

def in_web_dir(relpath: str) -> bool:
    """Is any directory component one a web server would serve or execute from?"""
    parts = [p.lower() for p in Path(relpath).parts[:-1]]
    return any(p in WEB_DIRS for p in parts)


def has_script_ext(relpath: str) -> bool:
    return Path(relpath).suffix.lower() in SCRIPT_EXTS


def decode(data: bytes) -> str:
    """
    Bytes to text for pattern matching.

    errors="replace" rather than raising: a webshell is frequently not valid
    UTF-8, sometimes deliberately, and refusing to look at a file because its
    encoding is odd would skip exactly the files most worth reading.
    """
    return data[:MAX_SCAN_BYTES].decode("utf-8", errors="replace")


# ---------------------------------------------------------------------------
# The heuristic
# ---------------------------------------------------------------------------

def assess(relpath: str, data: bytes) -> Verdict:
    """
    Decide whether one newly added file looks like a webshell.

    ALGORITHM

      1. GATE. If the file has neither a script extension nor a web directory in
         its path, return an unflagged Verdict immediately. A new .txt in
         /etc/ is not a webshell, and scanning everything wastes time and
         invents false positives.

      2. Decode the bytes and compute five boolean signals:

             web      in_web_dir(relpath)
             ext      has_script_ext(relpath)
             req      REQUEST_VARS found in the text
             sink     EXEC_SINKS found in the text
             obf      OBFUSCATION found, or LONG_BLOB found

         Store all five in verdict.signals, whether or not the file is flagged.
         A reader needs to see what did NOT match as much as what did.

      3. DECIDE. Flag when any of these hold:

             req AND sink              untrusted input reaching execution.
                                       This is the real thing.
             obf                       a decoder chain. No legitimate reason.
             sink AND web AND ext      an executable script in a web directory
                                       that runs commands. Suspicious even
                                       without a visible request variable,
                                       because the input may be obfuscated.

      4. SEVERITY.

             high     ((req AND sink) or (obf AND web))  AND ext
             medium   anything else that was flagged

         The `AND ext` is the interesting part. Shell code sitting in a .txt
         inside an uploads directory is worth flagging, because servers get
         misconfigured and renaming a file is one request away - but it cannot
         execute as it stands, so it is a staged payload rather than a live
         shell. The severity should say which one you are looking at.

      5. REASONS. One short human sentence per signal that fired, e.g.
             "reads request parameters and passes them to a command"
             "decodes an encoded blob before executing it"
             "executable script in a web-servable directory"
         The report prints these, so write them for a person, not a parser.

    THINK ABOUT THIS BEFORE YOU WRITE IT, because an interviewer will ask:
    what legitimate file would this flag? A CMS plugin that shells out. An
    admin tool. A deploy script that happens to live under /var/www. Those are
    real false positives and the honest answer is that this rule surfaces
    candidates for a human to look at, not verdicts. Write the README that way.

    The decision is three plain boolean expressions rather than a score, because
    a score of 7 means nothing to a reader whereas "request variable reaching
    system()" means everything.
    """
    web = in_web_dir(relpath)
    ext = has_script_ext(relpath)
    if not (web or ext):
        return Verdict()                       # 1. gate: not scanned at all

    text = decode(data)
    server_side = INLINE_SCRIPT.sub(" ", text)
    decoder = bool(OBFUSCATION.search(text))
    blob = bool(LONG_BLOB.search(text))

    signals = {
        "web": web,
        "ext": ext,
        "req": bool(REQUEST_VARS.search(server_side)),
        "sink": bool(EXEC_SINKS.search(server_side)),
        "obf": decoder or blob,
    }
    req, sink, obf = signals["req"], signals["sink"], signals["obf"]
    v = Verdict(signals=signals)

    input_to_exec = req and sink
    v.flagged = input_to_exec or obf or (sink and web and ext)
    if not v.flagged:
        return v

    v.severity = "high" if (input_to_exec or (obf and web)) and ext else "medium"

    if input_to_exec:
        v.reasons.append("reads request parameters and passes them to a command "
                         "or code evaluator")
    if decoder:
        v.reasons.append("decodes an encoded or obfuscated blob, the standard way "
                         "shells hide their code")
    elif blob:
        v.reasons.append("contains a long encoded blob, typical of packed shells")
    if sink and web and ext and not req:
        v.reasons.append("executable script in a web-servable directory that runs "
                         "commands, with no visible input - it may be obfuscated")
    if not ext:
        v.reasons.append("not executable under its current name: a staged payload "
                         "rather than a live shell, one rename away from running")
    return v


# ---------------------------------------------------------------------------
# Driver - implemented for you
# ---------------------------------------------------------------------------

def scan_added(root: str | Path, added_paths: list[str]) -> list[Change]:
    """
    Run assess over every newly added file and turn flags into Changes.

    Only ADDED files are scanned, not modified ones. That is a deliberate scope
    choice worth defending: a webshell appended to an existing legitimate file
    is a real technique and this will not catch it. Catching that case properly
    means diffing content rather than classifying files, which is a different
    tool. Say so rather than letting someone find the gap.
    """
    root = Path(root)
    out: list[Change] = []

    for rel in sorted(added_paths):
        full = root / rel
        # Regular files only, and never more than MAX_SCAN_BYTES of them. A
        # whole-file read would load a 4 GB upload into memory, and would follow
        # an added symlink to /dev/zero (never ends) or a FIFO (never opens).
        try:
            st = os.lstat(full)
            if not stat.S_ISREG(st.st_mode):
                continue
            flags = (os.O_RDONLY | getattr(os, "O_BINARY", 0)
                     | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
            with os.fdopen(os.open(full, flags), "rb") as fh:
                if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
                    continue
                data = fh.read(MAX_SCAN_BYTES)
        except OSError:
            continue

        v = assess(rel, data)
        if not v.flagged:
            continue

        out.append(Change(
            kind=ChangeKind.ADDED,
            path=rel,
            severity=v.severity,
            summary="possible webshell: " + "; ".join(v.reasons),
            detail={"webshell": True, "signals": v.signals, "reasons": v.reasons,
                    "size": st.st_size},
        ))
    return out

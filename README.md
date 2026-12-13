# File Integrity Monitor

Takes a SHA-256 baseline of a directory tree and detects what changed. It
separates **content**, **permission** and **timestamp-only** changes, which is
what lets it catch an attacker who edited a file and then put the timestamp back.

The baseline is **HMAC-signed**, so editing the baseline to hide a change is
itself detected.

No dependencies outside the Python standard library.

```bash
export FIM_KEY='a long random string'      # PowerShell: $env:FIM_KEY = '...'
python samples/scenario.py                 # build a sample tree
python fim.py baseline samples/tree
python samples/scenario.py --mutate        # simulate an intrusion
python fim.py check samples/tree
```

---

## Why not just compare hashes

A hash-only monitor treats three very different events as identical:

- an admin edited a config file
- someone made a binary setuid root
- someone modified a file and then restored its timestamp

All three come back as "changed", and a human reading 400 "changed" lines works
out nothing. Recording content, permissions and timestamps **separately** means
the classification itself carries the finding.

| Kind | What moved | Means |
|---|---|---|
| `content` | hash and mtime | An ordinary edit |
| `silent_edit` | hash, but **not** mtime | Timestamp restored after an edit |
| `mtime_regression` | mtime moved **backwards** | Timestamps don't do that by themselves |
| `ctime_skew` | inode time only | The file was replaced, not edited |
| `permission` | mode, owner or group | Escalated to high on setuid/setgid/world-writable |
| `type_changed` | file became a symlink, FIFO or device | The path is the same, the contents come from elsewhere |
| `timestamp_only` | mtime alone | Usually a backup tool. Low severity |
| `unreadable` | file exists, can't be read | Someone locked you out of it. Not reported as "deleted" |
| `added` / `removed` | | New files are also scanned for webshell patterns |

Named pipes, sockets and device nodes are recorded by type and never opened, so
a `mkfifo` planted in the tree cannot hang the monitor.

The three marked suspicious — `silent_edit`, `mtime_regression`, `ctime_skew` —
are the ones normal administration does not produce.

### The mtime / ctime asymmetry

This is the detail the whole project turns on.

- **mtime** is when the contents last changed. Anyone who can write the file can
  set it, with one call to `utimes()` or `touch -r`. This is what an attacker
  rewrites.
- **ctime** on Linux is when the *inode* last changed. There is no system call
  to set it. Putting it back requires changing the system clock or writing to
  the raw device, both far noisier.

So *content changed while mtime stood still, and ctime moved* is a strong signal
that someone covered their tracks.

**Windows caveat, handled rather than ignored:** Windows `st_ctime` is the file's
*creation* time, a completely different thing. The ctime rule is disabled there,
and the report says it was disabled rather than implying the check passed.

---

## The signed baseline

A monitor's baseline is a file on disk, and an attacker who can modify the files
being monitored can usually modify the baseline too. If they do, the tool reports
"no changes" — worse than silence, because it's a false assurance.

**A plain SHA-256 of the baseline does not fix this.** SHA-256 is a public
function: the attacker edits the baseline, recomputes the hash, writes it back,
and the check passes. A hash detects accidental corruption. It detects nothing
deliberate, because no secret is involved.

HMAC mixes in a key. Without it you cannot produce a valid tag for data you
changed. `monitor/baseline.py` explains this at length, including why
`hmac.compare_digest` rather than `==`, and why `SHA256(key + data)` is the wrong
construction.

**Where the key lives decides whether any of this matters:**

| | |
|---|---|
| Best | Key never touches the monitored host; verification runs elsewhere |
| Good | Environment variable set at run time, or removable media |
| Weak | File on the same host. Stops a non-root compromise, stops nothing with root |
| Useless | Hardcoded in a public repository |

The tool reads `FIM_KEY` from the environment and **refuses to invent one**. A
tool that silently generated a key and stored it beside the baseline would feel
secure and be useless.

**Does this stop root?** No, and the README says so rather than letting you
discover it. Against root you need the baseline, or the verification, somewhere
root on that box cannot reach. That's the same conclusion as "ship logs off the
host", arrived at from a different direction.

---

## Webshell detection

New files in web-servable directories are inspected for the pattern that makes a
webshell work:

```php
<?php system($_GET['cmd']); ?>
```

Request `/uploads/x.php?cmd=id` and the server runs it. A full remote shell in 30
characters, needing no open port.

**The signal is not `eval` or `system`.** Real code uses those constantly, and a
rule that greps for them produces hundreds of hits on any real application and
gets switched off on day one. The signal is the **composition**: untrusted input
(`$_GET`, `Request.Form`, `getParameter`) reaching an execution sink, in a newly
created file, in a directory the web server executes.

The second signal is obfuscation. `eval(base64_decode(...))` has no legitimate
explanation — you don't need to decode the blob to know something is wrong.

**Honest framing:** these are candidates for a human to read, not verdicts. A CMS
plugin that shells out, an admin tool, a deploy script under `/var/www` are all
real false positives. The sample tree deliberately contains two files designed to
tempt a naive rule: `www/login.php` reads `$_POST` and never executes anything,
and `bin/deploy.py` calls `subprocess` with a fixed command.

---

## Usage

```bash
python fim.py baseline /etc                       # record
python fim.py check /etc                          # compare
python fim.py check /etc --json
python fim.py check /etc --out report.txt
python fim.py check /etc --ignore-timestamps      # hide low-severity noise
python fim.py baseline /etc --exclude cache --exclude /tmp
python fim.py check /etc --tolerance 2            # for FAT32 and network shares
```

### Excludes

Excludes are **added to** the defaults, fixed when the baseline is taken, and
stored inside the signed baseline. `check` reuses them, so both scans cover the
same files, and editing the baseline to widen the blind spots breaks the
signature. To change them, re-baseline.

- A plain name (`cache`) is skipped at **any** depth.
- A leading slash (`/tmp`) is skipped only **directly under the root**.

The system folders `/proc`, `/sys`, `/dev` and `/run` use the anchored form. A
name-only rule would let anyone hide a file in `www/uploads/run/` just by
choosing the folder name. The report prints the excluded directory count and
the rules, because an exclude list is a list of blind spots.

The baseline file and any `--out` report are skipped if they sit inside the
monitored tree, but keep the baseline off the monitored host anyway.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | No changes |
| 1 | Changes, nothing indicating concealment |
| 2 | Concealment indicators, or a possible webshell |
| 3 | Could not run: no key, no baseline, unreadable root, excludes mismatch, or any unexpected error |
| 4 | **The baseline signature did not verify** |

4 is separate from 3 on purpose. "I can't find the baseline" and "the baseline
has been tampered with" are completely different events, and a script that
conflates them will page you for a missing file and ignore an attack.

```bash
python fim.py check /etc --out /tmp/r.txt
[ $? -ge 2 ] && mail -s "integrity alert on $(hostname)" me@example.com < /tmp/r.txt
```

---

## Tests

```bash
python -m pytest -v
```

120 tests, 12 of which need Linux or macOS (symlinks, FIFOs, file modes) and
are skipped on Windows. The `compare` and `webshell` tests are the
specification, in the same style as the SSH detector: unit tests on hand-built
`FileRecord` objects, so a failure points at one comparison rather than a whole
pipeline. `tests/test_regressions.py` holds one test per fixed bug, each of
which failed, hung or crashed before its fix.

Notable cases:

- `test_identical_tree_produces_no_changes` — the false positive test
- `test_content_changed_but_mtime_did_not` — the headline detection
- `test_permission_beats_ctime_skew` — changing a mode updates ctime by
  definition, so reporting both would be two findings for one event
- `test_recomputing_a_plain_hash_would_not_have_helped` — forges a SHA-256 over
  an edited baseline and watches the HMAC check reject it anyway
- `test_a_link_to_the_root_does_not_cause_infinite_recursion` — following
  symlinks is a denial of service an attacker can plant
- `test_request_variable_with_no_execution` — `login.php` must not be flagged
- `test_sub_tolerance_timestamp_drift_is_ignored` — FAT32 rounds mtime to two
  seconds, and a tool that reports 4,000 changes after a backup restore is a tool
  nobody runs twice

The sample tree is built by `samples/scenario.py` rather than committed, because
timestamp manipulation cannot be faked in a static fixture: you have to create
real files and actually set their mtimes back. Ground truth is in
`samples/GROUND_TRUTH.md`.

```bash
python scripts/pre_push_check.py     # before committing
```

---

## Limitations

- **Point-in-time.** A file changed and changed back between two runs leaves no
  trace. Catching that needs a filesystem watcher, which is a different tool with
  different costs.
- **The baseline is only as trustworthy as its key.** Covered above.
- **Root defeats it on a single host.** Also covered above.
- **Only added files are scanned for webshell patterns.** Malicious code appended
  to an existing legitimate file is reported as a content change and not
  inspected. Catching that means diffing content, not classifying files.
- **Webshell flags are candidates, not verdicts.**
- **ctime detection is Linux-only**, for the reason above.
- **Permission detection needs a POSIX baseline.** A baseline taken on Windows
  records no mode, uid or gid, and the report says so.
- **A clock change or a restored backup can look like timestamp manipulation.**
  The report names both as alternatives rather than asserting an attack.
- **Hashing a large tree is I/O bound.** No incremental mode; every run reads
  every file.

## Possible extensions

- Pull mode: hashes computed on the monitored host, compared on a management
  server, so the baseline and key never live on the box being watched
- Incremental checking driven by mtime, with a documented trade-off, since the
  whole point is that mtime cannot be trusted
- Scanning modified files for appended webshells, not just new ones

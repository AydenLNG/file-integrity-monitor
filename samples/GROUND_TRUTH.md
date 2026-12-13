# Ground truth for the sample tree

The tree is **generated**, not committed, by `samples/scenario.py`.

That is not laziness. Timestamp manipulation cannot be represented in a static
fixture: a committed file has whatever mtime git gave it on checkout. To test a
timestomp you have to create a real file, record its mtime, modify it, and set
the mtime back. Only a script can do that.

```bash
python samples/scenario.py            # build 11 files
python samples/scenario.py --mutate   # apply every scenario below
```

---

## The tree

```
etc/app.conf          etc/users.conf
bin/start.sh          bin/backup.sh         bin/deploy.py
www/index.php         www/login.php         www/uploads/.keep
lib/util.py           lib/db.py             docs/README.md
```

Everything starts with mtime 2026-10-01 09:00:00, and under POSIX, mode 0755 for
`bin/` and 0644 elsewhere.

---

## Scenarios, and the expected classification

| # | File | Mutation | Expected | Severity |
|---|---|---|---|---|
| 1 | `etc/app.conf` | Line appended, mtime moves | `content` | medium |
| 2 | `lib/db.py` | **Backdoor appended, mtime restored** | `silent_edit` | high |
| 3 | `docs/README.md` | Edited, mtime set 30 days back | `mtime_regression` | high |
| 4 | `bin/backup.sh` | `chmod 4755`, content identical | `permission` | **high** (setuid) |
| 5 | `www/uploads/thumb.php` | `system($_GET['c'])` planted | `added` + webshell | high |
| 6 | `www/cache.php` | `eval(base64_decode(...))` planted | `added` + webshell | high |
| 7 | `etc/users.conf` | Deleted | `removed` | medium |
| 8 | `docs/CHANGELOG.md` | Benign new markdown file | `added`, **not** a webshell | medium |
| 9 | `lib/util.py` | Touched, content identical | `timestamp_only` | low |

Scenario 4 is skipped on Windows, which has no POSIX mode to change.

### Scenario 2 is the one to watch

`lib/db.py` is the whole argument for the project. A hash-only monitor reports it
as an ordinary change, indistinguishable from scenario 1. A timestamp-only
monitor reports nothing at all. Only separating the two attributes says
*concealed*.

---

## What must stay quiet

Four files are untouched and must produce **no change at all**:

- `bin/start.sh`
- `www/index.php`
- `www/login.php`
- `bin/deploy.py`

The last two are there specifically to tempt a naive webshell rule:

**`www/login.php`** reads `$_POST['user']` and passes it to `htmlspecialchars`.
A request variable with no execution sink. Half of every PHP application looks
like this, and flagging it makes the tool useless.

**`bin/deploy.py`** calls `subprocess.run(['git', 'checkout', tag])`. An
execution sink with no untrusted input, outside any web directory. A build tool,
not a shell.

A detector that flags either of these would be switched off within a week of
real use, which is the same failure the SSH project's clean log exists to
prevent.

---

## Expected result after `--mutate`

```
VERDICT   TIMESTAMP MANIPULATION OBSERVED
Changes   9  (2 indicating concealment)
exit code 2
```

And after editing `baseline.json` by hand, without the key:

```
SIGNATURE DOES NOT VERIFY
exit code 4
```

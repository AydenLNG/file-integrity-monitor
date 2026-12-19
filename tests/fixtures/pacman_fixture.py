"""
A synthetic pacman database and log, built in code.

WHY BUILT RATHER THAN COMMITTED

An mtree is gzip-compressed, so committing one puts an opaque binary in the
repository that nobody can review in a diff. Building it from source means the
fixture is readable, and - the part that matters - the GROUND TRUTH is known:
the tests assert against hashes this file computed, not against figures copied
out of a real system and hoped to be right.

Same reasoning as samples/generate.py in the FIM proper.

Run it as a script to materialise a database you can poke at by hand:

    python tests/fixtures/pacman_fixture.py /tmp/fakepacman

EVERY AWKWARD CASE IS IN HERE ON PURPOSE. Each one breaks a naive reader:

  lib32-mesa 1:26.3.2-1   hyphen in the package name AND an epoch in the
                          version, so a reader that splits the directory name
                          to recover the package name gets "lib32" or
                          "lib32-mesa-1:26.3.2" and fails
  a file with a space     stored as "firmware\\040blob.bin"; a reader that
                          skips octal unescaping never matches it on disk
  /set and /unset         mode and uid defaults, changed partway through
  .BUILDINFO, .PKGINFO,   present in every real mtree, never installed to the
  .MTREE                  filesystem, must not appear in the index
  a symlink and a dir     neither has contents to hash
  %BACKUP%                nginx.conf is a config you are expected to edit
  an unknown keyword      "flags=none", which must warn and not crash
"""

from __future__ import annotations

import gzip
import hashlib
import sys
from pathlib import Path

# A fixed moment, so the fixture is byte-identical on every run.
BASE_TIME = 1766000000


def sha(content: str) -> str:
    return hashlib.sha256(content.encode()).hexdigest()


# (path, content) for regular files. Content is hashed into the mtree, so a
# test can write the same bytes to disk and get a matching hash.
PACKAGES: dict[str, dict] = {
    "coreutils": {
        "version": "9.5-1",
        "reason": None,                    # explicit
        "files": {
            "usr/bin/ls": "#!/bin/sh\n# pretend ls\n",
            "usr/bin/cat": "#!/bin/sh\n# pretend cat\n",
        },
        "dirs": ["usr", "usr/bin"],
        "links": {},
        "backup": [],
    },
    "nginx": {
        "version": "1.27.3-1",
        "reason": None,
        "files": {
            "usr/bin/nginx": "#!/bin/sh\n# pretend nginx\n",
            "etc/nginx/nginx.conf": "worker_processes 1;\n",
            "usr/lib/systemd/system/nginx.service":
                "[Service]\nExecStart=/usr/bin/nginx\n",
        },
        "dirs": ["etc", "etc/nginx", "usr/lib", "usr/lib/systemd",
                 "usr/lib/systemd/system"],
        "links": {},
        # The config the package expects you to edit. A diff here is a shrug,
        # not a finding.
        "backup": ["etc/nginx/nginx.conf"],
    },
    # Hyphen in the name, epoch in the version: the directory-name trap.
    "lib32-mesa": {
        "version": "1:26.3.2-1",
        "reason": "1",                     # installed as a dependency
        "files": {
            "usr/lib32/libGL.so.1.2.0": "ELF-ish bytes\n",
            # A space in the filename, escaped as \040 in the mtree.
            "usr/lib/firmware/firmware blob.bin": "firmware\n",
        },
        "dirs": ["usr/lib32", "usr/lib/firmware"],
        "links": {"usr/lib32/libGL.so": "libGL.so.1.2.0"},
        "backup": [],
    },
}


def escape(path: str) -> str:
    r"""Encode a path the way mtree does: backslash plus three octal digits."""
    out = []
    for ch in path:
        if ch == "\\":
            out.append("\\\\")
        elif ch == " " or not (32 < ord(ch) < 127):
            out.append("\\%03o" % ord(ch))
        else:
            out.append(ch)
    return "".join(out)


def build_mtree(spec: dict) -> bytes:
    """Render one package's mtree, gzip-compressed as pacman stores it."""
    lines = [
        "#mtree",
        "/set type=file uid=0 gid=0 mode=644",
        # Package metadata. Listed by every real package, installed by none.
        f"./.BUILDINFO time={BASE_TIME}.0 size=100 sha256digest={sha('buildinfo')}",
        f"./.PKGINFO time={BASE_TIME}.0 size=100 sha256digest={sha('pkginfo')}",
        f"./.MTREE time={BASE_TIME}.0 size=100 sha256digest={sha('mtree')}",
    ]

    for d in spec["dirs"]:
        lines.append(f"./{escape(d)} type=dir mode=755")

    # Defaults change partway through, which is what /set is for and what a
    # reader that ignores it gets wrong.
    lines.append("/set mode=755")
    for path, content in spec["files"].items():
        if path.startswith("usr/bin") or path.endswith(".so.1.2.0"):
            lines.append(
                f"./{escape(path)} time={BASE_TIME}.0 "
                f"size={len(content)} sha256digest={sha(content)}")
    lines.append("/unset mode")

    lines.append("/set mode=644")
    for path, content in spec["files"].items():
        if not (path.startswith("usr/bin") or path.endswith(".so.1.2.0")):
            # One unknown keyword, to confirm the reader warns and continues.
            extra = " flags=none" if path.endswith(".conf") else ""
            lines.append(
                f"./{escape(path)} time={BASE_TIME}.0 "
                f"size={len(content)} sha256digest={sha(content)}{extra}")

    for link, target in spec["links"].items():
        lines.append(f"./{escape(link)} type=link mode=777 link={escape(target)}")

    return gzip.compress(("\n".join(lines) + "\n").encode("utf-8"))


def build_desc(name: str, spec: dict) -> str:
    out = [f"%NAME%\n{name}\n", f"%VERSION%\n{spec['version']}\n",
           "%ARCH%\nx86_64\n", f"%INSTALLDATE%\n{BASE_TIME}\n",
           f"%SIZE%\n{sum(len(c) for c in spec['files'].values())}\n"]
    if spec["reason"]:
        out.append(f"%REASON%\n{spec['reason']}\n")
    if spec["backup"]:
        # path<TAB>hash. The reader keeps the path and ignores the hash.
        rows = "\n".join(f"{p}\t{sha(spec['files'][p])[:32]}"
                         for p in spec["backup"])
        out.append(f"%BACKUP%\n{rows}\n")
    return "\n".join(out)


# A log covering every action, both timestamp formats, and the noise lines a
# real log is mostly made of.
PACMAN_LOG = """\
[2018-04-01 10:02] [PACMAN] Running 'pacman -Syu'
[2018-04-01 10:02] [ALPM] upgraded coreutils (8.29-1 -> 8.30-1)
[2026-12-10T09:15:02+0800] [PACMAN] Running 'pacman -S nginx'
[2026-12-10T09:15:02+0800] [ALPM] transaction started
[2026-12-10T09:15:03+0800] [ALPM] installed nginx (1.27.3-1)
[2026-12-10T09:15:03+0800] [ALPM-SCRIPTLET] Reloading system manager configuration
[2026-12-10T09:15:04+0800] [ALPM] transaction completed
[2026-12-18T22:40:11+0800] [PACMAN] Running 'pacman -Syu'
[2026-12-18T22:40:12+0800] [ALPM] upgraded coreutils (9.4-1 -> 9.5-1)
[2026-12-18T22:40:13+0800] [ALPM] upgraded lib32-mesa (1:26.3.1-3 -> 1:26.3.2-1)
[2026-12-18T22:40:14+0800] [ALPM] removed oldfont (2.1-4)
[2026-12-18T22:40:15+0800] [ALPM] reinstalled filesystem (2026.12-1)
[2026-12-19T08:00:00+0800] [PACMAN] Running 'pacman -U ./downgrade.pkg.tar.zst'
[2026-12-19T08:00:01+0800] [ALPM] downgraded nginx (1.27.3-1 -> 1.27.2-1)
"""


def build(root: str | Path) -> Path:
    """
    Write the fixture under `root`. Returns the root.

        <root>/var/lib/pacman/local/<name>-<version>/{desc,mtree}
        <root>/var/log/pacman.log
    """
    root = Path(root)
    db = root / "var" / "lib" / "pacman" / "local"
    db.mkdir(parents=True, exist_ok=True)

    for name, spec in PACKAGES.items():
        directory = db / f"{name}-{spec['version']}"
        directory.mkdir(exist_ok=True)
        (directory / "desc").write_text(build_desc(name, spec), encoding="utf-8")
        (directory / "mtree").write_bytes(build_mtree(spec))

    # A non-directory in the database root. pacman keeps one; a reader that
    # assumes every entry is a package directory trips over it.
    (db / "ALPM_DB_VERSION").write_text("9\n", encoding="utf-8")

    log = root / "var" / "log" / "pacman.log"
    log.parent.mkdir(parents=True, exist_ok=True)
    log.write_text(PACMAN_LOG, encoding="utf-8")
    return root


def install_files(root: str | Path) -> Path:
    """
    Also write the package files onto a fake filesystem under `root`.

    So a test can snapshot a tree and have its hashes genuinely match the
    mtree, rather than asserting that two hardcoded strings are equal.
    """
    root = Path(root)
    for spec in PACKAGES.values():
        for path, content in spec["files"].items():
            target = root / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")
    return root


def db_path(root: str | Path) -> Path:
    return Path(root) / "var" / "lib" / "pacman" / "local"


def log_path(root: str | Path) -> Path:
    return Path(root) / "var" / "log" / "pacman.log"


if __name__ == "__main__":
    where = sys.argv[1] if len(sys.argv) > 1 else "./fake-pacman"
    built = build(where)
    install_files(built)
    print(f"wrote {len(PACKAGES)} packages to {db_path(built)}")
    print(f"wrote log to {log_path(built)}")

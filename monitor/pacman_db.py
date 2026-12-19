"""
Reading pacman's own record of what it installed.

WHY THIS EXISTS

The FIM's weakness, stated in its README, is noise: `pacman -Syu` rewrites
hundreds of files and every one of them is a legitimate change the tool reports
as a finding. After the first week of that, nobody reads the report.

Pacman already knows which files it owns and what their contents should be. It
keeps, for every installed package, an mtree listing every file with its
SHA-256. That is a baseline, maintained by the package manager, that we did not
have to build.

Two things fall out of reading it:

  1. A change to a package-owned file whose new hash MATCHES the mtree of a
     version installed since our baseline is explained. It is an update.

  2. A change to a package-owned file whose hash does NOT match the mtree is
     the opposite: pacman believes that file should contain something else.
     That is `pacman -Qkk` territory, and it is a strong signal on its own,
     with no FIM baseline needed at all.

WHAT THIS MODULE DOES NOT DO

It reads. It never runs pacman, never writes to the database, never needs root
(everything under /var/lib/pacman/local is world-readable), and it forms no
opinion about whether a change is suspicious. Classification lives in
attribution.py, for the same reason the FIM's parsers do not classify: a reader
that also judges cannot be tested with three lines of input.

THE DATABASE LAYOUT

    /var/lib/pacman/local/
        mesa-1:26.3.2-1/
            desc        plain text, %NAME% / %VERSION% / %BACKUP% sections
            files       (older pacman; superseded by mtree)
            mtree       gzip-compressed mtree(5): one line per file, with
                        sha256digest, mode, uid, gid, size, time
            install     optional .install scriptlet

TWO TRAPS WORTH KNOWING ABOUT, both of which make a naive reader wrong:

  The directory name is <name>-<version>, and BOTH halves can contain hyphens
  (`lib32-mesa-1:26.3.2-1`). Splitting the directory name to recover the
  package name is guesswork. We read %NAME% and %VERSION% out of `desc`
  instead, which is unambiguous.

  mtree lists the package's own metadata files - .BUILDINFO, .PKGINFO, .MTREE,
  .INSTALL, .CHANGELOG - which are NOT installed onto the filesystem. Counting
  them inflates the index and produces four phantom "missing file" findings per
  package.
"""

from __future__ import annotations

import gzip
import re
from dataclasses import dataclass, field
from pathlib import Path

DEFAULT_DB = Path("/var/lib/pacman/local")

# Present in every package's mtree, never written to the filesystem.
METADATA_FILES = frozenset({
    ".BUILDINFO", ".PKGINFO", ".MTREE", ".INSTALL", ".CHANGELOG",
})

# mtree escapes any backslash, and any character outside the 95 printable
# ASCII characters, as a backslash followed by exactly three octal digits.
_OCTAL_ESCAPE = re.compile(r"\\([0-7]{3})")

# Keywords we use. Others (cksum, nlink, flags, device...) are parsed and kept
# but not interpreted. The spec says a reader should warn about unrecognised
# keywords rather than fail on them, which is also the only forgiving choice:
# a future pacman adding a keyword must not break the tool.
_USED_KEYWORDS = frozenset({
    "type", "mode", "uid", "gid", "size", "time", "sha256digest", "link",
})


class PacmanDBError(Exception):
    """The database could not be read or understood. Never swallowed."""


def unescape(path: str) -> str:
    r"""
    Decode mtree's octal escapes: `\040` is a space, `\\` is a backslash.

    This is not pedantry. A package shipping a file with a space in its name,
    which fonts and some firmware packages do, produces a path that silently
    fails to match the filesystem if you skip this, and a file that silently
    fails to match is a file nobody is checking.
    """
    # Backslash-backslash first, otherwise the second backslash of an escaped
    # backslash could be read as the start of an octal escape.
    out = []
    i = 0
    while i < len(path):
        if path[i] == "\\" and i + 1 < len(path):
            if path[i + 1] == "\\":
                out.append("\\")
                i += 2
                continue
            m = _OCTAL_ESCAPE.match(path, i)
            if m:
                out.append(chr(int(m.group(1), 8)))
                i = m.end()
                continue
        out.append(path[i])
        i += 1
    return "".join(out)


@dataclass(frozen=True)
class OwnedFile:
    """One file, as the package manager believes it should be."""

    path: str                 # relative, forward slashes, no leading "./"
    package: str
    version: str
    entry_type: str = "file"  # file | dir | link | fifo | char | block | socket
    sha256: str = ""          # empty for directories and links
    mode: int | None = None
    uid: int = 0
    gid: int = 0
    size: int | None = None
    mtime: float | None = None
    link_target: str = ""
    is_backup: bool = False   # listed in %BACKUP%: a config you are meant to edit

    @property
    def is_regular(self) -> bool:
        return self.entry_type == "file"


@dataclass
class Package:
    name: str
    version: str
    directory: str
    backup_paths: frozenset[str] = frozenset()
    files: dict[str, OwnedFile] = field(default_factory=dict)
    reason: str = "explicit"          # explicit | dependency
    install_date: int | None = None

    @property
    def file_count(self) -> int:
        return len(self.files)


@dataclass
class PacmanIndex:
    """
    Every installed file, keyed by path, with the package that owns it.

    One global path index rather than a per-package search, because the
    question asked of it is always "who owns this path", thousands of times
    per run.
    """

    packages: dict[str, Package] = field(default_factory=dict)
    by_path: dict[str, OwnedFile] = field(default_factory=dict)
    unreadable: dict[str, str] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)

    def owner(self, path: str) -> OwnedFile | None:
        """Who owns this path, or None if no package claims it."""
        return self.by_path.get(path.lstrip("/"))

    def owns(self, path: str) -> bool:
        return path.lstrip("/") in self.by_path

    @property
    def file_count(self) -> int:
        return len(self.by_path)

    @property
    def regular_file_count(self) -> int:
        """
        Excludes directories and symlinks.

        `pacman -Ql | wc -l` counts directories too, so compare against
        file_count, not this, when checking the reader against a real system.
        """
        return sum(1 for f in self.by_path.values() if f.is_regular)


# ---------------------------------------------------------------------------
# desc
# ---------------------------------------------------------------------------

def parse_desc(text: str) -> dict[str, list[str]]:
    """
    Parse a `desc` file into {section: [values]}.

    Format is a sequence of `%SECTION%` headers, each followed by one value per
    line, sections separated by blank lines.
    """
    sections: dict[str, list[str]] = {}
    current: str | None = None
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.startswith("%") and line.endswith("%") and len(line) > 2:
            current = line[1:-1]
            sections.setdefault(current, [])
        elif current is not None:
            sections[current].append(line)
    return sections


def backup_paths(sections: dict[str, list[str]]) -> frozenset[str]:
    """
    The files in %BACKUP%: configs the package expects you to edit.

    Each line is `path<TAB>hash`. We keep ONLY the path and deliberately ignore
    the hash. Two reasons, and the second is the one that matters:

      - mtree already carries a SHA-256 for the same file, so the desc hash
        adds nothing.
      - the digest algorithm pacman writes here has changed across versions.
        Parsing a field we do not need, in a format we would have to track, is
        a bug waiting to happen for no benefit.

    What the %BACKUP% LIST gives us is the thing we actually want: "this path
    is a config file", which is what turns a diff from a finding into a shrug.
    """
    out = set()
    for line in sections.get("BACKUP", []):
        path = line.split("\t", 1)[0].strip()
        if path:
            out.add(path.lstrip("/"))
    return frozenset(out)


# ---------------------------------------------------------------------------
# mtree
# ---------------------------------------------------------------------------

def parse_mtree(data: bytes | str,
                warnings: list[str] | None = None) -> list[dict]:
    """
    Parse an mtree(5) listing into a list of {path, keyword: value} dicts.

    Implements the parts of the spec Arch uses, plus the parts it does not, so
    the reader is correct rather than merely sufficient:

      /set        sets defaults for the lines that follow
      /unset      removes them
      full entry  first word contains a "/" after the first character; the path
                  is relative to the start, and does NOT change the current
                  directory. Arch emits these exclusively ("./usr/bin/foo").
      relative    first word contains no "/"; names a file in the current
                  directory, and if it describes a directory, descends into it
      ..          returns to the parent directory

    The relative and dot-dot handling is not needed for Arch today. It is here
    because the format allows it, the code is short, and a parser that quietly
    mangles valid input is worse than one that refuses it.
    """
    warnings = warnings if warnings is not None else []
    if isinstance(data, bytes):
        text = data.decode("utf-8", errors="replace")
    else:
        text = data

    entries: list[dict] = []
    defaults: dict[str, str] = {}
    cwd: list[str] = []
    seen_unknown: set[str] = set()

    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue

        if line.startswith("/set") or line.startswith("/unset"):
            command, *rest = line.split()
            if command == "/set":
                for token in rest:
                    if "=" in token:
                        k, v = token.split("=", 1)
                        defaults[k] = v
            else:
                for token in rest:
                    defaults.pop(token, None)
            continue

        parts = line.split()
        name, keyword_tokens = parts[0], parts[1:]

        attrs = dict(defaults)
        for token in keyword_tokens:
            if "=" not in token:
                continue
            k, v = token.split("=", 1)
            if k not in _USED_KEYWORDS and k not in seen_unknown:
                seen_unknown.add(k)
                warnings.append(f"line {lineno}: unrecognised mtree keyword {k!r}")
            attrs[k] = v

        decoded = unescape(name)

        if decoded == "..":
            if cwd:
                cwd.pop()
            continue

        if "/" in decoded[1:]:
            # Full entry: relative to the starting directory, and it does NOT
            # change the current directory.
            #
            # Strip exactly one "./" prefix. NOT lstrip("./"), which removes
            # any run of "." and "/" characters and turns "./.BUILDINFO" into
            # "BUILDINFO" - silently mangling every dotfile a package ships.
            path = decoded[2:] if decoded.startswith("./") else decoded
            path = path.lstrip("/")
        else:
            path = "/".join([*cwd, decoded]) if cwd else decoded
            if attrs.get("type") == "dir":
                cwd.append(decoded)

        if not path:
            continue

        attrs["path"] = path
        entries.append(attrs)

    return entries


def read_mtree_file(path: str | Path,
                    warnings: list[str] | None = None) -> list[dict]:
    """
    Read and decompress a package's mtree.

    gzip.open rather than shelling out to zcat: no subprocess, works on
    Windows so the tests run anywhere, and a truncated file raises instead of
    producing half an index.
    """
    try:
        with gzip.open(path, "rb") as fh:
            data = fh.read()
    except OSError as exc:
        raise PacmanDBError(f"cannot read mtree at {path}: {exc}") from exc
    except EOFError as exc:
        raise PacmanDBError(
            f"mtree at {path} is truncated. A partial package list silently "
            f"becomes a partial check, so this is refused rather than used."
        ) from exc
    return parse_mtree(data, warnings)


# ---------------------------------------------------------------------------
# Building the index
# ---------------------------------------------------------------------------

def _to_int(value: str | None, base: int = 10) -> int | None:
    try:
        return int(value, base) if value is not None else None
    except (TypeError, ValueError):
        return None


def load_package(directory: str | Path,
                 warnings: list[str] | None = None) -> Package:
    """Read one <name>-<version> directory into a Package."""
    directory = Path(directory)
    desc_path = directory / "desc"
    if not desc_path.is_file():
        raise PacmanDBError(f"no desc file in {directory}")

    sections = parse_desc(desc_path.read_text(encoding="utf-8", errors="replace"))
    names = sections.get("NAME") or []
    versions = sections.get("VERSION") or []
    if not names:
        raise PacmanDBError(f"desc in {directory} has no %NAME%")

    backups = backup_paths(sections)
    pkg = Package(
        name=names[0],
        version=versions[0] if versions else "",
        directory=str(directory),
        backup_paths=backups,
        # %REASON% is "1" for a dependency, and absent for an explicit install.
        reason="dependency" if sections.get("REASON") else "explicit",
        install_date=_to_int((sections.get("INSTALLDATE") or [None])[0]),
    )

    mtree_path = directory / "mtree"
    if not mtree_path.is_file():
        raise PacmanDBError(
            f"no mtree in {directory}. Without it there is no record of what "
            f"{pkg.name}'s files should contain, so it cannot be checked."
        )

    for attrs in read_mtree_file(mtree_path, warnings):
        path = attrs["path"]
        if path in METADATA_FILES:
            continue                      # package metadata, never installed

        pkg.files[path] = OwnedFile(
            path=path,
            package=pkg.name,
            version=pkg.version,
            entry_type=attrs.get("type", "file"),
            sha256=attrs.get("sha256digest", ""),
            mode=_to_int(attrs.get("mode"), 8),
            uid=_to_int(attrs.get("uid")) or 0,
            gid=_to_int(attrs.get("gid")) or 0,
            size=_to_int(attrs.get("size")),
            mtime=float(attrs["time"]) if attrs.get("time") else None,
            link_target=unescape(attrs.get("link", "")),
            is_backup=path in backups,
        )
    return pkg


def load_index(db_path: str | Path = DEFAULT_DB,
               strict: bool = False) -> PacmanIndex:
    """
    Read every installed package into one path index.

    strict=False (default): a package that cannot be read is recorded in
    `unreadable` and the rest of the index is still built. One broken package
    should not blind the whole check.

    strict=True: raise instead. Use it in tests, where a silently skipped
    package would make an assertion pass for the wrong reason.

    WHEN TWO PACKAGES CLAIM THE SAME PATH, the last one read wins and a warning
    is recorded. On a healthy system this does not happen - pacman refuses
    conflicting files at install time - so it is worth surfacing rather than
    resolving quietly.
    """
    db_path = Path(db_path)
    if not db_path.is_dir():
        raise PacmanDBError(
            f"no pacman database at {db_path}. This is an Arch-only feature; "
            f"on other distributions it should not be enabled."
        )

    index = PacmanIndex()

    for entry in sorted(db_path.iterdir()):
        if not entry.is_dir():
            continue                       # ALPM_DB_VERSION and friends
        try:
            pkg = load_package(entry, index.warnings)
        except PacmanDBError as exc:
            if strict:
                raise
            index.unreadable[entry.name] = str(exc)
            continue

        index.packages[pkg.name] = pkg
        for path, owned in pkg.files.items():
            previous = index.by_path.get(path)
            if previous is not None and previous.package != pkg.name:
                index.warnings.append(
                    f"{path} claimed by both {previous.package} and {pkg.name}")
            index.by_path[path] = owned

    return index


if __name__ == "__main__":
    import argparse

    ap = argparse.ArgumentParser(
        description="Read the local pacman database and summarise it.")
    ap.add_argument("--db", default=str(DEFAULT_DB))
    ap.add_argument("--owner", help="print which package owns this path")
    args = ap.parse_args()

    idx = load_index(args.db)

    if args.owner:
        found = idx.owner(args.owner)
        print(f"{args.owner}: {found.package} {found.version} "
              f"sha256={found.sha256[:16]}..." if found
              else f"{args.owner}: not owned by any package")
        raise SystemExit(0)

    print(f"packages        {len(idx.packages)}")
    print(f"paths indexed   {idx.file_count}   "
          f"(compare: pacman -Ql | wc -l)")
    print(f"regular files   {idx.regular_file_count}")
    print(f"backup configs  {sum(1 for f in idx.by_path.values() if f.is_backup)}")
    if idx.unreadable:
        print(f"\nUNREADABLE PACKAGES: {len(idx.unreadable)}")
        for name, err in list(idx.unreadable.items())[:10]:
            print(f"  {name}: {err}")
    if idx.warnings:
        print(f"\nwarnings: {len(idx.warnings)}")
        for w in idx.warnings[:10]:
            print(f"  {w}")

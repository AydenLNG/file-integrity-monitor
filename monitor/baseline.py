"""
The baseline store, and why it is signed.

=============================================================================
READ THIS SECTION PROPERLY. It is the part of the project worth understanding,
and it is the part you will be asked about.
=============================================================================

THE PROBLEM

A file integrity monitor works by comparing today's files against a baseline
recorded earlier. So the baseline is a file on disk. And an attacker who can
modify the files you are monitoring can usually also modify the baseline.

If they do, the tool reports nothing. Worse than nothing, actually: it reports
"no changes detected", which is an active false assurance.

So the baseline has to be able to prove it has not been edited.

WHY A HASH DOES NOT SOLVE THIS

The obvious idea is to store a SHA-256 of the baseline alongside it, and check
it before use. This does not work at all, and understanding exactly why is the
whole lesson.

SHA-256 is a PUBLIC function. Anyone can compute it. So an attacker edits the
baseline, recomputes the SHA-256 of their edited version, writes that in too,
and the check passes.

    baseline.json      <- attacker edits
    baseline.sha256    <- attacker recomputes. Takes one command.

A hash detects ACCIDENTAL corruption - a truncated write, a bad disk, a botched
copy. It detects nothing deliberate, because there is no secret involved. This
distinction, between integrity against accident and integrity against an
adversary, is one of the most commonly confused ideas in security.

WHAT HMAC ADDS

HMAC is a hash with a secret key mixed in:

    tag = HMAC(key, data)

Without the key you cannot produce a valid tag for data you changed. The
attacker can still edit the baseline, but they cannot produce a tag that
verifies, so the edit is detected.

The name stands for Hash-based Message Authentication Code, and the word that
matters is AUTHENTICATION. A hash answers "is this the same bytes". An HMAC
answers "is this the same bytes, written by someone who holds the key". Those
are different questions and only the second one is useful against an attacker.

Why not just hash the key and data together yourself, SHA256(key + data)? Because
that construction has a real flaw called a length-extension attack: for hashes
like SHA-256, knowing SHA256(key + data) lets you compute SHA256(key + data +
extra) without knowing the key. HMAC's nested structure exists specifically to
prevent that. Use the library.

WHERE THE KEY HAS TO LIVE, which is the part people get wrong

HMAC only helps if the attacker cannot read the key. If the key sits in a file
next to the baseline, on the machine being monitored, readable by root, then a
root-level attacker takes the key, re-signs their edited baseline, and you are
exactly back where you started.

So, honestly, in order of strength:

    BEST     Key never touches the monitored host. The baseline is verified on a
             separate machine, or the whole comparison runs from a management
             server that pulls file hashes over SSH.

    GOOD     Key in an environment variable set from outside at run time, or on
             removable media mounted only while checking.

    WEAK     Key in a file on the same host with restrictive permissions. Stops
             a non-root compromise. Stops nothing with root.

    USELESS  Key hardcoded in the source, in a public GitHub repository.

This tool reads the key from the FIM_KEY environment variable and refuses to
invent one. That refusal is deliberate: a tool that silently generates and
stores a key next to the baseline would feel secure and be useless, and feeling
secure while being useless is the worst outcome available.

WHAT TO SAY WHEN ASKED "SO IT DOESN'T STOP ROOT?"

Correct, and say so plainly. HMAC on a locally stored baseline raises the cost
of tampering and defeats everything short of full root. Against root you need
the baseline, or the verification, to live somewhere root on that box cannot
reach. That is the same argument as shipping logs off the host, and it is worth
noticing that the two projects arrive at the same conclusion from different
directions.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from monitor.records import POSIX, FileRecord

# 2 added `excludes` to the payload and `file_type` to records. Version 1
# baselines still load: both fields have safe defaults.
FORMAT_VERSION = 2
SUPPORTED_VERSIONS = {1, 2}
KEY_ENV = "FIM_KEY"

_TAG = re.compile(r"[0-9a-f]{64}")


class BaselineError(Exception):
    """Raised when a baseline cannot be trusted. Never swallowed."""


class TamperError(BaselineError):
    """The signature did not verify. Treat as an incident, not a warning."""


@dataclass
class Baseline:
    """A recorded snapshot of a tree, plus the context needed to compare fairly."""

    root: str
    created: str
    records: dict[str, FileRecord]
    posix: bool = POSIX
    version: int = FORMAT_VERSION
    # The directory excludes in force when this was taken. Signed with
    # everything else, so the blind spots cannot be widened by editing the file,
    # and reused by `check` so both scans look at the same set of files.
    # None means a version 1 baseline that did not record them.
    excludes: tuple[str, ...] | None = None

    @classmethod
    def build(cls, root: str | Path, records: dict[str, FileRecord],
              excludes: tuple[str, ...] | None = None) -> Baseline:
        return cls(
            root=str(root),
            created=datetime.now(timezone.utc).isoformat(timespec="seconds"),
            records=records,
            excludes=tuple(excludes) if excludes is not None else None,
        )

    def payload(self) -> dict:
        p = {
            "version": self.version,
            "root": self.root,
            "created": self.created,
            "posix": self.posix,
            "records": [r.to_dict() for r in self.records.values()],
        }
        if self.excludes is not None:
            p["excludes"] = list(self.excludes)
        return p


def get_key(required: bool = True) -> bytes | None:
    """
    Read the signing key from the environment.

    Deliberately does NOT generate one, and does NOT fall back to a default. See
    the module docstring: a tool that quietly creates a key and stores it beside
    the baseline provides the appearance of protection and none of the substance.
    """
    raw = os.environ.get(KEY_ENV, "").strip()
    if raw:
        return raw.encode("utf-8")
    if required:
        raise BaselineError(
            f"no signing key: set the {KEY_ENV} environment variable.\n"
            f"  Linux/macOS   export {KEY_ENV}='a long random string'\n"
            f"  PowerShell    $env:{KEY_ENV} = 'a long random string'\n"
            f"The key must NOT be stored on the machine being monitored - if an "
            f"attacker can read it, they can re-sign a baseline they edited."
        )
    return None


def canonical(payload: dict) -> bytes:
    """
    Serialise the payload so the SAME data always produces the SAME bytes.

    This matters more than it looks. An HMAC is over bytes, so if Python happened
    to order the dictionary keys differently on a later run, the tag would not
    verify and the tool would cry tampering at its own output. A signature scheme
    that produces false alarms gets switched off, and a switched-off control
    protects nothing.

    sort_keys fixes the ordering, separators removes incidental whitespace, and
    ensure_ascii makes the encoding independent of locale.
    """
    return json.dumps(payload, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True).encode("utf-8")


def sign(payload: dict, key: bytes) -> str:
    """HMAC-SHA256 over the canonical bytes, hex encoded."""
    return hmac.new(key, canonical(payload), hashlib.sha256).hexdigest()


def verify(payload: dict, tag: str, key: bytes) -> bool:
    """
    Check a tag.

    hmac.compare_digest, NOT ==.

    A normal string comparison returns as soon as it finds a differing character,
    so it takes slightly longer the more leading characters are correct. An
    attacker who can measure that can recover a valid tag one character at a time
    instead of guessing all of it at once, which turns an impossible attack into
    a merely tedious one. compare_digest takes the same time regardless.

    Is that realistic here, on a local file? Honestly, no. The attacker already
    has the file. But using the constant-time comparison costs nothing and
    reaching for == is the habit that eventually does matter, in a network
    service where the timing is measurable.
    """
    return hmac.compare_digest(sign(payload, key), tag)


def save(baseline: Baseline, path: str | Path, key: bytes) -> None:
    """Write a signed baseline."""
    payload = baseline.payload()
    doc = {"payload": payload, "hmac_sha256": sign(payload, key)}
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)

    # Write to a temporary file and replace, so an interrupted write cannot leave
    # a half-written baseline that then fails verification and looks like tampering.
    tmp = p.with_suffix(p.suffix + ".tmp")
    tmp.write_text(json.dumps(doc, indent=2), encoding="utf-8")
    tmp.replace(p)

    if POSIX:
        os.chmod(p, 0o600)   # not a defence, just basic hygiene


def load(path: str | Path, key: bytes) -> Baseline:
    """
    Read and verify a baseline. Raises rather than returning a flag.

    Returning something falsy on tamper would let a caller forget to check it,
    and the cost of forgetting is the tool reporting "no changes" on a machine
    that has been compromised. An exception cannot be ignored by accident.
    """
    p = Path(path)
    if not p.is_file():
        raise BaselineError(f"no baseline at {p}. Run `fim.py baseline <dir>` first.")

    try:
        doc = json.loads(p.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise BaselineError(f"baseline at {p} is not valid JSON: {exc}") from exc

    if not isinstance(doc, dict) or "payload" not in doc or "hmac_sha256" not in doc:
        raise BaselineError(f"baseline at {p} is missing its payload or signature. "
                            f"An unsigned baseline is not trusted.")

    # Check the tag's shape before comparing. hmac.compare_digest raises
    # TypeError on a non-string or non-ASCII tag, which would surface as a crash
    # (exit 1, "routine changes") instead of exit 4. A malformed tag and a forged
    # one mean the same thing: this baseline cannot be trusted.
    tag = doc["hmac_sha256"]
    payload = doc["payload"]
    if (not isinstance(tag, str) or not _TAG.fullmatch(tag)
            or not isinstance(payload, dict) or not verify(payload, tag, key)):
        raise TamperError(
            f"SIGNATURE DOES NOT VERIFY for {p}.\n"
            f"Either the baseline was modified after it was written, or you are "
            f"using a different key than the one that signed it.\n"
            f"Do not re-baseline to make this go away: that destroys the only "
            f"record of what the files looked like before."
        )

    version = payload.get("version", 1)
    if version not in SUPPORTED_VERSIONS:
        raise BaselineError(f"baseline at {p} is format version {version}; this "
                            f"tool reads {sorted(SUPPORTED_VERSIONS)}.")

    try:
        records = {r["path"]: FileRecord.from_dict(r) for r in payload["records"]}
        excludes = payload.get("excludes")
        return Baseline(root=payload["root"], created=payload["created"],
                        records=records, posix=payload.get("posix", True),
                        version=version,
                        excludes=tuple(excludes) if excludes is not None else None)
    except (KeyError, TypeError) as exc:
        raise BaselineError(f"baseline at {p} is signed but malformed: {exc}") from exc

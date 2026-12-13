"""
Baseline signing tests. These already pass - baseline.py is written.

They are worth reading rather than skipping, because they demonstrate the thing
the module exists for: an edited baseline is detected, and the detection depends
entirely on the attacker not having the key.
"""

from __future__ import annotations

import json
import os

import pytest

from monitor import baseline as bl
from tests.conftest import rec


def make(tmp_path, key, *records):
    base = bl.Baseline.build(tmp_path, {r.path: r for r in records})
    path = tmp_path / "baseline.json"
    bl.save(base, path, key)
    return path


class TestRoundTrip:

    def test_save_and_load(self, tmp_path, key):
        a, b = rec("etc/app.conf", "config"), rec("lib/db.py", "code")
        path = make(tmp_path, key, a, b)
        loaded = bl.load(path, key)
        assert set(loaded.records) == {"etc/app.conf", "lib/db.py"}
        assert loaded.records["etc/app.conf"].sha256 == a.sha256

    def test_signature_is_stable_across_runs(self):
        """
        Canonical serialisation. If dictionary ordering could vary, the tag
        would not verify against its own output and the tool would report
        tampering on a file it wrote itself.
        """
        payload = {"b": 2, "a": 1, "c": [3, 2, 1]}
        reordered = {"c": [3, 2, 1], "a": 1, "b": 2}
        assert bl.canonical(payload) == bl.canonical(reordered)
        assert bl.sign(payload, b"k") == bl.sign(reordered, b"k")


class TestTamperDetection:

    def test_edited_payload_is_caught(self, tmp_path, key):
        """
        The attack the whole module exists to stop: an attacker edits the
        recorded hash of a file so their modified version looks original.
        """
        path = make(tmp_path, key, rec("lib/db.py", "code"))
        doc = json.loads(path.read_text())
        doc["payload"]["records"][0]["sha256"] = "0" * 64
        path.write_text(json.dumps(doc))

        with pytest.raises(bl.TamperError):
            bl.load(path, key)

    def test_recomputing_a_plain_hash_would_not_have_helped(self, tmp_path, key):
        """
        The lesson, made executable.

        An attacker can edit the payload and recompute its SHA-256, because
        SHA-256 needs no secret. What they cannot do is recompute the HMAC
        without the key. This test shows the forged tag failing.
        """
        import hashlib
        path = make(tmp_path, key, rec("lib/db.py", "code"))
        doc = json.loads(path.read_text())
        doc["payload"]["records"][0]["sha256"] = "0" * 64

        # What an attacker could compute unaided:
        forged = hashlib.sha256(bl.canonical(doc["payload"])).hexdigest()
        doc["hmac_sha256"] = forged
        path.write_text(json.dumps(doc))

        with pytest.raises(bl.TamperError):
            bl.load(path, key)

    def test_wrong_key_fails(self, tmp_path, key):
        path = make(tmp_path, key, rec("f", "a"))
        with pytest.raises(bl.TamperError):
            bl.load(path, b"a-different-key")

    def test_missing_signature_is_refused(self, tmp_path, key):
        """An unsigned baseline is not a baseline with a missing extra; it is
        a baseline with no provenance at all."""
        path = make(tmp_path, key, rec("f", "a"))
        doc = json.loads(path.read_text())
        del doc["hmac_sha256"]
        path.write_text(json.dumps(doc))
        with pytest.raises(bl.BaselineError):
            bl.load(path, key)

    def test_removing_a_record_is_caught(self, tmp_path, key):
        """Deleting an entry so a file stops being monitored is tampering too."""
        path = make(tmp_path, key, rec("a", "1"), rec("b", "2"))
        doc = json.loads(path.read_text())
        doc["payload"]["records"].pop()
        path.write_text(json.dumps(doc))
        with pytest.raises(bl.TamperError):
            bl.load(path, key)


class TestErrors:

    def test_missing_file(self, tmp_path, key):
        with pytest.raises(bl.BaselineError, match="no baseline"):
            bl.load(tmp_path / "nope.json", key)

    def test_corrupt_json(self, tmp_path, key):
        p = tmp_path / "b.json"
        p.write_text("{not json")
        with pytest.raises(bl.BaselineError, match="not valid JSON"):
            bl.load(p, key)

    def test_tamper_error_is_a_baseline_error(self):
        """So a caller that handles BaselineError cannot miss tampering."""
        assert issubclass(bl.TamperError, bl.BaselineError)


class TestKey:

    def test_missing_key_raises_rather_than_inventing_one(self, monkeypatch):
        """
        A tool that silently generates a key and stores it next to the baseline
        would feel secure and be useless. Refusing is the correct behaviour.
        """
        monkeypatch.delenv(bl.KEY_ENV, raising=False)
        with pytest.raises(bl.BaselineError, match="no signing key"):
            bl.get_key()

    def test_key_read_from_environment(self, monkeypatch):
        monkeypatch.setenv(bl.KEY_ENV, "hunter2")
        assert bl.get_key() == b"hunter2"

    def test_blank_key_counts_as_missing(self, monkeypatch):
        monkeypatch.setenv(bl.KEY_ENV, "   ")
        with pytest.raises(bl.BaselineError):
            bl.get_key()

    def test_optional_key_returns_none(self, monkeypatch):
        monkeypatch.delenv(bl.KEY_ENV, raising=False)
        assert bl.get_key(required=False) is None


class TestAtomicWrite:

    def test_no_temp_file_left_behind(self, tmp_path, key):
        path = make(tmp_path, key, rec("f", "a"))
        assert not list(tmp_path.glob("*.tmp"))
        assert path.is_file()

    @pytest.mark.skipif(os.name == "nt", reason="POSIX permissions only")
    def test_written_private(self, tmp_path, key):
        path = make(tmp_path, key, rec("f", "a"))
        assert oct(path.stat().st_mode)[-3:] == "600"

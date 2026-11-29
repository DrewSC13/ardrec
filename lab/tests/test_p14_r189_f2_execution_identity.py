"""DEV fixtures: no laboratory operation and no experimental evidence."""
from copy import deepcopy
from datetime import datetime, timezone
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from ardrec.coordination import r189_execution_identity as m
from ardrec.coordination import r189_single_operator_profile as f1

UID = 1000
OP = "fixture-operator"
NAME = "receipt-" + "a"*32 + ".json"


def fixture():
    entries = {"src/ardrec/__main__.py": "1"*64}
    src = {"kind": "CHECKOUT", "head": "a"*40, "tree": "b"*40,
           "files_sha256": entries, "manifest_sha256": m.digest(f1.canonical(entries))}
    runtime = {"python_exe_sha256": "2"*64, "python_exe": "/fixture/python",
               "python_version": "fixture", "implementation": "cpython", "prefix": "/fixture",
               "base_prefix": "/fixture", "source_manifest_sha256": src["manifest_sha256"]}
    profile = f1.build_profile(head=src["head"], tree=src["tree"], operator_uid=UID, operator_id=OP)
    return {"schema": m.SCHEMA, "mode": "DEV_LOCAL_OBSERVATION", "receipt_id": "a"*32,
            "observed_at": datetime.now(timezone.utc).isoformat(timespec="microseconds"),
            "monotonic_start_ns": 100, "monotonic_end_ns": 200,
            "identity": {"uid": [UID]*3, "gid": [UID]*3, "operator_id": OP, "pid": 1,
                         "start_ticks": 10, "boot_id": "a1234567-abcd-abcd-abcd-123456789abc",
                         "host": "fixture", "kernel": "fixture"}, "source": src, "runtime": runtime,
            "runtime_sha256": m.digest(f1.canonical(runtime)), "f1_profile": profile,
            "f1_profile_sha256": m.digest(f1.canonical(profile)), "nd": dict(m.ND), "limits": dict(m.LIMITS)}


def check(doc, *, op=OP, uid=UID, name=NAME):
    raw = f1.canonical(doc)
    return m.validate(raw, m.digest(raw), op, uid, name)


class ReceiptContract(unittest.TestCase):
    def test_roundtrip(self):
        doc = fixture()
        self.assertEqual(check(doc), doc)

    def test_modified_bytes(self):
        raw = f1.canonical(fixture())
        with self.assertRaisesRegex(m.Stop, "DIGEST_MISMATCH"):
            m.validate(raw + b" ", m.digest(raw), OP, UID, NAME)

    def test_duplicate(self):
        with self.assertRaisesRegex(m.Stop, "DUPLICATE"):
            m.parse(b'{"a":1,"a":2}\n')

    def test_operator(self):
        with self.assertRaisesRegex(m.Stop, "OPERATOR_MISMATCH"):
            check(fixture(), op="other")

    def test_uid(self):
        with self.assertRaisesRegex(m.Stop, "OPERATOR_MISMATCH"):
            check(fixture(), uid=UID+1)

    def test_name(self):
        with self.assertRaisesRegex(m.Stop, "RECEIPT_ID_INVALID"):
            check(fixture(), name="../outside")

    def test_limits(self):
        doc = fixture(); doc["limits"]["p8"] = "GO"
        with self.assertRaisesRegex(m.Stop, "SCOPE_INVALID"):
            check(doc)

    def test_source(self):
        doc = fixture(); doc["source"]["files_sha256"]["other"] = "3"*64
        with self.assertRaisesRegex(m.Stop, "SOURCE_MANIFEST_INVALID"):
            check(doc)

    def test_runtime(self):
        doc = fixture(); doc["runtime"]["python_version"] = "different"
        with self.assertRaisesRegex(m.Stop, "RUNTIME_DIGEST_MISMATCH"):
            check(doc)

    def test_f1_digest(self):
        doc = fixture(); doc["f1_profile_sha256"] = "0"*64
        with self.assertRaisesRegex(m.Stop, "F1_DIGEST_MISMATCH"):
            check(doc)

    def test_current(self):
        doc = fixture(); now = deepcopy(doc); now["monotonic_start_ns"] = 201
        m.compare_current(doc, now, 1)

    def test_other_boot(self):
        doc = fixture(); now = deepcopy(doc); now["identity"]["boot_id"] = "other"
        with self.assertRaisesRegex(m.Stop, "BOOT_ID"):
            m.compare_current(doc, now, 1)

    def test_other_source(self):
        doc = fixture(); now = deepcopy(doc); now["source"]["head"] = "c"*40
        with self.assertRaisesRegex(m.Stop, "CURRENT_SOURCE_MISMATCH"):
            m.compare_current(doc, now, 1)

    def test_other_runtime(self):
        doc = fixture(); now = deepcopy(doc); now["runtime_sha256"] = "3"*64
        with self.assertRaisesRegex(m.Stop, "CURRENT_RUNTIME_MISMATCH"):
            m.compare_current(doc, now, 1)

    def test_expired(self):
        doc = fixture(); now = deepcopy(doc); now["monotonic_start_ns"] = 2_000_000_200
        with self.assertRaisesRegex(m.Stop, "STALE"):
            m.compare_current(doc, now, 1)

    def test_root_observation_refused(self):
        with patch.object(m.os, "getresuid", return_value=(0,0,0)):
            with self.assertRaisesRegex(m.Stop, "NONROOT"):
                m.observe(OP)

    def test_missing_runtime_artifact(self):
        with tempfile.TemporaryDirectory() as folder:
            with self.assertRaises(FileNotFoundError):
                m.file_hash(Path(folder)/"missing")

    def test_publish_reopen_no_overwrite(self):
        with tempfile.TemporaryDirectory() as folder:
            fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
            try:
                raw = f1.canonical(fixture()); m.publish(fd, NAME, raw)
                self.assertEqual(m.reopen(fd, NAME), raw)
                with self.assertRaises(FileExistsError):
                    m.publish(fd, NAME, b"changed")
                self.assertEqual(m.reopen(fd, NAME), raw)
            finally:
                os.close(fd)

    def test_interrupted_publish_reopens_without_mutation(self):
        with tempfile.TemporaryDirectory() as folder:
            pending = Path(folder, ".pending-" + "b"*32)
            pending.write_bytes(b"original"); pending.chmod(0o600)
            os.link(pending, Path(folder, NAME))
            fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
            try:
                self.assertEqual(m.reopen(fd, NAME), b"original")
                self.assertTrue(pending.exists())
                self.assertEqual(pending.stat().st_nlink, 2)
            finally:
                os.close(fd)

    def test_missing_receipt(self):
        with tempfile.TemporaryDirectory() as folder:
            fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
            try:
                with self.assertRaises(FileNotFoundError):
                    m.reopen(fd, NAME)
            finally:
                os.close(fd)

    def test_symlink_refused(self):
        with tempfile.TemporaryDirectory() as folder:
            Path(folder, "original").write_bytes(b"original")
            Path(folder, NAME).symlink_to("original")
            fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
            try:
                with self.assertRaises(OSError):
                    m.reopen(fd, NAME)
            finally:
                os.close(fd)

    def test_permissions_refused(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder, NAME); path.write_bytes(b"data"); path.chmod(0o644)
            fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
            try:
                with self.assertRaisesRegex(m.Stop, "FILE_UNTRUSTED"):
                    m.reopen(fd, NAME)
            finally:
                os.close(fd)


if __name__ == "__main__":
    unittest.main()

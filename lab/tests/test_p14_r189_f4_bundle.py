"""R189-F4 reproducible bundle contract tests; synthetic source bytes only."""
from __future__ import annotations

import hashlib
import tempfile
from pathlib import Path
import unittest
from unittest.mock import patch
import zipfile

from ardrec.coordination import r146_independent_install as crypto
from ardrec.coordination import r189_f4_bundle as m

HEAD = "a" * 40
TREE = "b" * 40
UID = 1000
OPERATOR = "f4-test-operator"


def fixture_files():
    files = {name: ("fixture:" + name).encode("ascii") for name in m.FILES}
    files["source/B4/source.py"] = b"B4 fixture source\n"
    files["source/B9/source.py"] = b"B9 fixture source\n"
    return files


class R189F4BundleTests(unittest.TestCase):
    def setUp(self):
        self.files = fixture_files()
        self.b4 = hashlib.sha256(self.files["source/B4/source.py"]).hexdigest()
        self.b9 = hashlib.sha256(self.files["source/B9/source.py"]).hexdigest()
        self.patches = [patch.object(crypto, "B4_SHA", self.b4),
                        patch.object(crypto, "B9_SHA", self.b9)]
        for item in self.patches:
            item.start()
        self.addCleanup(self._stop_patches)

    def _stop_patches(self):
        for item in reversed(self.patches):
            item.stop()

    def test_01_build_manifest_is_canonical(self):
        raw = m.build_manifest(self.files, head=HEAD, tree=TREE,
                               operator_uid=UID, operator_id=OPERATOR)
        self.assertTrue(raw.endswith(b"\n"))
        self.assertEqual(m.parse(raw)["schema"], m.SCHEMA)

    def test_02_manifest_verifies_exact_file_set(self):
        raw = m.build_manifest(self.files, head=HEAD, tree=TREE,
                               operator_uid=UID, operator_id=OPERATOR)
        doc = m.verify_manifest(raw, self.files)
        self.assertEqual(doc["operator_uid"], UID)
        self.assertFalse(doc["independent_authority"])
        self.assertFalse(doc["root_install_authorized"])
        self.assertTrue(doc["candidate_only"])

    def test_03_tampered_source_is_rejected(self):
        raw = m.build_manifest(self.files, head=HEAD, tree=TREE,
                               operator_uid=UID, operator_id=OPERATOR)
        changed = dict(self.files)
        changed["source/B9/source.py"] += b"tamper"
        with self.assertRaises(m.Refusal):
            m.verify_manifest(raw, changed)

    def test_04_extra_file_is_rejected(self):
        changed = dict(self.files)
        changed["unexpected.py"] = b"x"
        with self.assertRaises(m.Refusal):
            m.build_manifest(changed, head=HEAD, tree=TREE,
                             operator_uid=UID, operator_id=OPERATOR)

    def test_05_operator_uid_zero_is_rejected(self):
        with self.assertRaises(m.Refusal):
            m.build_manifest(self.files, head=HEAD, tree=TREE,
                             operator_uid=0, operator_id=OPERATOR)

    def test_06_operator_model_is_fixed(self):
        raw = m.build_manifest(self.files, head=HEAD, tree=TREE,
                               operator_uid=UID, operator_id=OPERATOR)
        doc = m.parse(raw)
        doc["independent_authority"] = True
        with self.assertRaises(m.Refusal):
            m.verify_manifest(m.canonical(doc), self.files)

    def test_07_archive_roundtrip(self):
        raw = m.build_manifest(self.files, head=HEAD, tree=TREE,
                               operator_uid=UID, operator_id=OPERATOR)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bundle.zip"
            with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_STORED) as archive:
                for name, data in {**self.files, "manifest.json": raw}.items():
                    info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
                    info.external_attr = (0o100600 << 16)
                    archive.writestr(info, data)
            manifest, files = m.read_archive(path)
            self.assertEqual(manifest, raw)
            self.assertEqual(files, self.files)

    def test_08_archive_extra_entry_is_rejected(self):
        raw = m.build_manifest(self.files, head=HEAD, tree=TREE,
                               operator_uid=UID, operator_id=OPERATOR)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bundle.zip"
            with zipfile.ZipFile(path, "w") as archive:
                for name, data in {**self.files, "manifest.json": raw,
                                   "evil.py": b"bad"}.items():
                    info = zipfile.ZipInfo(name)
                    info.external_attr = (0o100600 << 16)
                    archive.writestr(info, data)
            with self.assertRaises(m.Refusal):
                m.read_archive(path)

    def test_09_wrong_source_pin_is_rejected(self):
        changed = dict(self.files)
        changed["source/B4/source.py"] = b"not pinned"
        with self.assertRaises(m.Refusal):
            m.build_manifest(changed, head=HEAD, tree=TREE,
                             operator_uid=UID, operator_id=OPERATOR)



    def test_10_historical_v1_manifest_is_readable(self):
        current = m.build_manifest(
            self.files,
            head=HEAD,
            tree=TREE,
            operator_uid=UID,
            operator_id=OPERATOR,
        )

        historical = m.parse(current)
        historical["schema"] = m.HISTORICAL_SCHEMA

        checked = m.verify_manifest(
            m.canonical(historical),
            self.files,
        )

        self.assertEqual(
            checked["schema"],
            m.HISTORICAL_SCHEMA,
        )

        self.assertEqual(
            m.parse(current)["schema"],
            m.SCHEMA,
        )

        self.assertNotEqual(
            current,
            m.canonical(historical),
        )

    def test_11_wrong_source_branch_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            with patch.object(
                m,
                "_git",
                return_value=b"unauthorized-branch",
            ):
                with self.assertRaisesRegex(
                    m.Refusal,
                    "BUNDLE_BRANCH_INVALID",
                ):
                    m.collect_files(Path(tmp))


if __name__ == "__main__":
    unittest.main()

"""R189-F4 bootstrap archive validation tests; no privileged installation."""
from __future__ import annotations
import hashlib
import importlib.util
import os
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from ardrec.coordination import r189_f4_bundle as bundle

BOOTSTRAP_PATH = Path(__file__).resolve().parents[2] / "scripts/ardrec_p14_r189_f4_bootstrap.py"
spec = importlib.util.spec_from_file_location("r189_f4_bootstrap_test", BOOTSTRAP_PATH)
bootstrap = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bootstrap)
ORIGINAL_LSTAT = Path.lstat


class R189F4BootstrapTests(unittest.TestCase):
    def setUp(self):
        self.files = {name: ("bootstrap:" + name).encode("ascii") for name in bundle.FILES}
        self.files["source/B4/source.py"] = b"b4 bootstrap fixture"
        self.files["source/B9/source.py"] = b"b9 bootstrap fixture"
        self.b4 = hashlib.sha256(self.files["source/B4/source.py"]).hexdigest()
        self.b9 = hashlib.sha256(self.files["source/B9/source.py"]).hexdigest()
        self.patches = [patch.object(bundle.crypto, "B4_SHA", self.b4),
                        patch.object(bundle.crypto, "B9_SHA", self.b9),
                        patch.object(bootstrap, "B4_SHA", self.b4),
                        patch.object(bootstrap, "B9_SHA", self.b9)]
        for item in self.patches:
            item.start()
        self.addCleanup(self._stop)

    def _stop(self):
        for item in reversed(self.patches):
            item.stop()

    def _archive(self, path):
        manifest = bundle.build_manifest(self.files, head="a" * 40,
            tree="b" * 40, operator_uid=1000, operator_id="f4-bootstrap-test")
        with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_STORED) as archive:
            for name, raw in {**self.files, "manifest.json": manifest}.items():
                info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
                info.external_attr = (0o100600 << 16)
                archive.writestr(info, raw)

    def _operator_owned_lstat(self, path):
        actual = ORIGINAL_LSTAT(path)
        if path == self.bundle_path:
            return SimpleNamespace(st_mode=actual.st_mode, st_uid=1000,
                st_nlink=actual.st_nlink, st_size=actual.st_size)
        return actual

    def test_01_bundle_is_validated_without_installation(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bundle.zip"
            self.bundle_path = path
            self._archive(path)
            path.chmod(0o600)
            with patch.object(Path, "lstat", new=lambda obj: self._operator_owned_lstat(obj)):
                manifest, doc, files = bootstrap.read_bundle(path, 1000)
            self.assertEqual(doc["operator_uid"], 1000)
            self.assertEqual(set(files), set(bundle.FILES))
            self.assertEqual(hashlib.sha256(manifest).hexdigest(),
                             hashlib.sha256(bundle.canonical(doc)).hexdigest())

    def test_02_modified_zip_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bundle.zip"
            self._archive(path)
            path.chmod(0o600)
            path.write_bytes(b"not-a-zip")
            path.chmod(0o600)
            self.bundle_path = path
            with patch.object(Path, "lstat", new=lambda obj: self._operator_owned_lstat(obj)):
                with self.assertRaises((bootstrap.Refusal, zipfile.BadZipFile)):
                    bootstrap.read_bundle(path, 1000)

    def test_03_wrong_operator_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bundle.zip"
            self._archive(path)
            path.chmod(0o600)
            self.bundle_path = path
            with patch.object(Path, "lstat", new=lambda obj: self._operator_owned_lstat(obj)):
                with self.assertRaises(bootstrap.Refusal):
                    bootstrap.read_bundle(path, 1001)


if __name__ == "__main__":
    unittest.main()

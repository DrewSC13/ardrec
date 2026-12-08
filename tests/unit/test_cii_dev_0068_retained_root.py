"""Configuration-only tests; no private sources or operational authority."""
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from ardrec.coordination.r36_source_root import ENV, retained_root


class RetainedRootTests(unittest.TestCase):
    def test_unconfigured(self):
        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaisesRegex(ValueError, 'not_configured'):
                retained_root()

    def test_relative_traversal_and_root_rejected(self):
        for raw in ('relative', '/tmp/../tmp', '/'):
            with self.subTest(raw=raw), patch.dict(os.environ, {ENV: raw}):
                with self.assertRaisesRegex(ValueError, 'invalid'):
                    retained_root()

    def test_missing_and_file_rejected(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            file = root / 'file'
            file.touch()
            for path in (root / 'missing', file):
                with self.subTest(path=path), patch.dict(os.environ, {ENV: str(path)}):
                    with self.assertRaisesRegex(ValueError, 'invalid'):
                        retained_root()

    def test_symlink_and_ancestor_rejected(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'real' / 'child').mkdir(parents=True)
            (root / 'alias').symlink_to(root / 'real', target_is_directory=True)
            for path in (root / 'alias', root / 'alias' / 'child'):
                with self.subTest(path=path), patch.dict(os.environ, {ENV: str(path)}):
                    with self.assertRaisesRegex(ValueError, 'invalid'):
                        retained_root()

    def test_explicit_directory(self):
        with TemporaryDirectory() as directory, patch.dict(os.environ, {ENV: directory}):
            self.assertEqual(retained_root(), Path(directory))

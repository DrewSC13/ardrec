"""Pruebas documentales sinteticas, sin evidencia ni despacho."""

import hashlib
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from ardrec.analytics.exact_preview import canonical, digest
from ardrec.coordination.retained_dev_review import (
    archive_report,
    read_pinned,
)
from ardrec.coordination.native_risk_integration import envelope


class RetainedReviewTests(TestCase):
    def setUp(self):
        self.temp = TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.path = self.root / "record.json"
        self.doc = {"scope": "SYNTHETIC_TEST_ONLY", "confirmed_rf": None}
        self.doc["sha256"] = digest(self.doc)

    def test_exact_envelope(self):
        result = envelope({
            "exposure": 1, "probability": 2, "impact": 1,
            "context": [2, 1, 1],
        })
        self.assertEqual(result["rf_interval"], ["1/36", "13/36"])
        self.assertIsNone(result["confirmed_rf"])

    def test_internal_pin(self):
        self.path.write_bytes(canonical(self.doc))
        self.path.chmod(0o600)
        self.assertEqual(
            read_pinned(self.path, self.doc["sha256"], internal=True),
            self.doc,
        )

    def test_wrong_pin(self):
        self.path.write_bytes(canonical(self.doc))
        self.path.chmod(0o600)
        with self.assertRaises(ValueError):
            read_pinned(self.path, "0" * 64, internal=True)

    def test_raw_file_pin(self):
        raw = canonical(self.doc) + b"\n"
        self.path.write_bytes(raw)
        self.path.chmod(0o600)
        self.assertEqual(
            read_pinned(self.path, hashlib.sha256(raw).hexdigest()),
            self.doc,
        )

    def test_archive_idempotence(self):
        self.assertEqual(
            archive_report(self.path, self.doc), "ARCHIVE_CREATED"
        )
        self.assertEqual(
            archive_report(self.path, self.doc), "ALREADY_ARCHIVED"
        )

    def test_archive_reopen(self):
        archive_report(self.path, self.doc)
        self.assertEqual(
            archive_report(self.path, self.doc, reopen=True),
            "ARCHIVE_REOPEN_VERIFIED",
        )

    def test_archive_conflict(self):
        archive_report(self.path, self.doc)
        before = self.path.read_bytes()

        with self.assertRaises(ValueError):
            archive_report(self.path, {"conflict": True})

        self.assertEqual(self.path.read_bytes(), before)

    def test_reopen_conflict(self):
        archive_report(self.path, self.doc)

        with self.assertRaises(ValueError):
            archive_report(self.path, {"conflict": True}, reopen=True)

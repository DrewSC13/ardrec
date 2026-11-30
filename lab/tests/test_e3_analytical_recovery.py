"""E3 recovery with native archive interruption points."""

from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from ardrec.analytics.exact_preview import digest
from ardrec.coordination import (
    complete_analytical_review as engine,
)
from ardrec.persistence.analytical_archive import (
    AnalyticalArchive,
)

from test_r279_evidence_revision import (
    source,
    revision,
    thesis_example,
)


class InterruptedWrite(RuntimeError):
    pass


class AnalyticalRecoveryTests(unittest.TestCase):

    def setUp(self):

        self.folder = TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)

        self.root = Path(self.folder.name)
        self.archive = self.root / "archive"

        self.sources = [
            source(),
            source([revision("R01")]),
            thesis_example(),
        ]

        self.source_pin = digest(self.sources)

        self.planned = engine.planned_receipt(
            self.sources,
            self.source_pin,
        )


    def resume(self, pin=None):

        return engine.resume(
            self.archive,
            self.sources,
            self.source_pin,
            pin if pin is not None
            else self.planned["sha256"],
        )


    def install_first(self, fault=None):

        _, generations = engine.prepare(
            self.sources,
            self.source_pin,
        )

        projections, manifest, objects, _ = (
            generations[0]
        )

        with AnalyticalArchive(
            self.archive,
            create=True,
            fault=fault,
        ) as archive:

            return archive.store(
                projections,
                manifest,
                expected_manifest_sha256=(
                    engine.bytes_digest(manifest)
                ),
                load_object=objects.__getitem__,
            )


    def test_01_plan_has_no_filesystem_effect(self):

        self.assertFalse(self.archive.exists())

        other = engine.planned_receipt(
            self.sources,
            self.source_pin,
        )

        self.assertEqual(self.planned, other)
        self.assertEqual(
            len(self.planned["snapshot_sha256"]),
            3,
        )

        self.assertEqual(
            list(self.root.iterdir()),
            [],
        )


    def test_02_planned_receipt_matches_persistence(self):

        actual = engine.persist(
            self.archive,
            self.sources,
            self.source_pin,
        )

        self.assertEqual(actual, self.planned)

        self.assertFalse(
            actual["operational_publication"]
        )


    def test_03_resume_after_partial_completion(self):

        first = self.install_first()

        self.assertEqual(
            first,
            self.planned["snapshot_sha256"][0],
        )

        directory = self.archive / first

        before = directory.stat()

        actual = self.resume()

        after = directory.stat()

        self.assertEqual(actual, self.planned)

        self.assertEqual(
            (before.st_dev, before.st_ino),
            (after.st_dev, after.st_ino),
        )

        self.assertEqual(
            self.resume(),
            self.planned,
        )


    def test_04_resume_after_preinstall_interruption(self):

        def fault(point):

            if point == "before_install":
                raise InterruptedWrite(point)

        with self.assertRaises(InterruptedWrite):
            self.install_first(fault)

        pending_before = {
            p.name for p in self.archive.iterdir()
            if p.name.startswith(".pending-")
        }

        self.assertTrue(pending_before)

        self.assertEqual(
            self.resume(),
            self.planned,
        )

        pending_after = {
            p.name for p in self.archive.iterdir()
            if p.name.startswith(".pending-")
        }

        self.assertEqual(
            pending_before,
            pending_after,
        )


    def test_05_resume_after_install_interruption(self):

        def fault(point):

            if point == "after_install":
                raise InterruptedWrite(point)

        with self.assertRaises(InterruptedWrite):
            self.install_first(fault)

        first = self.planned["snapshot_sha256"][0]

        directory = self.archive / first

        before = directory.stat()

        self.assertEqual(
            self.resume(),
            self.planned,
        )

        after = directory.stat()

        self.assertEqual(
            (before.st_dev, before.st_ino),
            (after.st_dev, after.st_ino),
        )


    def test_06_wrong_expected_receipt_refuses_writes(self):

        self.install_first()

        before = sorted(
            item.name
            for item in self.archive.iterdir()
        )

        with self.assertRaisesRegex(
            ValueError,
            "E3_RESUME_RECEIPT_PIN_MISMATCH",
        ):
            self.resume("f" * 64)

        after = sorted(
            item.name
            for item in self.archive.iterdir()
        )

        self.assertEqual(before, after)


    def test_07_corrupt_existing_snapshot_rejected(self):

        first = self.install_first()

        metadata = (
            self.archive
            / first
            / (first + ".json")
        )

        metadata.chmod(0o600)
        metadata.write_bytes(b"{}")
        metadata.chmod(0o400)

        with self.assertRaises(ValueError):
            self.resume()

        self.assertEqual(
            metadata.read_bytes(),
            b"{}",
        )

        self.assertFalse((
            self.archive
            / self.planned["snapshot_sha256"][1]
        ).exists())


    def test_08_resume_cannot_create_unknown_archive(self):

        with self.assertRaises(FileNotFoundError):
            self.resume()

        self.assertFalse(self.archive.exists())


    def test_09_foreign_source_rejected_before_write(self):

        self.install_first()

        changed = deepcopy(self.sources)

        changed[-1]["unit_id"] = "FOREIGN-UNIT"

        before = sorted(
            item.name
            for item in self.archive.iterdir()
        )

        with self.assertRaises(ValueError):

            engine.resume(
                self.archive,
                changed,
                digest(changed),
                self.planned["sha256"],
            )

        self.assertEqual(
            before,
            sorted(
                item.name
                for item in self.archive.iterdir()
            ),
        )


    def test_10_recovered_review_has_no_operational_authority(self):

        self.install_first()

        receipt = self.resume()

        report = engine.recover(
            self.archive,
            receipt,
            self.sources,
            self.source_pin,
            self.planned["sha256"],
        )

        self.assertTrue(
            report["semantic_replay_verified"]
        )

        self.assertFalse(
            report["operational_freshness_accredited"]
        )

        self.assertFalse(
            report["operational_authority"]
        )

        self.assertEqual(report["physical_attempts"], 0)
        self.assertEqual(report["a6"], "ND")
        self.assertIsNone(report["confirmed_rf"])
        self.assertIsNone(report["published_generation"])
        self.assertEqual(report["experimental_admitted"], 0)
        self.assertEqual(report["p8"], "NO-GO")


if __name__ == "__main__":
    unittest.main()

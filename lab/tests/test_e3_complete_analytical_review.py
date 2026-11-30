"""Prospective E3 semantic persistence regressions."""

from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from ardrec.analytics.exact_preview import digest
from ardrec.coordination import complete_analytical_review as engine
from ardrec.coordination import integrated_analytical_cycle as legacy

from test_r279_evidence_revision import (
    source,
    revision,
    thesis_example,
)


class CompleteAnalyticalReviewTests(unittest.TestCase):

    def setUp(self):
        self.folder = TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)

        self.archive = Path(self.folder.name) / "archive"

        self.sources = [
            source(),
            source([revision("R01")]),
            thesis_example(),
        ]

        self.pin = digest(self.sources)


    def persist(self):
        return engine.persist(
            self.archive,
            self.sources,
            self.pin,
        )


    def recover(self, receipt, expected=None):
        return engine.recover(
            self.archive,
            receipt,
            self.sources,
            self.pin,
            expected or receipt["sha256"],
        )


    def test_01_complete_seven_role_recovery(self):

        receipt = self.persist()
        report = self.recover(receipt)

        self.assertEqual(report["generation_count"], 3)

        expected = {
            "characterization",
            "evidence_repository",
            "execution_counters",
            "objective_status",
            "history",
            "convergence_window",
            "pending_controls",
        }

        for item in report["generations"]:
            self.assertEqual(
                set(item["payloads"]),
                expected,
            )

        self.assertTrue(
            report["semantic_replay_verified"]
        )


    def test_02_history_matches_calculated_trajectory(self):

        receipt = self.persist()
        report = self.recover(receipt)

        trajectory = legacy.evaluate(
            self.sources,
            self.pin,
        )

        for index, item in enumerate(
            report["generations"]
        ):

            self.assertEqual(
                item["payloads"]["history"]["review_events"],
                trajectory["history"][:index + 1],
            )


    def test_03_window_matches_actual_kernel(self):

        receipt = self.persist()
        report = self.recover(receipt)

        trajectory = legacy.evaluate(
            self.sources,
            self.pin,
        )

        for index, item in enumerate(
            report["generations"]
        ):

            window = item["payloads"]["convergence_window"]

            self.assertEqual(
                window["mathematical_window"],
                trajectory["generations"][index]["window"],
            )

            self.assertEqual(
                window["confirmed_samples"],
                [],
            )

            self.assertFalse(
                window["convergence_accredited"]
            )


    def test_04_wrong_receipt_pin_rejected(self):

        receipt = self.persist()

        with self.assertRaisesRegex(
            ValueError,
            "E3_RECEIPT_MISMATCH",
        ):
            self.recover(receipt, "f" * 64)


    def test_05_resealed_generation_substitution_rejected(self):

        receipt = self.persist()
        altered = deepcopy(receipt)

        altered["snapshot_sha256"].reverse()
        altered.pop("sha256")
        altered["sha256"] = digest(altered)

        with self.assertRaisesRegex(
            ValueError,
            "E3_ARCHIVE_SEMANTIC_MISMATCH",
        ):
            self.recover(altered)


    def test_06_recovery_is_idempotent(self):

        receipt = self.persist()

        first = self.recover(receipt)
        second = self.recover(receipt)

        self.assertEqual(first, second)
        self.assertEqual(first["sha256"], second["sha256"])

        self.assertEqual(first["physical_attempts"], 0)

        self.assertIsNone(first["published_generation"])


    def test_07_conflict_preserves_uncertainty(self):

        self.sources = [
            source(),
            source([revision("R01")]),
            source([
                revision("R01"),
                revision(
                    "R02",
                    previous="R01",
                    classification="NEGATIVO_VALIDO",
                ),
            ]),
        ]

        self.pin = digest(self.sources)

        receipt = self.persist()
        report = self.recover(receipt)

        payloads = report["generations"][-1]["payloads"]

        self.assertIn(
            "MODEL_INDETERMINATE",
            payloads["convergence_window"]["reset_reasons"],
        )

        self.assertEqual(
            payloads["pending_controls"]["review_guard"]["value"],
            "FALSO",
        )

        self.assertIsNone(report["confirmed_rf"])


    def test_08_historical_format_not_promoted(self):

        receipt = legacy.persist(
            self.archive,
            self.sources,
            self.pin,
        )

        self.assertTrue(
            legacy.verify_archive(
                self.archive,
                receipt,
                self.sources,
                self.pin,
                receipt["sha256"],
            )
        )

        with self.assertRaises(ValueError):
            self.recover(receipt)


    def test_09_no_operational_authority(self):

        receipt = self.persist()
        report = self.recover(receipt)

        self.assertFalse(report["operational_authority"])

        self.assertFalse(
            report["operational_freshness_accredited"]
        )

        self.assertEqual(report["a6"], "ND")
        self.assertIsNone(report["confirmed_rf"])
        self.assertIsNone(report["published_generation"])
        self.assertEqual(report["experimental_admitted"], 0)
        self.assertEqual(report["p8"], "NO-GO")


    def test_10_wrong_source_pin_rejected(self):

        receipt = self.persist()

        with self.assertRaises(ValueError):
            engine.recover(
                self.archive,
                receipt,
                self.sources,
                "e" * 64,
                receipt["sha256"],
            )


if __name__ == "__main__":
    unittest.main()

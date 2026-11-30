"""E3 native semantic reconciliation regression tests."""

from copy import deepcopy
from pathlib import Path
from unittest.mock import patch
import unittest

from ardrec.analytics.exact_preview import digest
from ardrec.coordination import (
    e3_native_semantic_contract as engine,
)

import test_r360_native_evidence_provenance as fixture


class NativeSemanticContractTests(unittest.TestCase):

    def setUp(self):

        self.fixture = (
            fixture.NativeEvidenceProvenanceTests()
        )

        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)

        self.path = self.fixture.path

    def build(self, head, catalog=None):

        return engine.build(
            self.path,
            **self.fixture.kwargs(head, catalog),
        )

    def reseal(self, value):

        value.pop("sha256", None)
        value["sha256"] = digest(value)

        return value

    def source_reports(self, head):

        kwargs = self.fixture.kwargs(head)

        diagnostic = engine.guards.inspect(
            self.path,
            record_id="REG-1",
            configuration_sha256="a" * 64,
            expected_head=head,
        )

        evidence = engine.provenance.build(
            self.path,
            **kwargs,
        )

        return diagnostic, evidence

    def test_01_initial_native_state(self):

        head = self.fixture.state("initial")
        report = self.build(head)

        self.assertEqual(report["generation"], 0)
        self.assertEqual(report["case_attempts"], 0)

        self.assertEqual(
            report["incorporated_case_starts"], 0
        )

        self.assertTrue(
            report["counter_provenance_reconciled"]
        )

        self.assertEqual(report["a6"], "ND")

    def test_02_reservation_does_not_increment(self):

        head = self.fixture.state("reserved")
        report = self.build(head)

        self.assertEqual(report["case_attempts"], 1)

        self.assertEqual(
            report["incorporated_case_receipts"], 0
        )

        self.assertEqual(
            report["incorporated_case_starts"], 0
        )

        pending = report["pending_case_attempts"][0]

        self.assertFalse(pending["result_received"])
        self.assertEqual(pending["counter_increment"], 0)

    def test_03_received_result_is_not_incorporation(self):

        head = self.fixture.state("reported")
        report = self.build(head)

        pending = report["pending_case_attempts"][0]

        self.assertTrue(pending["result_received"])
        self.assertFalse(pending["incorporated"])

        self.assertEqual(
            report["incorporated_case_starts"], 0
        )

        self.assertEqual(
            report["documentary_links_verified"], 0
        )

    def test_04_incorporated_start_reconciles(self):

        head = self.fixture.state("completed")
        report = self.build(head)

        self.assertEqual(
            report["incorporated_case_receipts"], 1
        )

        self.assertEqual(
            report["incorporated_case_starts"], 1
        )

        self.assertEqual(
            report["documentary_links_verified"], 1
        )

        service = next(
            row for row in report["services"]
            if row["service_scenario_id"] == "S01"
        )

        receipt = service["cases"][0]["receipts"][0]

        self.assertEqual(
            receipt["catalog_condition_id"], "COND-1"
        )

        self.assertEqual(
            receipt["start_status"], "VERIFICADO"
        )

        self.assertIsNone(
            receipt["confirmed_contribution"]
        )

    def test_05_non_start_is_not_execution(self):

        head = self.fixture.state("non_start")
        report = self.build(head)

        self.assertEqual(
            report["incorporated_case_receipts"], 1
        )

        self.assertEqual(
            report["incorporated_case_starts"], 0
        )

        self.assertEqual(
            report["documentary_links_verified"], 0
        )

    def test_06_missing_binding_preserves_counter(self):

        head = self.fixture.state("completed")

        catalog = deepcopy(self.fixture.catalog)

        catalog["bindings"][0]["derived_case_id"] = (
            "OTHER"
        )

        report = self.build(head, catalog)

        self.assertEqual(
            report["incorporated_case_starts"], 1
        )

        self.assertEqual(
            report["documentary_links_verified"], 0
        )

        service = next(
            row for row in report["services"]
            if row["service_scenario_id"] == "S01"
        )

        receipt = service["cases"][0]["receipts"][0]

        self.assertIsNone(
            receipt["catalog_condition_id"]
        )

        self.assertEqual(
            receipt["documentary_status"],
            "CASE_BINDING_MISSING",
        )

    def test_07_different_native_state_rejected(self):

        head = self.fixture.state("completed")

        _, evidence = self.source_reports(head)

        evidence["state_sha256"] = "f" * 64

        self.reseal(evidence)

        with patch.object(
            engine.provenance,
            "build",
            return_value=evidence,
        ):

            with self.assertRaisesRegex(
                ValueError,
                "E3_NATIVE_CONTEXT_MISMATCH",
            ):
                self.build(head)

    def test_08_receipt_provenance_mismatch_rejected(self):

        head = self.fixture.state("completed")

        _, evidence = self.source_reports(head)

        evidence["attempts"][0][
            "report_sha256"
        ] = "f" * 64

        self.reseal(evidence)

        with patch.object(
            engine.provenance,
            "build",
            return_value=evidence,
        ):

            with self.assertRaisesRegex(
                ValueError,
                "E3_RECEIPT_PROVENANCE_MISMATCH",
            ):
                self.build(head)

    def test_09_counter_mismatch_rejected(self):

        head = self.fixture.state("completed")

        diagnostic, _ = self.source_reports(head)

        service = next(
            row for row in diagnostic["services"]
            if row["service_scenario_id"] == "S01"
        )

        service["execution_counters"]["cases"][0][
            "confirmed_executions"
        ] = 2

        self.reseal(diagnostic)

        with patch.object(
            engine.guards,
            "inspect",
            return_value=diagnostic,
        ):

            with self.assertRaisesRegex(
                ValueError,
                "E3_CASE_COUNTER_MISMATCH",
            ):
                self.build(head)

    def test_10_source_replay_and_no_promotion(self):

        head = self.fixture.state("completed")

        def contents():

            return {
                str(path.relative_to(self.path)):
                    path.read_bytes()
                for path in self.path.rglob("*")
                if path.is_file()
            }

        before = contents()

        report = self.build(head)

        self.assertTrue(
            engine.verify(
                report,
                report["sha256"],
                self.path,
                **self.fixture.kwargs(head),
            )
        )

        self.assertEqual(before, contents())

        self.assertEqual(
            report["new_technical_executions"], 0
        )

        self.assertFalse(
            report["operational_dispatch"]
        )

        self.assertFalse(
            report["physical_truth_accredited"]
        )

        self.assertFalse(
            report["external_freshness_accredited"]
        )

        self.assertIsNone(report["confirmed_rf"])
        self.assertIsNone(report["published_generation"])
        self.assertEqual(report["experimental_admitted"], 0)
        self.assertEqual(report["p8"], "NO-GO")

        altered = deepcopy(report)

        altered["a6"] = "POSITIVO_VALIDO"

        self.reseal(altered)

        with self.assertRaisesRegex(
            ValueError,
            "E3_NATIVE_SEMANTIC_REPLAY_MISMATCH",
        ):

            engine.verify(
                altered,
                altered["sha256"],
                self.path,
                **self.fixture.kwargs(head),
            )


if __name__ == "__main__":
    unittest.main()

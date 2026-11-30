"""Integrated E3 documentary chain regression suite."""

from copy import deepcopy
from pathlib import Path
from unittest.mock import patch
import unittest

from ardrec.analytics.exact_preview import digest

from ardrec.coordination import (
    e3_evidence_chain as engine,
)

import test_r363_native_content_review as fixtures
import test_r362_native_family_review as family_fixtures


class EvidenceChainTests(unittest.TestCase):

    def prepare(self, family_id="SSH-T06", **kwargs):

        fixture = fixtures.NativeContentReviewTests()

        self.addCleanup(fixture.doCleanups)

        return fixture.prepare(
            family_id,
            **kwargs,
        )

    @staticmethod
    def reseal(report):

        report.pop("sha256", None)
        report["sha256"] = digest(report)

        return report

    def test_01_three_protocols(self):

        for family_id in sorted(engine.content.FAMILIES):

            with self.subTest(family_id=family_id):

                path, kwargs = self.prepare(family_id)

                report = engine.build(path, **kwargs)

                self.assertEqual(
                    report["catalog_families"], 25
                )

                self.assertEqual(
                    report["catalog_family_variants"], 29
                )

                self.assertEqual(
                    report["incorporated_case_starts"], 1
                )

                self.assertEqual(
                    report["content_status_counts"]["MATCH"], 1
                )

                self.assertEqual(
                    report["attempts"][0]["family_id"],
                    family_id,
                )

                self.assertEqual(report["a6"], "ND")

    def test_02_content_mismatch_remains_documentary(self):

        path, kwargs = self.prepare(
            observed=b"Different synthetic content"
        )

        report = engine.build(path, **kwargs)

        self.assertEqual(
            report["attempts"][0]["content_status"],
            "MISMATCH",
        )

        self.assertEqual(report["a6"], "ND")

        self.assertIsNone(
            report["attempts"][0]["confirmed_contribution"]
        )

    def test_03_missing_read_or_digest(self):

        for name in (
            "missing_read",
            "missing_digest",
        ):

            with self.subTest(missing=name):

                path, kwargs = self.prepare(
                    **{name: True}
                )

                report = engine.build(path, **kwargs)

                self.assertEqual(
                    report["attempts"][0]["content_status"],
                    "INCOMPLETE",
                )

                self.assertLess(
                    report["verified_supports"],
                    report["declared_supports"],
                )

                self.assertIsNone(
                    report["confirmed_rf"]
                )

    def test_04_contradictory_verified_content(self):

        path, kwargs = self.prepare(
            contradictory=True
        )

        report = engine.build(path, **kwargs)

        self.assertEqual(
            report["attempts"][0]["content_status"],
            "CONTRADICTORY_DIGEST_RECORD",
        )

        self.assertEqual(
            report["verified_supports"],
            report["declared_supports"],
        )

        self.assertFalse(
            report["technical_truth_accredited"]
        )

    def test_05_family_without_content_comparator(self):

        fixture = family_fixtures.NativeFamilyReviewTests()

        fixture.setUp()
        self.addCleanup(fixture.doCleanups)

        fixture.prepare(complete=True)

        source = fixture.fixture.source

        references = {
            "schema": engine.content.REFERENCE_SCHEMA,
            "record_id": source["record_id"],
            "execution_id": source["execution_id"],
            "configuration_sha256":
                source["configuration_sha256"],
            "references": [],
        }

        report = engine.build(
            fixture.fixture.store,
            references=references,
            expected_reference_sha256=digest(references),
            family_kwargs=fixture.kwargs(),
        )

        self.assertEqual(
            report["attempts"][0]["content_status"],
            "NOT_APPLICABLE",
        )

        self.assertEqual(report["a6"], "ND")

    def test_06_wrong_reference_pin_rejected(self):

        path, kwargs = self.prepare()

        kwargs["expected_reference_sha256"] = "f" * 64

        with self.assertRaisesRegex(
            ValueError,
            "CONTENT_REFERENCE_PIN_MISMATCH",
        ):

            engine.build(path, **kwargs)

    def test_07_cross_report_binding_rejected(self):

        path, kwargs = self.prepare()

        report = engine.content.build(
            path,
            **kwargs,
        )

        report["family_report_sha256"] = "f" * 64

        self.reseal(report)

        with patch.object(
            engine.content,
            "build",
            return_value=report,
        ):

            with self.assertRaisesRegex(
                ValueError,
                "E3_CHAIN_REPORT_LINK_MISMATCH",
            ):

                engine.build(path, **kwargs)

    def test_08_content_identity_substitution_rejected(self):

        path, kwargs = self.prepare()

        report = engine.content.build(
            path,
            **kwargs,
        )

        report["results"][0]["condition_id"] = "FOREIGN"

        self.reseal(report)

        with patch.object(
            engine.content,
            "build",
            return_value=report,
        ):

            with self.assertRaisesRegex(
                ValueError,
                "E3_CHAIN_CONTENT_IDENTITY",
            ):

                engine.build(path, **kwargs)

    def test_09_altered_support_bytes_rejected(self):

        path, kwargs = self.prepare()

        support = kwargs["family_kwargs"]["support_kwargs"]

        entry = support["manifest"]["entries"][0]

        target = (
            Path(support["support_root"])
            / (entry["support_sha256"] + ".bin")
        )

        original = target.read_bytes()

        self.assertTrue(original)

        changed = bytes([
            original[0] ^ 1
        ]) + original[1:]

        target.write_bytes(changed)

        with self.assertRaisesRegex(
            ValueError,
            "SUPPORT_HASH_MISMATCH",
        ):

            engine.build(path, **kwargs)

    def test_10_replay_and_nonpromotion(self):

        path, kwargs = self.prepare()

        support_root = Path(
            kwargs["family_kwargs"]
            ["support_kwargs"]
            ["support_root"]
        )

        def inventory():

            result = {}

            for label, root in (
                ("store", Path(path)),
                ("support", support_root),
            ):

                for item in root.rglob("*"):

                    if item.is_file():

                        result[
                            (
                                label,
                                str(item.relative_to(root)),
                            )
                        ] = item.read_bytes()

            return result

        before = inventory()

        report = engine.build(path, **kwargs)

        self.assertTrue(engine.verify(
            report,
            report["sha256"],
            path,
            **kwargs,
        ))

        self.assertEqual(before, inventory())

        self.assertFalse(
            report["physical_origin_accredited"]
        )

        self.assertFalse(
            report["external_freshness_accredited"]
        )

        self.assertFalse(
            report["operational_dispatch"]
        )

        self.assertEqual(
            report["experimental_admitted"], 0
        )

        self.assertIsNone(report["confirmed_rf"])
        self.assertIsNone(report["published_generation"])

        forged = deepcopy(report)

        forged["conditions"][0]["classification"] = (
            "POSITIVO_VALIDO"
        )

        self.reseal(forged)

        with self.assertRaisesRegex(
            ValueError,
            "E3_CHAIN_REPLAY_MISMATCH",
        ):

            engine.verify(
                forged,
                forged["sha256"],
                path,
                **kwargs,
            )

        self.assertEqual(report["p8"], "NO-GO")


if __name__ == "__main__":
    unittest.main()

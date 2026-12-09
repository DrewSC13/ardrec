"""Synthetic documentary tests; no physical acceptance."""

import unittest

from ardrec.coordination import physical_dev_preflight as p


class PhysicalDevPreflightTests(unittest.TestCase):

    def setUp(self):
        self.head = "a" * 40
        self.tree = "b" * 40

        source = {
            "head": self.head,
            "tree": self.tree,
            "merged_pr": 316,
        }

        self.baseline = {
            "schema": "ardrec-cii-dev-offline-baseline-v1",
            "status": "OFFLINE_BASELINE_VERIFIED",
            "source": dict(source),
            "boundary": dict(p.BASELINE_BOUNDARY),
            "topology": dict(p.TOPOLOGY),
            "storage": dict(p.STORAGE),
        }

        self.sources = {
            "src/ardrec/coordination/" + name:
                name.encode("utf-8")
            for name in p.SOURCE_NAMES
        }

        self.design = {
            "schema": "ardrec-cii-dev-physical-design-v1",
            "status": "DRAFT_NOT_APPROVED",
            "source": dict(source),
            "boundary": dict(p.DESIGN_BOUNDARY),
            "architecture": {
                "proposed": "ISOLATED_DEV_RUNNER_GUESTS",
                "historical_scope": "LOOPBACK",
                "scope_compatibility": "PENDING_REVIEW",
                "operational_scope_approved": False,
                "protocols": list(p.PROTOCOLS),
                "external_network": False,
                "exploitation": False,
                "automatic_retry": False,
                "read_only_observations": True,
            },
            "a3_requirements": [
                {
                    "fact": fact,
                    "required_source": "SYNTHETIC",
                    "source_acceptance": "PENDING",
                }
                for fact in p.FACTS
            ],
            "source_bindings": [
                {"path": path, "sha256": p.sha(raw)}
                for path, raw in sorted(self.sources.items())
            ],
        }

    def arguments(self):
        baseline = p.canonical(p.seal(self.baseline))

        self.design["source"]["offline_baseline_sha256"] = (
            p.sha(baseline)
        )

        design = p.canonical(p.seal(self.design))

        return {
            "baseline_raw": baseline,
            "baseline_pin": p.sha(baseline),
            "design_raw": design,
            "design_pin": p.sha(design),
            "head": self.head,
            "tree": self.tree,
            "source_bytes": self.sources,
            "approval": p.APPROVAL,
        }

    def test_valid_documents_remain_blocked(self):
        result = p.review(**self.arguments())

        self.assertEqual(
            result["source_bindings_verified"], 15
        )

        self.assertEqual(len(result["services"]), 3)

        self.assertFalse(
            result["boundary"]["operational_authority"]
        )

        for row in result["services"]:
            self.assertEqual(row["combined_guard"], "FALSO")
            self.assertFalse(row["dispatch_allowed"])

    def test_changed_pin_rejected(self):
        args = self.arguments()
        args["design_pin"] = "0" * 64

        with self.assertRaisesRegex(
            p.PreflightError, "RAW_PIN"
        ):
            p.review(**args)

    def test_source_drift_rejected(self):
        path = next(iter(self.sources))
        self.sources[path] += b"changed"

        with self.assertRaisesRegex(
            p.PreflightError, "SOURCE_DIGEST"
        ):
            p.review(**self.arguments())

    def test_pilot_overlap_rejected(self):
        self.baseline["topology"][
            "dev_pilot_shared_network_count"
        ] = 1

        with self.assertRaisesRegex(
            p.PreflightError, "TOPOLOGY"
        ):
            p.review(**self.arguments())

    def test_authority_promotion_rejected(self):
        self.design["boundary"]["operational_authority"] = True

        with self.assertRaisesRegex(
            p.PreflightError, "DESIGN_BOUNDARY"
        ):
            p.review(**self.arguments())

    def test_expanded_scope_rejected(self):
        self.design["architecture"]["external_network"] = True

        with self.assertRaisesRegex(
            p.PreflightError, "ARCHITECTURE"
        ):
            p.review(**self.arguments())

    def test_wrong_checkpoint_rejected(self):
        args = self.arguments()
        args["head"] = "c" * 40

        with self.assertRaisesRegex(
            p.PreflightError, "DESIGN_SOURCE"
        ):
            p.review(**args)


if __name__ == "__main__":
    unittest.main()

"""Focused tests for the nonoperational RUNNER/VM successor."""
import unittest

from ardrec.coordination import physical_dev_successor as s


class PhysicalDevSuccessorTests(unittest.TestCase):

    def test_boundary_valid(self):
        s.check_boundary(dict(s.BOUNDARY))

    def test_authority_promotion_rejected(self):
        doc = {**s.BOUNDARY, "operational_authority": True}
        with self.assertRaises(ValueError):
            s.check_boundary(doc)

    def test_budget_promotion_rejected(self):
        doc = {**s.BOUNDARY, "native_a5_reserved": 1}
        with self.assertRaises(ValueError):
            s.check_boundary(doc)

    def test_boolean_integer_confusion_rejected(self):
        doc = {**s.BOUNDARY, "native_a5_reserved": False}
        with self.assertRaises(ValueError):
            s.check_boundary(doc)

    def test_missing_boundary_rejected(self):
        doc = dict(s.BOUNDARY)
        del doc["technical_a6"]
        with self.assertRaises(ValueError):
            s.check_boundary(doc)

    def test_endpoint_valid(self):
        data = {
            "interface": "ens3",
            "mac": "52:54:00:00:00:01",
            "address": "10.203.30.1/28",
        }
        self.assertEqual(
            s.endpoint("ssh", "runner", data), data
        )

    def test_endpoint_cross_segment_rejected(self):
        data = {
            "interface": "ens3",
            "mac": "52:54:00:00:00:01",
            "address": "10.203.31.1/28",
        }
        with self.assertRaises(ValueError):
            s.endpoint("ssh", "runner", data)

    def test_native_guard_remains_blocked(self):
        facts, decision = s.blocked_decision()
        self.assertEqual(facts["physical_authority"], "FALSO")
        self.assertEqual(decision["combined_guard"], "FALSO")
        self.assertIs(decision["dispatch_allowed"], False)


if __name__ == "__main__":
    unittest.main()

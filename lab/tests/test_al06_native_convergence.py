"""Exact A8 replay and immutable receipt history; local analytical fixtures only."""
from dataclasses import replace
import unittest

from ardrec.coordination import native_analytical_contract as contract
from ardrec.coordination import native_analytical_semantics as semantics
from ardrec.stopping import ordinary_closure as a8
from test_al06_native_semantic_lineage import reseal_role
import test_al06_semantic_publication as fixtures
from test_persistence import reserve, outcome


def event(index, risk, projection=None, reset=False):
    return {"event_id": f"E-{index}", "risk": risk, "reset": reset,
            "projection_sha256": f"{index if projection is None else projection:064x}"}


class ExactWindowTests(unittest.TestCase):
    def test_same_projection_different_risk_after_intervening_projection(self):
        with self.assertRaisesRegex(ValueError, "RISK_CHANGED_WITHOUT_PROJECTION_CHANGE"):
            a8.convergence([event(1, "1/2"), event(2, "1/3"),
                            event(3, "1/4", projection=1)])

    def test_same_projection_different_risk_after_reset(self):
        with self.assertRaisesRegex(ValueError, "RISK_CHANGED_WITHOUT_PROJECTION_CHANGE"):
            a8.convergence([event(1, "1/2"), event(2, "1/4", projection=1, reset=True)])

    def test_return_to_same_projection_and_same_risk(self):
        window = a8.convergence([event(1, "1/2"), event(2, "1/4"),
                                 event(3, "1/2", projection=1)])
        self.assertEqual(window["variations"], ["1/4", "1/4"])
        self.assertFalse(window["window_stable"])

    def test_nd_does_not_add_variation(self):
        window = a8.convergence([event(1, "1/2"), event(2, None),
                                 event(3, "501/1000"), event(4, "251/500"),
                                 event(5, "503/1000")])
        self.assertEqual(window["variations"], ["1/1000"] * 3)
        self.assertTrue(window["window_stable"])

    def test_nd_reset_clears_window(self):
        window = a8.convergence([event(1, "1/2"), event(2, "1/2"),
                                 event(3, "1/2"), event(4, "1/2"),
                                 event(5, None, reset=True), event(6, "1/2")])
        self.assertEqual(window["variations"], [])
        self.assertEqual(window["resets"], 1)
        self.assertFalse(window["window_stable"])

    def test_native_rejects_even_matching_unaccredited_samples(self):
        samples = [event(1, "1/2")]
        with self.assertRaisesRegex(semantics.NativeSemanticError, "WINDOW_UNACCREDITED_SAMPLE"):
            semantics.replay_native_window({"confirmed_risk_samples": samples},
                                           {"confirmed_samples": samples})

    def test_native_rejects_cross_role_sample_mismatch(self):
        with self.assertRaisesRegex(semantics.NativeSemanticError, "WINDOW_HISTORY"):
            semantics.replay_native_window({"confirmed_risk_samples": []},
                                           {"confirmed_samples": [event(1, "1/2")]})


class NativeWindowHistoryTests(unittest.TestCase):
    def setUp(self):
        self.f = fixtures.AL06SemanticPublicationTests()
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)

    def test_window_from_verified_roles_after_receipt_and_recovery(self):
        s = self.f.prepared()
        reserve(s)
        outcome(s)
        candidate = self.f.candidate(s, 1)
        self.f.publish(s, self.f.install(candidate), 1)
        before = self.f.tree()
        expected = {"epsilon": "1/1000", "required_variations": 3,
                    "confirmed_samples": [], "variations": [], "criterion": "ND"}
        history = s.analytical_history()
        self.assertEqual(history["convergence"], expected)
        self.assertEqual(semantics.native_history_window(s.analytical_snapshot), expected)
        self.assertEqual(history["generation"], 2)
        self.assertEqual(before, self.f.tree())
        head = s.head_sha256
        s.close()
        with self.f.open(expected_head=head) as recovered:
            self.assertEqual(recovered.analytical_history(), history)
        self.assertEqual(before, self.f.tree())

    def test_retroactive_receipt_in_successor_rejected(self):
        s = self.f.prepared()
        previous = contract.build_candidate(s.state, **self.f.bundle)
        reserve(s)
        outcome(s)
        current = self.f.candidate(s, 1)
        self.assertTrue(contract.verify_successor(previous, current))
        def mutate(payload):
            payload["incorporated_receipts"][0]["incorporation_generation"] = 1
        projections, references = reseal_role(current, "history", mutate)
        altered = replace(current, projections=projections, references=references)
        with self.assertRaisesRegex(semantics.NativeSemanticError, "SUCCESSOR_RETROACTIVE_RECEIPT"):
            contract.verify_successor(previous, altered)

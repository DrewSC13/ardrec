"""MODELO: native ceiling reconstruction only; no network or authorization."""
from copy import deepcopy
import unittest
from ardrec.analytics.exact_preview import digest
from ardrec.coordination.d05c_prepared_view import replay
from ardrec.coordination.d05c_successor_preview import prepare
from test_cii_d05c_prepared_view import fixture


class D05CSuccessorPreviewTests(unittest.TestCase):
    def setUp(self):
        self.docs, self.pins = fixture()
        self.pins['expected_view_sha256'] = replay(self.docs, **self.pins)['sha256']

    def test_single_attempt_exact(self):
        docs, report = prepare(self.docs, **self.pins)
        self.assertEqual(len(report['services']), 3)
        self.assertTrue(all(s['native_attempt_ceiling'] == 1 for s in report['services']))
        self.assertTrue(all(s['cases'][0]['max_repetitions'] == 0 for s in docs['initial']['services']))

    def test_native_source_chain(self):
        docs, report = prepare(self.docs, **self.pins)
        self.assertEqual({k: digest(v) for k,v in docs.items()}, report['candidate_sources'])
        self.assertEqual(docs['dependencies']['initial_snapshot_sha256'], digest(docs['initial']))
        self.assertEqual(docs['controls']['dependency_snapshot_sha256'], digest(docs['dependencies']))
        self.assertNotEqual(digest(docs['integrated']), digest(self.docs['integrated']))

    def test_input_immutable_and_ratings_retained(self):
        old = deepcopy(self.docs)
        docs, report = prepare(self.docs, **self.pins)
        self.assertEqual(old, self.docs)
        self.assertEqual(docs['rules'], old['rules'])
        self.assertTrue(all(s['initial_risk_declared']=='1/6' and s['normalized_criticality_declared']=='0' for s in report['services']))

    def test_cross_view_rejected(self):
        self.pins['expected_view_sha256'] = 'a'*64
        with self.assertRaisesRegex(ValueError, 'PREPARED_VIEW_PIN'):
            prepare(self.docs, **self.pins)

    def test_source_drift_rejected(self):
        self.docs['binding']['characterizations'][0]['impact'] = 2
        with self.assertRaisesRegex(ValueError, 'BINDING_PIN'):
            prepare(self.docs, **self.pins)

    def test_boundary_and_determinism(self):
        docs, report = prepare(self.docs, **self.pins)
        self.assertEqual((docs, report), prepare(self.docs, **self.pins))
        self.assertFalse(report['dispatch_allowed'])
        self.assertFalse(report['physical_authority'])
        self.assertFalse(report['prospective_budget_granted'])
        self.assertEqual(report['semantic_ratings_accredited'], 0)
        self.assertTrue(report['typed_material_rebind_required'])
        self.assertTrue(report['configuration_rebind_required'])
        self.assertEqual(report['sha256'], digest({k:v for k,v in report.items() if k!='sha256'}))

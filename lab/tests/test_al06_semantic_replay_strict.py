"""Strict semantic replay: rehashed contradictions and bounded local indexing."""
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from ardrec.coordination import native_analytical_contract as contract
from ardrec.coordination import native_analytical_semantics as semantics
from ardrec.persistence import DurableStore
from test_al06_native_semantic_lineage import reseal_role
from test_al06_native_semantics import source_bundle, clone_bundle, repin
from test_persistence import INITIAL, prepare, reserve


class StrictSemanticReplayTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory(prefix='ardrec-al06-strict-')
        self.addCleanup(tmp.cleanup)
        self.store = DurableStore.create(Path(tmp.name) / 'store', INITIAL)
        self.addCleanup(self.store.close)
        self.bundle = source_bundle()

    def candidate(self):
        return contract.build_candidate(self.store.state, **self.bundle)

    def reject(self, role, mutate, reason):
        candidate = self.candidate()
        projections, references = reseal_role(candidate, role, mutate)
        with self.assertRaisesRegex(semantics.NativeSemanticError, reason):
            semantics.validate_snapshot(projections, references, self.store.state,
                                        expected_source_sha256=candidate.source_sha256)

    def test_ordinal_risk_must_be_recomputed(self):
        self.reject('characterization', lambda p: p['ordinal_source'].update(exposure=4),
                    'AL06_SEMANTIC_ORDINAL_DERIVATION')

    def test_ordinal_criticality_must_be_recomputed(self):
        self.reject('characterization', lambda p: p['ordinal_source'].update(
            operational_importance=5, data_sensitivity=5), 'AL06_SEMANTIC_ORDINAL_DERIVATION')

    def test_case_self_dependency_rejected(self):
        def mutate(p):
            row = p['cases'][0]
            row['required_cases'] = [row['derived_case_id']]
        self.reject('characterization', mutate, 'AL06_SEMANTIC_CASE_DEPENDENCY_ORDER')

    def test_control_self_dependency_rejected(self):
        def mutate(p):
            row = p['controls'][0]
            row['required_controls'] = [row['control_id']]
        self.reject('pending_controls', mutate, 'AL06_SEMANTIC_CONTROL_DEPENDENCY_ORDER')

    def test_negative_control_precedence_rejected(self):
        self.reject('pending_controls', lambda p: p['controls'][0].update(precedence=-1),
                    'AL06_SEMANTIC_CONTROL_ROW')

    def test_boolean_counter_is_not_integer(self):
        self.reject('pending_controls', lambda p: p['case_budgets'][0].update(confirmed_executions=False),
                    'AL06_SEMANTIC_BUDGET_REPLAY')

    def test_candidate_resolves_roles_once_per_validation(self):
        prepare(self.store)
        reserve(self.store)
        candidate = self.candidate()
        with patch.object(semantics, '_resolve_objects', wraps=semantics._resolve_objects) as resolver:
            self.assertTrue(semantics.validate_candidate(candidate, self.store.state))
            self.assertEqual(resolver.call_count, 1)
        self.assertEqual(candidate, self.candidate())

    def test_incomplete_catalog_remains_explicit(self):
        bundle = clone_bundle(self.bundle)
        bundle['catalog']['bindings'].pop()
        repin(bundle)
        candidate = contract.build_candidate(self.store.state, **bundle)
        self.assertFalse(candidate.complete_catalog)
        self.assertTrue(semantics.validate_candidate(candidate, self.store.state))
        with self.assertRaisesRegex(semantics.NativeSemanticError, 'CATALOG_COMPLETENESS'):
            semantics.validate_candidate(replace(candidate, complete_catalog=True), self.store.state)


if __name__ == '__main__':
    unittest.main(verbosity=2)

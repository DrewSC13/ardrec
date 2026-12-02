"""Synthetic fixtures and native journal replay; never physical observations."""
from copy import deepcopy
import unittest

from ardrec.analytics.exact_preview import digest
from ardrec.coordination import native_admission as engine
from ardrec.evidence import native_evidence_provenance as provenance
import test_al06_native_risk_integration as risk_fixtures
import test_al06_reviewed_result as result_fixtures
import test_al06_reconciled_provenance as provenance_fixtures


class SourceBoundAdmissionTests(unittest.TestCase):
    def risk(self, pending=False):
        f = risk_fixtures.NativeRiskIntegrationTests()
        self.addCleanup(f.doCleanups)
        return f.prepare(pending=pending)

    def result(self, mode='reconciled'):
        f = result_fixtures.ReviewedResultTests()
        self.addCleanup(f.doCleanups)
        return f.prepare(mode)

    @staticmethod
    def args(args):
        return {k: args[k] for k in ('lifecycle_kwargs', 'expected_lifecycle_sha256')}

    def test_native_empty_inventory_replay(self):
        f, before, args = self.risk()
        report = engine.build(f.path, **args)
        self.assertEqual(report['a6'], 'ND')
        self.assertEqual(len(report['services']), 2)
        self.assertTrue(all(s['a7_candidate_rf'] is None for s in report['services']))
        self.assertTrue(all(s['a9_numeric_publication'] == 'DENIED' for s in report['services']))
        self.assertTrue(engine.verify(report, report['sha256'], f.path, **args))
        self.assertEqual(before, f.tree())

    def test_pending_attempt_no_candidate_or_closure(self):
        f, before, args = self.risk(True)
        report = engine.build(f.path, **args)
        for s in report['services']:
            self.assertIsNone(s['closure']['candidate_transition'])
            self.assertIsNone(s['confirmed_rf'])
            self.assertEqual(s['closure']['inputs']['facts']['attempt_reconciled'], 'FALSO')
        self.assertEqual(before, f.tree())

    def test_all_documentary_dispositions_fail_closed(self):
        for decision, expected in engine.DECISIONS.items():
            with self.subTest(decision=decision):
                row = {'decision': decision, 'active_technical_revision': None,
                       'technical_classification': 'ND', 'confirmed_contribution': None,
                       'physical_vigencia': 'ND'}
                self.assertEqual(engine._decision(row), expected)
                self.assertIn(expected[0], {'NO_ADMITIDO', 'INCONCLUSO'})

    def test_technical_promotion_rejected(self):
        row = {'decision': 'DOCUMENTARY_SELECTED', 'active_technical_revision': None,
               'technical_classification': 'POSITIVO_VALIDO', 'confirmed_contribution': None,
               'physical_vigencia': 'ND'}
        with self.assertRaisesRegex(ValueError, 'ADMISSION_PROMOTION'):
            engine._decision(row)

    def test_rehashed_report_rejected(self):
        f, before, args = self.risk()
        report = engine.build(f.path, **args)
        report['confirmed_rf'] = '1'
        report.pop('sha256'); report['sha256'] = digest(report)
        with self.assertRaisesRegex(ValueError, 'ADMISSION_REPLAY'):
            engine.verify(report, report['sha256'], f.path, **args)
        self.assertEqual(before, f.tree())

    def test_wrong_lifecycle_pin(self):
        f, before, args = self.risk()
        args['expected_lifecycle_sha256'] = '0'*64
        with self.assertRaisesRegex(ValueError, 'LIFECYCLE_PIN'):
            engine.build(f.path, **args)
        self.assertEqual(before, f.tree())

    def receipt(self, mode='reconciled'):
        fixture = provenance_fixtures.ReconciledProvenanceTests()
        self.addCleanup(fixture.doCleanups)
        f, kw, *_ = fixture.prepare(mode)
        report = provenance.build(f.path, **kw)
        row = report['attempts'][0]
        rev = {**row, 'revision_sha256': 'a'*64,
               'documentary_admission': 'DOCUMENTARY_MATCH',
               'documentary_age_status': 'WITHIN_POLICY'}
        return row, rev

    def test_reconciled_full_result_bound_to_revision(self):
        row, rev = self.receipt()
        bound = engine._receipt(rev, {row['attempt_id']: row})
        self.assertEqual(bound['reconciled_result_sha256'], row['reconciled_result_sha256'])
        self.assertEqual(bound['reconciliation_query_sha256'], row['reconciliation_query_sha256'])
        self.assertEqual(bound['native_provenance_row_sha256'], digest(row))
        self.assertFalse(bound['technical_admitted'])

    def test_direct_receipt_distinct_from_reconciled(self):
        row, rev = self.receipt('direct')
        bound = engine._receipt(rev, {row['attempt_id']: row})
        self.assertIsNone(bound['reconciled_result_sha256'])
        self.assertEqual(bound['terminal_report_sha256'], row['report_sha256'])

    def test_foreign_receipt_binding_rejected(self):
        row, rev = self.receipt()
        rev['condition_id'] = 'OTHER'
        with self.assertRaisesRegex(ValueError, 'RECEIPT_BINDING:condition_id'):
            engine._receipt(rev, {row['attempt_id']: row})

    def test_structural_a9_reconciled(self):
        f, _, args, _ = self.result()
        admission = engine.build(f.path, **self.args(args))
        receipt = engine.publish_structural_result(f.path, admission=admission,
            expected_admission_sha256=admission['sha256'], **args)
        self.assertEqual(receipt['generation'], 2)
        self.assertEqual(receipt['result_sha256'], args['expected_result_sha256'])
        self.assertEqual(receipt['start_count_increment'], 1)
        self.assertIsNone(receipt['confirmed_rf'])
        self.assertFalse(receipt['operational_dispatch'])

    def test_structural_a9_no_start(self):
        f, _, args, _ = self.result('no_start')
        admission = engine.build(f.path, **self.args(args))
        receipt = engine.publish_structural_result(f.path, admission=admission,
            expected_admission_sha256=admission['sha256'], **args)
        self.assertEqual(receipt['start_count_increment'], 0)
        self.assertIsNone(receipt['confirmed_rf'])

    def test_structural_a9_wrong_review_pin_no_write(self):
        f, _, args, before = self.result()
        admission = engine.build(f.path, **self.args(args))
        args['expected_report_sha256'] = '0'*64
        with self.assertRaisesRegex(ValueError, 'ADMISSION_NATIVE_REVIEW_BINDING'):
            engine.publish_structural_result(f.path, admission=admission,
                expected_admission_sha256=admission['sha256'], **args)
        self.assertEqual(before, f.tree())

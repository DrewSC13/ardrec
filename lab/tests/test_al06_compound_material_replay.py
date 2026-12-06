"""Compound A6 material review: independent boundary replays, no dispatch."""
from copy import deepcopy
import unittest
from unittest.mock import patch

from ardrec.analytics.exact_preview import digest
from ardrec.coordination import native_receipt_material as engine
from ardrec.coordination import native_parameter_material as parameters
from ardrec.evidence import native_evidence_provenance as provenance
from ardrec.evidence import native_support_integrity as material
import test_al06_receipt_material as fixtures


class CompoundMaterialReplayTests(unittest.TestCase):
    def fixture(self, mode='direct', content=True):
        f = fixtures.ReceiptMaterialTests()
        self.addCleanup(f.doCleanups)
        f.setUp()
        n, kw = f.native(mode, content=content)
        return f, n, kw

    def test_exact_report_and_two_independent_replays(self):
        f, n, kw = self.fixture()
        before = n.tree()
        pkw = kw['provenance_kwargs']
        source = provenance.build(n.path, **pkw)
        sm, pe, status = engine._inventory(source, pkw['catalog'], f.s, f.p)
        sr = material.build(n.path, support_root=f.s, manifest=sm,
                            expected_manifest_sha256=digest(sm), provenance_kwargs=pkw)
        pm = {'schema': parameters.MANIFEST, **{k:source[k] for k in parameters.CONTEXT},
              'provenance_sha256': source['sha256'], 'support_report_sha256': sr['sha256'],
              'catalog_sha256': source['catalog_sha256'], 'entries': pe}
        pr = parameters._evaluate(source, sr, pkw['catalog'], pm, digest(pm), f.p)
        with patch.object(provenance, 'build', wraps=provenance.build) as replay:
            report = engine.build(n.path, **kw)
            self.assertEqual(replay.call_count, 2)
        self.assertEqual(report['support_manifest'], sm)
        self.assertEqual(report['support_report_sha256'], sr['sha256'])
        self.assertEqual(report['parameter_manifest'], pm)
        self.assertEqual(report['parameter_report'], pr)
        self.assertEqual(report['reference_statuses'], status)
        self.assertEqual(report['sha256'], digest({k:v for k,v in report.items() if k!='sha256'}))
        self.assertEqual(report['content_bound_supports'], 1)
        self.assertFalse(report['technical_truth_accredited'])
        self.assertIsNone(report['confirmed_rf'])
        self.assertEqual(before, n.tree())
        self.assertTrue(engine.verify(report, report['sha256'], n.path, **kw))

    def test_final_source_drift_rejected(self):
        _, n, kw = self.fixture()
        original = provenance.build
        calls = []
        def changed(*args, **kwargs):
            value = original(*args, **kwargs)
            calls.append(1)
            if len(calls) == 2:
                value = deepcopy(value)
                value['pending_attempt_count'] += 1
                value['sha256'] = digest({k:v for k,v in value.items() if k!='sha256'})
            return value
        with patch.object(provenance, 'build', side_effect=changed):
            with self.assertRaisesRegex(ValueError, 'PROVENANCE_REPLAY_MISMATCH'):
                engine.build(n.path, **kw)
        self.assertEqual(len(calls), 2)

    def test_support_changed_after_inventory_is_bound_rejection(self):
        f, n, kw = self.fixture()
        original = engine._inventory
        def changed(*args, **kwargs):
            report = original(*args, **kwargs)
            path = next(f.s.iterdir())
            path.write_bytes(b'x' * path.stat().st_size)
            return report
        with patch.object(engine, '_inventory', side_effect=changed), \
             patch.object(provenance, 'build', wraps=provenance.build) as replay:
            with self.assertRaises(material.SupportContentRejected) as caught:
                engine.build(n.path, **kw)
            self.assertEqual(replay.call_count, 2)
        self.assertEqual(caught.exception.disposition['technical_classification'], 'ND')
        self.assertFalse(caught.exception.disposition['admitted'])

    def test_material_changed_between_readbacks_rejected(self):
        f, n, kw = self.fixture()
        original = parameters._evaluate
        def changed(*args, **kwargs):
            report = original(*args, **kwargs)
            next(f.s.iterdir()).unlink()
            return report
        with patch.object(parameters, '_evaluate', side_effect=changed):
            with self.assertRaisesRegex(ValueError, 'MATERIAL_REPLAY'):
                engine.build(n.path, **kw)

    def test_reconciled_source_retains_exact_boundary(self):
        _, n, kw = self.fixture('reconciled', content=False)
        before = n.tree()
        with patch.object(provenance, 'build', wraps=provenance.build) as replay:
            report = engine.build(n.path, **kw)
            self.assertEqual(replay.call_count, 2)
        self.assertEqual({x['status'] for x in report['reference_statuses']},
                         {'LEGACY_UNBOUND_REFERENCE'})
        self.assertEqual(before, n.tree())
        self.assertIsNone(report['confirmed_rf'])
        self.assertFalse(report['operational_dispatch'])

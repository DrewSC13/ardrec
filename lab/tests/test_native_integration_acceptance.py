"""R426: native DEV boundaries and deterministic source replay, no dispatch."""
from copy import deepcopy
from pathlib import Path
import tempfile
import unittest

from ardrec.analytics.exact_preview import digest
from ardrec.coordination.demo_session import read_fixed_scenario
from ardrec.coordination.development_cycle import build_development_cycle, verify_development_cycle, CycleError
from ardrec.coordination.durable_dev import open_or_create_dev
from ardrec.coordination.safe_generation import open_or_publish_safe
from ardrec.persistence import DurableStore
from ardrec.persistence.analytical_archive import AnalyticalArchive
from ardrec.state import ServicePhase

FIXTURE = Path(__file__).resolve().parents[2] / 'lab/p14-r26-session-v1/scenario.json'

class NativeIntegration(unittest.TestCase):
    def setUp(self):
        self.fixture = read_fixed_scenario(FIXTURE)

    def test_source_bound_preview(self):
        doc = build_development_cycle(self.fixture)
        self.assertTrue(verify_development_cycle(doc, scenario=self.fixture))
        self.assertEqual(doc['r27']['selected_hypothetical'], {
            'service_id': 'SSH_DEV',
            'case_id': 'CASE_REFERENCE',
            'priority': '1/4',
            'precedence': 1,
        })
        self.assertIsNone(doc['r27']['selected_actual'])
        self.assertIsNone(doc['r27']['a5_state'])
        self.assertIsNone(doc['a7']['confirmed_rf'])
        self.assertIsNone(doc['a9']['published_generation'])
        self.assertEqual(doc['p8_operational'], 'NO-GO')
        self.assertFalse(doc['operational_dispatch'])

    def test_resealed_false_source_rejected(self):
        doc = build_development_cycle(self.fixture)
        doc['session_sha256'] = '0'*64
        doc['sha256'] = digest({k:v for k,v in doc.items() if k != 'sha256'})
        with self.assertRaisesRegex(CycleError, 'source_replay_mismatch'):
            verify_development_cycle(doc, scenario=self.fixture)

    def test_resealed_changed_projection_rejected(self):
        doc = build_development_cycle(self.fixture)
        doc['r27']['selected_hypothetical'] = None
        doc['sha256'] = digest({k:v for k,v in doc.items() if k != 'sha256'})
        with self.assertRaisesRegex(CycleError, 'source_replay_mismatch'):
            verify_development_cycle(doc, scenario=self.fixture)

    def test_non_preview_not_replayed(self):
        doc = build_development_cycle(self.fixture)
        doc['source_kind'] = 'SYNTHETIC_AND_LOCAL_BENIGN_ONLY'
        doc['sha256'] = digest({k:v for k,v in doc.items() if k != 'sha256'})
        with self.assertRaisesRegex(CycleError, 'source_replay_preview_only'):
            verify_development_cycle(doc, scenario=self.fixture)

    def test_native_structural_recovery_separate_from_preview(self):
        preview = build_development_cycle(self.fixture)
        self.assertTrue(verify_development_cycle(preview, scenario=self.fixture))
        with tempfile.TemporaryDirectory(prefix='ardrec-r426-dev-') as tmp:
            root = Path(tmp).resolve()/'dev'
            initial = open_or_create_dev(root, self.fixture)
            self.assertEqual(initial['generation'], 0)
            first = open_or_publish_safe(root, self.fixture, publish=True,
                expected_head_sha256=initial['store_head_sha256'])
            self.assertEqual(first['generation'], 1)
            self.assertTrue(first['a9_structural_generation_published'])
            self.assertFalse(first['a9_technical_evidence_published'])
            self.assertEqual(first['a5_attempt_count'], 0)
            self.assertIsNone(first['a4_selected'])
            self.assertIsNone(first['a7_confirmed_rf'])
            self.assertEqual(first['p8_operational'], 'NO-GO')
            self.assertFalse(first['operational_dispatch'])
            journal = root/'generational-store'/'journal'
            before = {p.name:p.read_bytes() for p in journal.glob('*.json')}
            self.assertEqual(first, open_or_publish_safe(root,self.fixture))
            self.assertEqual(first, open_or_publish_safe(root,self.fixture,publish=True))
            self.assertEqual(before, {p.name:p.read_bytes() for p in journal.glob('*.json')})
            with self.assertRaises(ValueError):
                open_or_publish_safe(root,self.fixture,expected_head_sha256=initial['store_head_sha256'])
            with AnalyticalArchive(root/'analytical-archive') as archive:
                with DurableStore.open(root/'generational-store',record_id=first['record_id'],
                    configuration_sha256=first['configuration_sha256'],analytical_archive=archive) as store:
                    self.assertEqual(store.state.confirmed.generation,1)
                    self.assertFalse(store.state.attempts)
                    self.assertTrue(all(s.phase is ServicePhase.DETENIDO for s in store.state.services))
            self.assertIsNone(preview['a9']['published_generation'])
            self.assertTrue(verify_development_cycle(preview,scenario=self.fixture))

if __name__ == '__main__': unittest.main(verbosity=2)

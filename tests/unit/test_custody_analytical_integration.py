"""E3.7: format separation and analytical replay; synthetic fixtures only."""
from dataclasses import replace
import json
from pathlib import Path
import tempfile
import unittest

from ardrec.persistence import DurableStore, StorageError, _publish
from ardrec.persistence.analytical_archive import AnalyticalArchive
from ardrec.persistence.generation_custody import SimulatedAnchor, SimulatedCustody
from ardrec.analytical_references import ReferenceError
from ardrec.state import Truth, Transition
from test_persistence import INITIAL, context, reserve, outcome, reopen
from test_analytical_publication import snapshot as structural_snapshot
from test_analytical_counters import snapshot as counter_snapshot
from test_native_generation_custody import Interrupted, interrupt_at


class CustodyAnalyticalIntegrationTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix='ardrec-custody-analytical-')
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.path = self.root/'store'
        for name in ('ledger', 'anchor'):
            (self.root/name).mkdir(mode=0o700)
        self.anchor = SimulatedAnchor(self.root/'anchor')
        self.anchor.initialize()
        self.custody = SimulatedCustody(self.root/'ledger', self.anchor)
        self.custody.initialize()
        self.archive = AnalyticalArchive(self.root/'archive', create=True)
        self.addCleanup(self.archive.close)

    def create(self, strict=False, **kwargs):
        if strict:
            sha = counter_snapshot(self.archive, replace(INITIAL, authority=Truth.VERDADERO))
        else:
            sha = structural_snapshot(self.archive, INITIAL, 0)
        store = DurableStore.create(self.path, INITIAL, custody=self.custody,
            analytical_archive=self.archive, snapshot_sha256=sha, validate_counters=strict, **kwargs)
        self.addCleanup(store.close)
        return store, sha

    def open(self, **kw):
        return reopen(self.path, custody=self.custody, analytical_archive=self.archive, **kw)

    def events(self):
        return json.loads((self.root/'ledger/custody.json').read_bytes())['events']

    def stage(self, store, strict=False):
        store.transition('S01', Transition.PREPARAR, context(store, Transition.PREPARAR))
        if strict:
            return counter_snapshot(self.archive, _publish(store.state, 0, 'GEN-1', 'PUB-1'))
        return structural_snapshot(self.archive, store.state, 1)

    def publish(self, store, sha, strict=False, generation=0):
        operation = store.publish_analytical_counters if strict else store.publish_analytical
        return operation(expected_generation=generation, reference=f'GEN-{generation+1}',
                         event=f'PUB-{generation+1}', snapshot_sha256=sha)

    def test_marker_removal_does_not_downgrade_head(self):
        store, _ = self.create()
        head = store.head_sha256
        store.close()
        (self.path/'CUSTODY').unlink()
        anchor = self.anchor.read()
        with self.assertRaisesRegex(StorageError, 'storage_version_incompatible'):
            reopen(self.path, analytical_archive=self.archive)
        with self.assertRaises(StorageError):
            self.open()
        from ardrec.persistence.codec import digest
        self.assertEqual(digest((self.path/'HEAD').read_bytes()), head)
        self.assertEqual(self.anchor.read(), anchor)

    def test_legacy_head_retains_format_and_reopens(self):
        with DurableStore.create(self.path, INITIAL):
            pass
        head = json.loads((self.path/'HEAD').read_bytes())['head']
        self.assertEqual(head['format'], 'ardrec-store-1')
        with reopen(self.path) as store:
            self.assertEqual(store.custody_status, 'NOT_CONFIGURED')

    def test_structural_snapshot_binding_across_all_heads(self):
        store, old = self.create()
        new = self.stage(store)
        self.publish(store, new)
        state = store.state
        token = store.head_sha256
        store.close()
        self.assertEqual([e['analytical_snapshot_sha256'] for e in self.events()], [old, old, new])
        with self.open(expected_head=token) as recovered:
            self.assertEqual(recovered.state, state)
            self.assertEqual(recovered.analytical_snapshot_sha256, new)
            self.assertEqual(recovered.analytical_validation, 'structural_only')

    def test_strict_counter_receipt_binding(self):
        store, old = self.create(True)
        new = self.stage(store, True)
        self.publish(store, new, True)
        reserve(store)
        outcome(store)
        candidate = _publish(store.state, 1, 'GEN-2', 'PUB-2')
        final = counter_snapshot(self.archive, candidate)
        self.publish(store, final, True, 1)
        token = store.head_sha256
        store.close()
        events = self.events()
        self.assertEqual(events[0]['analytical_snapshot_sha256'], old)
        self.assertTrue(all(e['analytical_snapshot_sha256'] == new for e in events[2:-1]))
        self.assertEqual(events[-1]['analytical_snapshot_sha256'], final)
        with self.open(expected_head=token) as recovered:
            self.assertEqual(recovered.state.incorporated_execution_count, 1)
            self.assertEqual(recovered.analytical_validation, 'execution_counters_v1')
            self.assertEqual(recovered.analytical_snapshot_sha256, final)

    def test_pending_analytical_publication_retry(self):
        store, _ = self.create()
        sha = self.stage(store)
        store.close()
        prior = self.anchor.read()
        with self.open(fault=interrupt_at('custody:intent_durable')) as pending:
            with self.assertRaises(Interrupted):
                self.publish(pending, sha)
        self.assertEqual(self.anchor.read(), prior)
        with self.open() as recovered:
            self.assertEqual(recovered.analytical_snapshot_sha256, sha)
            self.assertEqual(recovered.state.confirmed.generation, 1)
        new = self.anchor.read()
        self.assertNotEqual(prior, new)
        with self.open():
            pass
        self.assertEqual(self.anchor.read(), new)

    def test_pending_strict_publication_lost_ack(self):
        store, _ = self.create(True)
        sha = self.stage(store, True)
        store.close()
        with self.open(fault=interrupt_at('custody:extended')) as pending:
            with self.assertRaises(Interrupted):
                self.publish(pending, sha, True)
        new = self.anchor.read()
        with self.open() as recovered:
            self.assertEqual(recovered.analytical_snapshot_sha256, sha)
            self.assertEqual(recovered.analytical_validation, 'execution_counters_v1')
        self.assertEqual(self.anchor.read(), new)

    def test_missing_pending_snapshot_blocks_extension(self):
        store, _ = self.create()
        sha = self.stage(store)
        store.close()
        with self.open(fault=interrupt_at('custody:intent_durable')) as pending:
            with self.assertRaises(Interrupted):
                self.publish(pending, sha)
        old = (self.path/'HEAD').read_bytes()
        anchor = self.anchor.read()
        (self.root/'archive'/sha).rename(self.root/'archive/retained')
        with self.assertRaises(FileNotFoundError):
            self.open()
        self.assertEqual(self.anchor.read(), anchor)
        self.assertEqual((self.path/'HEAD').read_bytes(), old)

    def test_wrong_snapshot_rejected_without_new_intent(self):
        store, old = self.create()
        self.stage(store)
        events = self.events()
        anchor = self.anchor.read()
        head = store.head_sha256
        with self.assertRaises(ReferenceError):
            self.publish(store, old)
        self.assertEqual(self.events(), events)
        self.assertEqual(self.anchor.read(), anchor)
        self.assertEqual(store.head_sha256, head)


if __name__ == '__main__':
    unittest.main(verbosity=2)

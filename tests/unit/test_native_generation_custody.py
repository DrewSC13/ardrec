"""Native store / simulated anchor integration; no hardware or executor."""
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import unittest

from ardrec.persistence import DurableStore, StorageError
from ardrec.persistence.generation_custody import (
    CustodyError, SimulatedAnchor, SimulatedCustody, ZERO, canonical,
)
from test_persistence import INITIAL, context, prepare, reopen, reserve, outcome, Transition


class Interrupted(Exception):
    pass


def interrupt_at(target):
    def fault(point):
        if point == target:
            raise Interrupted(point)
    return fault


class NativeCustodyTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix='ardrec-custody-native-')
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.path = self.root/'store'
        for name in ('ledger', 'anchor'):
            (self.root/name).mkdir(mode=0o700)
        self.anchor = SimulatedAnchor(self.root/'anchor')
        self.anchor.initialize()
        self.custody = SimulatedCustody(self.root/'ledger', self.anchor)
        self.custody.initialize()

    def create(self, **kw):
        return DurableStore.create(self.path, INITIAL, custody=self.custody, **kw)

    def open(self, **kw):
        return reopen(self.path, custody=self.custody, **kw)

    def ledger(self):
        return json.loads((self.root/'ledger/custody.json').read_bytes())

    def test_genesis_reopen_and_no_legacy_bypass(self):
        with self.create() as store:
            head = store.head_sha256
            self.assertEqual(store.custody_status, 'SIMULATED_MATCH')
        with self.assertRaises(StorageError):
            reopen(self.path)
        with self.open(expected_head=head) as store:
            self.assertEqual(store.head_sha256, head)
            self.assertEqual(store.state.confirmed.generation, 0)
        self.assertEqual(self.ledger()['committed'], 1)

    def test_all_head_updates_not_only_generations(self):
        with self.create() as store:
            prepare(store)
            reserve(store)
            outcome(store)
            store.publish(expected_generation=1, reference='GEN-2', event='PUB-2')
            head = store.head_sha256
            state = store.state
        events = self.ledger()['events']
        self.assertGreater(len(events), 3)
        self.assertEqual([e['sequence'] for e in events], list(range(len(events))))
        self.assertEqual(events[-1]['new_head_sha256'], head)
        self.assertEqual(events[1]['generation_sha256'], events[0]['generation_sha256'])
        self.assertEqual(events[1]['operation'], 'transition')
        self.assertEqual(events[3]['operation'], 'reserve')
        with self.open() as store:
            self.assertEqual(store.state, state)
        self.assertEqual(self.ledger()['committed'], len(events))

    def test_pending_genesis_recovery(self):
        with self.assertRaises(Interrupted):
            self.create(fault=interrupt_at('custody:intent_durable'))
        self.assertFalse((self.path/'HEAD').exists())
        self.assertEqual(self.anchor.read(), ZERO)
        with self.open() as store:
            head = store.head_sha256
        self.assertEqual(self.ledger()['committed'], 1)
        anchored = self.anchor.read()
        with self.open(expected_head=head):
            pass
        self.assertEqual(anchored, self.anchor.read())

    def test_genesis_orphan_without_intent_not_promoted(self):
        with self.assertRaises(Interrupted):
            self.create(fault=interrupt_at('head:synced'))
        with self.assertRaises(StorageError):
            self.open()
        self.assertFalse((self.path/'HEAD').exists())
        self.assertEqual(self.anchor.read(), ZERO)

    def test_pending_retry_and_lost_ack(self):
        with self.create():
            pass
        original = self.anchor.read()
        with self.open(fault=interrupt_at('custody:intent_durable')) as store:
            with self.assertRaises(Interrupted):
                store.transition('S01', Transition.PREPARAR, context(store, Transition.PREPARAR))
        self.assertEqual(self.anchor.read(), original)
        with self.open() as store:
            self.assertEqual(store.recovery_action, 'PUBLISH_CANDIDATE')
        self.anchor.fault = interrupt_at('after_extend_before_ack')
        with self.open() as store:
            with self.assertRaises(Interrupted):
                store.publish(expected_generation=0, reference='GEN-1', event='PUB-1')
        anchored = self.anchor.read()
        self.anchor.fault = lambda _: None
        with self.open() as store:
            self.assertEqual(store.state.confirmed.generation, 1)
        self.assertEqual(self.anchor.read(), anchored)
        self.assertEqual(self.ledger()['committed'], 3)

    def test_visible_head_before_finalize(self):
        with self.create():
            pass
        with self.open(fault=interrupt_at('head:replaced')) as store:
            with self.assertRaises(Interrupted):
                store.transition('S01', Transition.PREPARAR, context(store, Transition.PREPARAR))
        anchored = self.anchor.read()
        self.assertEqual(self.ledger()['committed'], 1)
        with self.open() as store:
            self.assertEqual(store.recovery_action, 'PUBLISH_CANDIDATE')
        self.assertEqual(self.anchor.read(), anchored)
        self.assertEqual(self.ledger()['committed'], 2)

    def test_rollback_head_rejected(self):
        with self.create() as store:
            before = (self.path/'HEAD').read_bytes()
            prepare(store)
        head = self.path/'HEAD'
        head.chmod(0o600)
        head.write_bytes(before)
        anchored = self.anchor.read()
        with self.assertRaises(CustodyError):
            self.open()
        self.assertEqual(head.read_bytes(), before)
        self.assertEqual(self.anchor.read(), anchored)

    def test_tampered_intent_not_extended(self):
        with self.create():
            pass
        with self.open(fault=interrupt_at('custody:intent_durable')) as store:
            with self.assertRaises(Interrupted):
                store.transition('S01', Transition.PREPARAR, context(store, Transition.PREPARAR))
        anchored = self.anchor.read()
        ledger = self.ledger()
        ledger['events'][-1]['operation'] = 'reserve'
        (self.root/'ledger/custody.json').write_bytes(canonical(ledger))
        old = (self.path/'HEAD').read_bytes()
        with self.assertRaises(StorageError):
            self.open()
        self.assertEqual(self.anchor.read(), anchored)
        self.assertEqual((self.path/'HEAD').read_bytes(), old)

    def test_corrupt_candidate_not_extended(self):
        with self.create():
            pass
        with self.open(fault=interrupt_at('custody:intent_durable')) as store:
            with self.assertRaises(Interrupted):
                store.transition('S01', Transition.PREPARAR, context(store, Transition.PREPARAR))
        target = self.path/'journal'/(self.ledger()['events'][-1]['journal_sha256']+'.json')
        target.chmod(0o600)
        target.write_bytes(target.read_bytes()+b' ')
        anchored = self.anchor.read()
        with self.assertRaises(StorageError):
            self.open()
        self.assertEqual(self.anchor.read(), anchored)

    def test_wrong_expected_head_blocks_pending_recovery(self):
        with self.create():
            pass
        with self.open(fault=interrupt_at('custody:intent_durable')) as store:
            with self.assertRaises(Interrupted):
                store.transition('S01', Transition.PREPARAR, context(store, Transition.PREPARAR))
        anchored = self.anchor.read()
        with self.assertRaises(StorageError):
            self.open(expected_head='f'*64)
        self.assertEqual(self.anchor.read(), anchored)

    def test_process_kill_after_extension(self):
        with self.create():
            pass
        code = '''
import os, signal, sys
from pathlib import Path
from ardrec.persistence.generation_custody import SimulatedAnchor, SimulatedCustody
from test_persistence import reopen, context, Transition
root = Path(sys.argv[1])
custody = SimulatedCustody(root/'ledger', SimulatedAnchor(root/'anchor'))
def kill(point):
    if point == 'custody:extended':
        os.kill(os.getpid(), signal.SIGKILL)
with reopen(root/'store', custody=custody, fault=kill) as store:
    store.transition('S01', Transition.PREPARAR, context(store, Transition.PREPARAR))
raise RuntimeError('fault not reached')
'''
        root = Path(__file__).resolve().parents[2]
        env = dict(os.environ, PYTHONPATH=os.pathsep.join((str(root / 'src'), str(root / 'tests/unit'))),
                   PYTHONDONTWRITEBYTECODE='1')
        result = subprocess.run([sys.executable, '-B', '-c', code, str(self.root)],
                                env=env, capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, -signal.SIGKILL, result.stdout+result.stderr)
        anchored = self.anchor.read()
        with self.open() as store:
            self.assertEqual(store.recovery_action, 'PUBLISH_CANDIDATE')
        self.assertEqual(self.anchor.read(), anchored)

    def test_native_writer_exclusion(self):
        with self.create():
            with self.assertRaises(StorageError):
                self.open()

    def test_legacy_store_explicit_binding_not_allowed(self):
        with DurableStore.create(self.path, INITIAL) as store:
            self.assertEqual(store.custody_status, 'NOT_CONFIGURED')
        with self.assertRaises(StorageError):
            self.open()
        with reopen(self.path) as store:
            self.assertEqual(store.custody_status, 'NOT_CONFIGURED')


if __name__ == '__main__':
    unittest.main(verbosity=2)

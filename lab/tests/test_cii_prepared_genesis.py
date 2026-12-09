"""Native structural genesis tests. MODEL only; no physical operation."""
from dataclasses import replace
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from ardrec.persistence import DurableStore, StorageError, codec
from ardrec.state import Truth, reserve_attempt, StateError
from ardrec.coordination import cp36_session as session
from ardrec.analytics.exact_preview import canonical, digest
from test_cii_d05c_prepared_view import fixture
from ardrec.coordination import d05c_prepared_view as prepared


class PreparedGenesisTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
        self.docs, self.pins = fixture()
        self.initial = codec.unpack(self.docs['state'])
        self.pin = digest(self.docs['state'])
        self.path = self.root / 'store'

    def create(self, **kw):
        return DurableStore.create_prepared(self.path, self.initial, expected_state_sha256=self.pin, **kw)

    def open(self, head):
        return DurableStore.open(self.path, record_id=self.initial.confirmed.record_id,
                                 configuration_sha256=self.initial.confirmed.configuration_sha256,
                                 expected_head=head)

    def test_genesis_and_recovery(self):
        with self.create() as store:
            self.assertEqual(store.state, self.initial)
            self.assertEqual(store.recovery_action, 'AWAITING_AUTHORITY')
            self.assertIsNone(store.analytical_snapshot_sha256)
            head = store.head_sha256
        with self.open(head) as store:
            self.assertEqual(store.state, self.initial)
            self.assertEqual(store.head_sha256, head)
            self.assertIs(store.state.authority, Truth.FALSO)

    def test_no_native_reservation(self):
        with self.create() as store:
            head = store.head_sha256
            with self.assertRaises(StateError) as exc:
                reserve_attempt(store.state, None)
            self.assertEqual(exc.exception.code, 'dispatch_blocked')
            with self.assertRaises(StorageError):
                store._commit('reserve', {'request': b'not-a-request', 'decision_reference': 'MODEL'})
            self.assertEqual(store.head_sha256, head)
            self.assertFalse(store.state.attempts)

    def test_no_publication(self):
        with self.create() as store:
            head = store.head_sha256
            with self.assertRaisesRegex(StorageError, 'prepared_store_read_only'):
                store.publish(expected_generation=0, reference='GEN-1', event='MODEL-PUB')
            self.assertEqual(store.head_sha256, head)

    def test_reject_pin_before_creation(self):
        with self.assertRaisesRegex(StorageError, 'prepared_state_pin_mismatch'):
            DurableStore.create_prepared(self.path, self.initial, expected_state_sha256='f'*64)
        self.assertFalse(self.path.exists())

    def test_reject_promoted_authority(self):
        promoted = replace(self.initial, authority=Truth.VERDADERO)
        with self.assertRaisesRegex(StorageError, 'prepared_initial_state_invalid'):
            DurableStore.create_prepared(self.path, promoted, expected_state_sha256=digest(codec.pack(promoted)))
        self.assertFalse(self.path.exists())

    def test_existing_store_not_replaced(self):
        with self.create() as store:
            head = store.head_sha256
        with self.assertRaises(FileExistsError):
            self.create()
        with self.open(head) as store:
            self.assertEqual(store.state, self.initial)

    def test_legacy_genesis_unchanged(self):
        with DurableStore.create(self.path, self.initial) as store:
            self.assertIs(store.state.authority, Truth.VERDADERO)

    def test_interruption_after_head_recoverable(self):
        class Interrupted(Exception): pass
        def fault(point):
            if point == 'commit:acknowledge': raise Interrupted()
        with self.assertRaises(Interrupted):
            self.create(fault=fault)
        with DurableStore.open(self.path, record_id=self.initial.confirmed.record_id,
                               configuration_sha256=self.initial.confirmed.configuration_sha256) as store:
            self.assertEqual(store.state, self.initial)
            self.assertEqual(store.recovery_action, 'AWAITING_AUTHORITY')

    def test_session_materializes_and_does_not_repeat(self):
        c5 = self.root / 'c5'; c5.mkdir(mode=0o700)
        raw = c5 / 'state-preview.json'; raw.write_bytes(canonical(self.docs['state'])); raw.chmod(0o600)
        view = prepared.replay(self.docs, **self.pins)
        gate = {'sha256': 'a'*64, 'dispatch_allowed': False, 'operational_authority': False, 'granted_observations': 0}
        class Sources:
            def view(inner): return view
            def admission(inner, v): return gate, {}, {'scope':'MODEL_ONLY'}
        sources = Sources(); sources.c5 = c5
        with patch.object(session, 'VIEW', view['sha256']), patch.object(session, 'GATE', gate['sha256']):
            root, pin, report = session.materialize_prepared_store(self.root, sources)
            self.assertEqual(session.sha((root/'genesis.json').read_bytes()), pin)
            self.assertEqual(report['generation'], 0)
            self.assertFalse(report['operational_authority'])
            self.assertEqual(report['a5_new_reservations'], 0)
            self.assertEqual(report['a9'], 'NOT_PUBLISHED')
            with self.assertRaises(FileExistsError): session.materialize_prepared_store(self.root, sources)

    def test_session_refuses_changed_state(self):
        c5 = self.root / 'c5'; c5.mkdir(mode=0o700)
        f = c5 / 'state-preview.json'; f.write_bytes(b'{}'); f.chmod(0o600)
        view = prepared.replay(self.docs, **self.pins)
        gate = {'sha256':'b'*64, 'dispatch_allowed':False, 'operational_authority':False, 'granted_observations':0}
        class Sources:
            def view(inner): return view
            def admission(inner, v): return gate, {}, {}
        sources = Sources(); sources.c5 = c5
        with patch.object(session, 'VIEW', view['sha256']), patch.object(session, 'GATE', gate['sha256']):
            with self.assertRaisesRegex(ValueError, 'GENESIS_STATE_PIN'):
                session.materialize_prepared_store(self.root, sources)
        self.assertFalse(list(self.root.glob('CII-DEV-*')))

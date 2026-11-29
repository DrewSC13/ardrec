"""R442: durable intent receipts, exclusively synthetic test fixtures."""
import os
import stat
import tempfile
import unittest
from pathlib import Path
from ardrec.experiments import documentary_intent as intent
from ardrec.experiments.r415_documentary_session import Session
from test_documentary_transaction import fixture_math
from test_r414_reviewed_risk import material, review, RAW, PIN


class IntentTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
        self.path = self.root/'session'; self.path.mkdir(mode=0o700)
        self.receipt = self.root/'intent.json'
        self.doc = material(True); self.rs = [review(self.doc)]; self.supports = {PIN: RAW}
        with self.open(create=True) as s:
            self.old = s.replay()['sha256']

    def open(self, **kw):
        return Session(self.path, self.doc, self.doc['sha256'], math=fixture_math(), **kw)

    def prepare(self):
        with self.open() as s:
            return intent.prepare(s, self.old, self.rs, self.supports, self.receipt)

    def test_prepare_confirm_reopen(self):
        before = (self.path/'session.sqlite3').read_bytes()
        r = self.prepare(); pin = r['sha256']
        self.assertEqual((self.path/'session.sqlite3').read_bytes(), before)
        with self.open(read_only=True) as s:
            self.assertEqual(intent.reconcile(s, self.receipt, pin), 'NOT_COMMITTED')
        with self.open() as s:
            state = intent.confirm(s, self.receipt, pin, self.rs, self.supports)
            self.assertEqual(state['sha256'], r['next_sha256'])
        with self.open(read_only=True) as s:
            self.assertEqual(intent.reconcile(s, self.receipt, pin), 'COMMITTED')
            self.assertEqual(s.support(PIN), RAW)

    def test_double_confirm_denied(self):
        r = self.prepare()
        with self.open() as s:
            intent.confirm(s, self.receipt, r['sha256'], self.rs, self.supports)
            with self.assertRaisesRegex(ValueError, 'INTENT_ALREADY_COMMITTED'):
                intent.confirm(s, self.receipt, r['sha256'], self.rs, self.supports)
            self.assertEqual(s.status(r['next_sha256'])['generation'], 1)

    def test_input_changed(self):
        r = self.prepare()
        with self.open() as s:
            with self.assertRaisesRegex(ValueError, 'INTENT_INPUT_CHANGED'):
                intent.confirm(s, self.receipt, r['sha256'], [review(self.doc, review_id='other')], self.supports)
            self.assertEqual(s.status(self.old)['generation'], 0)

    def test_bad_support_bytes(self):
        r = self.prepare()
        with self.open() as s:
            with self.assertRaisesRegex(ValueError, 'INTENT_SUPPORT_BYTES'):
                intent.confirm(s, self.receipt, r['sha256'], self.rs, {PIN: b'wrong'})
            self.assertEqual(s.status(self.old)['generation'], 0)

    def test_wrong_pin(self):
        self.prepare()
        with self.open(read_only=True) as s:
            with self.assertRaises(ValueError): intent.reconcile(s, self.receipt, '0'*64)

    def test_collision_and_permissions(self):
        old_mask = os.umask(0o022)
        try:
            r = self.prepare(); raw = self.receipt.read_bytes()
            self.assertEqual(stat.S_IMODE(self.receipt.stat().st_mode), 0o600)
            with self.assertRaises(FileExistsError): self.prepare()
            self.assertEqual(self.receipt.read_bytes(), raw)
            self.receipt.chmod(0o644)
            with self.open(read_only=True) as s:
                with self.assertRaises(ValueError): intent.reconcile(s, self.receipt, r['sha256'])
        finally:
            os.umask(old_mask)

    def test_unrelated_head(self):
        r = self.prepare()
        with self.open() as s:
            s.append(self.old, [review(self.doc, review_id='other')], self.supports)
            with self.assertRaisesRegex(ValueError, 'UNEXPECTED_RECONCILIATION_HEAD'):
                intent.reconcile(s, self.receipt, r['sha256'])

    def test_reject_inside_session(self):
        with self.open() as s:
            with self.assertRaisesRegex(ValueError, 'INTENT_OUTSIDE_SESSION'):
                intent.prepare(s, self.old, self.rs, self.supports, self.path/'intent.json')
            self.assertEqual(s.status(self.old)['generation'], 0)

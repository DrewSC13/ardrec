"""R441: private documentary transaction preview and process-loss reconciliation."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from ardrec.experiments.r415_documentary_session import Session
from test_r414_reviewed_risk import material, review, RAW, PIN, contribution, preview


def fixture_math():
    return None if os.environ.get('ARDREC_TEST_NATIVE') == '1' else (contribution, preview, lambda _: True)


class TransactionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name).resolve()
        self.doc = material(True)
        self.rs = [review(self.doc)]
        self.supports = {PIN: RAW}
        with self.open(create=True) as s:
            self.old = s.replay()['sha256']

    def open(self, **kw):
        return Session(self.path, self.doc, self.doc['sha256'], math=fixture_math(), **kw)

    def predict(self):
        with self.open() as s:
            return s.preview_append(self.old, self.rs, self.supports)

    def test_preview_rollback_and_commit(self):
        before = (self.path/'session.sqlite3').read_bytes()
        predicted = self.predict()
        self.assertEqual((self.path/'session.sqlite3').read_bytes(), before)
        with self.open() as s:
            self.assertEqual(s.reconcile_append(self.old, predicted['sha256']), 'NOT_COMMITTED')
            self.assertEqual(s.db.execute('select count(*) from supports').fetchone()[0], 0)
            self.assertEqual(s.append(self.old, self.rs, self.supports, expected_next=predicted['sha256']), predicted)
        with self.open(read_only=True) as s:
            self.assertEqual(s.reconcile_append(self.old, predicted['sha256']), 'COMMITTED')
            self.assertEqual(s.status(predicted['sha256']), predicted)
            self.assertEqual(s.support(PIN), RAW)

    def test_wrong_successor_rolls_back(self):
        with self.open() as s:
            with self.assertRaisesRegex(ValueError, 'SUCCESSOR_HEAD_MISMATCH'):
                s.append(self.old, self.rs, self.supports, expected_next='0'*64)
            self.assertEqual(s.status(self.old)['generation'], 0)
            self.assertEqual(s.db.execute('select count(*) from supports').fetchone()[0], 0)

    def test_stale_preview_rejected(self):
        predicted = self.predict()
        with self.open() as s:
            s.append(self.old, self.rs, self.supports, expected_next=predicted['sha256'])
            with self.assertRaisesRegex(ValueError, 'STALE'):
                s.preview_append(self.old, self.rs, self.supports)

    def test_unrelated_head_rejected(self):
        predicted = self.predict()
        with self.open() as s:
            s.append(self.old, self.rs, self.supports, expected_next=predicted['sha256'])
            s.append(predicted['sha256'], [review(self.doc, review_id='review-2')], {})
            with self.assertRaisesRegex(ValueError, 'UNEXPECTED_RECONCILIATION_HEAD'):
                s.reconcile_append(self.old, predicted['sha256'])

    def test_read_only_preview_rejected(self):
        with self.open(read_only=True) as s:
            with self.assertRaisesRegex(ValueError, 'READ_ONLY_SESSION'):
                s.preview_append(self.old, self.rs, self.supports)

    def test_invalid_preview_rolls_back(self):
        with self.open() as s:
            with self.assertRaises(ValueError):
                s.preview_append(self.old, [review(self.doc, dimensions=[9,4,4,4])], self.supports)
            self.assertEqual(s.status(self.old)['generation'], 0)
            self.assertEqual(s.db.execute('select count(*) from supports').fetchone()[0], 0)

    def crash(self, point, successor):
        code = '''
import os, sys
from pathlib import Path
from ardrec.experiments.r415_documentary_session import Session
from test_documentary_transaction import fixture_math
from test_r414_reviewed_risk import material, review, RAW, PIN
class Interrupted(Session):
    def insert(self, seq, parent, reviews, report):
        result = super().insert(seq, parent, reviews, report)
        if seq == 1 and sys.argv[4] == 'before':
            os._exit(73)
        return result
m = material(True)
with Interrupted(Path(sys.argv[1]), m, m['sha256'], math=fixture_math()) as s:
    s.append(sys.argv[2], [review(m)], {PIN: RAW}, expected_next=sys.argv[3])
    os._exit(74)
'''
        p = subprocess.run([sys.executable, '-B', '-c', code, str(self.path), self.old,
                            successor, point], capture_output=True, timeout=45)
        self.assertEqual(p.returncode, 73 if point == 'before' else 74,
                         p.stderr.decode(errors='replace'))

    def test_process_loss_before_commit(self):
        predicted = self.predict()
        self.crash('before', predicted['sha256'])
        # Explicit writable open permits SQLite's own recovery. No automatic retry.
        with self.open() as s:
            self.assertEqual(s.reconcile_append(self.old, predicted['sha256']), 'NOT_COMMITTED')
            self.assertEqual(s.status(self.old)['generation'], 0)
            self.assertEqual(s.db.execute('select count(*) from supports').fetchone()[0], 0)

    def test_process_loss_after_commit(self):
        predicted = self.predict()
        self.crash('after', predicted['sha256'])
        with self.open() as s:
            self.assertEqual(s.reconcile_append(self.old, predicted['sha256']), 'COMMITTED')
            self.assertEqual(s.status(predicted['sha256']), predicted)
            self.assertEqual(s.support(PIN), RAW)
            with self.assertRaisesRegex(ValueError, 'STALE'):
                s.append(self.old, self.rs, self.supports, expected_next=predicted['sha256'])

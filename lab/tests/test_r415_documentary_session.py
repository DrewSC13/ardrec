import copy
import os
import tempfile
import unittest
from pathlib import Path
from ardrec.experiments.r415_documentary_session import Session
from ardrec.experiments import r414_reviewed_risk as risk
from test_r414_reviewed_risk import material, review, RAW, PIN, contribution, preview

class Tests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.p=Path(self.tmp.name);self.d=material(True)
        self.math=None if os.environ.get('ARDREC_TEST_NATIVE')=='1' else (contribution,preview,lambda _:True)
    def open(self,create=False,excluded=()):
        return Session(self.p,self.d,self.d['sha256'],create=create,math=self.math,excluded=excluded)
    def test_recovery(self):
        with self.open(True) as s:a=s.replay()
        with self.open() as s:self.assertEqual(s.status(a['sha256']),a)
    def test_append(self):
        with self.open(True) as s:
            a=s.replay();b=s.append(a['sha256'],[review(self.d)],{PIN:RAW})
            self.assertEqual((b['generation'],b['report']['point_count']),(1,1));self.assertEqual(b['a9'],'NOT_PUBLISHED')
        with self.open() as s:self.assertEqual(s.status(b['sha256']),b)
    def test_stale(self):
        with self.open(True) as s:
            a=s.replay();b=s.append(a['sha256'],[review(self.d)],{PIN:RAW})
            with self.assertRaisesRegex(ValueError,'STALE'):s.append(a['sha256'],[review(self.d,review_id='r2')],{})
            self.assertEqual(s.status(b['sha256']),b)
    def test_atomic_failure(self):
        with self.open(True) as s:
            a=s.replay()
            with self.assertRaises(ValueError):s.append(a['sha256'],[review(self.d,dimensions=[9,4,4,4])],{PIN:RAW})
            self.assertEqual(s.status(a['sha256']),a);self.assertEqual(s.db.execute('select count(*) from supports').fetchone()[0],0)
    def test_conflict(self):
        with self.open(True) as s:
            a=s.append(s.replay()['sha256'],[review(self.d)],{PIN:RAW})
            b=s.append(a['sha256'],[review(self.d,review_id='r2',classification='NEGATIVO_VALIDO',dimensions=[0,0,4,4])],{})
            self.assertEqual(b['report']['point_count'],0)
    def test_no_overwrite(self):
        with self.open(True):pass
        with self.assertRaises(FileExistsError):self.open(True)
    def test_tamper(self):
        with self.open(True) as s:
            a=s.replay();s.db.execute("update generations set payload=?",(b'{}',))
            with self.assertRaises(ValueError):s.status(a['sha256'])
    def test_support_tamper(self):
        with self.open(True) as s:
            b=s.append(s.replay()['sha256'],[review(self.d)],{PIN:RAW});s.db.execute('update supports set raw=?',(b'changed',))
            with self.assertRaises(ValueError):s.status(b['sha256'])
    def test_exclusion(self):
        with self.open(True,(PIN,)) as s:
            a=s.replay()
            with self.assertRaises(ValueError):s.append(a['sha256'],[review(self.d)],{PIN:RAW})
            self.assertEqual(s.status(a['sha256']),a)
    def test_missing_baseline(self):
        self.d=material()
        with self.open(True) as s:
            b=s.append(s.replay()['sha256'],[review(self.d)],{PIN:RAW});self.assertEqual(b['report']['point_count'],0)
    def test_rewritten_material(self):
        with self.open(True):pass
        self.d=material();self.assertRaises(ValueError,self.open)
    def test_duplicate_review_rollback(self):
        with self.open(True) as s:
            a=s.append(s.replay()['sha256'],[review(self.d)],{PIN:RAW})
            self.assertRaises(ValueError,s.append,a['sha256'],[review(self.d)],{})
            self.assertEqual(s.status(a['sha256']),a)

if __name__=='__main__':unittest.main(verbosity=2)

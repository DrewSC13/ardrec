"""R444: native read-only documentary trajectories; synthetic fixtures only."""
import csv
import io
import tempfile
import unittest
from pathlib import Path
from ardrec.experiments import documentary_history as history
from ardrec.experiments import r415_documentary_session as durable
from test_r414_reviewed_risk import material, review, RAW, PIN


class Tests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name).resolve(); self.doc=material(True)
        with self.open(create=True) as s:
            self.head=s.replay()['sha256']

    def open(self,**kw):
        return durable.Session(self.root,self.doc,self.doc['sha256'],**kw)

    def add(self,**kw):
        with self.open() as s:
            self.head=s.append(self.head,[review(self.doc,**kw)],{PIN:RAW})['sha256']

    def history(self):
        before=(self.root/'session.sqlite3').read_bytes()
        with self.open(read_only=True) as s:
            out=history.build(s,self.head)
        self.assertEqual((self.root/'session.sqlite3').read_bytes(),before)
        return out

    def test_genesis(self):
        h=self.history(); self.assertEqual((h['generation_count'],len(h['trajectory'])),(1,54))
        self.assertEqual(h['generations'][0]['nd'],54)
        self.assertTrue(all(r['rf_documentary_candidate'] is None for r in h['trajectory']))

    def test_appeared(self):
        self.add(); h=self.history()
        r=next(r for r in h['trajectory'] if r['generation']==1 and r['slot_id']=='SSH-01')
        self.assertEqual((r['rf_documentary_candidate'],r['change'],r['delta'],r['new_reviews']),('4/9','CANDIDATE_APPEARED',None,1))
        self.assertIsNone(r['confirmed_rf']); self.assertEqual(h['generations'][1]['points'],1)

    def test_withdrawn_on_conflict(self):
        self.add(); self.add(review_id='review-2',classification='NEGATIVO_VALIDO',dimensions=[0,0,4,4])
        h=self.history(); r=next(r for r in h['trajectory'] if r['generation']==2 and r['slot_id']=='SSH-01')
        self.assertEqual((r['rf_documentary_candidate'],r['change'],r['delta']),(None,'CANDIDATE_WITHDRAWN',None))
        self.assertEqual(h['generations'][2]['nd'],54)

    def test_deduplicated_condition(self):
        self.add(); self.add(review_id='review-2')
        h=self.history(); r=next(r for r in h['trajectory'] if r['generation']==2 and r['slot_id']=='SSH-01')
        self.assertEqual((r['change'],r['delta'],r['active_conditions'],r['new_reviews']),('UNCHANGED','0',1,1))

    def test_exact_changes(self):
        self.assertEqual(history._change('1/3','4/9'),('INCREASE','1/9'))
        self.assertEqual(history._change('4/9','1/3'),('DECREASE','-1/9'))
        self.assertEqual(history._change(None,None),('ND_RETAINED',None))
        with self.assertRaises(ValueError): history._change('2','0')

    def test_stale_and_writable(self):
        old=self.head; self.add()
        with self.open(read_only=True) as s:
            with self.assertRaises(ValueError): history.build(s,old)
        with self.open() as s:
            with self.assertRaises(ValueError): history.build(s,self.head)

    def test_tampered_history(self):
        self.add()
        with self.open() as s:
            s.db.execute('UPDATE generations SET payload=? WHERE seq=0',(b'{}',))
            with self.assertRaises(ValueError): s.status(self.head)
        with self.assertRaises(ValueError): self.open(read_only=True)

    def test_csv_reproducible(self):
        self.add(); h=self.history(); raw=history.csv_bytes(h,h['sha256'])
        self.assertEqual(raw,history.csv_bytes(self.history(),h['sha256']))
        rows=list(csv.DictReader(io.StringIO(raw.decode('ascii')))); self.assertEqual(len(rows),108)
        self.assertEqual(sum(r['rf_documentary_candidate']=='ND' for r in rows),107)
        with self.assertRaises(ValueError): history.csv_bytes(h,'0'*64)

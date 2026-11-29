import copy
from fractions import Fraction as F
import hashlib
import os
import unittest
from ardrec.experiments import r414_reviewed_risk as m

# Isolated contract fixtures only, never experimental records.
RAW = b'fixture-review-support'
PIN = hashlib.sha256(RAW).hexdigest()


def material(complete=False):
    rows=[]
    for proto in ('SSH','FTP','SMB'):
        for n in range(1,19):
            rows.append(dict(slot_id=f'{proto}-{n:02d}',protocol=proto,
                main_file_sha256=hashlib.sha256(proto.encode()).hexdigest(),
                configuration_scope='OBSERVED_MAIN_FILE_ONLY',baseline_closed=False,
                a6='ND',confirmed_rf=None,cn_candidate='0',
                ratings={'exposure':1,'probability':3 if complete else None,'impact':3 if complete else None},
                r0_candidate='1/3' if complete else None))
    d=dict(schema='ARDREC-R410-MATERIAL-I2-v1',p8='NO-GO',baseline_closed=0,records=rows)
    d['sha256']=m.digest(d);return d


def review(doc, **kw):
    return dict(slot_id='SSH-01', configuration_sha256=doc['records'][0]['main_file_sha256'],
        condition_id='DEFENSIVE-CONTROL',review_id='review-1',reviewer='reviewer-1',
        justification='Test fixture for contract validation',classification='POSITIVO_VALIDO',
        dimensions=[4,4,4,4],support_sha256=[PIN],**{}) | kw


def contribution(dims, a, b):
    return F(dims[0]+dims[1],8)*F(dims[2]+dims[3],8)


def preview(r0, cn, contrib, replacement, weights):
    r,c=F(r0),F(cn);e=max([F(0),*map(F,contrib)])
    value=r if not e else max(r,(r+e+c)/3)
    return {'hypothetical_rf':str(value),'confirmed_rf':None,'technical_truth_accredited':False,'sha256':'a'*64}


class Contract(unittest.TestCase):
    def run_eval(self, d, rs=(), support=lambda _:RAW):
        math=None if os.environ.get('ARDREC_TEST_NATIVE')=='1' else (contribution,preview,lambda _:True)
        return m.evaluate(d,d['sha256'],list(rs),support,math=math)
    def first(self, r):return next(x for x in r['records'] if x['slot_id']=='SSH-01')
    def test_real_shape_missing(self):
        r=self.run_eval(material());self.assertEqual((r['point_count'],len(r['records'])),(0,54));self.assertEqual(r['a6'],'ND')
    def test_no_evidence_even_complete(self):self.assertEqual(self.run_eval(material(True))['point_count'],0)
    def test_review_before_baseline(self):
        d=material();r=self.run_eval(d,[review(d)]);self.assertEqual(r['support_bytes_verified'],1);self.assertEqual(self.first(r)['pending'],['BASELINE_INCOMPLETE'])
    def test_point(self):
        d=material(True);r=self.run_eval(d,[review(d)]);self.assertEqual(self.first(r)['rf_documentary_candidate'],'4/9');self.assertIsNone(r['confirmed_rf'])
    def test_dedup(self):
        d=material(True);r=self.run_eval(d,[review(d),review(d,review_id='review-2')]);self.assertEqual(len(self.first(r)['active_reviewed_profiles']),1)
    def test_conflict(self):
        d=material(True);r=self.run_eval(d,[review(d),review(d,review_id='review-2',dimensions=[0,0,4,4],classification='NEGATIVO_VALIDO')]);self.assertIsNone(self.first(r)['rf_documentary_candidate'])
    def test_unresolved(self):
        d=material(True);r=self.run_eval(d,[review(d,classification='INCONCLUSO',dimensions=None)]);self.assertIsNone(self.first(r)['rf_documentary_candidate'])
    def test_bad_support(self):
        d=material();self.assertRaises(ValueError,self.run_eval,d,[review(d)],lambda _:b'changed')
    def test_bad_binding(self):
        d=material();self.assertRaises(ValueError,self.run_eval,d,[review(d,configuration_sha256='0'*64)])
    def test_reuse(self):
        d=material();self.assertRaises(ValueError,self.run_eval,d,[review(d),review(d,review_id='review-2',condition_id='other')])
    def test_duplicate(self):
        d=material();self.assertRaises(ValueError,self.run_eval,d,[review(d),review(d)])
    def test_negative_no_reduction(self):
        d=material(True);r=self.run_eval(d,[review(d,classification='NEGATIVO_VALIDO',dimensions=[0,0,4,4])]);self.assertEqual(self.first(r)['rf_documentary_candidate'],'1/3')
    def test_tamper(self):
        d=material();d['records'][0]['ratings']['exposure']=5;self.assertRaises(ValueError,self.run_eval,d)
    def test_static_material_rejected(self):
        d=material();self.assertRaises(ValueError,self.run_eval,d,[review(d,support_sha256=[d['records'][0]['main_file_sha256']])])

if __name__=='__main__':unittest.main(verbosity=2)

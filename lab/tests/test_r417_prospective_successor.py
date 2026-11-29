import copy, os, tempfile, unittest
from pathlib import Path
from ardrec.experiments import r414_reviewed_risk as risk
from ardrec.experiments.r415_documentary_session import Session
from ardrec.experiments import r417_prospective_successor as m
from fractions import Fraction as F

def fixture():
    rows=[]
    for p in ('SSH','FTP','SMB'):
        for i in range(1,19):
            rows.append(dict(slot_id=f'{p}-{i:02d}',protocol=p,main_file_sha256=risk.digest(p),configuration_scope='OBSERVED_MAIN_FILE_ONLY',baseline_closed=False,a6='ND',confirmed_rf=None,cn_candidate='0',ratings=dict(exposure=1,probability=None,impact=None),r0_candidate=None,r0_domain_lower='0',r0_domain_upper='2/3'))
    return seal(dict(schema='ARDREC-R410-MATERIAL-I2-v1',p8='NO-GO',baseline_closed=0,records=rows,review_count=54,r0_candidates=0))
def seal(d):
    d.pop('sha256',None); d['sha256']=risk.digest(d); return d

def complete(d):
    n=copy.deepcopy(d);r=n['records'][0];r['ratings'].update(probability=2,impact=3);r.update(r0_candidate='1/4',r0_domain_lower='1/4',r0_domain_upper='1/4');n.update(review_count=56,r0_candidates=1);return seal(n)

# No observation or risk point is generated in these tests. Native math
# is imported in Prometheus; the local fixture fails if asked to compute.
def unused(*args):raise AssertionError('Unexpected dynamic calculation')

class Tests(unittest.TestCase):
    def setUp(self):
        self.a=fixture();self.b=complete(self.a);self.math=None if os.environ.get('ARDREC_TEST_NATIVE')=='1' else (unused,unused,unused)
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.root=Path(self.tmp.name);self.old=self.root/'old';self.new=self.root/'new';self.old.mkdir(mode=0o700);self.new.mkdir(mode=0o700)
    def check(self,a=None,b=None):
        a=self.a if a is None else a;b=self.b if b is None else b;return m.check(a,a['sha256'],b,b['sha256'],math=self.math)
    def test_noop(self):self.assertEqual(self.check(b=self.a)['status'],'NO_CHANGE')
    def test_completion(self):self.assertEqual(len(self.check()['new_ratings']),2)
    def test_tamper(self):
        self.b['review_count']=999
        with self.assertRaises(ValueError):self.check()
    def test_frozen_context(self):
        self.b['records'][0]['cn_candidate']='1/4';seal(self.b)
        with self.assertRaises(ValueError):self.check()
    def test_exposure_change(self):
        self.b['records'][0]['ratings']['exposure']=2;self.b['records'][0].update(r0_candidate='1/3',r0_domain_lower='1/3',r0_domain_upper='1/3');seal(self.b)
        with self.assertRaises(ValueError):self.check()
    def test_domain(self):
        self.b['records'][0]['r0_domain_upper']='1';seal(self.b)
        with self.assertRaises(ValueError):self.check()
    def test_counter(self):
        self.b['review_count']=55;seal(self.b)
        with self.assertRaises(ValueError):self.check()
    def test_migrate(self):
        with Session(self.old,self.a,self.a['sha256'],create=True,math=self.math) as s:
            old=s.replay();r=m.migrate(s,old['sha256'],self.b,self.b['sha256'],self.new);self.assertEqual(s.status(old['sha256']),old)
        with Session(self.new,self.b,self.b['sha256'],math=self.math,excluded=r['exclusions']) as s:
            new=s.status(r['new_session_sha256']);self.assertEqual(new['report']['point_count'],0);self.assertEqual(new['report']['review_count'],0)
        risk.verify_seal(r,r['sha256'])
    def test_stale(self):
        with Session(self.old,self.a,self.a['sha256'],create=True,math=self.math) as s:
            with self.assertRaises(ValueError):m.migrate(s,'0'*64,self.b,self.b['sha256'],self.new)
        self.assertFalse(any(self.new.iterdir()))
    def test_noop_no_write(self):
        with Session(self.old,self.a,self.a['sha256'],create=True,math=self.math) as s:
            with self.assertRaises(ValueError):m.migrate(s,s.replay()['sha256'],self.a,self.a['sha256'],self.new)
        self.assertFalse(any(self.new.iterdir()))
    def test_observations_block_migration(self):
        import hashlib
        raw=b"contract-only observation"; h=hashlib.sha256(raw).hexdigest()
        row=dict(slot_id="SSH-01",configuration_sha256=self.a["records"][0]["main_file_sha256"],condition_id="condition-1",review_id="review-1",reviewer="reviewer-1",justification="Contract fixture for unresolved review",classification="INCONCLUSO",dimensions=None,support_sha256=[h])
        with Session(self.old,self.a,self.a["sha256"],create=True,math=self.math) as s:
            head=s.append(s.replay()["sha256"],[row],{h:raw})["sha256"]
            with self.assertRaisesRegex(ValueError,"OBSERVATIONS_ALREADY_RECORDED"):m.migrate(s,head,self.b,self.b["sha256"],self.new)
        self.assertFalse(any(self.new.iterdir()))
    def test_nonempty(self):
        (self.new/'sentinel').write_text('unchanged')
        with Session(self.old,self.a,self.a['sha256'],create=True,math=self.math) as s:
            with self.assertRaises(ValueError):m.migrate(s,s.replay()['sha256'],self.b,self.b['sha256'],self.new)
        self.assertEqual((self.new/'sentinel').read_text(),'unchanged')
if __name__=='__main__':unittest.main(verbosity=2)

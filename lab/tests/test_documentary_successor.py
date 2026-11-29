"""Native end-to-end software fixtures; never experimental data."""
import copy
import tempfile
import unittest
from pathlib import Path
from ardrec.experiments import documentary_successor as bridge
from ardrec.experiments import documentary_readiness as readiness
from ardrec.experiments import documentary_reconciliation as recon
from ardrec.experiments import documentary_cycle as cycle
from ardrec.experiments import r406_admin_inventory as inv
from ardrec.experiments import r407_study_console as console
from ardrec.experiments import r408_reconciliation as binding
from ardrec.experiments import r410_material_i2 as materializer
from ardrec.experiments import r415_documentary_session as durable
from ardrec.experiments import r417_prospective_successor as successor
from ardrec.experiments.initial_assessment import compute
import test_r410_material_i2 as fixture


class SuccessorTests(unittest.TestCase):
    def setUp(self):
        f=fixture.Tests();f.setUp()
        self.inventory=f.inventory;self.matrix=f.matrix;self.materials=f.materials
        self.old_reviews=f.reviews
        self.old_rows,self.old,self.old_supports=materializer.build(self.inventory,self.matrix,self.old_reviews,compute,set(),self.materials)
        self.new_reviews=self.old_reviews+[console.make_review(self.inventory,self.inventory['rows'][0],d,3,'Synthetic software fixture only','fixture-reviewer',('fixture '+d).encode()) for d in ('probability','impact')]
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name).resolve();self.prev=self.root/'old';self.next=self.root/'new'
        self.prev.mkdir(mode=0o700);self.next.mkdir(mode=0o700)

    def reconstruct(self,reviews=None):
        return bridge.reconstruct(self.inventory,self.matrix,self.new_reviews if reviews is None else reviews,compute,set(),self.materials,self.old,self.old_rows)

    def test_noop(self):
        plan,rows,report,_,_=self.reconstruct(self.old_reviews)
        self.assertEqual(plan['status'],'NO_CHANGE');self.assertEqual(report,self.old);self.assertEqual(rows,self.old_rows)

    def test_native_reconciliation_change(self):
        plan,_,new,_,binds=self.reconstruct()
        self.assertNotEqual(new['reconciliation_sha256'],self.old['reconciliation_sha256'])
        self.assertEqual(len(plan['new_ratings']),2);self.assertEqual(new['records'][0]['r0_candidate'],'1/3')
        self.assertEqual(plan['r0_candidates'],1)
        with self.assertRaises(ValueError):successor.check(self.old,self.old['sha256'],new,new['sha256'])
        self.assertEqual(successor.check(self.old,self.old['sha256'],new,new['sha256'],reconciliations=binds),plan)

    def test_missing_prior_review(self):
        with self.assertRaises(ValueError):self.reconstruct(self.new_reviews[1:])

    def test_rewritten_review_same_ordinal(self):
        reviews=list(self.new_reviews);r=reviews[0]
        reviews[0]=console.make_review(self.inventory,self.inventory['rows'][0],'exposure',1,'Rewritten fixture justification','fixture-reviewer',b'replaced fixture')
        self.assertEqual(reviews[0]['ordinal'],r['ordinal'])
        with self.assertRaises(ValueError):self.reconstruct(reviews)

    def test_binding_tamper(self):
        _,_,new,_,binds=self.reconstruct();bad=copy.deepcopy(binds[1]);bad['review_count']+=1
        with self.assertRaises(ValueError):successor.check(self.old,self.old['sha256'],new,new['sha256'],reconciliations=(binds[0],bad))

    def test_native_positive_cycle_and_conflict(self):
        _,_,new,supports,binds=self.reconstruct()
        with durable.Session(self.prev,self.old,self.old['sha256'],create=True,excluded=self.old_supports) as st:
            oldhead=st.replay()['sha256']
        prev_bytes=(self.prev/'session.sqlite3').read_bytes()
        with durable.Session(self.prev,self.old,self.old['sha256'],excluded=None,read_only=True) as st:
            receipt=successor.migrate(st,oldhead,new,new['sha256'],self.next,additional_exclusions=supports,reconciliations=binds)
        self.assertEqual((self.prev/'session.sqlite3').read_bytes(),prev_bytes)
        a=readiness.build(new,new['sha256'],supports.__getitem__)
        raw=b'isolated synthetic analytical fixture';h=inv.sha(raw)
        review=dict(slot_id='SSH-01',configuration_sha256=new['records'][0]['main_file_sha256'],condition_id='FIXTURE',review_id='fixture-1',reviewer='fixture',justification='Synthetic software fixture only',classification='POSITIVO_VALIDO',dimensions=[4,4,4,4],support_sha256=[h])
        with durable.Session(self.next,new,new['sha256'],excluded=receipt['exclusions']) as st:
            start=st.status(receipt['new_session_sha256']);self.assertEqual(start['report']['point_count'],0)
            with self.assertRaises(ValueError):st.append(start['sha256'],[dict(review,support_sha256=[next(iter(supports))])],{})
            self.assertEqual(st.status(start['sha256']),start)
            current=st.append(start['sha256'],[review],{h:raw})
            b=recon.reconcile(a,a['sha256'],new,current,current['sha256'],set(supports))
            out=cycle.compose(a,a['sha256'],b,b['sha256']);self.assertEqual(out['rows'][0]['rf_documentary_candidate'],'4/9')
            self.assertIsNone(out['confirmed_rf']);self.assertEqual(out['p8'],'NO-GO');self.assertIsNone(out['transition'])
            conflict=st.append(current['sha256'],[dict(review,review_id='fixture-2',classification='NEGATIVO_VALIDO',dimensions=[0,0,4,4])],{})
            b=recon.reconcile(a,a['sha256'],new,conflict,conflict['sha256'],set(supports))
            self.assertIsNone(cycle.compose(a,a['sha256'],b,b['sha256'])['rows'][0]['rf_documentary_candidate'])
        with durable.Session(self.next,new,new['sha256'],excluded=None,read_only=True) as st:
            self.assertEqual(st.status(conflict['sha256']),conflict)

    def test_publish_incomplete_denied(self):
        from types import SimpleNamespace
        out=dict(sha256='a'*64,status='CANDIDATE_CHANGE',reviews=56,r0_candidates=1)
        with self.assertRaisesRegex(ValueError,'COMPLETE_EXPECTED_PLAN_REQUIRED'):
            bridge.publish(SimpleNamespace(expected_plan_sha256='a'*64),(out,None,None,None,None,None))

if __name__=='__main__':unittest.main(verbosity=2)

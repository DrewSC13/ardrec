import os, unittest, copy
from ardrec.experiments import r414_reviewed_risk as risk
from ardrec.experiments import r416_documentary_dashboard as dash

def seal(doc):
    doc.pop('sha256',None); doc['sha256']=risk.digest(doc); return doc

class ClosureFixture:
    FACTS=('evidence_current','contradiction_free','maximum_demonstration','complete_coverage','no_executable_cases','no_potential_cases','no_pending_work','no_larger_case','precedence_resolved','attempt_reconciled','safety_clear')
    @classmethod
    def evaluate(cls, **kw):
        assert kw==dict(facts={x:'ND' for x in cls.FACTS},history=[],executions=None,budget=None,phase='PENDIENTE')
        return dict(criteria={'ES':'ND','SA':'ND','CV':'FALSO','LE':'ND'},ordinary_gate='ND',candidate_transition=None,applied_transition=None,operational_authority=False,published_generation=None,window={'computable_updates':0})
    @staticmethod
    def verify(doc): return True

class TestDashboard(unittest.TestCase):
    def setUp(self):
        self.closure=None if os.environ.get('ARDREC_TEST_NATIVE')=='1' else ClosureFixture
        material=[]; report=[]; static=[]
        for p in dash.PROTOCOLS:
            for i in range(1,19):
                slot=f'{p}-{i:02d}'; h=risk.digest(p)
                material.append(dict(slot_id=slot,protocol=p,main_file_sha256=h,ratings=dict(exposure=1,probability=None,impact=None)))
                static.append(dict(slot_id=slot,protocol=p,main_file_sha256=h))
                report.append(dict(slot_id=slot,configuration_sha256=h,r0_candidate=None,cn_candidate='0',pending=['BASELINE_INCOMPLETE','NO_REVIEWED_OBSERVATIONS'],active_reviewed_profiles=[],rf_documentary_candidate=None,confirmed_rf=None,a6='ND',a9='NOT_PUBLISHED'))
        self.material=seal(dict(records=material));self.static=seal(dict(unit_bindings=static))
        self.report=seal(dict(material_sha256=self.material['sha256'],records=report,a6='ND',a9='NOT_PUBLISHED',confirmed_rf=None,technical_truth_accredited=False,p8='NO-GO',review_count=0,support_bytes_verified=0))
        self.session=seal(dict(material_sha256=self.material['sha256'],report=self.report,scope='DOCUMENTARY_SESSION_ONLY',generation=0,a9='NOT_PUBLISHED',p8='NO-GO'))
    def build(self):return dash.build(self.session,self.session['sha256'],self.material,self.static,closure=self.closure)
    def test_units(self): self.assertEqual(len(self.build()['rows']),54)
    def test_native_a8(self):
        d=self.build();self.assertEqual(d['closure']['criteria'],{'ES':'ND','SA':'ND','CV':'FALSO','LE':'ND'}); self.assertEqual(d['closure']['window']['computable_updates'],0)
    def test_filter(self): self.assertIn('UNITS_DISPLAYED=18',dash.render(self.build(),protocol='SMB'))
    def test_slot(self): self.assertIn('PENDIENTES=BASELINE_INCOMPLETE',dash.render(self.build(),slot='FTP-01'))
    def test_empty_filter(self):
        with self.assertRaises(ValueError): dash.render(self.build(),protocol='SSH',slot='FTP-01')
    def test_tamper(self):
        self.session['generation']=1
        with self.assertRaises(ValueError):self.build()
    def test_binding(self):
        self.static['unit_bindings'][0]['main_file_sha256']='0'*64;seal(self.static)
        with self.assertRaises(ValueError):self.build()
    def test_no_promotion(self):
        self.report['confirmed_rf']='1';seal(self.report);seal(self.session)
        with self.assertRaises(ValueError):self.build()
    def test_candidate_not_sample(self):
        self.report['records'][0]['rf_documentary_candidate']='1/4';seal(self.report);seal(self.session)
        self.assertEqual(self.build()['closure']['window']['computable_updates'],0)
    def test_determinism(self):self.assertEqual(self.build(),self.build())

if __name__=='__main__':unittest.main(verbosity=2)

import unittest
from copy import deepcopy
from fractions import Fraction
from ardrec.experiments import r406_admin_inventory as inv
from ardrec.experiments import r407_study_console as console
from ardrec.experiments import r408_reconciliation as m


def compute(x,p,i,c):
    q=sorted(c)
    return {'normalized_criticality':str(Fraction(max(q[1],q[2]-1)-1,4)), 'initial_risk':str(Fraction(x+p+i-3,12))}


def fixture():
    a=[]; b=[]
    for n, uid in enumerate(inv.SLOTS):
        h=lambda k:inv.sha((uid+k).encode()); proto=uid[:3]
        a.append(dict(slot_id=uid,protocol=proto,observed_configuration_file_sha256=h('config'),original_configuration_sha256=h('config' if proto=='SSH' else 'old'),source_receipt_file_sha256=h('receipt'),candidate_family=proto+'-T01',variant_draft=None,package_version='test',configuration_kind='TEST',candidate_normalized_criticality='0',administrative_service_observed=True,shutdown_verified=True,effective_experimental_identity_admitted=False,a6='ND'))
        b.append(dict(slot_id=uid,protocol=proto,candidate_family=proto+'-T01',configuration_sha256='' if n<18 else h('config') if n<36 else h('old'),**{d+'_'+k:'' for d in console.DIMENSIONS for k in ('ordinal','support_sha256','justification')},**{d+'_'+k:v for d in console.CONTEXT for k,v in [('ordinal','1'),('support_sha256',h('context')),('justification','unit test only')]}))
    return inv.seal({'schema':inv.SCHEMA,'rows':a,'p8':'NO-GO','baseline_closed':0}),b


class Tests(unittest.TestCase):
    def setUp(self):self.i,self.b=fixture()
    def project(self,r=(),forbidden=()):return m.project(self.i,self.b,list(r),compute,set(forbidden))
    def rev(self,d='exposure',v=1):return console.make_review(self.i,self.i['rows'][0],d,v,'test review justification','test reviewer',b'unit test bytes')
    def test_three_statuses(self):self.assertEqual(self.project()[1]['counts'],{'UNRECORDED':18,'MATCH':18,'DIFFERENT':18})
    def test_immutable(self):old=deepcopy(self.b);rows,report,_=self.project();self.assertEqual(old,self.b);self.assertEqual([r['configuration_sha256'] for r in rows],['']*18+[r['observed_configuration_file_sha256'] for r in self.i['rows'][18:36]]+['']*18);self.assertFalse(any(r['full_effective_configuration_attested'] for r in report['bindings']))
    def test_main_file_pins_separate(self):
        rows,rep,_=self.project();self.assertEqual([r['observed_main_file_sha256'] for r in rep['bindings']],[r['observed_configuration_file_sha256'] for r in self.i['rows']]);self.assertEqual(sum(bool(r['configuration_sha256']) for r in rows),18)
    def test_no_reviews(self):rows,report,s=self.project();self.assertEqual((report['r0_candidates'],report['baseline_closed'],report['a6'],s),(0,0,'ND',{}))
    def test_partial(self):rows,report,s=self.project([self.rev()]);self.assertEqual(rows[0]['exposure_ordinal'],'1');self.assertEqual(report['r0_candidates'],0);self.assertEqual(len(s),1)
    def test_complete(self):rows,report,s=self.project([self.rev('exposure',1),self.rev('probability',3),self.rev('impact',4)]);self.assertEqual(report['bindings'][0]['r0_candidate'],'5/12');self.assertEqual(report['r0_candidates'],1);self.assertIsNone(report['confirmed_rf'])
    def test_forbidden(self):r=self.rev();self.assertRaises(ValueError,self.project,[r],[r['support_sha256']])
    def test_duplicate(self):r=self.rev();self.assertRaises(ValueError,self.project,[r,r])
    def test_wrong_config(self):r=self.rev();r.pop('sha256');r['configuration_sha256']='f'*64;self.assertRaises(ValueError,self.project,[inv.seal(r)])
    def test_historical_technical(self):self.b[0]['exposure_ordinal']='2';self.assertRaises(ValueError,self.project)
    def test_design_drift(self):self.b[0]['candidate_family']='SSH-T02';self.assertRaises(ValueError,self.project)
    def test_invalidate(self):self.b[0]['static_estimate']='1/2';self.b[0]['scope_authorization_sha256']='e'*64;rows,rep,_=self.project();self.assertEqual(rows[0]['static_estimate'],'');self.assertEqual(rep['bindings'][0]['invalidated_candidate_fields']['static_estimate'],'1/2');self.assertEqual(self.b[0]['static_estimate'],'1/2')
    def test_replay(self):self.assertEqual(self.project(),self.project())
    def test_seal(self):self.i['rows'][0]['protocol']='SMB';self.assertRaises(ValueError,self.project)

class NativeIntegration(unittest.TestCase):
    def test_native_material_contract(self):
        from ardrec.experiments import r395_baseline_batch as native, matrix_batch as batch
        from ardrec.experiments.initial_assessment import compute as actual_compute
        from ardrec.coordination import r394_dev_registry as dev
        inventory, rows = fixture()
        raw=b'unit test context support'; pin=inv.sha(raw)
        matrix=[]
        for row in rows:
            item={k:'' for k in batch.FIELDS};item.update(row);item['configuration_sha256']=''
            for dim in console.CONTEXT:
                item[dim+'_support_sha256']=pin
                item[dim+'_justification']='unit test context only'
            matrix.append(item)
        registry=dev.seal({'schema':dev.SCHEMA,'scope':'RETAINED_DEV_EVIDENCE_AND_MODEL_SEPARATE','operational_dispatch':False,'a6':'ND','confirmed_rf':None,'a9':'NOT_PUBLISHED','p8':'NO-GO','supports':[{'sha256':inv.sha(('dev'+str(i)).encode())} for i in range(15)],'readiness':{'experimental_observations_admitted':0,'paired_observations_available':0}})
        projected, binding, supports=m.project(inventory,matrix,[],actual_compute,set())
        data=native.encode(projected,batch.FIELDS)
        def read(ref):
            if ref!=pin: raise FileNotFoundError(ref)
            return raw
        result,_,retained=native.evaluate(data,native.sha(data),registry,registry['sha256'],read)
        self.assertEqual(result['missing_supports'],[])
        self.assertEqual(retained,{pin:raw})
        self.assertEqual(result['mathematical_previews'],0)
        self.assertEqual(len(binding['bindings']),54)
        self.assertTrue(all(not x['configuration_sha256'] for x in projected))

if __name__=='__main__':unittest.main()

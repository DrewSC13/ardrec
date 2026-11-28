import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from fractions import Fraction
from ardrec.experiments import r407_study_console as m
from ardrec.experiments import r406_admin_inventory as inv

def compute(x,p,i,c):
    q=sorted(c);return {'normalized_criticality':str(Fraction(max(q[1],q[2]-1)-1,4)),'initial_risk':str(Fraction(x+p+i-3,12))}

def fixture():
    a=[];b=[]
    for uid in inv.SLOTS:
        h=lambda k:inv.sha((uid+k).encode());p=uid[:3]
        a.append(dict(slot_id=uid,protocol=p,observed_configuration_file_sha256=h('config'),original_configuration_sha256=h('config' if p=='SSH' else 'old'),source_receipt_file_sha256=h('receipt'),candidate_family=p+'-T01',variant_draft=None,package_version='test',configuration_kind='TEST',candidate_normalized_criticality='0',administrative_service_observed=True,shutdown_verified=True,effective_experimental_identity_admitted=False,a6='ND'))
        b.append({'slot_id':uid,'protocol':p,'configuration_sha256':a[-1]['original_configuration_sha256'],**{d+'_'+k:v for d in m.CONTEXT for k,v in [('ordinal','1'),('support_sha256',h('context')),('justification','unit test only')]}})
    return inv.seal({'schema':inv.SCHEMA,'rows':a,'p8':'NO-GO','baseline_closed':0}),b,{'planned_slots':54,'context_ordinals_present':162,'technical_ordinals_present':0,'baseline_closed':0,'missing_supports':[]}

class Tests(unittest.TestCase):
    def setUp(self):self.i,self.b,self.n=fixture();self.row=self.i['rows'][0]
    def rev(self,d='exposure',v=1):return m.make_review(self.i,self.row,d,v,'review fixture only','test reviewer',b'test material')
    def build(self,r):return m.build(self.i,self.b,r,compute,set())
    def test_sources(self):self.assertTrue(m.validate_sources(self.i,self.b,self.n))
    def test_unknown(self):r=self.build([]);self.assertEqual(r['review_count'],0);self.assertTrue(all(x['r0_candidate'] is None for x in r['rows']))
    def test_config_revision(self):r=self.build([]);self.assertEqual(sum(not x['matrix_configuration_matches'] for x in r['rows']),36)
    def test_partial(self):r=self.build([self.rev()]);self.assertEqual(r['review_count'],1);self.assertIsNone(r['rows'][0]['r0_candidate'])
    def test_complete(self):r=self.build([self.rev('exposure',1),self.rev('probability',3),self.rev('impact',4)]);self.assertEqual(r['rows'][0]['r0_candidate'],'5/12');self.assertIsNone(r['rows'][0]['r0_confirmed']);self.assertEqual(r['p8'],'NO-GO')
    def test_duplicate(self):self.assertRaises(ValueError,self.build,[self.rev(),self.rev()])
    def test_drift(self):d=self.rev();d['configuration_sha256']='a'*64;d.pop('sha256');self.assertRaises(ValueError,self.build,[inv.seal(d)])
    def test_support_tamper(self):d=self.rev();d['support_base64']='AAAA';d.pop('sha256');self.assertRaises(ValueError,self.build,[inv.seal(d)])
    def test_invalid_ordinal(self):self.assertRaises(ValueError,self.rev,'exposure',0)
    def test_dev_reuse(self):d=self.rev();self.assertRaises(ValueError,m.build,self.i,self.b,[d],compute,{d['support_sha256']})
    def test_write(self):
        with TemporaryDirectory() as t:
            p=Path(t)/'reviews';p.mkdir(mode=0o700);d=self.rev();m.write_record(p,d);self.assertEqual(m.read_records(p),[d]);self.assertRaises(ValueError,m.write_record,p,d)
    def test_scope(self):self.n['technical_ordinals_present']=1;self.assertRaises(ValueError,m.validate_sources,self.i,self.b,self.n)
    def test_view(self):self.assertIn('SSH-01',m.render(self.build([]),slot='SSH-01'));self.assertNotIn('SSH-02',m.render(self.build([]),slot='SSH-01'))
if __name__=='__main__':unittest.main()

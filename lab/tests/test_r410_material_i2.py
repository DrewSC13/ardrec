import unittest
from fractions import Fraction
from ardrec.experiments import r410_material_i2 as m
from ardrec.experiments import r406_admin_inventory as inv
from ardrec.experiments import r407_study_console as con

class Tests(unittest.TestCase):
    def setUp(self):
        self.rows=[];self.matrix=[];self.materials={};self.reviews=[]
        self.compute=lambda x,p,i,c:{'initial_risk':str(Fraction(x+p+i-3,12)),'normalized_criticality':str(Fraction(max(sorted(c)[1],max(c)-1)-1,4))}
        for uid in inv.SLOTS:
            p=uid[:3];raw=('test-main-'+p).encode();pin=inv.sha(raw);self.materials[pin]=raw
            self.rows.append(dict(slot_id=uid,protocol=p,candidate_family=p+'-T01',variant_draft=None,package_version='test',configuration_kind='TEST',candidate_normalized_criticality='0',observed_configuration_file_sha256=pin,original_configuration_sha256=inv.sha(b'original'),source_receipt_file_sha256=inv.sha(uid.encode()),administrative_service_observed=True,shutdown_verified=True,effective_experimental_identity_admitted=False,a6='ND'))
            self.matrix.append(dict(slot_id=uid,protocol=p,candidate_family=p+'-T01',configuration_sha256=inv.sha(b'historical'),preregistration_sha256=inv.sha(b'old'),**{d+'_'+k:'' for d in con.DIMENSIONS for k in ('ordinal','support_sha256','justification')},**{d+'_ordinal':'1' for d in con.CONTEXT}))
        self.inventory=inv.seal(dict(schema=inv.SCHEMA,rows=self.rows,p8='NO-GO',baseline_closed=0))
        self.reviews=[con.make_review(self.inventory,r,'exposure',1,'test scope justification','test operator',('test evidence '+r['slot_id']).encode()) for r in self.rows]
    def build(self):return m.build(self.inventory,self.matrix,self.reviews,self.compute,set(),self.materials)
    def test_refs(self):
        rows,r,raw=self.build();self.assertEqual(r['main_file_material_references'],54);self.assertEqual(r['unique_main_file_materials'],3);self.assertTrue(all(x['configuration_sha256'] in raw for x in rows));self.assertEqual(len(raw),57)
    def test_bounds(self):
        _,r,_=self.build();self.assertTrue(all(x['r0_domain_lower']=='0' and x['r0_domain_upper']=='2/3' and x['r0_candidate'] is None for x in r['records']))
    def test_no_admission(self):
        _,r,_=self.build();self.assertEqual(r['baseline_closed'],0);self.assertEqual(r['a6'],'ND');self.assertEqual(r['p8'],'NO-GO')
    def test_missing(self):self.materials.pop(next(iter(self.materials)));self.assertRaisesRegex(ValueError,'MATERIAL_COVERAGE',self.build)
    def test_altered(self):self.materials[next(iter(self.materials))]=b'changed';self.assertRaisesRegex(ValueError,'MATERIAL_INVALID',self.build)
    def test_preservation(self):
        rows,_,_=self.build();self.assertTrue(all(r['preregistration_sha256']=='' for r in rows));self.assertTrue(all(r['preregistration_sha256'] for r in self.matrix))
    def test_replay(self):self.assertEqual(self.build(),self.build())
    def test_complete(self):
        for d,v in [('probability',3),('impact',4)]:self.reviews.append(con.make_review(self.inventory,self.rows[0],d,v,'test technical justification','test reviewer',d.encode()))
        _,r,_=self.build();first=r['records'][0];self.assertEqual(first['r0_candidate'],'5/12');self.assertEqual(first['r0_domain_lower'],first['r0_domain_upper'])
    def test_representative(self):self.assertEqual({r['slot_id'] for r in m.representatives(self.inventory).values()},{'SSH-01','FTP-01','SMB-01'})
    def test_forbidden(self):self.assertRaisesRegex(ValueError,'MATERIAL_INVALID',m.build,self.inventory,self.matrix,self.reviews,self.compute,{next(iter(self.materials))},self.materials)
    def test_no_synthetic_rows(self):
        self.rows[0]['effective_experimental_identity_admitted']=True;self.inventory=inv.seal({k:v for k,v in self.inventory.items() if k!='sha256'});self.assertRaisesRegex(ValueError,'OBSERVED_SCOPE',self.build)
if __name__=='__main__':unittest.main()

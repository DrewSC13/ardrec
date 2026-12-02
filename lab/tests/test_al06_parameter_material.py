"""Private synthetic material and durable journal fixtures only."""
from copy import deepcopy
from hashlib import sha256
import unittest

from ardrec.analytics.exact_preview import digest
from ardrec.coordination import native_parameter_material as engine
from ardrec.evidence import native_evidence_provenance as provenance
from ardrec.evidence import native_support_integrity as material
import test_al06_reconciled_provenance as fixtures


class ParameterMaterialTests(unittest.TestCase):
    def prepare(self, mode='reconciled'):
        f = fixtures.ReconciledProvenanceTests(); self.addCleanup(f.doCleanups)
        native, kw, *_ = f.prepare(mode)
        p = provenance.build(native.path, **kw)
        root = native.root/'parameter-material'; root.mkdir(mode=0o700)
        support_root = native.root/'supports'; support_root.mkdir(mode=0o700)
        raw = b'synthetic support'; h = sha256(raw).hexdigest()
        file = support_root/(h+'.bin'); file.write_bytes(raw); file.chmod(0o600)
        expected = material.expected_supports(p)
        sm = {'schema': material.MANIFEST_SCHEMA, 'provenance_sha256':p['sha256'],
              'entries': [{**v, 'support_sha256':h, 'byte_count':len(raw)} for v in expected.values()]}
        s = material.build(native.path, support_root=support_root, manifest=sm,
                           expected_manifest_sha256=digest(sm), provenance_kwargs=kw)
        c = kw['catalog']; _, bindings = provenance.validate_catalog(c, p['catalog_sha256'])
        rows = []
        for r in p['attempts']:
            if not r['documentary_link_verified']: continue
            b = bindings[(r['service_scenario_id'], r['derived_case_id'])]
            d = self.put(root,b'synthetic parameter descriptor')
            rows.append({'attempt_id':r['attempt_id'], 'native_provenance_row_sha256':digest(r),
                'profile_reference':b['profile_reference'], 'declared_parameters_reference':b['parameters_reference'],
                'effective_parameters_reference':r['effective_parameters_reference'], 'declared':d, 'effective':deepcopy(d)})
        m = {'schema':engine.MANIFEST, **{k:p[k] for k in engine.CONTEXT},
             'provenance_sha256':p['sha256'], 'support_report_sha256':s['sha256'],
             'catalog_sha256':p['catalog_sha256'], 'entries':rows}
        return p,s,c,m,root

    @staticmethod
    def put(root, raw):
        h=sha256(raw).hexdigest(); f=root/(h+'.bin'); f.write_bytes(raw); f.chmod(0o600)
        return {'sha256':h,'byte_count':len(raw)}

    def evaluate(self, p,s,c,m,root):
        return engine._evaluate(p,s,c,m,digest(m),root)

    def test_reconciled_bytes_and_support(self):
        r=self.evaluate(*self.prepare()); a=r['attempts'][0]
        self.assertEqual(a['comparison'],'BYTE_IDENTICAL'); self.assertEqual(a['support_coverage'],'COMPLETE')
        self.assertEqual(r['parameter_pairs_verified'],1); self.assertFalse(r['effective_parameters_accredited'])
        self.assertEqual(a['physical_vigencia'],'ND'); self.assertIsNone(r['confirmed_rf'])

    def test_direct_bytes(self):
        r=self.evaluate(*self.prepare('direct')); self.assertEqual(r['parameter_pairs_verified'],1)

    def test_non_start(self):
        r=self.evaluate(*self.prepare('non_start')); self.assertEqual(r['attempts'],[])
        self.assertEqual(r['a6'],'ND')

    def test_pending(self):
        r=self.evaluate(*self.prepare('pending')); self.assertEqual(r['attempts'],[])

    def test_byte_difference_not_negative(self):
        p,s,c,m,root=self.prepare(); m['entries'][0]['effective']=self.put(root,b'other synthetic descriptor')
        a=self.evaluate(p,s,c,m,root)['attempts'][0]
        self.assertEqual(a['comparison'],'BYTE_DIFFERENT'); self.assertEqual(a['technical_classification'],'ND')

    def test_missing_descriptor(self):
        p,s,c,m,root=self.prepare(); m['entries'][0]['effective']={'sha256':'f'*64,'byte_count':3}
        a=self.evaluate(p,s,c,m,root)['attempts'][0]
        self.assertEqual(a['comparison'],'ND'); self.assertFalse(a['effective_bytes_verified'])

    def test_missing_entry(self):
        p,s,c,m,root=self.prepare(); m['entries']=[]
        self.assertEqual(self.evaluate(p,s,c,m,root)['parameter_pairs_verified'],0)

    def test_wrong_manifest_pin(self):
        p,s,c,m,root=self.prepare()
        with self.assertRaisesRegex(ValueError,'MANIFEST_PIN'): engine._evaluate(p,s,c,m,'0'*64,root)

    def test_wrong_reference(self):
        p,s,c,m,root=self.prepare(); m['entries'][0]['effective_parameters_reference']='OTHER'
        with self.assertRaisesRegex(ValueError,'REFERENCE'): self.evaluate(p,s,c,m,root)

    def test_wrong_receipt_pin(self):
        p,s,c,m,root=self.prepare(); m['entries'][0]['native_provenance_row_sha256']='0'*64
        with self.assertRaisesRegex(ValueError,'RECEIPT_PIN'): self.evaluate(p,s,c,m,root)

    def test_duplicate_entry(self):
        p,s,c,m,root=self.prepare(); m['entries'].append(deepcopy(m['entries'][0]))
        with self.assertRaisesRegex(ValueError,'ENTRY_BINDING'): self.evaluate(p,s,c,m,root)

    def test_corrupted_bytes(self):
        p,s,c,m,root=self.prepare(); d=m['entries'][0]['declared']; f=root/(d['sha256']+'.bin')
        f.write_bytes(b'x'*d['byte_count'])
        with self.assertRaisesRegex(ValueError,'SUPPORT_HASH_MISMATCH'): self.evaluate(p,s,c,m,root)

    def test_symlink_denied(self):
        p,s,c,m,root=self.prepare(); d=m['entries'][0]['declared']; f=root/(d['sha256']+'.bin')
        other=root/'other'; f.rename(other); f.symlink_to(other)
        with self.assertRaises(OSError): self.evaluate(p,s,c,m,root)

    def test_unverified_support_stays_absent(self):
        p,s,c,m,root=self.prepare(); s['supports'][0]['bytes_verified']=False
        s.pop('sha256'); s['sha256']=digest(s); m['support_report_sha256']=s['sha256']
        a=self.evaluate(p,s,c,m,root)['attempts'][0]
        self.assertEqual(a['support_coverage'],'ABSENT'); self.assertIsNone(a['confirmed_contribution'])

    def test_foreign_support_binding(self):
        p,s,c,m,root=self.prepare(); s['supports'][0]['condition_id']='OTHER'
        s.pop('sha256'); s['sha256']=digest(s); m['support_report_sha256']=s['sha256']
        with self.assertRaisesRegex(ValueError,'SUPPORT_BINDING'): self.evaluate(p,s,c,m,root)

    def test_native_empty_replay(self):
        import test_al06_native_risk_integration as risk
        f=risk.NativeRiskIntegrationTests(); self.addCleanup(f.doCleanups)
        n,before,kw=f.prepare(); sk=kw['lifecycle_kwargs']['chain_kwargs']['family_kwargs']['support_kwargs']
        p=provenance.build(n.path,**sk['provenance_kwargs']); s=material.build(n.path,**sk)
        root=n.root/'parameters'; root.mkdir(mode=0o700)
        m={'schema':engine.MANIFEST, **{k:p[k] for k in engine.CONTEXT},
           'provenance_sha256':p['sha256'],'support_report_sha256':s['sha256'],
           'catalog_sha256':p['catalog_sha256'],'entries':[]}
        args=dict(**kw,manifest=m,expected_manifest_sha256=digest(m),parameter_root=root)
        r=engine.build(n.path,**args)
        self.assertEqual(r['attempts'],[]); self.assertTrue(engine.verify(r,r['sha256'],n.path,**args))
        # Existing fixture tree covers native store/archive; no physical observations.
        self.assertEqual(before,n.tree())

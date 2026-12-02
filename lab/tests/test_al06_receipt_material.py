"""Real local byte reads and synthetic native journals; no service observation."""
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from ardrec.analytics.exact_preview import digest
from ardrec.coordination import native_receipt_material as engine
from ardrec.evidence import native_evidence_provenance as provenance
from ardrec.evidence import native_support_integrity as material
import test_al06_reconciled_provenance as fixtures
import test_persistence


class ReceiptMaterialTests(unittest.TestCase):
    def setUp(self):
        t = TemporaryDirectory(); self.addCleanup(t.cleanup)
        self.root = Path(t.name)
        self.s = self.root/'supports'; self.s.mkdir(mode=0o700)
        self.p = self.root/'parameters'; self.p.mkdir(mode=0o700)

    @staticmethod
    def put(root, raw):
        ref = engine.reference(raw); file = root/(ref[7:]+'.bin')
        file.write_bytes(raw); file.chmod(0o600)
        return ref

    def synthetic(self):
        d = self.put(self.p, b'descriptor'); e = self.put(self.p, b'effective')
        sup = self.put(self.s, b'bounded fixture bytes')
        c = {'schema': provenance.CATALOG_SCHEMA, 'record_id': 'R', 'execution_id': 'E',
             'configuration_sha256': 'a'*64, 'bindings': [{'service_scenario_id':'S',
             'derived_case_id':'C', 'condition_id':'COND', 'profile_reference':'PROFILE',
             'parameters_reference':d}]}
        a = {'service_scenario_id':'S','derived_case_id':'C','condition_id':'COND',
             'attempt_id':'A','request_sha256':'b'*64,'report_sha256':'c'*64,
             'incorporation_event':'EV','incorporation_generation':1,
             'effective_parameters_reference':e,'declared_support_references':[sup],
             'documentary_link_verified':True}
        src = {'catalog_sha256':digest(c),'attempts':[a],'technical_truth_accredited':False}
        src['sha256']=digest(src)
        return src,c

    @staticmethod
    def reseal(src, c):
        src['catalog_sha256']=digest(c); src.pop('sha256'); src['sha256']=digest(src)

    def inv(self, src, c):
        return engine._inventory(src,c,self.s,self.p)

    def native(self, mode='direct', content=False):
        f=fixtures.ReconciledProvenanceTests(); self.addCleanup(f.doCleanups)
        if content:
            result=deepcopy(test_persistence.FIXTURES['result_completed'])
            result['payload']['outcome']['supports']=[self.put(self.s,b'fixture support')]
            result['payload']['outcome']['effective_parameters_reference']=self.put(self.p,b'effective fixture')
            with patch.dict(test_persistence.FIXTURES, {'result_completed':result}):
                native,kw,*_=f.prepare(mode)
        else:
            native,kw,*_=f.prepare(mode)
        return native,dict(provenance_kwargs=kw,support_root=self.s,parameter_root=self.p)

    def test_reference_known_digest(self):
        self.assertEqual(engine.reference(b'abc'),'sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad')

    def test_material_manifests_from_content(self):
        src,c=self.synthetic(); sm,pe,status=self.inv(src,c)
        self.assertEqual(len(sm['entries']),1); self.assertEqual(len(pe),1)
        self.assertNotEqual(pe[0]['declared'],pe[0]['effective'])
        self.assertEqual({x['status'] for x in status},{'CONTENT_BYTES_VERIFIED'})

    def test_missing_support_no_mapping(self):
        src,c=self.synthetic(); next(self.s.iterdir()).unlink(); sm,pe,status=self.inv(src,c)
        self.assertEqual(sm['entries'],[]); self.assertEqual(len(pe),1)
        self.assertIn('CONTENT_FILE_MISSING',{x['status'] for x in status})

    def test_missing_parameter_no_partial_pair(self):
        src,c=self.synthetic(); (self.p/(src['attempts'][0]['effective_parameters_reference'][7:]+'.bin')).unlink()
        sm,pe,status=self.inv(src,c); self.assertEqual(pe,[])
        self.assertIn('CONTENT_FILE_MISSING',{x['status'] for x in status})

    def test_malformed_content_reference(self):
        src,c=self.synthetic(); src['attempts'][0]['effective_parameters_reference']='sha256:abc'; self.reseal(src,c)
        with self.assertRaisesRegex(ValueError,'REFERENCE_FORMAT'): self.inv(src,c)

    def test_corrupted_content_denied(self):
        src,c=self.synthetic(); f=next(self.s.iterdir()); f.write_bytes(b'x'*f.stat().st_size)
        with self.assertRaisesRegex(ValueError,'SUPPORT_HASH_MISMATCH'): self.inv(src,c)

    def test_symlink_denied(self):
        src,c=self.synthetic(); f=next(self.s.iterdir()); other=self.root/'outside'; f.rename(other); f.symlink_to(other)
        with self.assertRaises(OSError): self.inv(src,c)

    def test_symbolic_refs_never_inferred(self):
        src,c=self.synthetic(); src['attempts'][0]['effective_parameters_reference']='EFFECTIVE-1'; self.reseal(src,c)
        sm,pe,status=self.inv(src,c); self.assertEqual(pe,[])
        self.assertIn('LEGACY_UNBOUND_REFERENCE',{x['status'] for x in status})

    def test_native_direct_content_and_no_promotion(self):
        n,kw=self.native(content=True); before=n.tree(); r=engine.build(n.path,**kw)
        self.assertEqual(r['content_bound_supports'],1); self.assertEqual(r['content_bound_parameter_pairs'],0)
        self.assertEqual(r['a6'],'ND'); self.assertIsNone(r['confirmed_rf']); self.assertEqual(before,n.tree())

    def test_native_reconciled_legacy_replay(self):
        n,kw=self.native('reconciled'); before=n.tree(); r=engine.build(n.path,**kw)
        self.assertEqual(r['content_bound_supports'],0); self.assertEqual(r['content_bound_parameter_pairs'],0)
        self.assertEqual({x['status'] for x in r['reference_statuses']},{'LEGACY_UNBOUND_REFERENCE'})
        self.assertTrue(engine.verify(r,r['sha256'],n.path,**kw)); self.assertEqual(before,n.tree())

    def test_native_non_start(self):
        n,kw=self.native('non_start'); r=engine.build(n.path,**kw)
        self.assertEqual(r['reference_statuses'],[]); self.assertEqual(r['p8'],'NO-GO')

    def test_native_pending(self):
        n,kw=self.native('pending'); r=engine.build(n.path,**kw)
        self.assertEqual(r['reference_statuses'],[]); self.assertFalse(r['operational_dispatch'])

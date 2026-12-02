"""Original binary content extraction from synthetic durable receipts, no dispatch."""
from copy import deepcopy
from hashlib import sha256
from unittest.mock import patch
import unittest

from ardrec.analytics.exact_preview import digest
from ardrec.coordination import native_family_material as engine
from ardrec.coordination import native_receipt_material as receipt
from ardrec.evidence import native_evidence_provenance as provenance
from ardrec.evidence import native_support_integrity as material
from ardrec.persistence import DurableStore
from ardrec.reconciliation import complete_query
from ardrec.state import Transition
import test_r361_native_support_integrity as fixtures
from test_reconciliation import query, reply


class NativeReadContentTests(unittest.TestCase):
    BODY = b'ARDREC known resource\x00\xff\r\n'

    def prepare(self, fid='SSH-T06', *, body=None, absent=False, no_parameter=False, reconciled=False):
        f = fixtures.NativeSupportIntegrityTests(); self.addCleanup(f.doCleanups); f.setUp()
        body = self.BODY if body is None else body
        protocol = engine.READ_FAMILIES[fid]; cid = fid + '-S01-01'
        declared, effective = b'declared read descriptor', b'effective read descriptor'
        ref = receipt.reference(body)
        request = deepcopy(fixtures.native.FIXTURES['request'])
        result = deepcopy(fixtures.native.FIXTURES['result_completed'])
        request['derived_case_id'] = result['derived_case_id'] = cid
        request['payload'].update(protocol=protocol, port={'ssh':22,'ftp':21,'smb':445}[protocol],
                                  parameters_reference=receipt.reference(declared))
        result['payload']['outcome'].update(supports=[ref], effective_parameters_reference=receipt.reference(effective))
        f.catalog['bindings'][0].update(derived_case_id=cid, parameters_reference=receipt.reference(declared))
        with patch.dict(fixtures.native.FIXTURES, {'request':request, 'result_completed':result}):
            if not reconciled:
                f.prepare()
            else:
                with DurableStore.create(f.store, fixtures.native.INITIAL) as s:
                    fixtures.native.prepare(s); fixtures.native.reserve(s)
                    q = query(s); response, full = reply(q)
                    complete_query(s, q, response, result=full)
                    for step in (Transition.ACREDITAR_INICIO, Transition.VALIDAR_RESULTADO,
                                 Transition.APLICAR_RESULTADO, Transition.CONTINUAR):
                        s.transition('S01', step, fixtures.native.context(s, step))
                    s.publish(expected_generation=1, reference='GEN-2', event='PUB-2')
                    head = s.head_sha256
                f.source_kwargs = {'catalog':f.catalog,'expected_catalog_sha256':digest(f.catalog),'expected_head':head}
                f.source = provenance.build(f.store, **f.source_kwargs)
                f.expected = material.expected_supports(f.source)
                f.manifest = {'schema':material.MANIFEST_SCHEMA,'provenance_sha256':f.source['sha256'],'entries':[]}
        if not absent: f.add(ref,body)
        params = f.root/'parameters'; params.mkdir(mode=0o700)
        for raw in (declared,effective):
            if no_parameter and raw==declared: continue
            p=params/(sha256(raw).hexdigest()+'.bin'); p.write_bytes(raw); p.chmod(0o600)
        n=f.source['attempts'][0]
        self.assertTrue(n['documentary_link_verified'])
        self.assertEqual('reconciled_result_sha256' in n,reconciled)
        row={k:n[k] for k in ('attempt_id','request_sha256','derived_case_id','condition_id')}
        row.update(family_id=fid,read_reference=ref,expected_content_sha256=sha256(self.BODY).hexdigest(),
                   expected_byte_count=len(self.BODY))
        plan={'schema':engine.READ_PLAN,'scope':engine.READ_SCOPE,'provenance_sha256':f.source['sha256'],'attempts':[row]}
        kw=dict(plan=plan,expected_plan_sha256=digest(plan),receipt_kwargs={
            'provenance_kwargs':f.source_kwargs,'support_root':f.supports,'parameter_root':params})
        return f,kw

    @staticmethod
    def snapshot(root):
        return {str(p.relative_to(root)):p.read_bytes() for p in root.rglob('*') if p.is_file()}

    def review(self,f,kw):
        before=self.snapshot(f.root); r=engine.build(f.store,**kw)
        self.assertEqual(before,self.snapshot(f.root))
        self.assertEqual(r['schema'],engine.READ_SCHEMA)
        self.assertEqual(r['a6'],'ND'); self.assertIsNone(r['confirmed_rf']); self.assertEqual(r['p8'],'NO-GO')
        self.assertFalse(r['technical_truth_accredited']); self.assertFalse(r['operational_dispatch'])
        row=r['attempts'][0]
        self.assertTrue(all(x['technical_truth']=='ND' for x in row['required_roles']))
        self.assertFalse(row['independent_digest_record_accredited']); self.assertFalse(row['reference_custody_accredited'])
        return r,row

    def check_match(self,fid,reconciled=False):
        f,kw=self.prepare(fid,reconciled=reconciled); r,row=self.review(f,kw)
        self.assertEqual(row['reference_comparison'],'MATCH')
        self.assertEqual(row['observed_content_sha256'],sha256(self.BODY).hexdigest())
        self.assertEqual(row['observed_byte_count'],len(self.BODY))
        self.assertEqual(row['parameter_comparison'],'BYTE_DIFFERENT')
        self.assertTrue(row['documentary_digest_computed'])
        self.assertEqual(row['reconciled_result_sha256'] is not None,reconciled)
        self.assertTrue(engine.verify(r,r['sha256'],f.store,**kw))
        return row

    def test_ssh_binary_read(self): self.check_match('SSH-T06')
    def test_ftp_binary_read(self):
        row=self.check_match('FTP-T06')
        self.assertIn({'role':'CONTROL_DATA_CORRELATION','technical_truth':'ND'},row['required_roles'])
    def test_smb_binary_read(self): self.check_match('SMB-T07')
    def test_reconciled_binary_read(self): self.check_match('SSH-T06',True)
    def test_mismatch_not_negative(self):
        f,kw=self.prepare(body=b'changed data'); r,row=self.review(f,kw)
        self.assertEqual(row['reference_comparison'],'MISMATCH'); self.assertEqual(row['a6'],'ND')
    def test_empty_original(self):
        f,kw=self.prepare(body=b''); _,row=self.review(f,kw)
        self.assertEqual(row['observed_byte_count'],0); self.assertEqual(row['reference_comparison'],'MISMATCH')
    def test_missing_original(self):
        f,kw=self.prepare(absent=True); _,row=self.review(f,kw)
        self.assertEqual(row['reference_comparison'],'ND'); self.assertIsNone(row['observed_content_sha256'])
        self.assertEqual(row['read_material_status'],'CONTENT_FILE_MISSING')
    def test_missing_parameter(self):
        f,kw=self.prepare(no_parameter=True); _,row=self.review(f,kw)
        self.assertEqual(row['reference_comparison'],'MATCH'); self.assertFalse(row['parameter_pair_bytes_verified'])
        self.assertEqual(row['parameter_comparison'],'ND')
    def test_corrupt_original_rejected(self):
        f,kw=self.prepare(); p=f.supports/(sha256(self.BODY).hexdigest()+'.bin')
        p.write_bytes(b'x'*len(self.BODY))
        before=self.snapshot(f.root)
        with self.assertRaisesRegex(ValueError,'SUPPORT_HASH_MISMATCH'): engine.build(f.store,**kw)
        self.assertEqual(before,self.snapshot(f.root))
    def test_foreign_reference_rejected(self):
        f,kw=self.prepare(); kw['plan']['attempts'][0]['read_reference']=receipt.reference(b'foreign')
        kw['expected_plan_sha256']=digest(kw['plan'])
        with self.assertRaisesRegex(ValueError,'READ_REFERENCE_NOT_DECLARED'): engine.build(f.store,**kw)
    def test_plan_pin_and_coverage(self):
        f,kw=self.prepare(); kw['plan']['attempts']=[]
        with self.assertRaisesRegex(ValueError,'READ_PLAN_PIN'): engine.build(f.store,**kw)
        kw['expected_plan_sha256']=digest(kw['plan'])
        with self.assertRaisesRegex(ValueError,'READ_PLAN_COVERAGE'): engine.build(f.store,**kw)
    def test_report_tamper_rejected(self):
        f,kw=self.prepare(); r,_=self.review(f,kw); r['attempts'][0]['reference_comparison']='MISMATCH'
        r.pop('sha256'); r['sha256']=digest(r)
        with self.assertRaisesRegex(ValueError,'REPLAY'): engine.verify(r,r['sha256'],f.store,**kw)

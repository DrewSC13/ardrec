"""Three read families, native synthetic receipts, original material; no dispatch."""
from copy import deepcopy
from hashlib import sha256
from unittest.mock import patch
import unittest

from ardrec.analytics.exact_preview import canonical, digest
from ardrec.coordination import native_family_material as engine
from ardrec.coordination import native_receipt_material as receipt
from ardrec.evidence import native_evidence_provenance as provenance
from ardrec.evidence import native_support_integrity as material
from ardrec.messages import encode_message
from ardrec.persistence import DurableStore
from ardrec.reconciliation import complete_query
from ardrec.state import Transition
import test_r361_native_support_integrity as fixtures
from test_reconciliation import query, reply


class ReadSufficiencyTests(unittest.TestCase):
    BODY = b'ARDREC read fixture\x00\xff\r\n'

    def prepare(self, fid='SSH-T06', *, body=None, absent_read=False, absent_digest=False,
                absent_transfer=False, no_parameter=False, reconciled=False, wrong_digest=False,
                wrong_transfer=False, bad_reply=False, foreign=False, opaque=False):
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
        f.catalog['bindings'][0].update(derived_case_id=cid, parameters_reference=receipt.reference(declared))
        read = {'attempt_id':'ATT-1', 'request_sha256':sha256(encode_message(request)).hexdigest(),
                'derived_case_id':cid, 'condition_id':f.catalog['bindings'][0]['condition_id'],
                'family_id':fid, 'read_reference':ref}
        identity = dict(read)
        if foreign: identity['request_sha256'] = '0'*64
        dr = canonical({'schema':engine.DIGEST_RECORD, 'scope':engine.SUFFICIENCY_SCOPE, **identity,
                       'observed_content_sha256':'0'*64 if wrong_digest else sha256(body).hexdigest(),
                       'observed_byte_count':len(body)}) if not opaque else b'opaque sidecar'
        tr = canonical({'schema':engine.TRANSFER_RECORD, 'scope':engine.SUFFICIENCY_SCOPE, **read,
                       'final_reply_code':426 if bad_reply else 226,
                       'transferred_byte_count':len(body)+int(wrong_transfer)}) if protocol=='ftp' else None
        supports = [(body, not absent_read), (dr, not absent_digest)]
        if tr is not None: supports.append((tr, not absent_transfer))
        result['payload']['outcome'].update(supports=[receipt.reference(raw) for raw,_ in supports],
                                            effective_parameters_reference=receipt.reference(effective))
        with patch.dict(fixtures.native.FIXTURES, {'request':request, 'result_completed':result}):
            if not reconciled:
                f.prepare()
            else:
                with DurableStore.create(f.store, fixtures.native.INITIAL) as s:
                    fixtures.native.prepare(s); fixtures.native.reserve(s)
                    q=query(s); response, full=reply(q); complete_query(s,q,response,result=full)
                    for step in (Transition.ACREDITAR_INICIO, Transition.VALIDAR_RESULTADO,
                                 Transition.APLICAR_RESULTADO, Transition.CONTINUAR):
                        s.transition('S01',step,fixtures.native.context(s,step))
                    s.publish(expected_generation=1,reference='GEN-2',event='PUB-2'); head=s.head_sha256
                f.source_kwargs={'catalog':f.catalog,'expected_catalog_sha256':digest(f.catalog),'expected_head':head}
                f.source=provenance.build(f.store,**f.source_kwargs)
                f.expected=material.expected_supports(f.source)
                f.manifest={'schema':material.MANIFEST_SCHEMA,'provenance_sha256':f.source['sha256'],'entries':[]}
        for raw,keep in supports:
            if keep: f.add(receipt.reference(raw),raw)
        params=f.root/'parameters'; params.mkdir(mode=0o700)
        for raw in (declared,effective):
            if no_parameter and raw==declared: continue
            p=params/(sha256(raw).hexdigest()+'.bin');p.write_bytes(raw);p.chmod(0o600)
        n=f.source['attempts'][0]; self.assertTrue(n['documentary_link_verified'])
        self.assertEqual(n['request_sha256'],read['request_sha256'])
        read.update(expected_content_sha256=sha256(self.BODY).hexdigest(),expected_byte_count=len(self.BODY))
        rp={'schema':engine.READ_PLAN,'scope':engine.READ_SCOPE,'provenance_sha256':f.source['sha256'],'attempts':[read]}
        plan={'schema':engine.SUFFICIENCY_PLAN,'scope':engine.SUFFICIENCY_SCOPE,'read_plan':rp,
              'read_plan_sha256':digest(rp),'attempts':[{'attempt_id':'ATT-1','digest_reference':receipt.reference(dr),
                                     'transfer_reference':receipt.reference(tr) if tr is not None else None}]}
        kw=dict(plan=plan,expected_plan_sha256=digest(plan),receipt_kwargs={
            'provenance_kwargs':f.source_kwargs,'support_root':f.supports,'parameter_root':params})
        return f,kw

    def review(self,f,kw):
        def snapshot(): return {str(p.relative_to(f.root)):p.read_bytes() for p in f.root.rglob('*') if p.is_file()}
        before=snapshot(); r=engine.build(f.store,**kw); self.assertEqual(before,snapshot())
        self.assertEqual(r['schema'],engine.SUFFICIENCY_SCHEMA);self.assertEqual(r['a6'],'ND')
        self.assertEqual(r['p8'],'NO-GO');self.assertIsNone(r['confirmed_rf']);self.assertFalse(r['technical_truth_accredited'])
        self.assertFalse(r['operational_dispatch']); self.assertEqual(r['experimental_admitted'],0)
        row=r['attempts'][0]; self.assertFalse(row['technical_sufficient']);self.assertIsNone(row['confirmed_contribution'])
        self.assertIsNone(row['a8_transition']);self.assertEqual(row['a9_numeric_publication'],'DENIED')
        self.assertTrue(all(x['technical_truth']=='ND' for x in row['required_roles']))
        return r,row

    def positive(self,fid,reconciled=False):
        f,kw=self.prepare(fid,reconciled=reconciled);r,row=self.review(f,kw)
        self.assertEqual(row['content_sufficiency'],'CORROBORATED_DOCUMENTARY_CONTENT')
        self.assertEqual(row['digest_record_comparison'],'CONSISTENT')
        self.assertEqual(row['admission_disposition'],'NO_ADMITIDO')
        self.assertTrue(row['content_and_parameter_material_complete'])
        self.assertEqual(row['reconciled_result_sha256'] is not None,reconciled)
        self.assertTrue(engine.verify(r,r['sha256'],f.store,**kw));return row

    def test_ssh_corroborated(self): self.positive('SSH-T06')
    def test_ftp_corroborated(self):
        row=self.positive('FTP-T06');self.assertEqual(row['transfer_record_comparison'],'CONSISTENT')
    def test_smb_corroborated(self): self.positive('SMB-T07')
    def test_reconciled_corroborated(self): self.positive('SSH-T06',True)
    def test_reference_mismatch_not_negative(self):
        f,kw=self.prepare(body=b'changed');_,r=self.review(f,kw)
        self.assertEqual(r['content_sufficiency'],'CONTRADICTORY_DOCUMENTARY_CONTENT');self.assertEqual(r['digest_record_comparison'],'CONSISTENT')
    def test_digest_contradiction(self):
        f,kw=self.prepare(wrong_digest=True);_,r=self.review(f,kw);self.assertEqual(r['digest_record_comparison'],'CONTRADICTORY')
        self.assertEqual(r['admission_disposition'],'INCONCLUSO')
    def test_missing_digest(self):
        f,kw=self.prepare(absent_digest=True);_,r=self.review(f,kw);self.assertEqual(r['digest_record_comparison'],'MISSING')
        self.assertEqual(r['content_sufficiency'],'INCOMPLETE_DOCUMENTARY_CONTENT')
    def test_missing_read(self):
        f,kw=self.prepare(absent_read=True);_,r=self.review(f,kw);self.assertEqual(r['digest_record_comparison'],'ND')
    def test_ftp_missing_transfer(self):
        f,kw=self.prepare('FTP-T06',absent_transfer=True);_,r=self.review(f,kw);self.assertEqual(r['transfer_record_comparison'],'MISSING')
    def test_ftp_count_contradiction(self):
        f,kw=self.prepare('FTP-T06',wrong_transfer=True);_,r=self.review(f,kw);self.assertEqual(r['transfer_record_comparison'],'CONTRADICTORY')
    def test_ftp_failed_reply(self):
        f,kw=self.prepare('FTP-T06',bad_reply=True);_,r=self.review(f,kw);self.assertEqual(r['transfer_record_comparison'],'CONTRADICTORY')
    def test_opaque_record(self):
        f,kw=self.prepare(opaque=True);_,r=self.review(f,kw);self.assertEqual(r['digest_record_comparison'],'UNRECOGNIZED')
    def test_foreign_record_rejected(self):
        f,kw=self.prepare(foreign=True)
        with self.assertRaisesRegex(ValueError,'SUFFICIENCY_RECORD_IDENTITY'): engine.build(f.store,**kw)
    def test_alias_rejected(self):
        f,kw=self.prepare();kw['plan']['attempts'][0]['digest_reference']=kw['plan']['read_plan']['attempts'][0]['read_reference']
        kw['expected_plan_sha256']=digest(kw['plan'])
        with self.assertRaisesRegex(ValueError,'SUFFICIENCY_ROLE_ALIAS'): engine.build(f.store,**kw)
    def test_missing_parameter(self):
        f,kw=self.prepare(no_parameter=True);_,r=self.review(f,kw);self.assertEqual(r['content_sufficiency'],'CORROBORATED_DOCUMENTARY_CONTENT')
        self.assertFalse(r['content_and_parameter_material_complete']);self.assertEqual(r['admission_disposition'],'INCONCLUSO')
    def test_plan_and_report_pins(self):
        f,kw=self.prepare();r,_=self.review(f,kw);r['attempts'][0]['technical_sufficient']=True;r.pop('sha256');r['sha256']=digest(r)
        with self.assertRaisesRegex(ValueError,'REPLAY'): engine.verify(r,r['sha256'],f.store,**kw)
        kw['plan']['attempts']=[]
        with self.assertRaisesRegex(ValueError,'SUFFICIENCY_PLAN_PIN'): engine.build(f.store,**kw)
        kw['expected_plan_sha256']=digest(kw['plan'])
        with self.assertRaisesRegex(ValueError,'SUFFICIENCY_PLAN_COVERAGE'): engine.build(f.store,**kw)

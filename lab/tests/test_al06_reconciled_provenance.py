"""Replayed local journals and synthetic material; no service execution."""
from copy import deepcopy
from hashlib import sha256
import unittest
from ardrec.analytics.exact_preview import digest
from ardrec.evidence import native_evidence_provenance as engine
from ardrec.evidence import native_support_integrity as material
from ardrec.coordination import e3_native_semantic_contract as semantic
from ardrec.reconciliation import complete_query
from ardrec.state import Transition
import test_al06_semantic_publication as fixtures
from test_persistence import reserve, outcome, context
from test_reconciliation import query, reply

class ReconciledProvenanceTests(unittest.TestCase):
    def prepare(self, mode='reconciled'):
        f=fixtures.AL06SemanticPublicationTests(); f.setUp(); self.addCleanup(f.doCleanups)
        s=f.prepared(); reserve(s)
        full=None; raw=None
        if mode in ('reconciled','pending'):
            raw=query(s); response,full=reply(raw); complete_query(s,raw,response,result=full)
            if mode!='pending':
                for step in (Transition.ACREDITAR_INICIO,Transition.VALIDAR_RESULTADO,
                             Transition.APLICAR_RESULTADO,Transition.CONTINUAR):
                    s.transition('S01',step,context(s,step))
        else:
            outcome(s,no_start=mode=='non_start')
        if mode!='pending': f.publish(s,f.install(f.candidate(s,1)),1)
        kw={'catalog':f.bundle['catalog'],'expected_catalog_sha256':f.bundle['expected_catalog_sha256'],
            'expected_head':s.head_sha256,'archive_path':f.root/'archive',
            'expected_snapshot':s.analytical_snapshot_sha256,**f.mode()}
        attempt=s.state.attempts[0]; history=s.reconciliation_history
        s.close();f.archive.close()
        return f,kw,attempt,history,raw,full

    def test_reconciled_identity_and_replay(self):
        f,kw,a,h,q,r=self.prepare(); before=f.tree(); report=engine.build(f.path,**kw); row=report['attempts'][0]
        self.assertEqual(row['report_sha256'],sha256(a.reports[-1].message).hexdigest())
        self.assertEqual(row['reconciled_result_sha256'],sha256(r).hexdigest())
        self.assertEqual(row['reconciliation_query_sha256'],sha256(q).hexdigest())
        self.assertEqual(row['status'],'SUPPORT_REVIEW_REQUIRED')
        self.assertEqual(row['declared_support_references'],['SUP-1'])
        self.assertEqual(row['effective_parameters_reference'],'EFFECTIVE-1')
        self.assertEqual(report['documentary_links_verified'],1)
        self.assertTrue(engine.verify(report,report['sha256'],f.path,**kw));self.assertEqual(before,f.tree())
        self.assertEqual(report['a6'],'ND'); self.assertIsNone(report['confirmed_rf'])

    def test_native_counter_reconciliation(self):
        f,kw,a,h,q,r=self.prepare();report=semantic.build(f.path,**kw)
        self.assertTrue(report['counter_provenance_reconciled']);self.assertEqual(report['documentary_links_verified'],1)

    def test_support_bytes_bound_to_terminal_receipt(self):
        f,kw,a,h,q,r=self.prepare(); report=engine.build(f.path,**kw)
        root=f.root/'supports';root.mkdir(mode=0o700);raw=b'fixture support';pin=sha256(raw).hexdigest()
        file=root/(pin+'.bin');file.write_bytes(raw);file.chmod(0o600)
        entries=material.expected_supports(report)
        manifest={'schema':material.MANIFEST_SCHEMA,'provenance_sha256':report['sha256'],
                  'entries':[{**entries['ATT-1','SUP-1'],'support_sha256':pin,'byte_count':len(raw)}]}
        result=material.build(f.path,support_root=root,manifest=manifest,expected_manifest_sha256=digest(manifest),provenance_kwargs=kw)
        self.assertEqual(result['verified_supports'],1);self.assertFalse(result['technical_truth_accredited'])

    def test_direct_unchanged(self):
        f,kw,*_=self.prepare('direct'); row=engine.build(f.path,**kw)['attempts'][0]
        self.assertTrue(row['documentary_link_verified']); self.assertNotIn('reconciled_result_sha256',row)

    def test_pending_not_linked(self):
        f,kw,*_=self.prepare('pending');row=engine.build(f.path,**kw)['attempts'][0]
        self.assertEqual(row['status'],'PENDING_INCORPORATION');self.assertFalse(row['documentary_link_verified'])

    def test_non_start_not_linked(self):
        f,kw,*_=self.prepare('non_start');row=engine.build(f.path,**kw)['attempts'][0]
        self.assertEqual(row['status'],'VERIFIED_NON_START');self.assertFalse(row['documentary_link_verified'])

    def test_missing_or_crossed_terminal_history(self):
        f,kw,a,h,q,r=self.prepare();_,bindings=engine.validate_catalog(kw['catalog'],kw['expected_catalog_sha256'])
        changed=deepcopy(h);changed[-1]['reply']['response']=b'not the terminal response'
        for history in ((),changed):
            row=engine.attempt_provenance(a,bindings,history=history)
            self.assertEqual(row['status'],'FULL_RESULT_REQUIRED');self.assertFalse(row['documentary_link_verified'])

    def test_duplicate_query_rejected(self):
        f,kw,a,h,q,r=self.prepare();_,bindings=engine.validate_catalog(kw['catalog'],kw['expected_catalog_sha256'])
        with self.assertRaisesRegex(ValueError,'RECONCILED_QUERY_AMBIGUOUS'):
            engine.attempt_provenance(a,bindings,history=(*h,*h))

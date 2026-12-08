"""AL07/AL04/A6: local Rust reconciliation and native journal only; no services."""
from copy import deepcopy
from pathlib import Path
import unittest
from ardrec import clock_archive, frozen_reconciliation as binding
from ardrec.evidence import native_evidence_provenance as provenance
from ardrec.live_peer import canonical, digest
from ardrec.supervised_reconciliation import reconcile_bound
import test_cii_frozen_material as frozen_fixture
import test_al07_supervised_reconciliation as supervised_fixture


class BoundNativeReceiptTests(unittest.TestCase):
    def prepare(self):
        f=frozen_fixture.FrozenMaterialTests(); f.setUp(); self.addCleanup(f.doCleanups)
        s,path,_,q,expected,kw=supervised_fixture.SupervisedReconciliationTests.prepare(self)
        policy,operator=f.policy(s,q,kw['expected_worker_sha256'],kw['expected_journal_head_sha256'])
        raw=canonical(policy); pin=digest(raw)
        guard=binding.FrozenReconciliation(raw,expected_sha256=pin,operator_profile=operator,material_root=f.root)
        a=clock_archive.ClockArchive.create(Path(path).parent/'clock-bound'); self.addCleanup(a.close)
        result=reconcile_bound(s,binding=guard,timing_archive=a,**kw)
        self.assertEqual(result.decision.result,expected)
        self.assertEqual(result.timing_archive_status,'PERSISTED')
        args={'expected_receipt_sha256':result.timing_archive_reference,'expected_policy_sha256':pin,
              'expected_head':s.head_sha256,'material_root':f.root}
        return s,a,args,expected,q

    def test_native_local_reply_and_material(self):
        s,a,args,expected,q=self.prepare(); before=s.head_sha256
        doc=a.recover(args['expected_receipt_sha256']); self.assertEqual(doc['schema'],'ardrec-al04-clock-archive-2')
        report=provenance.review_bound_reconciliation(s,a,**args)
        self.assertEqual(report['reply']['result_sha256'],digest(expected))
        self.assertEqual(report['reply']['query_sha256'],digest(q))
        self.assertEqual(report['reply']['head_after'],before)
        self.assertEqual(report['a6'],'ND'); self.assertIsNone(report['confirmed_rf'])
        self.assertEqual(s.head_sha256,before); self.assertEqual(s.state.incorporated_execution_count,0)

    def test_wrong_policy_pin_denied(self):
        s,a,args,_,_=self.prepare(); before=s.head_sha256
        with self.assertRaisesRegex(ValueError,'BOUND_RECONCILIATION_POLICY'):
            provenance.review_bound_reconciliation(s,a,**(args|{'expected_policy_sha256':'0'*64}))
        self.assertEqual(s.head_sha256,before)

    def test_resealed_crossed_reply_denied(self):
        s,a,args,_,_=self.prepare(); d=a.recover(args['expected_receipt_sha256'])
        b=deepcopy(d['material_binding']); b['response_sha256']='0'*64
        ref=a.record(bytes.fromhex(d['raw_hex']),context=d['context'],capture=d['capture'],material_binding=b)
        with self.assertRaisesRegex(ValueError,'BOUND_RECONCILIATION_REPLY'):
            provenance.review_bound_reconciliation(s,a,**(args|{'expected_receipt_sha256':ref}))

    def test_missing_material_denied(self):
        s,a,args,_,_=self.prepare(); d=a.recover(args['expected_receipt_sha256'])
        pin=d['material_binding']['policy']['materials']['parameters']['sha256']
        (args['material_root']/(pin+'.bin')).unlink()
        with self.assertRaises((OSError,ValueError)):
            provenance.review_bound_reconciliation(s,a,**args)

    def test_native_ancestry_after_staging(self):
        from test_persistence import context
        from ardrec.state import Transition
        s,a,args,_,q=self.prepare(); before=s.reconciliation_receipt(digest(q))
        for step in (Transition.ACREDITAR_INICIO,Transition.VALIDAR_RESULTADO,
                     Transition.APLICAR_RESULTADO,Transition.CONTINUAR):
            s.transition('S01',step,context(s,step))
        self.assertNotEqual(s.head_sha256,args['expected_head'])
        report=provenance.review_bound_reconciliation(s,a,**(args|{'expected_head':s.head_sha256}))
        self.assertEqual(report['reply'],before); self.assertIsNone(report['confirmed_rf'])

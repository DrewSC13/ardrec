"""Real native journal and archive; declared fixture, no service execution."""
from copy import deepcopy
import unittest
from ardrec.analytics.exact_preview import digest
from ardrec.coordination import native_risk_integration as engine
from ardrec.coordination import e3_evidence_chain as chain
from ardrec.evidence import native_evidence_lifecycle as lifecycle, native_evidence_provenance as provenance
from ardrec.evidence import native_support_integrity as material, native_family_review as family, native_content_review as content
from ardrec.persistence import DurableStore, StorageError
from ardrec.persistence.analytical_archive import AnalyticalArchive
from ardrec.state import ServicePhase, Transition
from ardrec.contracts import ND
import test_al06_semantic_publication as fixtures
from test_persistence import reserve, context, outcome, FIXTURES
from test_reconciliation import query, reply
from ardrec.reconciliation import complete_query, inspect_recovery
from hashlib import sha256


class ReviewedResultTests(unittest.TestCase):
    def prepare(self, mode='reconciled', *, fixture=None, prepared_store=None):
        if fixture is None:
            if prepared_store is not None:
                raise ValueError('fixture and prepared store must be paired')
            f=fixtures.AL06SemanticPublicationTests();f.setUp();self.addCleanup(f.doCleanups)
            s=f.prepared()
        else:
            if prepared_store is None:
                raise ValueError('fixture and prepared store must be paired')
            f=fixture; s=prepared_store
        reserve(s)
        if mode == 'no_start':
            outcome(s,no_start=True)
        elif mode == 'reconciled':
            raw=query(s); response,result=reply(raw)
            complete_query(s,raw,response,result=result)
            for step in (Transition.ACREDITAR_INICIO,Transition.VALIDAR_RESULTADO,
                         Transition.APLICAR_RESULTADO,Transition.CONTINUAR):
                s.transition('S01',step,context(s,step))
        elif mode == 'direct':
            outcome(s)
        elif mode == 'not_staged':
            s.report('ATT-1',deepcopy(FIXTURES['result_completed']))
        elif mode != 'unresolved':
            raise ValueError(mode)
        pending=s.state.attempts[-1]; result=inspect_recovery(s).result
        request_pin=sha256(pending.request).hexdigest()
        terminal_pin=sha256(pending.reports[-1].message).hexdigest() if pending.reports else '0'*64
        result_pin=sha256(result).hexdigest() if result is not None else None
        native={'catalog':f.bundle['catalog'],'expected_catalog_sha256':f.bundle['expected_catalog_sha256'],
                'expected_head':s.head_sha256,'archive_path':f.root/'archive',
                'expected_snapshot':s.analytical_snapshot_sha256,**f.mode()}
        g=s.state.confirmed.generation
        before=f.tree();s.close();f.archive.close()
        supports=f.root/'supports';supports.mkdir(mode=0o700)
        p=provenance.build(f.path,**native)
        manifest={'schema':material.MANIFEST_SCHEMA,'provenance_sha256':p['sha256'],'entries':[]}
        plan={'schema':family.PLAN_SCHEMA,'provenance_sha256':p['sha256'],
              'manifest_sha256':digest(manifest),'attempts':[]}
        refs={'schema':content.REFERENCE_SCHEMA,**{k:native['catalog'][k] for k in lifecycle.CONTEXT},'references':[]}
        chain_args={'references':refs,'expected_reference_sha256':digest(refs),
                    'family_kwargs':{'plan':plan,'expected_plan_sha256':digest(plan),'support_kwargs':{
                        'support_root':supports,'manifest':manifest,'expected_manifest_sha256':digest(manifest),
                        'provenance_kwargs':native}}}
        c=chain.build(f.path,**chain_args)
        policy={'schema':lifecycle.POLICY,**{k:native['catalog'][k] for k in lifecycle.CONTEXT},
                'catalog_sha256':native['expected_catalog_sha256'],'max_generation_age':2}
        kw={'policy':policy,'expected_policy_sha256':digest(policy),'expected_chain_sha256':c['sha256'],'chain_kwargs':chain_args}
        a6=lifecycle.build(f.path,**kw)
        args={'lifecycle_kwargs':kw,'expected_lifecycle_sha256':a6['sha256']}
        report=engine.build(f.path,**args)
        pin='0'*64
        if mode in {'reconciled','direct','no_start'}:
            with AnalyticalArchive(native['archive_path']) as a:
                with DurableStore.open(f.path,record_id=native['catalog']['record_id'],
                    configuration_sha256=native['catalog']['configuration_sha256'],
                    expected_head=native['expected_head'],analytical_archive=a,**f.mode()) as store:
                    candidate=store.preview_analytical_semantics(expected_generation=g,reference='GEN-2',event='A9I-'+report['sha256'])
                    pin=candidate.snapshot_sha256
        args.update(report=report,expected_report_sha256=report['sha256'],expected_candidate_sha256=pin,reference='GEN-2',
                    expected_request_sha256=request_pin,expected_terminal_report_sha256=terminal_pin,
                    expected_result_sha256=result_pin)
        self.assertEqual(before,f.tree())
        return f,native,args,before

    def reject(self,f,args,before,pattern=None):
        if pattern is None:
            with self.assertRaises((ValueError, StorageError)):
                engine.publish_reviewed_result(f.path,**args)
        else:
            with self.assertRaisesRegex(ValueError,pattern):
                engine.publish_reviewed_result(f.path,**args)
        self.assertEqual(before,f.tree())

    def verify_publication(self,mode,count):
        f,n,args,_=self.prepare(mode)
        r=engine.publish_reviewed_result(f.path,**args)
        self.assertEqual(r['generation'],2)
        self.assertEqual(r['start_count_increment'],count)
        self.assertEqual(r['result_sha256'],args['expected_result_sha256'])
        self.assertIsNone(r['confirmed_rf']);self.assertFalse(r['operational_dispatch'])
        with AnalyticalArchive(n['archive_path']) as a:
            with DurableStore.open(f.path,record_id=n['catalog']['record_id'],configuration_sha256=n['catalog']['configuration_sha256'],
                analytical_archive=a,expected_head=r['head_sha256'],**f.mode()) as s:
                self.assertEqual(s.state.confirmed.generation,2)
                self.assertEqual(s.state.incorporated_execution_count,count)
                self.assertFalse(s.state.pending_attempts)
                self.assertEqual(s.state.attempts[0].incorporation.event_reference,r['event'])
                self.assertEqual(s.analytical_snapshot_sha256,r['snapshot_sha256'])
                self.assertEqual(len(s.analytical_snapshot.references.object_bytes),14)
                self.assertTrue(all(isinstance(p.analysis.recalibrated_risk,ND) for p in s.analytical_snapshot.projections))
                if mode=='reconciled':
                    full=s.reconciliation_history[-1]['reply']['result']
                    self.assertEqual(sha256(full).hexdigest(),r['result_sha256'])
        return f,args

    def test_reconciled_full_result_and_reopen(self):
        self.verify_publication('reconciled',1)

    def test_direct_result_and_reopen(self):
        self.verify_publication('direct',1)

    def test_non_start_does_not_increment(self):
        self.verify_publication('no_start',0)

    def test_unresolved_denied(self):
        f,_,args,before=self.prepare('unresolved');self.reject(f,args,before,'AL06_RESULT_UNRESOLVED')

    def test_unstaged_effects_denied(self):
        f,_,args,before=self.prepare('not_staged');self.reject(f,args,before,'AL06_RESULT_STAGED_EFFECTS')

    def test_wrong_request_pin(self):
        f,_,args,before=self.prepare();args['expected_request_sha256']='0'*64
        self.reject(f,args,before,'AL06_RESULT_ATTEMPT_PIN')

    def test_wrong_terminal_report_pin(self):
        f,_,args,before=self.prepare();args['expected_terminal_report_sha256']='0'*64
        self.reject(f,args,before,'AL06_RESULT_ATTEMPT_PIN')

    def test_wrong_result_pin(self):
        f,_,args,before=self.prepare();args['expected_result_sha256']='0'*64
        self.reject(f,args,before,'AL06_RESULT_FULL_PIN')

    def test_wrong_candidate_pin(self):
        f,_,args,before=self.prepare();args['expected_candidate_sha256']='0'*64
        self.reject(f,args,before,'AL06_RESULT_CANDIDATE_PIN')

    def test_replay_after_publication_denied(self):
        f,args=self.verify_publication('reconciled',1);self.reject(f,args,f.tree())

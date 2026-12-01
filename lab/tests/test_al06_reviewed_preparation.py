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
from ardrec.state import ServicePhase
from ardrec.contracts import ND
import test_al06_semantic_publication as fixtures
from test_persistence import reserve


class ReviewedPreparationTests(unittest.TestCase):
    def prepare(self, mode='staged'):
        f=fixtures.AL06SemanticPublicationTests();f.setUp();self.addCleanup(f.doCleanups)
        s=f.prepared() if mode=='pending' else f.create()
        if mode=='staged': f.stage(s)
        if mode=='pending': reserve(s)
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
        if mode=='staged':
            with AnalyticalArchive(native['archive_path']) as a:
                with DurableStore.open(f.path,record_id=native['catalog']['record_id'],
                    configuration_sha256=native['catalog']['configuration_sha256'],
                    expected_head=native['expected_head'],analytical_archive=a,**f.mode()) as store:
                    candidate=store.preview_analytical_semantics(expected_generation=g,reference='GEN-1',event='A9R-'+report['sha256'])
                    pin=candidate.snapshot_sha256
        args.update(report=report,expected_report_sha256=report['sha256'],expected_candidate_sha256=pin,reference='GEN-1')
        self.assertEqual(before,f.tree())
        return f,native,args,before

    def reject(self,f,args,before,pattern=None):
        if pattern is None:
            with self.assertRaises((ValueError, StorageError)):engine.publish_reviewed_preparation(f.path,**args)
        else:
            with self.assertRaisesRegex(ValueError,pattern):engine.publish_reviewed_preparation(f.path,**args)
        self.assertEqual(before,f.tree())

    def test_real_native_publication_and_reopen(self):
        f,n,args,_=self.prepare();r=engine.publish_reviewed_preparation(f.path,**args)
        self.assertEqual(r['generation'],1);self.assertEqual(r['snapshot_sha256'],args['expected_candidate_sha256'])
        self.assertEqual(r['review_sha256'],args['expected_report_sha256']);self.assertIsNone(r['confirmed_rf'])
        self.assertFalse(r['operational_dispatch'])
        with AnalyticalArchive(n['archive_path']) as a:
            with DurableStore.open(f.path,record_id=n['catalog']['record_id'],configuration_sha256=n['catalog']['configuration_sha256'],
                analytical_archive=a,expected_head=r['head_sha256'],**f.mode()) as s:
                self.assertEqual(s.state.confirmed.generation,1)
                self.assertEqual(s.state.confirmed.services[0].phase,ServicePhase.PENDIENTE)
                self.assertIn(r['event'],s.state.confirmed.incorporated_events)
                self.assertEqual(s.analytical_snapshot_sha256,r['snapshot_sha256'])
                self.assertEqual(s.state.incorporated_execution_count,0)
                self.assertEqual(len(s.analytical_snapshot.references.object_bytes),14)
                self.assertTrue(all(isinstance(p.analysis.recalibrated_risk,ND) for p in s.analytical_snapshot.projections))

    def test_wrong_candidate(self):
        f,_,args,before=self.prepare();args['expected_candidate_sha256']='0'*64
        self.reject(f,args,before,'AL06_A9_CANDIDATE_PIN')

    def test_report_changed(self):
        f,_,args,before=self.prepare();args['report']['services'][0]['confirmed_rf']='1'
        self.reject(f,args,before,'AL06_A7_REPORT_PIN')

    def test_rehashed_report_changed(self):
        f,_,args,before=self.prepare();args['report']['services'][0]['confirmed_rf']='1'
        args['report'].pop('sha256');args['report']['sha256']=digest(args['report']);args['expected_report_sha256']=args['report']['sha256']
        self.reject(f,args,before,'AL06_A7_REPLAY')

    def test_no_preparation(self):
        f,_,args,before=self.prepare('empty');self.reject(f,args,before,'AL06_A9_NO_PREPARATION')

    def test_pending_attempt_denied(self):
        f,_,args,before=self.prepare('pending');self.reject(f,args,before,'AL06_A9_ATTEMPTS_OUTSIDE_SCOPE')

    def test_wrong_lifecycle_pin(self):
        f,_,args,before=self.prepare();args['expected_lifecycle_sha256']='0'*64
        self.reject(f,args,before,'AL06_A7_LIFECYCLE_PIN')

    def test_review_not_reusable_after_publication(self):
        f,_,args,_=self.prepare();engine.publish_reviewed_preparation(f.path,**args);before=f.tree()
        self.reject(f,args,before)

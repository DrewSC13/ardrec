from copy import deepcopy
from fractions import Fraction
import unittest
from ardrec.analytics.exact_preview import digest, preview_bounds
from ardrec.coordination import e3_evidence_chain as chain
from ardrec.evidence import native_evidence_lifecycle as lifecycle, native_evidence_provenance as provenance
from ardrec.evidence import native_support_integrity as material, native_family_review as family, native_content_review as content
from ardrec.coordination import native_risk_integration as engine
import test_al06_semantic_publication as fixtures
from test_persistence import reserve

B = {'exposure':3,'probability':3,'impact':3,'context':[3,3,3]}
CONFIG = 'a'*64


def revision(condition, name, classification, dimensions, probability=None, previous=None):
    return {'unit_id':'S01','configuration_sha256':CONFIG,'condition_id':condition,
            'revision_id':name,'previous_revision_id':previous,'classification':classification,
            'dimensions':dimensions,'substitution':{'probability':probability,'impact':None}}


class NativeRiskIntegrationTests(unittest.TestCase):
    def prepare(self, pending=False):
        f = fixtures.AL06SemanticPublicationTests(); f.setUp(); self.addCleanup(f.doCleanups)
        s = f.prepared() if pending else f.create()
        if pending: reserve(s)
        native = {'catalog':f.bundle['catalog'],'expected_catalog_sha256':f.bundle['expected_catalog_sha256'],
                  'expected_head':s.head_sha256,'archive_path':f.root/'archive',
                  'expected_snapshot':s.analytical_snapshot_sha256,**f.mode()}
        tree = f.tree(); s.close(); f.archive.close()
        supports = f.root/'supports'; supports.mkdir(mode=0o700)
        p = provenance.build(f.path,**native)
        manifest={'schema':material.MANIFEST_SCHEMA,'provenance_sha256':p['sha256'],'entries':[]}
        plan={'schema':family.PLAN_SCHEMA,'provenance_sha256':p['sha256'],
              'manifest_sha256':digest(manifest),'attempts':[]}
        refs={'schema':content.REFERENCE_SCHEMA,**{k:native['catalog'][k] for k in lifecycle.CONTEXT},'references':[]}
        chain_args={'references':refs,'expected_reference_sha256':digest(refs),
                    'family_kwargs':{'plan':plan,'expected_plan_sha256':digest(plan),'support_kwargs':{
                        'support_root':supports,'manifest':manifest,'expected_manifest_sha256':digest(manifest),
                        'provenance_kwargs':native}}}
        c = chain.build(f.path,**chain_args)
        policy={'schema':lifecycle.POLICY,**{k:native['catalog'][k] for k in lifecycle.CONTEXT},
                'catalog_sha256':native['expected_catalog_sha256'],'max_generation_age':2}
        kw={'policy':policy,'expected_policy_sha256':digest(policy),'expected_chain_sha256':c['sha256'],'chain_kwargs':chain_args}
        a6 = lifecycle.build(f.path,**kw)
        return f,tree,{'lifecycle_kwargs':kw,'expected_lifecycle_sha256':a6['sha256']}

    def test_exact_oracle_19_36(self):
        r=engine.hypothesis(B,'S01',CONFIG,['C1','C2'],{'revisions':[
            revision('C1','R1','POSITIVO_VALIDO',[3,3,4,4]),
            revision('C2','R2','NEGATIVO_VALIDO',[0,0,4,4],1)],'selections':[]})
        self.assertEqual(r['analysis']['accumulated_evidence'],'3/4')
        self.assertEqual(r['analysis']['substituted_baseline'],'1/3')
        self.assertEqual(r['analysis']['recalibrated_risk'],'19/36')
        self.assertIsNone(r['confirmed_rf'])

    def test_duplicate_equivalence(self):
        a=revision('C1','R1','POSITIVO_VALIDO',[3,3,4,4])
        b=revision('C1','R2','POSITIVO_VALIDO',[3,3,4,4],previous='R1')
        r=engine.hypothesis(B,'S01',CONFIG,['C1'],{'revisions':[a,b],'selections':[]})
        self.assertEqual(r['analysis']['accumulated_evidence'],'3/4')
        self.assertEqual(r['active_model_revision_count'],1)

    def test_conflict_not_resolved_by_recency(self):
        a=revision('C1','R1','POSITIVO_VALIDO',[3,3,4,4])
        b=revision('C1','R2','NEGATIVO_VALIDO',[0,0,4,4],previous='R1')
        r=engine.hypothesis(B,'S01',CONFIG,['C1'],{'revisions':[a,b],'selections':[]})
        self.assertFalse(r['mathematical_point_available']);self.assertIsNone(r['analysis']['recalibrated_risk'])

    def test_partial_model_rejected(self):
        with self.assertRaisesRegex(ValueError,'CONDITION_SCOPE'):
            engine.hypothesis(B,'S01',CONFIG,['C1','C2'],{'revisions':[revision('C1','R1','POSITIVO_VALIDO',[3,3,4,4])],'selections':[]})

    def test_unknown_dimensions_not_zero(self):
        r=engine.hypothesis(B,'S01',CONFIG,['C1'],{'revisions':[revision('C1','R1','INCONCLUSO',None)],'selections':[]})
        self.assertIsNone(r['analysis']['accumulated_evidence']);self.assertIsNone(r['analysis']['recalibrated_risk'])

    def test_envelope_exact_endpoints(self):
        e=engine.envelope(B)
        self.assertEqual(e['et_interval'],['0','1'])
        self.assertEqual(e['replacement_interval'],['1/6','1/2'])
        self.assertEqual(e['rf_interval'],['7/18','2/3'])
        self.assertIsNone(e['confirmed_rf'])

    def test_envelope_all_ordinal_replacements(self):
        for x in (1,3,5):
            for p in (1,3,5):
                for i in (1,3,5):
                    b={'exposure':x,'probability':p,'impact':i,'context':[1,3,5]}
                    e=engine.envelope(b); lo,hi=map(Fraction,e['rf_interval']); f=engine.model.normalize_baseline(b)
                    for pp in range(1,p+1):
                        for ii in range(1,i+1):
                            for v in ('0','1/4','1/2','3/4','1'):
                                point=preview_bounds(f['initial_risk'],f['normalized_criticality'],[v],str(Fraction(x+pp+ii-3,12)))
                                self.assertLessEqual(lo,Fraction(point['hypothetical_rf']));self.assertLessEqual(Fraction(point['hypothetical_rf']),hi)

    def test_native_source_and_no_write(self):
        f,tree,kw=self.prepare(); r=engine.build(f.path,**kw)
        self.assertEqual(len(r['services']),2);self.assertEqual(r['generation'],0)
        self.assertEqual(len(r['services'][0]['role_pins']),7)
        self.assertIsNone(r['services'][0]['confirmed_rf']);self.assertIsNone(r['published_generation'])
        self.assertEqual(f.tree(),tree)
        self.assertTrue(engine.verify(r,r['sha256'],f.path,**kw))

    def test_pending_attempt_no_closure(self):
        f,tree,kw=self.prepare(pending=True);r=engine.build(f.path,**kw)
        for u in r['services']:
            self.assertEqual(u['closure']['inputs']['facts']['attempt_reconciled'],'FALSO')
            self.assertIsNone(u['closure']['candidate_transition']);self.assertIsNone(u['confirmed_rf'])
        self.assertEqual(f.tree(),tree)

    def test_hypothesis_is_not_native_publication(self):
        f,tree,kw=self.prepare(); h={'S01':{'revisions':[revision('COND-S01','R1','POSITIVO_VALIDO',[3,3,4,4])],'selections':[]}}
        r=engine.build(f.path,**kw,hypotheses=h,expected_hypotheses_sha256=digest(h))
        u=r['services'][0];self.assertTrue(u['hypothetical_model']['mathematical_point_available'])
        self.assertIsNone(u['confirmed_rf']);self.assertEqual(u['closure']['window']['variations'],[])
        self.assertEqual(f.tree(),tree)

    def test_wrong_lifecycle_pin(self):
        f,_,kw=self.prepare();kw['expected_lifecycle_sha256']='0'*64
        with self.assertRaisesRegex(ValueError,'LIFECYCLE_PIN'):engine.build(f.path,**kw)

    def test_rehashed_native_promotion(self):
        f,_,kw=self.prepare();r=engine.build(f.path,**kw);r['services'][0]['confirmed_rf']='1'
        r.pop('sha256');r['sha256']=digest(r)
        with self.assertRaisesRegex(ValueError,'AL06_A7_REPLAY'):engine.verify(r,r['sha256'],f.path,**kw)

    def test_wrong_hypothesis_pin(self):
        f,_,kw=self.prepare()
        with self.assertRaisesRegex(ValueError,'MODEL_PIN'):engine.build(f.path,**kw,hypotheses={},expected_hypotheses_sha256='0'*64)

    def test_legacy_mode_denied_before_review(self):
        f,_,kw=self.prepare();kw['lifecycle_kwargs']['chain_kwargs']['family_kwargs']['support_kwargs']['provenance_kwargs'].pop('semantic_sources')
        with self.assertRaisesRegex(ValueError,'NATIVE_MODE_REQUIRED'):engine.build(f.path,**kw)

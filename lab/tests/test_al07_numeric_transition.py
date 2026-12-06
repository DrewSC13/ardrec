"""A9 numeric proposal contract, fixture data only; no physical authority."""
from copy import deepcopy
from fractions import Fraction
from unittest import TestCase
from unittest.mock import patch

from ardrec.analytics.exact_preview import digest
from ardrec.analytical_references import decode
from ardrec.contracts import parse_magnitude
from ardrec.coordination import al07_assessment_contract as producer
from ardrec.coordination import native_admission as admission
from ardrec.coordination import native_analytical_consumers as consumers
from ardrec.coordination import native_risk_integration as risk
from test_persistence import reserve, outcome
import test_al06_semantic_publication as publication
import test_al06_candidate_contract as candidate
import test_al07_assessment_contract as assessment


def seal(doc):
    doc.pop('sha256', None)
    doc['sha256'] = digest(doc)
    return doc


class NumericTransitionTests(TestCase):
    def setUp(self):
        self.f = publication.AL06SemanticPublicationTests()
        self.f.setUp(); self.addCleanup(self.f.doCleanups)
        self.store = self.f.prepared()
        reserve(self.store); outcome(self.store)
        self.f.publish(self.store, self.f.install(self.f.candidate(self.store, 1)), 1)
        self.consumer = consumers.consume(self.store, expected_head=self.store.head_sha256,
            expected_snapshot=self.store.analytical_snapshot_sha256,
            expected_source=self.store.analytical_source_sha256)
        self.chars = {o['service_scenario_id']:o['payload'] for raw in self.store.analytical_snapshot.references.object_bytes
                     for o in (decode(raw),) if o['role'] == 'characterization'}
        # Unit-only fixture for the *already replayed* signed-source boundary.
        # The integration case below verifies the actual producer and journal.
        template = candidate.CandidateContractTests(); template.setUp()
        review = {k:self.consumer[k] for k in admission.CANDIDATE_CONTEXT}
        review.update(technical_truth_accredited=False, operational_dispatch=False, services=[])
        rows = []
        for u in self.consumer['services']:
            sid = u['service_scenario_id']; conditions = []
            for condition in u['evidence_conditions']:
                cid = condition['condition_id']
                if sid == 'S01':
                    c = deepcopy(template.condition); c['condition_id'] = cid
                    c['revisions'][0]['derived_case_id'] = condition['related_cases'][0]
                    conditions.append(c); rows.append(candidate.observation(sid, c))
                else:
                    conditions.append({'condition_id':cid,'revisions':[],
                        'decision':'NO_REVIEWABLE_RECEIPT','active_documentary_revision':None})
            review['services'].append({'service_scenario_id':sid,
                'ordinal_baseline':risk.baseline(self.chars[sid])[0],
                'role_pins':deepcopy(u['role_pins']), 'documentary_conditions':conditions})
        seal(review)
        self.review, self.assessment = review, candidate.assessment(review, rows)
        self.signed = self.signed_fixture()

    def signed_fixture(self):
        calculated = admission._candidate_from_replayed_review(self.review,self.assessment,digest(self.assessment))
        produced = seal({'schema':producer.REPORT,'scope':producer.SCOPE,
            'assessment':deepcopy(self.assessment),'assessment_sha256':digest(self.assessment),'candidate':calculated,
            'technical_truth_accredited':False,'physical_origin_accredited':False,'confirmed_rf':None,
            'published_generation':None,'operational_dispatch':False,'p8':'NO-GO'})
        return seal({'schema':producer.SIGNED,'scope':producer.SCOPE,'producer':produced,
            'signatures_verified':True,'trust_root_accredited':False,'physical_origin_accredited':False,
            'technical_truth_accredited':False,'confirmed_rf':None,'published_generation':None,
            'operational_dispatch':False,'p8':'NO-GO'})

    def plan(self, **kwargs):
        return producer._numeric_plan(self.signed,self.consumer,self.chars,
                                     **({'invocation_active':True}|kwargs))

    def reseal(self):
        seal(self.signed['producer']['candidate']); seal(self.signed['producer']); seal(self.signed)

    def test_exact_candidate_preserves_native_head_and_roles(self):
        before = self.f.tree(); p = self.plan(); unit, missing = p['services']
        self.assertEqual(p['model_complete_services'], ['S01'])
        self.assertEqual(parse_magnitude(unit['candidate_analysis']['accumulated_evidence']),Fraction(3,4))
        self.assertEqual(parse_magnitude(unit['candidate_analysis']['recalibrated_risk']),Fraction(7,12))
        self.assertEqual(unit['preserved_analysis'],self.consumer['services'][0]['published_projection']['analysis'])
        self.assertEqual(unit['predecessor_role_pins'],self.consumer['services'][0]['role_pins'])
        self.assertIsNone(missing['candidate_analysis']); self.assertIn('INCOMPLETE_MODEL_COVERAGE',missing['publication_blockers'])
        self.assertFalse(p['numeric_publication_allowed']); self.assertIsNone(p['published_generation'])
        self.assertEqual(unit['new_confirmed_samples'],0); self.assertIsNone(unit['state_transition'])
        self.assertEqual(before,self.f.tree())

    def test_context_even_same_generation_must_match(self):
        self.signed['producer']['candidate']['head_sha256']='0'*64; self.reseal()
        with self.assertRaisesRegex(ValueError,'NUMERIC_PREDECESSOR'): self.plan()

    def test_crossed_role_and_condition_rejected(self):
        unit = self.signed['producer']['candidate']['services'][0]
        pins = deepcopy(unit['role_pins']); unit['role_pins']['history']='0'*64; self.reseal()
        with self.assertRaisesRegex(ValueError,'NUMERIC_ROLE_BINDING'): self.plan()
        unit['role_pins']=pins; unit['conditions'].pop(); self.reseal()
        with self.assertRaisesRegex(ValueError,'NUMERIC_CONDITION_SCOPE'): self.plan()

    def test_model_cannot_be_resealed_with_false_magnitude(self):
        m = self.signed['producer']['candidate']['services'][0]['model']
        m['analysis']['recalibrated_risk']='1'; seal(m); self.reseal()
        with self.assertRaisesRegex(ValueError,'REPLAY_MISMATCH'): self.plan()

    def test_conflicting_source_promotion_denied(self):
        self.signed['technical_truth_accredited']=True; seal(self.signed)
        with self.assertRaisesRegex(ValueError,'NUMERIC_SOURCE_BOUNDARY'): self.plan()

    def test_pending_staged_and_invocation_are_explicit(self):
        self.consumer['pending_attempts']=['ATT-NEW'];self.consumer['unpublished_candidate']=True;seal(self.consumer)
        plan=self.plan(invocation_active=False)
        for u in plan['services']:
            self.assertTrue({'UNRECONCILED_ATTEMPT','UNPUBLISHED_NATIVE_STATE','INVOCATION_NOT_ACTIVE'} <= set(u['publication_blockers']))
            self.assertFalse(u['numeric_publication_allowed'])

    def test_public_boundary_requires_pin_and_replay(self):
        with patch.object(producer,'evaluate_signed',return_value=self.signed), \
             patch.object(producer,'_plan_from_native',side_effect=lambda path,signed,kw:self.plan()) as native:
            with self.assertRaisesRegex(ValueError,'REPORT_PIN'):
                producer.prepare_numeric_transition('fixture',expected_signed_sha256='0'*64)
            native.assert_not_called()
            args={'expected_signed_sha256':self.signed['sha256']}
            p=producer.prepare_numeric_transition('fixture',**args)
            self.assertTrue(producer.verify_numeric_transition(p,p['sha256'],'fixture',**args))
            p['numeric_publication_allowed']=True;seal(p)
            with self.assertRaisesRegex(ValueError,'NUMERIC_TRANSITION_REPLAY'):
                producer.verify_numeric_transition(p,p['sha256'],'fixture',**args)


class NativeNumericTransitionTests(TestCase):
    def test_signed_producer_to_native_numeric_plan(self):
        fixture=assessment.AssessmentContractTests();fixture.setUpClass();fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        original=producer.evaluate_signed
        def evaluate_and_plan(path, **kwargs):
            signed=original(path,**kwargs)
            plan=producer._plan_from_native(path,signed,kwargs)
            self.assertEqual(plan['head_sha256'],signed['producer']['candidate']['head_sha256'])
            self.assertEqual(plan['model_complete_services'],['S01'])
            unit=next(u for u in plan['services'] if u['service_scenario_id']=='S01')
            self.assertEqual(parse_magnitude(unit['candidate_analysis']['recalibrated_risk']),Fraction(7,12))
            self.assertFalse(plan['numeric_publication_allowed']);self.assertIsNone(plan['published_generation'])
            self.assertEqual(unit['new_confirmed_samples'],0)
            return signed
        # Reuse the historical signed-source integration without doubling
        # all expensive readbacks. The original signer and producer run here.
        with patch.object(producer,'evaluate_signed',side_effect=evaluate_and_plan):
            fixture.check_native('SSH-T06')

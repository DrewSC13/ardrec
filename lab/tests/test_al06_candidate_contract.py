"""A6/A7 source interface: fixture vectors, never physical accreditation."""
from copy import deepcopy
import unittest
from unittest.mock import patch
from ardrec.analytics.exact_preview import digest
from ardrec.coordination import native_admission as admission, native_risk_integration as risk
from ardrec.evidence import native_evidence_lifecycle as lifecycle


def observation(sid, condition, classification='POSITIVO_VALIDO', dimensions=None):
    r = next(r for r in condition['revisions']
             if r['revision_sha256'] == condition['active_documentary_revision'])
    return {'service_scenario_id':sid,'condition_id':condition['condition_id'],
            **{k:r[k] for k in admission.CANDIDATE_RECEIPT},
            'classification':classification,'dimensions':[3,3,4,4] if dimensions is None else dimensions}


def assessment(review, rows):
    return {'schema':admission.CANDIDATE_INPUT,'scope':admission.CANDIDATE_SCOPE,
            **{k:review[k] for k in admission.CANDIDATE_CONTEXT},
            'review_sha256':review['sha256'],'observations':rows}


class CandidateContractTests(unittest.TestCase):
    def setUp(self):
        r={'attempt_id':'ATT-1','derived_case_id':'CASE-1','revision_sha256':'a'*64,
           'material_sha256':'b'*64,'request_sha256':'c'*64,'report_sha256':'d'*64,
           'incorporation_generation':1,'family_id':'F1','variant':None,
           'documentary_age_status':'WITHIN_POLICY','documentary_admission':'DOCUMENTARY_MATCH'}
        self.condition={'condition_id':'C1','revisions':[r],'decision':'DOCUMENTARY_SELECTED',
                        'active_documentary_revision':r['revision_sha256']}
        self.review={k:'e'*64 for k in admission.CANDIDATE_CONTEXT}
        self.review.update(record_id='REC',execution_id='EXEC',generation=2,
            technical_truth_accredited=False,operational_dispatch=False,
            services=[{'service_scenario_id':'S01','ordinal_baseline':{'exposure':3,'probability':3,
                'impact':3,'context':[3,3,3]},'role_pins':{},'documentary_conditions':[self.condition]}])
        self.review['sha256']=digest(self.review)
        self.source=assessment(self.review,[observation('S01',self.condition)])

    def evaluate(self):
        self.review['sha256']=digest({k:v for k,v in self.review.items() if k!='sha256'})
        self.source['review_sha256']=self.review['sha256']
        return admission._candidate_from_replayed_review(self.review,self.source,digest(self.source))

    def test_exact_positive_point_no_promotion(self):
        result=self.evaluate(); u=result['services'][0]
        self.assertEqual(u['model']['analysis']['accumulated_evidence'],'3/4')
        self.assertIsNotNone(u['rf_counterfactual']); self.assertIsNone(u['confirmed_rf'])
        self.assertEqual(u['conditions'][0]['technical_classification'],'ND')
        self.assertEqual(u['a9_numeric_publication'],'DENIED')
        self.assertEqual(result['technical_producer'],'UNAVAILABLE_AL07')
        self.assertFalse(result['physical_freshness_accredited'])

    def test_negative_zero_distinct_from_missing(self):
        row=self.source['observations'][0]; row.update(classification='NEGATIVO_VALIDO',dimensions=[0,0,4,4])
        result=self.evaluate(); self.assertEqual(result['services'][0]['model']['analysis']['accumulated_evidence'],'0')
        self.source['observations']=[]; result=self.evaluate()
        self.assertIsNone(result['services'][0]['rf_counterfactual'])
        self.assertIsNone(result['services'][0]['conditions'][0]['model_contribution'])

    def test_omitted_condition_not_zero(self):
        self.review['services'][0]['documentary_conditions'].append({'condition_id':'C2','revisions':[],
              'decision':'NO_REVIEWABLE_RECEIPT','active_documentary_revision':None})
        result=self.evaluate(); self.assertIsNone(result['services'][0]['rf_counterfactual'])
        self.assertEqual(len(result['services'][0]['conditions']),2)

    def test_crossed_receipt_fields(self):
        for key in admission.CANDIDATE_RECEIPT:
            with self.subTest(key=key):
                original=self.source['observations'][0][key]
                self.source['observations'][0][key]='wrong'
                with self.assertRaisesRegex(ValueError,'CANDIDATE_(DOCUMENTARY_GATE|RECEIPT_BINDING)'):
                    self.evaluate()
                self.source['observations'][0][key]=original

    def test_conflict_and_expiry_gate(self):
        for status in ('CONFLICT','CONTRADICTORY','UNRESOLVED','EXPIRED'):
            self.condition['decision']=status
            with self.assertRaisesRegex(ValueError,'CANDIDATE_DOCUMENTARY_GATE'):self.evaluate()
        self.condition['decision']='DOCUMENTARY_SELECTED'
        self.condition['revisions'][0]['documentary_age_status']='EXPIRED'
        with self.assertRaisesRegex(ValueError,'CANDIDATE_DOCUMENTARY_GATE'):self.evaluate()

    def test_duplicate_and_foreign_condition(self):
        self.source['observations'].append(deepcopy(self.source['observations'][0]))
        self.review['services'][0]['documentary_conditions'].append({'condition_id':'C2','revisions':[]})
        with self.assertRaisesRegex(ValueError,'CANDIDATE_CONDITION_SCOPE'):self.evaluate()
        self.source['observations'].pop();self.source['observations'][0]['condition_id']='FOREIGN'
        with self.assertRaisesRegex(ValueError,'CANDIDATE_CONDITION_SCOPE'):self.evaluate()

    def test_wrong_scope_context_and_input_pin(self):
        self.source['scope']='PHYSICAL_EVIDENCE'
        with self.assertRaisesRegex(ValueError,'PROFILE_UNSUPPORTED'):self.evaluate()
        self.source['scope']=admission.CANDIDATE_SCOPE;self.source['generation']=True
        with self.assertRaisesRegex(ValueError,'CANDIDATE_CONTEXT'):self.evaluate()
        with self.assertRaisesRegex(ValueError,'CANDIDATE_INPUT_PIN'):
            admission._candidate_from_replayed_review(self.review,self.source,'0'*64)

    def test_insufficient_and_contradictory_dimensions(self):
        for dims, reason in (([3,3,0,4],'SUPPORT_INSUFFICIENT'),([0,0,4,4],'POSITIVE_CONTRIBUTION_REQUIRED'),
                             ([True,3,4,4],'DIMENSIONS_INVALID')):
            self.source['observations'][0]['dimensions']=dims
            with self.assertRaisesRegex(ValueError,reason):self.evaluate()

    def test_replacement_and_authority_fields_not_accepted(self):
        for key in ('substitution','technical_admitted','physical_vigencia'):
            self.source['observations'][0][key]=True
            with self.assertRaisesRegex(ValueError,'OBSERVATION_SCHEMA'):self.evaluate()
            del self.source['observations'][0][key]


    def test_resealed_report_rejected_by_replay(self):
        args=dict(lifecycle_kwargs={},expected_lifecycle_sha256='f'*64,
                  expected_review_sha256=self.review['sha256'],assessment=self.source,
                  expected_assessment_sha256=digest(self.source))
        with patch.object(risk,'build',return_value=self.review):
            report=admission.evaluate_candidate('fixture',**args)
            self.assertTrue(admission.verify_candidate(report,report['sha256'],'fixture',**args))
            report['confirmed_rf']='1';report.pop('sha256');report['sha256']=digest(report)
            with self.assertRaisesRegex(ValueError,'CANDIDATE_REPLAY'):
                admission.verify_candidate(report,report['sha256'],'fixture',**args)
            args['expected_review_sha256']='0'*64
            with self.assertRaisesRegex(ValueError,'CANDIDATE_REVIEW_PIN'):
                admission.evaluate_candidate('fixture',**args)


class CandidateNativeTests(unittest.TestCase):
    def test_native_selected_receipt_and_replay(self):
        from test_al06_read_lifecycle import ReadLifecycleTests
        fixture=ReadLifecycleTests(); self.addCleanup(fixture.doCleanups)
        f,_,kw=fixture.prepare();before=f.tree()
        a6=lifecycle.build(f.path,**kw)
        args=dict(lifecycle_kwargs=kw,expected_lifecycle_sha256=a6['sha256'])
        review=risk.build(f.path,**args)
        unit=next(u for u in review['services'] if u['service_scenario_id']=='S01')
        selected=[c for c in unit['documentary_conditions'] if c['decision']=='DOCUMENTARY_SELECTED']
        self.assertEqual(len(selected),1)
        source=assessment(review,[observation('S01',selected[0])])
        args.update(expected_review_sha256=review['sha256'],assessment=source,expected_assessment_sha256=digest(source))
        report=admission.evaluate_candidate(f.path,**args)
        u=next(u for u in report['services'] if u['service_scenario_id']=='S01')
        self.assertEqual(u['conditions'][0]['model_contribution'],'3/4')
        self.assertIsNone(report['confirmed_rf']);self.assertEqual(f.tree(),before)

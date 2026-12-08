"""New projection and source-binding tests; fixtures are not physical evidence."""
import copy
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from ardrec.coordination import prospective_dev_a3 as a3
from ardrec.coordination import r36_dev_integrated as view
from ardrec.coordination import r36_readonly_dashboard as dashboard


def reseal(doc):
    return a3.seal({k:v for k,v in doc.items() if k!='sha256'})


def fixture_cut():
    # Independent fixture construction; never replace the pinned host load().
    facts={k:'ND' for k in a3.FACTS}
    facts.update(structural_readiness='FALSO',physical_authority='FALSO',runtime_policy_approved='FALSO',
                 prospective_budget_available='FALSO',request_identity_compatible='FALSO')
    declarations=[{'protocol':p,'identity':{'fixture':p},'typed_review_sha256':'a'*64,
                   'original_request_binding_compatible':False,'request_created':False,'dispatch_allowed':False}
                  for p in a3.PROTOCOLS]
    policy=a3.seal({'status':'DRAFT_RUNTIME_APPROVAL_REQUIRED','dispatch_allowed':False,
        'physical_authority':False,'granted_observations':0,'p8':'NO-GO','source_inventory_raw_sha256':a3.SOURCE,
        'relation_raw_sha256':a3.RELATION,'services':declarations})
    decision={'native_guard':'FALSO','combined_guard':'FALSO','false_facts':sorted(k for k,v in facts.items() if v=='FALSO'),
              'unknown_facts':sorted(k for k,v in facts.items() if v=='ND'), 'model_all_gates_true':False,'dispatch_allowed':False}
    services=[a3.seal({'protocol':d['protocol'],'identity':copy.deepcopy(d['identity']),'typed_review_sha256':d['typed_review_sha256'],
          'policy_sha256':policy['sha256'],'isolation_sample_sha256':'b'*64,'native_request_created':False,
          'physical_authority_issued':False,'dispatch_allowed':False,'native_a5_reserved':False,
          'effective_native_eligibility':'ND','a6':'ND','confirmed_rf':None,'a9':'NOT_PUBLISHED','p8':'NO-GO',
          'facts':dict(facts),'decision':copy.deepcopy(decision)}) for d in declarations]
    report=a3.seal({'scope':'ACTUAL_A3_REVIEW_NOT_OPERATIONAL_AUTHORITY','policy_sha256':policy['sha256'],
        'source_binding_raw_sha256':a3.SOURCE,'relation_raw_sha256':a3.RELATION,'a3_operational':'BLOCKED',
        'isolation':'ND','scope_review_with_real_permit':'NOT_EXECUTED_NO_TRUSTED_INPUT','authorized_observations':0,
        'physical_observations':0,'native_a5_reserved':0,'a6':'ND','confirmed_rf':None,'a9':'NOT_PUBLISHED','p8':'NO-GO',
        'isolation_sample_sha256':'b'*64,'services':services})
    review={'review_decision':'REVIEWED_SPECIFICATION_ONLY_NO_PHYSICAL_AUTHORITY','reviewed_utc':'fixture',
        'specification':{'status':'SPECIFICATION_REVIEW_ONLY_NOT_RUNTIME_POLICY_APPROVAL','source_head':a3.HEAD,'source_tree':a3.TREE,
        'candidate_policy':copy.deepcopy(policy),'policy_candidate_raw_sha256':a3.PINS['policy'],
        'a3_report_raw_sha256':a3.PINS['a3'],'source_inventory_raw_sha256':a3.SOURCE,
        'scope_boundary':{'technical_admission':'ND','native_a5_reserved':0,'granted_observations':0,
            'runtime_policy_approved':False,'physical_authority':False,'dispatch_allowed':False,'p8':'NO-GO'}}}
    return policy,report,review


def fixture_model():
    units=[]; rows=[]
    for n in range(2):
        sid='MODEL_'+str(n)
        units.append({'service_scenario_id':sid,'declared_r0':'1/12','declared_criticality':'0','a6':'ND',
                      'confirmed_rf':None,'dispatch_allowed':False,'confirmed_phase':'PREPARADO','candidate_phase':'PENDIENTE',
                      'conditional_analysis':{'conditional_envelope':{'rf_interval':['1/36','13/36']}}})
        rows.append({'service_scenario_id':sid,'a1':{'status':'ND','rule_source_sha256':'a'*64,
                    'evaluations':{'PRIVATE_RULE_NAME':'FALSO'},'unbound_fields':['PRIVATE_FIELD'],'controls':[]},
                    'a2_characterization_sha256':'a'*64,'a3_dispatch_allowed':False,'a5_incorporated_case_executions':1,
                    'a6_attempts':[{'private':'not public'}],'a7_rf_candidate':None,'a7_confirmed_rf':None,
                    'a8_closure_sha256':'b'*64,'a9_projection_sha256':'c'*64})
    cycle=a3.seal({'scope':'RETAINED_READ_ONLY_NOT_OPERATIONAL_ACCEPTANCE','operational_dispatch':False,
           'a5_new_reservation':False,'a9_new_publication':False,'technical_truth_accredited':False,
           'confirmed_rf':None,'p8':'NO-GO','a4':{'selected':None,'eligible_count':0},'services':rows})
    return a3.seal({'analytical_cycle':cycle,'services':units,'generation':2,'recovery_action':'NONE',
                    'content_bound_supports':1,'content_bound_parameter_pairs':1})


class SourceAndViewTests(unittest.TestCase):
    def evaluate_fixture(self,docs):
        # Projection tests only. The real kernel is exercised separately below/on Prometheus.
        with patch.object(a3,'gate_model',side_effect=lambda f,*args: docs[1]['services'][0]['decision']):
            return a3._evaluate_documents(*docs,None,None)

    def test_exact_pinned_json(self):
        raw=a3.canonical({'a':1})
        self.assertEqual(a3.parse_pinned(raw,a3.sha(raw)),{'a':1})
        with self.assertRaises(ValueError): a3.parse_pinned(raw+b' ',a3.sha(raw))
        duplicate=b'{"a":1,"a":1}'
        with self.assertRaises(ValueError): a3.parse_pinned(duplicate,a3.sha(duplicate))

    def test_cut_three_rows_no_promotion(self):
        out=self.evaluate_fixture(fixture_cut())
        self.assertEqual([x['protocol'] for x in out['services']],list(a3.PROTOCOLS))
        self.assertFalse(out['operational_authority']); self.assertEqual(out['granted_observations'],0)
        a3.check_seal(out)

    def test_review_scope_tamper(self):
        d=fixture_cut(); d[2]['specification']['scope_boundary']['runtime_policy_approved']=True
        with self.assertRaises(ValueError): self.evaluate_fixture(d)

    def test_identity_tamper_even_resealed(self):
        p,r,s=fixture_cut(); r['services'][1]['identity']['fixture']='ssh';r['services'][1]=reseal(r['services'][1]);r=reseal(r)
        with self.assertRaises(ValueError): self.evaluate_fixture((p,r,s))

    def test_promotion_even_resealed(self):
        p,r,s=fixture_cut(); r['services'][0]['facts']['physical_authority']='VERDADERO';r['services'][0]=reseal(r['services'][0]);r=reseal(r)
        with self.assertRaises(ValueError): self.evaluate_fixture((p,r,s))

    def test_model_projection_real_fields_and_redaction(self):
        d=view._model_projection(fixture_model()); s=json.dumps(d)
        self.assertEqual(d['generation_model_only'],2)
        self.assertEqual(d['services'][0]['A2']['r0'],'1/12')
        self.assertEqual(d['services'][0]['A7']['conditional_envelope_only'],['1/36','13/36'])
        self.assertNotIn('PRIVATE',s);self.assertNotIn('not public',s)
        self.assertFalse(d['services'][0]['A9']['new_publication'])

    def test_model_nonpromotion(self):
        d=fixture_model(); d['analytical_cycle']['a5_new_reservation']=True;d['analytical_cycle']=reseal(d['analytical_cycle'])
        with self.assertRaises(ValueError): view._model_projection(d)

    def test_model_navigation_wrap_and_a3(self):
        out=self.evaluate_fixture(fixture_cut()); model=view._model_projection(fixture_model())
        data={'integrated':{'a3':out,'models':[{'kind':k,'wrapper_raw_sha256':'d'*64,'wrapper_bytes':100,'data':model} for k in view.KINDS]}}
        self.assertEqual(len(dashboard.r36_documents(data,'modelo')),4)
        self.assertIn('BOUND',view.lines(data,'ssh','modelo',3)[0])
        self.assertIn('SSH',view.lines(data,'ssh','algoritmo',0)[0])
        self.assertIn('FTP',view.lines(data,'ftp','algoritmo',0)[0])
        self.assertIn('SMB',view.lines(data,'smb','algoritmo',0)[0])

    def test_independent_errors(self):
        with patch.object(a3,'load',side_effect=OSError('private path')),patch.object(view,'load_models',return_value=[]):
            d=view.load()
        self.assertEqual(d,{'a3_error':'OSError','models':[]})
        self.assertIn('BLOQUEO',view.lines({'integrated':d},'ssh','algoritmo',0)[0])
        self.assertNotIn('private path',str(d))

    def test_manifest_rejects_tampered_member_and_symlink(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); raw=b'{}'; pin=a3.sha(raw)
            (root/'summary.json').write_bytes(raw); (root/'summary.json').chmod(0o600)
            (root/'SHA256SUMS').write_text(pin+'  summary.json\n'); (root/'SHA256SUMS').chmod(0o600)
            self.assertEqual(view.load_manifest(root,pin)[1]['summary.json'],raw)
            (root/'summary.json').write_bytes(b'{ }')
            with self.assertRaises(ValueError): view.load_manifest(root,pin)
            (root/'summary.json').unlink();(root/'summary.json').symlink_to(root/'SHA256SUMS')
            with self.assertRaises((OSError,ValueError)): view.load_manifest(root,pin)


class NativeIntegrationTests(unittest.TestCase):
    def test_native_kernel_cut_fixture(self):
        from ardrec.state import Truth
        from ardrec.rules.kernel import evaluate
        out=a3._evaluate_documents(*fixture_cut(),Truth,evaluate)
        self.assertTrue(all(x['decision']['combined_guard']=='FALSO' for x in out['services']))
        self.assertFalse(out['dispatch_allowed'])


class NativeSchemaRegressionTests(unittest.TestCase):
    @staticmethod
    def retained_fixture(analysis=True):
        # Schema from native_dev_query.query(), not evidence from a real run.
        units=[]
        for i in range(2):
            u={'service_scenario_id':'MODEL_'+str(i),'declared_r0':'1/12','declared_criticality':'0',
               'confirmed_phase':'PREPARADO','candidate_phase':'PENDIENTE','role_pins':{'characterization':'a'*64},
               'closure':{'sha256':'b'*64},'incorporated_case_executions':1,'incorporated_receipt_count':1,
               'rf_candidate':None,'confirmed_rf':None,'dispatch_allowed':False,'a6':'ND'}
            if analysis:
                u['conditional_analysis']={'conditional_envelope':{'rf_interval':['1/36','13/36']},
                    'rf_candidate':None,'confirmed_rf':None,'technical_truth_accredited':False}
            units.append(u)
        body={'schema':view.NATIVE_SCHEMA+('-analysis' if analysis else ''),'scope':'RETAINED_DEV_SNAPSHOT_ONLY',
              'services':units,'attempts':[{'service_scenario_id':'MODEL_0','private':'secret_fixture'}],
              'generation':2,'recovery_action':'NONE','content_bound_supports':1,'content_bound_parameter_pairs':1,
              'operational_dispatch':False,'live_freshness_accredited':False,'original_content_unchanged':True,
              'physical_observations':0,'a6':'ND','confirmed_rf':None,'p8':'NO-GO'}
        if analysis:body['analysis_scope']='CONDITIONAL_MATHEMATICAL_ENVELOPE_ONLY'
        return a3.seal(body)

    def test_report_without_cycle_uses_native_digest_not_cycle(self):
        from types import SimpleNamespace
        from unittest.mock import Mock
        native=SimpleNamespace(SCHEMA=view.NATIVE_SCHEMA,digest=lambda d:view.sha(view.canonical(d)),_tui_cycle=Mock(side_effect=AssertionError('unexpected_cycle')))
        d=view._verified_projection(self.retained_fixture(),native)
        native._tui_cycle.assert_not_called()
        self.assertEqual(d['cycle_status'],view.ABSENT)
        self.assertEqual(d['services'][0]['A7']['conditional_envelope_only'],['1/36','13/36'])
        self.assertEqual(d['services'][0]['A6']['retained_attempt_count'],1)
        self.assertEqual(d['services'][1]['A6']['retained_attempt_count'],0)
        self.assertNotIn('secret_fixture',json.dumps(d))
        self.assertFalse(d['services'][0]['A3']['dispatch_allowed'])

    def test_report_without_analysis_is_not_given_an_envelope(self):
        d=view._retained_projection(self.retained_fixture(False))
        self.assertEqual(d['services'][0]['A7']['conditional_envelope_only'],view.ABSENT)
        self.assertEqual(d['A4']['cycle_selection'],view.ABSENT)

    def test_missing_declared_cycle_and_promotion_are_rejected(self):
        d=self.retained_fixture(); d['schema']+='-history-decision-cycle'
        with self.assertRaises(ValueError):view._retained_projection(reseal(d))
        d=self.retained_fixture();d['services'][0]['dispatch_allowed']=True
        with self.assertRaises(ValueError):view._retained_projection(reseal(d))

    def test_declared_cycle_calls_native_validator(self):
        from types import SimpleNamespace
        from unittest.mock import Mock
        d=self.retained_fixture(); c=fixture_model()['analytical_cycle'];d['analytical_cycle']=c
        d['schema']+='-history-decision-cycle';d['analytical_history']={};d['decision_review']={};d=reseal(d)
        native=SimpleNamespace(SCHEMA=view.NATIVE_SCHEMA,digest=lambda b:view.sha(view.canonical(b)),_tui_cycle=Mock(side_effect=ValueError('native_rejection')))
        with self.assertRaises(ValueError):view._verified_projection(d,native)
        native._tui_cycle.assert_called_once_with(d)

    def test_safe_diagnostic_distinguishes_stage_and_kind(self):
        with patch.object(view,'retained_root',return_value=Path('/fixture')), patch.object(view,'load_reports',side_effect=KeyError('secret_fixture')):
            with self.assertRaises(view.ModelReadError) as cm:view.load_models()
        self.assertIn('MANIFEST_OR_WRAPPER:ALL:KeyError',str(cm.exception))
        self.assertNotIn('secret_fixture',str(cm.exception))

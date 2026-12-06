"""A3/A7 binding to frozen case and condition inventories, local fixtures."""
from copy import deepcopy
import unittest
from unittest.mock import patch
from ardrec.analytics.exact_preview import digest
from ardrec.analytical_references import decode
from ardrec.coordination import native_dev_query as q, native_analytical_consumers as consumers
from ardrec.initialization.integrated_preview import assemble_integrated_preview
from ardrec.initialization.control_preview import prepare_control_preview
from test_e3_characterization_contract import initialization_sources
from test_persistence import reserve, outcome
import test_al06_native_semantics as native
import test_al06_native_rule_binding as rule_binding
import test_al06_semantic_publication as publication


def dependency_bundle():
    bundle = native.source_bundle()
    r, i, dp, c = initialization_sources('CASE-1', extra_case=True)
    cdoc=q.parse(c.source)
    cdoc['services'][0]['controls'].append({'id':'CONTROL_B','guard_rule_id':'ALLOW',
        'target_case_id':'C_DEPENDENT','precedence':1,'requires':['CONTROL_A']})
    c=prepare_control_preview(r,i,dp,cdoc)
    bundle.update(rules=r, initial=i, dependencies=dp, controls=c)
    bundle['binding']['integrated_sha256'] = assemble_integrated_preview(r,i,dp,c).sha256
    bundle['binding']['case_bindings'].append({'service_scenario_id':'S01',
        'declarative_case_id':'C_DEPENDENT','derived_case_id':'CASE-2'})
    source = deepcopy(bundle['catalog']['bindings'][0])
    source.update(derived_case_id='CASE-2',condition_id='COND-DEPENDENT')
    bundle['catalog']['bindings'].append(source)
    return native.repin(bundle)


class FrozenAgendaTests(unittest.TestCase):
    def fixture(self, state='prepared', factory=dependency_bundle):
        f=publication.AL06SemanticPublicationTests()
        self.addCleanup(f.doCleanups)
        with patch.object(publication,'source_bundle',factory):
            f.setUp()
        s=f.create() if state=='genesis' else f.prepared()
        if state in ('pending','completed'):
            reserve(s)
        if state=='completed':
            outcome(s)
            f.publish(s,f.install(f.candidate(s,1)),1)
        consumer=consumers.consume(s,expected_head=s.head_sha256,
            expected_snapshot=s.analytical_snapshot_sha256,expected_source=s.analytical_source_sha256)
        chars={o['service_scenario_id']:o['payload'] for raw in s.analytical_snapshot.references.object_bytes
               for o in (decode(raw),) if o['role']=='characterization'}
        return f, s, consumer, chars

    def read(self, data):
        f,s,v,chars=data
        before=f.tree()
        result=q.decision_review(v,v['sha256'],sources=f.bundle,characterizations=chars)
        self.assertEqual(before,f.tree())
        self.assertEqual(result['sha256'],digest({k:x for k,x in result.items() if k!='sha256'}))
        self.assertEqual(result['eligible_count'],0)
        self.assertIsNone(result['selected'])
        self.assertFalse(result['operational_dispatch'])
        return result['configured_agenda']['S01']

    @staticmethod
    def seal(v):
        v['sha256']=digest({k:x for k,x in v.items() if k!='sha256'})

    def test_frozen_dependency_order_and_actual_control_gate(self):
        a=self.read(self.fixture())
        self.assertEqual(a['case_order'],['CASE-1','CASE-2'])
        self.assertEqual(a['controls'][0]['guard_truth'],'VERDADERO')
        self.assertEqual(a['controls'][0]['logical_gate'],'VERDADERO')
        self.assertEqual(a['controls'][0]['technical_satisfaction'],'ND')
        self.assertEqual(a['control_order'],['CONTROL_A','CONTROL_B'])
        self.assertEqual(a['controls'][1]['required_controls'],['CONTROL_A'])
        self.assertEqual(a['controls'][1]['prerequisite_satisfaction'],'ND')
        self.assertEqual(a['controls'][1]['logical_gate'],'ND')
        self.assertEqual(a['cases']['CASE-1']['facts']['structural_readiness'],'VERDADERO')
        self.assertEqual(a['cases']['CASE-1']['a3_readiness'],'ND')
        self.assertEqual(a['cases']['CASE-2']['facts']['required_case_completion'],'ND')
        self.assertEqual(a['cases']['CASE-2']['operational_guard'],'FALSO')

    def test_counted_start_not_dependency_completion(self):
        a=self.read(self.fixture('completed'))
        self.assertEqual(a['cases']['CASE-2']['facts']['required_case_completion'],'ND')
        self.assertFalse(a['cases']['CASE-2']['eligible_for_a4'])

    def test_pending_changes_configured_guard(self):
        a=self.read(self.fixture('pending',rule_binding.frozen_bundle))
        self.assertEqual(a['controls'][0]['guard_truth'],'FALSO')
        self.assertEqual(a['controls'][0]['logical_gate'],'FALSO')
        self.assertEqual(a['cases']['CASE-1']['a3_readiness'],'FALSO')

    def test_omitted_condition_rehashed_rejected_in_a7(self):
        _,_,v,chars=self.fixture('genesis')
        unit=v['services'][0]
        unit['evidence_conditions'].pop()
        unit['objective_status'].pop()
        self.seal(v)
        sid=unit['service_scenario_id']
        doc={'schema':q.MODEL_SCHEMA,'scope':'MATHEMATICAL_HYPOTHESIS_ONLY',
             **{k:v[k] for k in q.MODEL_CONTEXT},'consumer_sha256':v['sha256'],
             'models':{sid:{'revisions':[],'selections':[]}}}
        with self.assertRaisesRegex(ValueError,'A10_FROZEN_CONDITION_SCOPE'):
            q.evaluate_hypotheses(v,chars,(doc,digest(doc)))

    def test_crossed_condition_and_case_rehashed_rejected(self):
        data=self.fixture();v=data[2]
        v['services'][0]['objective_status'][0]['related_cases']=['FOREIGN']
        self.seal(v)
        with self.assertRaisesRegex(ValueError,'A10_FROZEN_CONDITION_SCOPE'):
            self.read(data)

    def test_removed_case_rehashed_rejected(self):
        data=self.fixture(); v=data[2]
        v['services'][0]['cases'].pop(); self.seal(v)
        with self.assertRaisesRegex(ValueError,'A10_FROZEN_CASE_SCOPE'):
            self.read(data)

    def test_wrong_budget_and_control_rejected(self):
        data=self.fixture(); v=data[2]
        row=v['services'][0]['cases'][0]
        old=row['remaining_declared_starts']; row['remaining_declared_starts']=old+1;self.seal(v)
        with self.assertRaisesRegex(ValueError,'A10_FROZEN_CASE_BUDGET'):
            self.read(data)
        row['remaining_declared_starts']=old
        v['services'][0]['control_status'][0]['guard_rule_id']='DENY';self.seal(v)
        with self.assertRaisesRegex(ValueError,'A10_AGENDA_CONTROL_BINDING'):
            self.read(data)

    def test_rehashed_objective_promotion_rejected(self):
        data=self.fixture(); v=data[2]
        v['services'][0]['objective_status'][0]['satisfied']=True
        self.seal(v)
        with self.assertRaisesRegex(ValueError,'A10_FROZEN_CONDITION_PROMOTION'):
            self.read(data)

    def test_crossed_configuration_rejected(self):
        data=self.fixture(); f,_,v,chars=data
        with self.assertRaisesRegex(ValueError,'A10_AGENDA_CONFIGURATION_PIN'):
            q.decision_review(v,v['sha256'],sources=native.source_bundle(),characterizations=chars)

    def test_forged_case_dependency_rejected(self):
        data=self.fixture(); v=data[2]
        row=next(r for r in v['services'][0]['cases'] if r['case_id']=='CASE-2')
        row['required_cases']=[]; self.seal(v)
        with self.assertRaisesRegex(ValueError,'A10_FROZEN_CASE_REFERENCES'):
            self.read(data)

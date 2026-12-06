"""Source-bound A1/A2 and A7 math, local fixtures only."""
from copy import deepcopy
from dataclasses import replace
import hashlib
import unittest
from ardrec.analytics.exact_preview import canonical, digest
from ardrec.analytical_references import decode
from ardrec.initialization.rule_preflight import preflight_rule_configuration, RulePreflightError
from ardrec.coordination import native_dev_query as query, native_analytical_consumers as consumers
from ardrec.coordination import native_risk_integration as risk
import test_al06_native_semantics as native
import test_al06_semantic_publication as publication


class FrozenCalculationTests(unittest.TestCase):
    def rule_doc(self):
        return deepcopy(query.source_documents(native.source_bundle())['rules'])

    def test_native_field_valid_at_freeze(self):
        doc = self.rule_doc()
        doc['fields'].update(query._NATIVE_FIELDS)
        frozen = preflight_rule_configuration(doc)
        self.assertEqual(frozen._validated_source()['fields'], doc['fields'])

    def test_wrong_reserved_domain_rejected_at_freeze(self):
        doc = self.rule_doc()
        doc['fields']['ardrec_native_r0'] = 'TEXTO'
        with self.assertRaisesRegex(RulePreflightError, 'campo_nativo_reservado_invalido'):
            preflight_rule_configuration(doc)

    def test_unknown_reserved_name_rejected_at_freeze(self):
        doc = self.rule_doc()
        doc['fields']['ardrec_native_undeclared'] = 'LOGICO'
        with self.assertRaisesRegex(RulePreflightError, 'campo_nativo_reservado_invalido'):
            preflight_rule_configuration(doc)

    def test_rehashed_frozen_schema_rejected(self):
        frozen = preflight_rule_configuration(self.rule_doc())
        doc = frozen._validated_source()
        doc['fields']['ardrec_native_r0'] = 'TEXTO'
        raw = canonical(doc)
        forged = replace(frozen, source=raw, sha256=hashlib.sha256(raw).hexdigest())
        with self.assertRaisesRegex(RulePreflightError, 'campo_nativo_reservado_invalido'):
            forged._validated_source()

    def source(self, later=False):
        f = publication.AL06SemanticPublicationTests()
        self.addCleanup(f.doCleanups)
        f.setUp()
        store = f.prepared() if later else f.create()
        consumer = consumers.consume(store, expected_head=store.head_sha256,
            expected_snapshot=store.analytical_snapshot_sha256,
            expected_source=store.analytical_source_sha256)
        objects = [decode(raw) for raw in store.analytical_snapshot.references.object_bytes]
        chars = {o['service_scenario_id']:o['payload'] for o in objects if o['role']=='characterization'}
        sid = consumer['services'][0]['service_scenario_id']
        unit = consumer['services'][0]
        rows = [{'unit_id':sid,'configuration_sha256':consumer['configuration_sha256'],
                 'condition_id':c['condition_id'],'revision_id':'M-'+str(i),
                 'previous_revision_id':None,'classification':'POSITIVO_VALIDO',
                 'dimensions':[3,3,4,4],'substitution':{'probability':None,'impact':None}}
                for i,c in enumerate(unit['evidence_conditions'])]
        doc = {'schema':query.MODEL_SCHEMA, 'scope':'MATHEMATICAL_HYPOTHESIS_ONLY',
               **{k:consumer[k] for k in query.MODEL_CONTEXT},'consumer_sha256':consumer['sha256'],
               'models':{sid:{'revisions':rows,'selections':[]}}}
        return consumer, chars, doc, sid

    def test_exact_model_from_frozen_source(self):
        for later in (False, True):
            with self.subTest(later=later):
                consumer, chars, doc, sid = self.source(later)
                out = query.evaluate_hypotheses(consumer, chars, (doc,digest(doc)))
                self.assertEqual(out['services'][0]['model']['analysis']['accumulated_evidence'],'3/4')
                self.assertIsNone(out['confirmed_rf'])
                self.assertEqual(out['generation'],consumer['generation'])
                self.assertFalse(out['operational_dispatch'])

    def test_same_r0_different_ordinal_source_rejected(self):
        v, chars, doc, sid = self.source()
        chars[sid]['ordinal_source'].update(exposure=4,probability=2)
        self.assertEqual(risk.baseline(chars[sid])[1]['initial_risk'],chars[sid]['initial_risk'])
        with self.assertRaisesRegex(ValueError,'A10_HYPOTHESIS_CHARACTERIZATION_PIN'):
            query.evaluate_hypotheses(v, chars, (doc,digest(doc)))

    def test_crossed_characterization_rejected(self):
        v, chars, doc, sid = self.source()
        other = next(k for k in chars if k != sid)
        chars[sid] = deepcopy(chars[other])
        with self.assertRaisesRegex(ValueError,'A10_HYPOTHESIS_CHARACTERIZATION_PIN'):
            query.evaluate_hypotheses(v, chars, (doc,digest(doc)))

    def test_corrupted_consumer_rejected(self):
        v, chars, doc, sid = self.source()
        v['services'][0]['documentary_attempt_count'] += 1
        with self.assertRaisesRegex(ValueError,'A10_HYPOTHESIS_CONSUMER_PIN'):
            query.evaluate_hypotheses(v, chars, (doc,digest(doc)))

    def test_wrong_role_pin_rehashed_consumer_rejected(self):
        v, chars, doc, sid = self.source()
        v['services'][0]['role_pins']['characterization'] = 'f'*64
        v['sha256'] = digest({k:x for k,x in v.items() if k!='sha256'})
        doc['consumer_sha256'] = v['sha256']
        with self.assertRaisesRegex(ValueError,'A10_HYPOTHESIS_CHARACTERIZATION_PIN'):
            query.evaluate_hypotheses(v, chars, (doc,digest(doc)))

    def test_empty_and_duplicate_conditions_not_zero(self):
        for conditions in ([],['C1','C1']):
            with self.subTest(conditions=conditions), self.assertRaisesRegex(ValueError,'AL06_A7_MODEL_CONDITION_SCOPE'):
                risk.hypothesis({'exposure':3,'probability':3,'impact':3,'context':[3,3,3]},
                    'S01','a'*64,conditions,{'revisions':[],'selections':[]})

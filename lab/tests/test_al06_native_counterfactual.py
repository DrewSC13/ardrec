"""Counterfactuals and native journal fixtures, not physical observations."""
from copy import deepcopy
import unittest

from ardrec.analytics.exact_preview import digest
from ardrec.coordination import native_counterfactual as engine
from ardrec.coordination import native_admission as admission
import test_al06_native_risk_integration as fixtures

B = {'exposure': 3, 'probability': 3, 'impact': 3, 'context': [3, 3, 3]}


def receipt(aid, age='WITHIN_POLICY', disposition='DOCUMENTARY_MATCH'):
    return {'attempt_id': aid, 'revision_sha256': digest(['revision', aid]),
            'native_provenance_row_sha256': digest(['receipt', aid]),
            'effective_parameters_reference': 'EFFECTIVE-' + aid,
            'documentary_age_status': age, 'documentary_admission': disposition}


def source():
    out = {'record_id': 'R1', 'execution_id': 'E1', 'configuration_sha256': 'a'*64,
           'generation': 2, 'head_sha256': 'b'*64, 'snapshot_sha256': 'c'*64,
           'a6': 'ND', 'confirmed_rf': None, 'technical_truth_accredited': False,
           'physical_freshness_accredited': False, 'operational_dispatch': False,
           'p8': 'NO-GO', 'services': [{'service_scenario_id': 'S01', 'role_pins': {},
               'a7_denial_model': {'source': {'baseline': B}},
               'closure': {'candidate_transition': None, 'applied_transition': None},
               'conditions': [{'condition_id': 'C1', 'documentary_decision': 'DOCUMENTARY_SELECTED',
                               'receipts': [receipt('A1')]},
                              {'condition_id': 'C2', 'documentary_decision': 'DOCUMENTARY_SELECTED',
                               'receipts': [receipt('A2', disposition='DOCUMENTARY_MISMATCH')]}]}]}
    out['sha256'] = digest(out)
    return out


def review(cid, r, cls, dims, probability=None):
    return {'service_scenario_id': 'S01', 'condition_id': cid,
            **{k: r[k] for k in ('attempt_id', 'revision_sha256',
                'native_provenance_row_sha256', 'effective_parameters_reference')},
            'classification': cls, 'dimensions': dims,
            'substitution': {'probability': probability, 'impact': None},
            'justification': 'Explicit hypothetical scenario, not measured truth.'}


def inputs(s, rows=None):
    if rows is None:
        c1, c2 = s['services'][0]['conditions']
        rows = [review('C1', c1['receipts'][0], 'POSITIVO_VALIDO', [3,3,4,4]),
                review('C2', c2['receipts'][0], 'NEGATIVO_VALIDO', [0,0,4,4], 1)]
    return {'schema': engine.INPUT, 'scope': engine.SCOPE,
            **{k: s[k] for k in engine.CONTEXT}, 'admission_sha256': s['sha256'], 'reviews': rows}


class NativeCounterfactualTests(unittest.TestCase):
    def run_model(self, s, h):
        return engine._evaluate(s, h, digest(h))

    def test_exact_oracle_no_promotion(self):
        s = source(); r = self.run_model(s, inputs(s)); unit = r['services'][0]
        self.assertEqual(unit['rf_counterfactual'], '19/36')
        self.assertEqual(unit['model']['analysis']['accumulated_evidence'], '3/4')
        self.assertEqual(unit['model']['analysis']['substituted_baseline'], '1/3')
        self.assertIsNone(unit['confirmed_rf']); self.assertIsNone(unit['rf_candidate_technical'])
        self.assertEqual(unit['a9_numeric_publication'], 'DENIED')
        self.assertFalse(r['effective_parameters_accredited']); self.assertEqual(r['p8'], 'NO-GO')

    def test_missing_review_is_unknown(self):
        s = source(); h = inputs(s); h['reviews'].pop()
        r = self.run_model(s, h)['services'][0]
        self.assertIsNone(r['rf_counterfactual']); self.assertIn('CONDITION_INCOMPLETE:C2', r['pending'])

    def test_mismatch_is_not_automatic_negative(self):
        s = source(); r = self.run_model(s, inputs(s, []))
        self.assertEqual(r['point_count'], 0); self.assertEqual(r['a6'], 'ND')

    def test_duplicate_review_rejected(self):
        s = source(); h = inputs(s); h['reviews'].append(deepcopy(h['reviews'][0]))
        with self.assertRaisesRegex(ValueError, 'REVIEW_BINDING'): self.run_model(s, h)

    def test_foreign_condition_rejected(self):
        s = source(); h = inputs(s); h['reviews'][0]['condition_id'] = 'C2'
        with self.assertRaisesRegex(ValueError, 'REVIEW_BINDING'): self.run_model(s, h)

    def test_receipt_hash_rejected(self):
        s = source(); h = inputs(s); h['reviews'][0]['native_provenance_row_sha256'] = '0'*64
        with self.assertRaisesRegex(ValueError, 'RECEIPT_PIN'): self.run_model(s, h)

    def test_parameter_reference_rejected(self):
        s = source(); h = inputs(s); h['reviews'][0]['effective_parameters_reference'] = 'OTHER'
        with self.assertRaisesRegex(ValueError, 'PARAMETER_REFERENCE'): self.run_model(s, h)

    def test_expired_receipt_rejected(self):
        s = source(); s['services'][0]['conditions'][0]['receipts'][0]['documentary_age_status'] = 'EXPIRED'
        h = inputs(s)
        with self.assertRaisesRegex(ValueError, 'REVIEW_BINDING'): self.run_model(s, h)

    def test_conflicting_reviews_do_not_choose_latest(self):
        s = source(); c = s['services'][0]['conditions'][0]; c['receipts'].append(receipt('A3'))
        h = inputs(s); h['reviews'].append(review('C1', c['receipts'][1], 'NEGATIVO_VALIDO', [0,0,4,4]))
        r = self.run_model(s, h)['services'][0]
        self.assertIsNone(r['rf_counterfactual']); self.assertFalse(r['model']['mathematical_point_available'])

    def test_equivalent_reviews_use_max_once(self):
        s = source(); c = s['services'][0]['conditions'][0]; c['receipts'].append(receipt('A3'))
        h = inputs(s); h['reviews'].append(review('C1', c['receipts'][1], 'POSITIVO_VALIDO', [3,3,4,4]))
        r = self.run_model(s, h)['services'][0]
        self.assertEqual(r['rf_counterfactual'], '19/36')
        self.assertEqual(r['model']['active_model_revision_count'], 2)
        self.assertEqual(r['model']['equivalent_revision_count'], 1)

    def test_input_pin_and_context(self):
        s = source(); h = inputs(s)
        with self.assertRaisesRegex(ValueError, 'INPUT_PIN'): engine._evaluate(s, h, '0'*64)
        h['generation'] += 1
        with self.assertRaisesRegex(ValueError, 'CONTEXT'): self.run_model(s, h)

    def test_native_replay_empty_and_no_write(self):
        f = fixtures.NativeRiskIntegrationTests(); self.addCleanup(f.doCleanups)
        native, before, kwargs = f.prepare()
        a = admission.build(native.path, **kwargs); h = inputs(a, [])
        args = dict(**kwargs, hypotheses=h, expected_hypotheses_sha256=digest(h))
        r = engine.build(native.path, **args)
        self.assertEqual(r['point_count'], 0); self.assertIsNone(r['published_generation'])
        self.assertTrue(engine.verify(r, r['sha256'], native.path, **args))
        self.assertEqual(before, native.tree())

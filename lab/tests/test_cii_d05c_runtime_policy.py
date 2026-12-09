"""D05-C10 policy conformance tests (MODEL; no native requests)."""
from copy import deepcopy
import unittest
from ardrec.analytics.exact_preview import canonical
from ardrec.coordination import d05c_runtime_policy as p, d05c_scope_contract as s
from ardrec.coordination import r146_independent_install as crypto
from test_cii_d05c_scope_contract import fixture


class D05CRuntimePolicyTests(unittest.TestCase):
    def setUp(self):
        self.contract=s.bind(**fixture())
        base={'operational_authority':False,'dispatch_allowed':False,'granted_observations':0,
              'p8':'NO-GO','runtime_policy_approved':False,'native_request_created':False,'native_a5_reserved':0}
        prior={**base,'custody_mode':'SINGLE_HUMAN_OPERATOR','planned_total_ceiling':3,
               'native_a5_required':True,'restoration_required':True,
               **dict.fromkeys(('automatic_retry','exploitation','external_network','remote_writes','independent_human_authority_claimed'),False)}
        self.kw={'contract':self.contract,'contract_pin':self.contract['sha256'],'prior':prior,'review':base}
        for name in ('prior','review'):
            raw=canonical(self.kw[name]); self.kw[name+'_raw']=raw; self.kw[name+'_pin']=crypto.sha(raw)
        self.policy=p.build(**self.kw)
        row=self.policy['cases'][0]
        self.intent={'protocol':row['protocol'],'identity':row['identity'],'materials':row['materials'],
                     'declared_scope':dict(s.SCOPE),'consumed':dict.fromkeys(s.PROTOCOLS,0)}

    def test_policy_bound(self):
        self.assertEqual(len(self.policy['cases']),3)
        self.assertFalse(self.policy['runtime_policy_approved'])
        self.assertEqual(self.policy['granted_observations'],0)

    def test_positive_conformance_not_authority(self):
        r=p.review_intent(self.policy,self.policy['sha256'],**self.intent)
        self.assertTrue(r['policy_conformant_intent'])
        self.assertFalse(r['dispatch_allowed'])
        self.assertFalse(r['ledger_accredited'])

    def test_cross_case(self):
        self.intent['identity']=self.policy['cases'][1]['identity']
        with self.assertRaisesRegex(ValueError,'IDENTITY'): p.review_intent(self.policy,self.policy['sha256'],**self.intent)

    def test_material_drift(self):
        self.intent['materials']=deepcopy(self.intent['materials']); self.intent['materials']['profile']['sha256']='f'*64
        with self.assertRaisesRegex(ValueError,'IDENTITY'): p.review_intent(self.policy,self.policy['sha256'],**self.intent)

    def test_retry_rejected(self):
        self.intent['consumed'][self.intent['protocol']]=1
        with self.assertRaisesRegex(ValueError,'CEILING'): p.review_intent(self.policy,self.policy['sha256'],**self.intent)

    def test_unknown_ledger(self):
        self.intent['consumed']['ssh']=None
        with self.assertRaisesRegex(ValueError,'LEDGER'): p.review_intent(self.policy,self.policy['sha256'],**self.intent)

    def test_scope_expansion(self):
        self.intent['declared_scope']['remote_writes']=True
        with self.assertRaisesRegex(ValueError,'SCOPE'): p.review_intent(self.policy,self.policy['sha256'],**self.intent)

    def test_source_drift(self):
        self.kw['prior_raw']+=b' '
        with self.assertRaisesRegex(ValueError,'RAW_PIN'): p.build(**self.kw)

    def test_authority_promotion(self):
        self.kw['review']['operational_authority']=True
        raw=canonical(self.kw['review']); self.kw['review_raw']=raw; self.kw['review_pin']=crypto.sha(raw)
        with self.assertRaisesRegex(ValueError,'BOUNDARY'): p.build(**self.kw)

    def test_explicit_policy_review(self):
        r=p.record_operator_review(self.policy,self.policy['sha256'],statement=p.APPROVAL)
        self.assertTrue(r['operator_review_recorded'])
        self.assertFalse(r['runtime_policy_approved'])
        self.assertFalse(r['operational_authority'])

    def test_review_not_implied(self):
        with self.assertRaisesRegex(ValueError,'REVIEW_STATEMENT'):
            p.record_operator_review(self.policy,self.policy['sha256'],statement='SI')

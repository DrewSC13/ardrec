"""Model acceptance of the retained native refusal path."""
import unittest
from copy import deepcopy
from unittest.mock import patch

from ardrec.analytics.exact_preview import digest
from ardrec.coordination import d05c_native_gate as g, d05c_scope_contract as scope
from ardrec.coordination import d05c_typed_successor as typed
from ardrec.state import StateError
from test_cii_d05c_typed_successor import model
from test_cii_d05c_scope_contract import fixture


class D05CNativeGateTests(unittest.TestCase):
    def setUp(self):
        kw,_=model(); docs,_,_,_,_,_=typed.build(**kw)
        f=fixture(); c=scope.bind(**f)
        self.args=dict(contract=c,contract_pin=c['sha256'],view=f['view'],view_pin=f['view']['sha256'],state_doc=docs['state'])

    def test_native_chain(self):
        out=g.review(**self.args)
        self.assertEqual(len(out['services']),3)
        self.assertEqual(out['selection']['eligible_count'],0)
        self.assertIsNone(out['selection']['selected'])
        self.assertEqual(out['a5_native_refusal'],'dispatch_blocked')
        self.assertFalse(out['native_request_created'])
        self.assertEqual(out['native_a5_reserved'],0)

    def test_no_priority_invented(self):
        out=g.review(**self.args)
        for row in out['selection']['candidates']:
            self.assertIsNone(row['priority']); self.assertIsNone(row['precedence'])
            self.assertIn('GUARD_NOT_TRUE',row['blockers'])
        self.assertTrue(all(r['facts']['physical_authority']=='FALSO' and r['facts']['prospective_budget_available']=='FALSO' for r in out['services']))

    def test_contract_pin(self):
        self.args['contract_pin']='f'*64
        with self.assertRaisesRegex(ValueError,'CONTRACT'): g.review(**self.args)

    def test_view_pin(self):
        self.args['view_pin']='f'*64
        with self.assertRaisesRegex(ValueError,'VIEW'): g.review(**self.args)

    def test_state_drift(self):
        self.args['state_doc']={}
        with self.assertRaisesRegex(ValueError,'STATE_PIN'): g.review(**self.args)

    def test_no_grant_promotion(self):
        c=deepcopy(self.args['contract']); c['granted_observations']=1
        c.pop('sha256'); c['sha256']=digest(c)
        self.args.update(contract=c,contract_pin=c['sha256'])
        with self.assertRaisesRegex(ValueError,'CONTRACT'): g.review(**self.args)

    def test_wrong_native_refusal(self):
        with patch.object(g,'reserve_attempt',side_effect=StateError('context_mismatch')):
            with self.assertRaisesRegex(ValueError,'A5_WRONG_REFUSAL'): g.review(**self.args)

    def test_unexpected_acceptance(self):
        with patch.object(g,'reserve_attempt',return_value=None):
            with self.assertRaisesRegex(ValueError,'A5_UNEXPECTED_ACCEPTANCE'): g.review(**self.args)

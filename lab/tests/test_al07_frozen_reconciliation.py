"""Real child, native stores and frozen local context; no service connections."""
import json
import time
import unittest
from unittest.mock import patch
from ardrec import frozen_reconciliation as binding
from ardrec.coordination import r189_single_operator_profile as f1
from ardrec.live_peer import canonical,digest,LivePeerGuard
from ardrec.reconciliation import inspect_recovery
from ardrec.reconciliation_transport import ExchangeError
from ardrec.supervised_reconciliation import reconcile_bound
import test_al07_supervised_reconciliation as fixtures

class FrozenReconciliationTests(unittest.TestCase):
    def setup_case(self):
        s,_,_,q,result,kw=fixtures.SupervisedReconciliationTests.prepare(self)
        ident=binding.local_identity();now=time.monotonic_ns()
        profile=f1.canonical(f1.build_profile(head='a'*40,tree='b'*40,operator_uid=ident['uid'],operator_id='local-test'))
        d={'schema':binding.SCHEMA,'scope':'RECONCILIATION_ONLY',**ident,'issued_ns':now,'expires_ns':now+60_000_000_000,
           'source_head':'a'*40,'source_tree':'b'*40,'operator_id':'local-test','operator_profile_sha256':digest(profile),
           'worker_sha256':kw['expected_worker_sha256'],'technical_head':kw['expected_journal_head_sha256'],**binding.context(s,q)}
        return s,q,result,kw,d,profile

    def policy(self,d,p):
        raw=canonical(d);return binding.FrozenReconciliation(raw,expected_sha256=digest(raw),operator_profile=p)

    def assert_pending(self,s,q,head):
        self.assertEqual(s.head_sha256,head);self.assertEqual(inspect_recovery(s).open_query,q)
        self.assertFalse(inspect_recovery(s).new_execution_authorized)

    def test_real_bound_reconciliation(self):
        s,q,result,kw,d,p=self.setup_case();g=self.policy(d,p)
        answer=reconcile_bound(s,binding=g,**kw)
        self.assertEqual(answer.decision.result,result);self.assertTrue(answer.worker_exit_ok)
        self.assertFalse(answer.decision.new_execution_authorized)
        self.assertEqual(s.state.incorporated_execution_count,0)

    def test_wrong_policy_pin(self):
        s,q,_,kw,d,p=self.setup_case()
        with self.assertRaisesRegex(binding.BindingError,'policy_pin'):
            binding.FrozenReconciliation(canonical(d),expected_sha256='0'*64,operator_profile=p)

    def test_wrong_profile_pin(self):
        s,q,_,kw,d,p=self.setup_case();d['operator_profile_sha256']='0'*64
        with self.assertRaisesRegex(binding.BindingError,'profile_pin'):self.policy(d,p)

    def test_foreign_profile(self):
        s,q,_,kw,d,p=self.setup_case();d['source_head']='c'*40
        with self.assertRaises(ValueError):self.policy(d,p)

    def test_wrong_session(self):
        s,q,_,kw,d,p=self.setup_case();d['boot_id']='other'
        with self.assertRaisesRegex(binding.BindingError,'session_identity'):self.policy(d,p)

    def test_expired(self):
        s,q,_,kw,d,p=self.setup_case();d['issued_ns']=1;d['expires_ns']=2
        with self.assertRaisesRegex(binding.BindingError,'expired'):self.policy(d,p)

    def test_crossed_context_before_spawn(self):
        s,q,_,kw,d,p=self.setup_case();head=s.head_sha256
        for key in ('configuration_sha256','analytical_head','query_sha256','request_sha256','payload_sha256','profile_reference','parameters_reference','record_id','execution_id','versions'):
            with self.subTest(key=key):
                bad=dict(d);bad[key]='0'*64;g=self.policy(bad,p)
                with patch('ardrec.supervised_reconciliation.subprocess.Popen') as launch:
                    with self.assertRaisesRegex(binding.BindingError,'context'):reconcile_bound(s,binding=g,**kw)
                    launch.assert_not_called()
                self.assert_pending(s,q,head)

    def test_wrong_worker(self):
        s,q,_,kw,d,p=self.setup_case();d['worker_sha256']='0'*64;g=self.policy(d,p)
        with self.assertRaisesRegex(binding.BindingError,'worker'):reconcile_bound(s,binding=g,**kw)
        self.assert_pending(s,q,kw['expected_head'])

    def test_wrong_technical_head(self):
        s,q,_,kw,d,p=self.setup_case();d['technical_head']='0'*64;g=self.policy(d,p)
        with self.assertRaisesRegex(binding.BindingError,'technical_head'):reconcile_bound(s,binding=g,**kw)
        self.assert_pending(s,q,kw['expected_head'])

    def test_reuse(self):
        s,q,_,kw,d,p=self.setup_case();g=self.policy(d,p)
        args={'worker_sha256':kw['expected_worker_sha256'],'technical_head':kw['expected_journal_head_sha256']}
        g.begin(s,q,**args)
        with self.assertRaisesRegex(binding.BindingError,'reused'):g.begin(s,q,**args)

    def test_revoked_before_launch(self):
        s,q,_,kw,d,p=self.setup_case();g=self.policy(d,p);g.revoke()
        with self.assertRaisesRegex(binding.BindingError,'revoked'):reconcile_bound(s,binding=g,**kw)
        self.assert_pending(s,q,kw['expected_head'])

    def test_revoked_before_confirm(self):
        s,q,_,kw,d,p=self.setup_case();g=self.policy(d,p);original=LivePeerGuard.bind_query;calls=[]
        def revoke_on_second(peer,*args):
            original(peer,*args);calls.append(1)
            if len(calls)==2:g.revoke()
        with patch.object(LivePeerGuard,'bind_query',revoke_on_second):
            with self.assertRaisesRegex(ExchangeError,'al07_binding_revoked'):reconcile_bound(s,binding=g,**kw)
        self.assertEqual(len(calls),2);self.assert_pending(s,q,kw['expected_head'])

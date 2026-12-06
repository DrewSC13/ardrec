"""Local A10 reconciliation decisions and explicit terminalization, no dispatch."""
from copy import deepcopy
from hashlib import sha256
import unittest
from unittest.mock import patch

from ardrec.analytics.exact_preview import digest
from ardrec.coordination import native_risk_integration as risk
from ardrec.coordination import native_dev_query as native_query
from ardrec.coordination import native_analytical_consumers as consumers
from ardrec.reconciliation import complete_query, fail_query
from ardrec.state import InvocationPhase
from test_reconciliation import query, reply
from test_persistence import reserve
from test_native_generation_custody import Interrupted, interrupt_at
import test_al06_semantic_publication as publication
import test_al06_retained_cycle as retained


class NativeRecoveryCheckpointTests(unittest.TestCase):
    def setUp(self):
        self.f = publication.AL06SemanticPublicationTests()
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)

    def store(self, pending=True):
        s = self.f.prepared() if pending else self.f.create()
        if pending:
            reserve(s)
        return s

    def args(self, s):
        pins = dict(expected_head=s.head_sha256, expected_snapshot=s.analytical_snapshot_sha256,
                    expected_source=s.analytical_source_sha256)
        return {**pins, 'expected_consumer_sha256':consumers.consume(s, **pins)['sha256']}

    def checkpoint(self, s):
        before = self.f.tree()
        r = risk.native_recovery_checkpoint(s, **self.args(s))
        self.assertEqual(r['sha256'], digest({k:v for k,v in r.items() if k!='sha256'}))
        self.assertFalse(r['operational_dispatch']); self.assertFalse(r['new_execution_authorized'])
        self.assertEqual(before, self.f.tree())
        return r

    def exhausted(self):
        s = self.store()
        raw = query(s, limit=1)
        fail_query(s, raw, failure='TIMEOUT')
        return s

    def test_genesis_and_pending_no_implicit_budget(self):
        s = self.store(False)
        r = self.checkpoint(s)
        self.assertEqual(r['next_action'], 'NONE')
        self.assertIsNone(r['query_limit']); self.assertIsNone(r['queries_remaining'])

    def test_open_query_pinned_and_read_only(self):
        s = self.store()
        r = self.checkpoint(s)
        self.assertEqual(r['next_action'],'QUERY_REQUIRED')
        raw = query(s, limit=2)
        r = self.checkpoint(s)
        self.assertEqual(r['structural_action'],'RECONCILE_QUERY_INCOMPLETE')
        self.assertEqual(r['next_action'],'QUERY_INCOMPLETE')
        self.assertEqual(r['open_query_sha256'],sha256(raw).hexdigest())
        self.assertEqual((r['queries_used'],r['query_limit'],r['queries_remaining']),(1,2,1))

    def test_status_without_full_result_and_then_ready(self):
        s = self.store()
        raw = query(s,limit=2)
        response, result = reply(raw,full=False)
        complete_query(s,raw,response,result=result)
        r = self.checkpoint(s)
        self.assertEqual(r['next_action'],'RESULT_REQUIRED')
        self.assertIsNone(r['full_result_sha256'])
        raw = query(s,number=2,limit=2)
        response,result = reply(raw)
        complete_query(s,raw,response,result=result)
        r = self.checkpoint(s)
        self.assertEqual(r['next_action'],'READY_FOR_VALIDATION')
        self.assertEqual(r['full_result_sha256'],sha256(result).hexdigest())
        self.assertEqual(r['queries_remaining'],0)

    def test_exhaustion_explicit_action_preserves_generation_and_attempt(self):
        s = self.exhausted(); args = self.args(s); r = self.checkpoint(s)
        self.assertEqual(r['next_action'],'BUDGET_EXHAUSTED')
        state=s.state; history=s.reconciliation_history
        terminal=risk.advance_native_recovery(s,expected_checkpoint_sha256=r['sha256'],**args)
        self.assertEqual(terminal['checkpoint']['next_action'],'INVOCATION_ENDED')
        self.assertEqual(s.state.invocation,InvocationPhase.DETENIDA)
        self.assertEqual(s.state.confirmed,state.confirmed)
        self.assertEqual(s.state.attempts,state.attempts)
        self.assertEqual(s.reconciliation_history,history)
        self.assertEqual(s.analytical_snapshot_sha256,args['expected_snapshot'])
        self.assertFalse(terminal['new_publication'])
        old = self.f.tree(); head=s.head_sha256; s.close()
        with self.f.open(expected_head=head) as recovered:
            self.assertEqual(self.checkpoint(recovered),terminal['checkpoint'])
            with self.assertRaises(ValueError):
                risk.advance_native_recovery(recovered,expected_checkpoint_sha256=r['sha256'],**args)
        self.assertEqual(old,self.f.tree())

    def test_wrong_pin_and_nonexhausted_denied_without_write(self):
        s = self.store(); args=self.args(s); r=self.checkpoint(s); old=self.f.tree()
        with self.assertRaisesRegex(ValueError,'AL06_RECOVERY_NOT_EXHAUSTED'):
            risk.advance_native_recovery(s,expected_checkpoint_sha256=r['sha256'],**args)
        with self.assertRaisesRegex(ValueError,'AL06_RECOVERY_CHECKPOINT_PIN'):
            risk.advance_native_recovery(s,expected_checkpoint_sha256='0'*64,**args)
        with self.assertRaisesRegex(ValueError,'AL06_RECOVERY_CONSUMER_PIN'):
            risk.native_recovery_checkpoint(s,**dict(args,expected_consumer_sha256='0'*64))
        self.assertEqual(old,self.f.tree())

    def test_lost_ack_terminal_reopens_without_repeating(self):
        s=self.exhausted(); args=self.args(s); r=self.checkpoint(s); s.close()
        with self.f.open(fault=interrupt_at('commit:acknowledge')) as writer:
            with self.assertRaises(Interrupted):
                risk.advance_native_recovery(writer,expected_checkpoint_sha256=r['sha256'],**args)
        before=self.f.tree()
        with self.f.open() as recovered:
            after=self.checkpoint(recovered)
            self.assertEqual(after['next_action'],'INVOCATION_ENDED')
            self.assertEqual(after['terminal_reason'],'A10-BUDGET-'+args['expected_head'])
            self.assertEqual(after['snapshot_sha256'],args['expected_snapshot'])
        self.assertEqual(before,self.f.tree())

    def test_failure_before_head_reopens_exhausted(self):
        s=self.exhausted(); args=self.args(s); r=self.checkpoint(s); s.close()
        with self.f.open(fault=interrupt_at('head:before_replace')) as writer:
            with self.assertRaises(Interrupted):
                risk.advance_native_recovery(writer,expected_checkpoint_sha256=r['sha256'],**args)
        with self.f.open(expected_head=args['expected_head']) as recovered:
            self.assertEqual(self.checkpoint(recovered),r)
            terminal=risk.advance_native_recovery(recovered,expected_checkpoint_sha256=r['sha256'],**args)
            self.assertEqual(terminal['checkpoint']['next_action'],'INVOCATION_ENDED')

    def test_crossed_state_and_checkpoint_rejected(self):
        s=self.store(); args=self.args(s); v=consumers.consume(s, **{k:x for k,x in args.items() if k!='expected_consumer_sha256'})
        c=self.checkpoint(s); raw=query(s,limit=1)
        with self.assertRaisesRegex(ValueError,'AL06_RECOVERY_CONTEXT'):
            risk._native_recovery_checkpoint(s,v)
        v2=consumers.consume(s,expected_head=s.head_sha256,expected_snapshot=s.analytical_snapshot_sha256,expected_source=s.analytical_source_sha256)
        with self.assertRaisesRegex(ValueError,'A10_A5_CHECKPOINT_CONTEXT'):
            native_query._retained_recovery(s.state,v2,s.recovery_action,checkpoint=c)
        self.assertIsNotNone(raw)

    def test_retained_cli_open_query_replays_without_writing(self):
        f=retained.RetainedCycleTests();self.addCleanup(f.doCleanups)
        def with_query(s):
            reserve(s)
            query(s,limit=2)
        with patch.object(retained,'reserve',side_effect=with_query):
            fixture=f.fixture('pending')
        r=f.read(fixture)
        c=r['analytical_cycle']['a5_recovery']['reconciliation']
        self.assertEqual(c['next_action'],'QUERY_INCOMPLETE')
        self.assertEqual(c['queries_remaining'],1)
        self.assertEqual(r['recovery_action'],'RECONCILE_QUERY_INCOMPLETE')
        self.assertFalse(r['operational_dispatch'])

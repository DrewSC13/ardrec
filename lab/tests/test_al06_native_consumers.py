"""Native consumer integration on temporary stores; no external execution."""
from copy import deepcopy
import unittest

from ardrec.coordination import native_analytical_consumers as consumer
from ardrec.coordination import durable_source_guards as guards
from ardrec.persistence import DurableStore
from ardrec.state import Transition
from test_persistence import INITIAL, context, reserve, outcome
import test_al06_semantic_publication as fixtures


class AL06NativeConsumerTests(unittest.TestCase):
    def setUp(self):
        self.f = fixtures.AL06SemanticPublicationTests()
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)

    def args(self,s):
        return dict(expected_head=s.head_sha256, expected_snapshot=s.analytical_snapshot_sha256,
                    expected_source=s.analytical_source_sha256)

    def read(self,s,**changes):
        return consumer.consume(s,**(self.args(s)|changes))

    def unit(self,r,sid='S01'):
        return next(x for x in r['services'] if x['service_scenario_id']==sid)

    def diagnostic_args(self,s):
        a=self.args(s)
        return dict(record_id='REG-1',configuration_sha256='a'*64,
                    expected_head=a['expected_head'],archive_path=self.f.root/'archive',
                    expected_snapshot=a['expected_snapshot'],semantic_sources=self.f.bundle,
                    expected_semantic_source_sha256=a['expected_source'],custody=self.f.custody)

    def test_initial_projection_and_seven_role_pins(self):
        s=self.f.create(); r=self.read(s); u=self.unit(r)
        self.assertEqual(len(u['role_pins']),7)
        self.assertEqual(set(u['role_pins']),set(consumer.ROLES))
        self.assertTrue(r['native_semantics_verified']); self.assertIsNone(u['confirmed_rf'])
        self.assertEqual(u['a6'],'ND'); self.assertFalse(r['dispatch_allowed'])
        self.assertEqual(u['confirmed_phase'],'PREPARADO')
        self.assertEqual(len(r['services']),2)

    def test_deterministic_and_no_native_writes(self):
        s=self.f.create(); before=self.f.tree()
        self.assertEqual(self.read(s),self.read(s));self.assertEqual(before,self.f.tree())

    def test_wrong_head(self):
        s=self.f.create()
        with self.assertRaisesRegex(ValueError,'AL06_CONSUMER_PIN'):self.read(s,expected_head='0'*64)

    def test_wrong_snapshot(self):
        s=self.f.create()
        with self.assertRaisesRegex(ValueError,'AL06_CONSUMER_PIN'):self.read(s,expected_snapshot='0'*64)

    def test_wrong_source(self):
        s=self.f.create()
        with self.assertRaisesRegex(ValueError,'AL06_CONSUMER_PIN'):self.read(s,expected_source='0'*64)

    def test_legacy_mode_rejected(self):
        with DurableStore.create(self.f.root/'legacy',INITIAL) as s:
            with self.assertRaisesRegex(ValueError,'AL06_CONSUMER_MODE'):
                consumer.consume(s,expected_head=s.head_sha256,expected_snapshot='0'*64,expected_source='0'*64)

    def test_no_positive_technical_claim_at_genesis(self):
        r=self.read(self.f.create());u=self.unit(r)
        self.assertFalse(r['technical_truth_accredited']);self.assertFalse(r['external_freshness_accredited'])
        self.assertFalse(r['operational_authority']);self.assertEqual(r['p8'],'NO-GO')
        self.assertIsNone(u['closure']['candidate_transition'])
        self.assertTrue(all(x['status']=='ND' and x['satisfied'] is None for x in u['objective_status']))
        self.assertTrue(all(x['classification']=='ND' and x['vigencia']=='ND' for x in u['evidence_conditions']))
        self.assertTrue(all(x['guard_status']=='ND' and not x['ready'] for x in u['control_status']))

    def test_pending_reservation_blocks_all_services_without_count(self):
        s=self.f.prepared();pin=s.analytical_snapshot_sha256;reserve(s);r=self.read(s)
        self.assertEqual(r['snapshot_sha256'],pin);self.assertEqual(r['pending_attempts'],['ATT-1'])
        for u in r['services']:
            self.assertEqual(u['incorporated_case_executions'],0)
            self.assertTrue(all('UNRECONCILED_ATTEMPT' in x['structural_blockers'] for x in u['cases']))
            self.assertIsNone(u['closure']['candidate_transition'])

    def test_staged_transition_is_not_confirmed(self):
        s=self.f.create();s.transition('S01',Transition.PREPARAR,context(s,Transition.PREPARAR))
        r=self.read(s);u=self.unit(r)
        self.assertTrue(r['unpublished_candidate']);self.assertEqual(u['confirmed_phase'],'PREPARADO')
        self.assertNotEqual(u['candidate_phase'],u['confirmed_phase'])
        self.assertIn('UNPUBLISHED_CANDIDATE',u['cases'][0]['structural_blockers'])

    def test_result_before_incorporation_is_not_evidence(self):
        s=self.f.prepared();reserve(s);outcome(s);u=self.unit(self.read(s))
        self.assertEqual(u['incorporated_case_executions'],0)
        self.assertEqual(u['documentary_attempt_count'],0)
        self.assertIsNone(u['confirmed_rf'])

    def test_receipt_after_publication_is_counted_not_truth(self):
        s=self.f.prepared();reserve(s);outcome(s);c=self.f.candidate(s,1)
        self.f.publish(s,self.f.install(c),1);u=self.unit(self.read(s))
        self.assertEqual(u['incorporated_case_executions'],1);self.assertEqual(u['incorporated_receipt_count'],1)
        self.assertIsNone(u['confirmed_rf']);self.assertEqual(u['a6'],'ND')
        self.assertEqual(u['closure']['window']['variations'],[])

    def test_verified_non_start_not_counted(self):
        s=self.f.prepared();reserve(s);outcome(s,no_start=True);c=self.f.candidate(s,1)
        self.f.publish(s,self.f.install(c),1);u=self.unit(self.read(s))
        self.assertEqual(u['incorporated_case_executions'],0);self.assertEqual(u['incorporated_receipt_count'],1)

    def test_native_recovery_reproduces_consumer(self):
        s=self.f.prepared();reserve(s);expected=self.read(s);head=s.head_sha256;s.close()
        with self.f.open(expected_head=head) as recovered:self.assertEqual(self.read(recovered),expected)

    def test_missing_object_rejected_by_consumer(self):
        s=self.f.create();a=self.args(s);snapshot=s.analytical_snapshot
        raw=snapshot.references.object_bytes[0]
        pin=fixtures.engine.digest(raw)
        path=self.f.root/'archive'/snapshot.snapshot_sha256/(pin+'.json')
        path.unlink()
        with self.assertRaises((ValueError,OSError)):consumer.consume(s,**a)

    def test_durable_guard_consumer_integration(self):
        s=self.f.prepared();reserve(s);a=self.diagnostic_args(s);expected=self.read(s)
        s.close();self.f.archive.close()
        report=guards.inspect(self.f.path,**a)
        self.assertEqual(report['semantic_consumers'],expected)
        self.assertEqual(report['snapshot_validation'],'native_semantics_v1')
        self.assertFalse(report['snapshot_full_semantics_accredited'])
        self.assertEqual(report['services'][0]['ordinary_criteria'],expected['services'][0]['closure']['criteria'])
        self.assertTrue(guards.verify(report,report['sha256'],self.f.path,**a))

    def test_guard_report_rehashed_promotion_rejected(self):
        s=self.f.create();a=self.diagnostic_args(s);s.close();self.f.archive.close()
        report=guards.inspect(self.f.path,**a)
        altered=deepcopy(report);altered['semantic_consumers']['dispatch_allowed']=True
        altered.pop('sha256');altered['sha256']=guards.digest(altered)
        with self.assertRaisesRegex(ValueError,'DURABLE_DIAGNOSTIC_REPLAY_MISMATCH'):
            guards.verify(altered,altered['sha256'],self.f.path,**a)

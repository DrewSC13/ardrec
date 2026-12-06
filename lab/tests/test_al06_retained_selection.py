"""Complete retained A4 inventory and A5 journal recovery; local fixtures only."""
from copy import deepcopy
import unittest
from ardrec.analytics.exact_preview import digest
from ardrec.coordination import native_dev_query as query
from ardrec.selection import greedy_development as selection
import test_al06_frozen_agenda as agenda
import test_al06_retained_cycle as retained

class RetainedSelectionTests(unittest.TestCase):
    def fixture(self, state='prepared'):
        f = agenda.FrozenAgendaTests()
        self.addCleanup(f.doCleanups)
        fixture, store, consumer, chars = f.fixture(state)
        decision = query.decision_review(consumer, consumer['sha256'], sources=fixture.bundle, characterizations=chars)
        return store, consumer, decision

    @staticmethod
    def seal(report):
        report['sha256'] = digest({k:v for k,v in report.items() if k!='sha256'})

    def test_all_frozen_cases_reach_a4(self):
        _,v,d=self.fixture()
        r=query._retained_selection(v,d)
        rows={(x['service'],x['case']):x for x in r['candidates']}
        self.assertEqual(set(rows),{(u['service_scenario_id'],c['case_id']) for u in v['services'] for c in u['cases']})
        self.assertIn(('S01','CASE-2'),rows)
        for x in rows.values():
            self.assertIsNone(x['priority']); self.assertIsNone(x['precedence']); self.assertFalse(x['eligible']); self.assertIn('GUARD_NOT_TRUE',x['blockers'])
        self.assertIsNone(r['selected']); self.assertFalse(r['operational_dispatch'])

    def test_omitted_duplicate_rejected(self):
        _,v,d=self.fixture()
        for change,reason in ((lambda a:a['rows'].pop(),'A10_A4_INCOMPLETE_AGENDA'),(lambda a:a['rows'].append(a['rows'][0]),'A10_A4_CASE_SCOPE')):
            x=deepcopy(d);change(x);self.seal(x)
            with self.assertRaisesRegex(ValueError,reason): query._retained_selection(v,x)

    def test_budget_guard_priority_rejected(self):
        _,v,d=self.fixture()
        for field,value,reason in (('remaining_declared_starts',99,'A10_A4_CASE_BINDING'),('a3_guard','VERDADERO','A10_A4_CASE_PROMOTION'),('priority','0','A10_A4_CASE_PROMOTION')):
            x=deepcopy(d);x['rows'][0][field]=value;self.seal(x)
            with self.assertRaisesRegex(ValueError,reason): query._retained_selection(v,x)

    def test_incorporated_count_and_ceiling(self):
        _,v,d=self.fixture('completed');r=query._retained_selection(v,d)
        x=next(x for x in r['candidates'] if x['service']=='S01' and x['case']=='CASE-1')
        self.assertEqual(x['executions'],1)
        c=next(c for u in v['services'] if u['service_scenario_id']=='S01' for c in u['cases'] if c['case_id']=='CASE-1')
        self.assertEqual(x['limit'],1+c['remaining_declared_starts']);self.assertFalse(x['eligible'])

    def test_native_id_nd_and_nonpromotion(self):
        row={'service':'S01','case':'CASE-1','priority':None,'precedence':None,'service_state':'PENDIENTE','case_state':'PENDIENTE','guard':False,'executions':1,'limit':1}
        pin='a'*64;r=selection.select_projected([row],pin,retained=True)
        self.assertEqual(r['candidates'][0]['blockers'],['GUARD_NOT_TRUE','CASE_CEILING_REACHED','PRIORITY_NOT_EVALUATED','PRECEDENCE_NOT_DETERMINED'])
        self.assertTrue(selection.verify_projected_selection(r,[row],pin,retained=True))
        for change in ({'priority':'0'},{'guard':True},{'guard':'ND'}):
            with self.assertRaisesRegex(ValueError,'retained_promotion'): selection.select_projected([row|change],pin,retained=True)
        with self.assertRaises(ValueError): selection.select_projected([row],pin)
        r['selected']={'service':'S01','case':'CASE-1'}
        with self.assertRaisesRegex(ValueError,'report_not_reproducible'): selection.verify_projected_selection(r,[row],pin,retained=True)

    def test_order_invariance(self):
        _,v,d=self.fixture();one=query._retained_selection(v,d)
        d['rows'].reverse();self.seal(d)
        self.assertEqual(one,query._retained_selection(v,d))

    def test_pending_recovery(self):
        s,v,_=self.fixture('pending');r=query._retained_recovery(s.state,v,s.recovery_action)
        self.assertEqual(r['action'],'RECONCILE_ATTEMPT');self.assertEqual(r['pending_attempt']['attempt_id'],'ATT-1')
        self.assertFalse(r['pending_attempt']['technical_resolved']);self.assertFalse(r['pending_attempt']['repeat_allowed'])
        self.assertFalse(r['new_reservation']);self.assertFalse(r['new_publication'])
        for action in ('NONE','INCORPORATE_RESULT','PUBLISH_CANDIDATE'):
            with self.assertRaisesRegex(ValueError,'A10_A5_RECOVERY_ACTION'): query._retained_recovery(s.state,v,action)

    def test_crossed_recovery_state_and_scope(self):
        s,v,_=self.fixture('pending')
        for key,val,reason in (('current_state_sha256','0'*64,'A10_A5_STATE_PIN'),('pending_attempts',[],'A10_A5_PENDING_SCOPE'),('unpublished_candidate',not v['unpublished_candidate'],'A10_A5_PENDING_SCOPE')):
            x=deepcopy(v);x[key]=val;self.seal(x)
            with self.assertRaisesRegex(ValueError,reason): query._retained_recovery(s.state,x,s.recovery_action)

    def test_unpublished_result_and_staged_transition(self):
        f=retained.RetainedCycleTests();self.addCleanup(f.doCleanups)
        for state,action in (('unpublished','INCORPORATE_RESULT'),('staged','PUBLISH_CANDIDATE')):
            fixture=f.fixture(state);report=f.read(fixture);c=report['analytical_cycle']
            self.assertEqual(c['a5_recovery']['action'],action);self.assertEqual(c['generation'],fixture[4]['generation']);self.assertEqual(c['head_sha256'],fixture[4]['head_sha256'])
            self.assertFalse(c['a5_recovery']['new_publication']);self.assertIsNone(c['a4']['selected'])
            if state=='unpublished':
                self.assertTrue(c['a5_recovery']['pending_attempt']['technical_resolved']);self.assertFalse(c['a5_recovery']['pending_attempt']['incorporated'])
            else: self.assertIsNone(c['a5_recovery']['pending_attempt'])
            self.assertEqual(fixture[3],query.scan(fixture[0]))

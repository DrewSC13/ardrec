"""MODELO only: no VM, network, credentials, native A5 or publication."""
from copy import deepcopy
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from uuid import UUID
from ardrec.coordination import cp36_session as s
from ardrec.coordination import d05c_native_gate as gate
from ardrec.coordination import native_dev_event_journal as journal
from ardrec.coordination import r36_product_cli as cli
import test_cii_d05c_native_gate as gate_tests


class SessionTests(unittest.TestCase):
    def setUp(self):
        model = gate_tests.D05CNativeGateTests(); model.setUp()
        self.view = model.args['view']; self.gate = gate.review(**model.args)
        self.tmp = tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve() / 'session'; self.root.mkdir(mode=0o700)
        self.roles = {p: {'uuid': str(UUID(int=i+1)), 'name': 'model-'+p} for i,p in enumerate(s.ROLES)}
        self.host = {'roles':dict.fromkeys(s.ROLES, 'NOT_LISTED'), 'timers': {}, 'errors': [], 'isolation':'ND_NOT_TESTED'}
        s.write(self.root, 'prepared.json', self.view); journal.create(self.root / 'journal')

    def topo(self):
        identities = {r['protocol']:r['identity'] for r in self.gate['services']}
        return {'schema':'ardrec-cp36-native-topology-binding-v1','session':s.GENERATION,'run_rc':0,
                'scope':'INACTIVE_CONTRACTS_ONLY','status':'NATIVE_CASES_BOUND_QUARANTINE_CONTRACTS_INACTIVE',
                **dict.fromkeys(('operational_authority','dispatch_allowed','physical_isolation_accredited','runtime_policy_approved'),False),
                'pairs':[{'protocol':p,'native':{'identity':identities[p]},'activation_allowed':False,
                          'observations_allowed':0,'restoration_required':True,
                          'topology':{'link_state':'down','activation_permitted':False},
                          'domains':{'runner':self.roles['runner'],p:self.roles[p]}} for p in s.AGENDA]}

    def test_topology_binds_all_four(self):
        self.assertEqual(s.topology(self.topo(), self.gate), self.roles)

    def test_cross_identity_rejected(self):
        d = deepcopy(self.topo()); d['pairs'][1]['native']['identity'] = d['pairs'][0]['native']['identity']
        with self.assertRaisesRegex(ValueError,'TOPOLOGY_CASE'): s.topology(d,self.gate)

    def test_reject_activation_promotion(self):
        d = self.topo(); d['pairs'][0]['activation_allowed'] = True
        with self.assertRaisesRegex(ValueError,'TOPOLOGY_CASE'): s.topology(d,self.gate)

    def test_reports_have_ten_distinct_algorithm_slots(self):
        rows = s.case_reports('MODEL', self.view, self.gate, self.host)
        self.assertEqual([r['protocol'] for r in rows],list(s.AGENDA))
        for r in rows:
            self.assertEqual(set(r['algorithms']),{'A'+str(i) for i in range(1,11)})
            self.assertIsNone(r['confirmed_rf']); self.assertEqual(r['physical_observations'],0)
            self.assertEqual(r['restoration'],'NOT_APPLICABLE_NO_MUTATION')

    def complete(self):
        class Sources:
            def admission(inner, view): return self.gate, self.roles, {'scope':'MODEL_ONLY'}
        m = s.SessionMonitor(self.root,self.view,Sources(),sampler=lambda roles:self.host,period=.01)
        # Stop after the first completed report rather than manufacturing time-dependent progress.
        real_update = m.update
        def update(**kw):
            real_update(**kw)
            if kw.get('report') is not None: m.stop.set()
        m.update = update
        m.work(); m.refresh()
        self.assertEqual(m.frame['status'],'BLOCKED_RUNTIME_PRECONDITIONS',m.frame)
        return m

    def test_full_negative_session_and_readback(self):
        m=self.complete()
        self.assertEqual(len(journal.read_events(self.root/'journal')),6)
        with patch.object(s,'VIEW',self.view['sha256']), patch.object(s,'GATE',self.gate['sha256']):
            v,r=s.reopen(self.root,m.frame['report_raw_sha256'])
        self.assertEqual(v,self.view); self.assertEqual(r,m.frame['report'])
        with patch.object(s,'observe',side_effect=AssertionError('no replay producer')):
            re=s.SessionMonitor(self.root,v,replay=r); re.start(); re.refresh(); re.close()
        self.assertEqual(re.role_status('ssh'),'NOT_LISTED')
        self.assertEqual(len(re.frame['events']),6)

    def test_tampered_case_rejected(self):
        m=self.complete(); (self.root/'ssh.json').write_bytes(b'{}')
        with self.assertRaisesRegex(ValueError,'REPLAY_ENTRY'): s.reopen(self.root,m.frame['report_raw_sha256'])

    def test_partial_before_first_event(self):
        m=s.SessionMonitor(self.root,self.view);m.stop.set();m.work();m.close();m.refresh()
        self.assertEqual(m.frame['status'],'INCOMPLETE_NO_REPORT')
        self.assertTrue((self.root/'session-partial.json').exists())
        self.assertFalse((self.root/'session-report.json').exists())

    def test_worker_error_preserved(self):
        class Failure:
            def admission(inner, view): raise ValueError('MODEL_SOURCE_ERROR')
        m=s.SessionMonitor(self.root,self.view,Failure());m.work();m.close();m.refresh()
        self.assertEqual(m.frame['error']['code'],'MODEL_SOURCE_ERROR')
        self.assertTrue((self.root/'failure.json').exists())

    def test_lock_excludes_second_writer(self):
        fd=s.session_lock(self.root)
        try:
            with self.assertRaises(BlockingIOError): s.session_lock(self.root)
        finally:
            import os; os.close(fd)

    def test_readonly_host_inventory(self):
        def run(args):
            if 'list' in args: return self.roles['ssh']['uuid']
            if 'domname' in args: return self.roles['ssh']['name']
            if 'domstate' in args: return 'shut off'
            if 'show' in args: return 'active'
            self.fail(str(args))
        with patch.object(s,'readonly',side_effect=run) as call:
            h=s.observe(self.roles)
        self.assertEqual(h['roles']['ssh'],'shut off');self.assertEqual(h['roles']['ftp'],'NOT_LISTED')
        self.assertTrue(all('--readonly' in x.args[0] or x.args[0][1]=='show' for x in call.call_args_list))
        self.assertEqual(h['isolation'],'ND_NOT_TESTED')

    def test_cli_explicit_route(self):
        with patch.object(s,'main',return_value=3) as main:
            self.assertEqual(cli.main(['--cp36-sesion','preparacion-live']),3)
        main.assert_called_once_with(['preparacion-live'])


    def test_projection_a3_uses_native_gate_not_frozen_view(self):
        m=self.complete()
        rows=m.detail_lines(2,'ssh','algoritmo')
        self.assertIn('prospective_budget_available: FALSO', rows)
        self.assertNotIn('prospective_budget_available: ND', rows)
        self.assertIn('physical_authority: FALSO',rows)

    def test_projection_json_distinguishes_retained_and_session_facts(self):
        import json
        m=self.complete()
        rows=m.detail_lines(2,'ftp','json')
        d=json.loads('\n'.join(rows[7:]))
        self.assertEqual(d['case']['protocol'],'ftp')
        self.assertEqual(d['case']['algorithms']['A3']['facts']['prospective_budget_available'],'FALSO')
        self.assertEqual(d['host_sample_scope'],'CURRENT_LOCAL_INVENTORY')

    def test_projection_history_contains_only_selected_service(self):
        m=self.complete()
        rows=m.detail_lines(8,'smb','historial')
        events=[x for x in rows if ' | RETAINED_PREPARATION | ' in x or ' | REQUEST_REVIEW | ' in x]
        self.assertEqual(len(events),2)
        self.assertTrue(events[0].startswith('0003'))
        self.assertTrue(events[1].startswith('0006'))

    def test_projection_replay_uses_recorded_sample(self):
        m=self.complete()
        re=s.SessionMonitor(self.root,self.view,replay=m.frame['report'])
        re.start(); re.refresh()
        rows=re.detail_lines(7,'ssh','modelo')
        self.assertIn('VM: NOT_LISTED (ausente del inventario consultado; contrato inactivo 0079)',rows)
        self.assertIn('REAPERTURA / DATOS REGISTRADOS / SIN DESPACHO FISICO',rows)
        self.assertIn('A9=NOT_PUBLISHED',rows)

    def test_projection_supports_use_case_manifest(self):
        m=self.complete()
        rows=m.detail_lines(5,'ftp','soportes')
        self.assertIn('ftp.json SHA256='+m.frame['report']['manifest']['ftp.json'],rows)
        self.assertIn('A6: sin recibo de protocolo; A9: sin publicacion.',rows)

"""Integrated retained analytical query; no dispatch, only temporary local fixtures."""
from copy import deepcopy
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
import hashlib
import os
import shutil
import unittest

from ardrec.analytics.exact_preview import canonical, digest
from ardrec.coordination import native_analytical_consumers as consumers
from ardrec.coordination import native_dev_query as query
from ardrec.coordination import native_receipt_material as receipts
from ardrec.evidence import native_evidence_provenance as provenance
from ardrec.initialization.rule_preflight import FORMAT, preflight_rule_configuration
from ardrec.state import Transition
import test_al06_semantic_publication as fixtures
from test_persistence import FIXTURES, context, outcome, reserve


class RetainedCycleTests(unittest.TestCase):
    def fixture(self, state='genesis', *, material=False, missing_support=False):
        old = os.umask(0o077)
        self.addCleanup(os.umask, old)
        tmp = TemporaryDirectory(prefix='ardrec-retained-cycle-')
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name).resolve()
        f = fixtures.AL06SemanticPublicationTests()
        self.addCleanup(f.doCleanups)
        declared = b'fixture declared parameters'
        effective = b'fixture effective parameters'
        support = b'fixture support bytes'
        request = deepcopy(FIXTURES['request'])
        result = deepcopy(FIXTURES['result_completed'])
        if material:
            request['payload']['parameters_reference'] = receipts.reference(declared)
            result['payload']['outcome']['effective_parameters_reference'] = receipts.reference(effective)
            result['payload']['outcome']['supports'] = [receipts.reference(support)]
        with patch.dict(FIXTURES, {'request': request, 'result_completed': result}):
            f.setUp()
            s = f.create() if state in ('genesis','staged') else f.prepared()
            if state == 'staged':
                s.transition('S01', Transition.PREPARAR, context(s, Transition.PREPARAR))
            elif state != 'genesis':
                reserve(s)
                if state in ('completed','nonstart','unpublished'):
                    outcome(s, no_start=state=='nonstart')
                    if state != 'unpublished':
                        f.publish(s, f.install(f.candidate(s,1)), 1)
            head, snapshot, source_pin = s.head_sha256, s.analytical_snapshot_sha256, s.analytical_source_sha256
            consumer = consumers.consume(s, expected_head=head,
                expected_snapshot=snapshot, expected_source=source_pin)
            s.close(); f.archive.close()
        for name, src in [('native-store', f.path), ('native-archive', f.root/'archive')]:
            shutil.copytree(src, root/name)
        for name in query.DIRS[2:]:
            (root/name).mkdir(mode=0o700, parents=True)
        if material:
            for folder, data in [(query.DIRS[2],support), (query.DIRS[3],declared), (query.DIRS[3],effective)]:
                if missing_support and folder == query.DIRS[2]:
                    continue
                path = root/folder/(hashlib.sha256(data).hexdigest()+'.bin')
                path.write_bytes(data); path.chmod(0o600)
        kw = dict(catalog=f.bundle['catalog'], expected_catalog_sha256=f.bundle['expected_catalog_sha256'],
            expected_head=head, archive_path=root/'native-archive', expected_snapshot=snapshot, **f.mode())
        source = provenance.build(root/'native-store', **kw)
        m = receipts.build(root/'native-store', provenance_kwargs=kw,
            support_root=root/query.DIRS[2], parameter_root=root/query.DIRS[3])
        inventory = query.scan(root)
        bundle = {'schema':query.SCHEMA+'-input','scope':'RETAINED_DEV_SNAPSHOT_ONLY',
            'sources':query.source_documents(f.bundle), 'files':inventory,
            'pins':{'head_sha256':head,'snapshot_sha256':snapshot,'source_sha256':source_pin,
                'consumer_sha256':consumer['sha256'],'provenance_sha256':source['sha256'],
                'receipt_material_sha256':m['sha256']}}
        path = root/'bundle.json'; raw = canonical(bundle)
        path.write_bytes(raw); path.chmod(0o600)
        return root,path,hashlib.sha256(raw).hexdigest(),inventory,consumer,source,m,f.bundle['catalog']

    def read(self, f):
        r = query.query(*f[:3],include_cycle=True)
        self.assertEqual(f[3],query.scan(f[0]))
        cycle = r['analytical_cycle']
        self.assertEqual(cycle['sha256'], digest({k:v for k,v in cycle.items() if k!='sha256'}))
        self.assertEqual(cycle['generation'], r['generation'])
        self.assertEqual(cycle['history_sha256'],r['analytical_history']['sha256'])
        self.assertEqual(cycle['decision_sha256'],r['decision_review']['sha256'])
        self.assertFalse(cycle['a5_new_reservation']); self.assertFalse(cycle['a9_new_publication'])
        self.assertFalse(cycle['operational_dispatch']); self.assertIsNone(cycle['confirmed_rf'])
        self.assertIsNone(cycle['a4']['selected']); self.assertEqual(cycle['a4']['eligible_count'],0)
        self.assertEqual(cycle['p8'],'NO-GO')
        return r

    def test_genesis_rule_and_actual_greedy_abstention(self):
        f = self.fixture()
        r = self.read(f)
        self.assertEqual(r, self.read(f))
        self.assertEqual(r['analytical_cycle']['recovery_action'],'NONE')
        for u in r['analytical_cycle']['services']:
            self.assertEqual(u['a1']['selected_rule'],'ALLOW')
            self.assertEqual(u['a1']['evaluations'],{'ALLOW':'VERDADERO','DENY':'FALSO'})
            self.assertFalse(u['a1']['controls'][0]['ready'])
            self.assertFalse(u['a3_dispatch_allowed'])
            self.assertIsNone(u['a7_confirmed_rf'])
        self.assertNotIn('analytical_cycle', query.query(*f[:3]))

    def test_pending_reconciliation_is_visible_not_repeated(self):
        f = self.fixture('pending')
        with self.assertRaisesRegex(ValueError,'A10_RECOVERY_REQUIRES_REVIEW'):
            query.query(*f[:3])
        r = self.read(f)
        c = r['analytical_cycle']
        self.assertEqual(c['recovery_action'],'RECONCILE_ATTEMPT')
        self.assertEqual(c['pending_attempts'],['ATT-1'])
        u = next(x for x in c['services'] if x['service_scenario_id']=='S01')
        self.assertEqual(u['a5_incorporated_case_executions'],0)
        self.assertEqual(u['a6_attempts'][0]['receipt_status'],'PENDING_INCORPORATION')
        self.assertIsNone(u['a6_attempts'][0]['receipt_generation'])

    def test_unpublished_result_not_counted(self):
        r = self.read(self.fixture('unpublished'))
        c = r['analytical_cycle']
        self.assertEqual(c['recovery_action'],'INCORPORATE_RESULT')
        u = next(x for x in c['services'] if x['service_scenario_id']=='S01')
        self.assertEqual(u['a5_incorporated_case_executions'],0)
        self.assertEqual(u['a6_attempts'][0]['receipt_status'],'PENDING_INCORPORATION')
        self.assertIsNone(u['a6_attempts'][0]['receipt_generation'])
        self.assertEqual(r['generation'],1)

    def test_staged_generation_not_published(self):
        r = self.read(self.fixture('staged'))
        self.assertEqual(r['analytical_cycle']['recovery_action'],'PUBLISH_CANDIDATE')
        self.assertTrue(r['unpublished_candidate'])
        self.assertEqual(r['generation'],0)
        self.assertEqual(len(r['analytical_history']['generations']),1)

    def test_incorporated_receipt_with_content(self):
        r = self.read(self.fixture('completed',material=True))
        u = next(x for x in r['analytical_cycle']['services'] if x['service_scenario_id']=='S01')
        self.assertEqual(u['a5_incorporated_case_executions'],1)
        a = u['a6_attempts'][0]
        self.assertEqual(a['receipt_generation'],2)
        self.assertEqual(len(a['content_verified_supports']),1)
        self.assertEqual(a['declared_supports'],a['content_verified_supports'])
        self.assertTrue(a['parameter_pair_content_verified'])
        self.assertEqual(a['technical_classification'],'ND')
        self.assertIsNone(a['confirmed_contribution'])

    def test_missing_support_not_promoted(self):
        r = self.read(self.fixture('completed',material=True,missing_support=True))
        u = next(x for x in r['analytical_cycle']['services'] if x['service_scenario_id']=='S01')
        a = u['a6_attempts'][0]
        self.assertEqual(a['declared_supports'],a['missing_supports'])
        self.assertEqual(len(a['missing_supports']),1)
        self.assertEqual(a['content_verified_supports'],[])
        self.assertTrue(a['parameter_pair_content_verified'])
        self.assertEqual(a['technical_classification'],'ND')

    def test_nonstart_receipt_not_counted(self):
        r = self.read(self.fixture('nonstart'))
        u = next(x for x in r['analytical_cycle']['services'] if x['service_scenario_id']=='S01')
        self.assertEqual(u['a5_incorporated_case_executions'],0)
        self.assertEqual(u['a6_attempts'][0]['receipt_status'],'VERIFIED_NON_START')
        self.assertEqual(u['a6_attempts'][0]['receipt_generation'],2)

    def test_crossed_receipt_rejected(self):
        f = self.fixture('completed')
        v,p,m,cat = f[4:]
        source = deepcopy(p); source['attempts'][0]['report_sha256']='0'*64
        with self.assertRaisesRegex(ValueError,'A10_CYCLE_RECEIPT_BINDING'):
            query._cycle_material(v,source,m,cat)

    def test_crossed_parameter_manifest_rejected(self):
        f = self.fixture('completed',material=True)
        v,p,m,cat = f[4:]
        changed=deepcopy(m)
        changed['parameter_manifest']['entries'][0]['native_provenance_row_sha256']='0'*64
        changed['parameter_manifest_sha256']=digest(changed['parameter_manifest'])
        with self.assertRaisesRegex(ValueError,'A10_CYCLE_PARAMETER_BINDING'):
            query._cycle_material(v,p,changed,cat)

    def test_unknown_configured_field_not_filled(self):
        unit={'service_scenario_id':'S01','control_status':[{'control_id':'C1','guard_rule_id':'G1',
            'target_case_id':'C','guard_status':'ND','satisfaction':'ND','ready':False,'consumed':None}]}
        def rules(optional):
            return preflight_rule_configuration({'format':FORMAT,'fields':{'reachable':'LOGICO'},'services':[
                {'id':'S01','initial_state':'PREPARADO','rules':[{'id':'G1','condicion':{'op':'CAMPO','nombre':'reachable','opcional':optional}}]}]})
        a=query._configured_rule_replay(rules(True),unit)
        self.assertEqual(a['status'],'ND'); self.assertEqual(a['evaluations'],{'G1':'ND'})
        self.assertEqual(a['unbound_fields'],['reachable'])
        a=query._configured_rule_replay(rules(False),unit)
        self.assertEqual(a['status'],'ND'); self.assertEqual(a['evaluation_error'],'campo_obligatorio_ausente')
        self.assertFalse(a['controls'][0]['ready'])

    def test_cli_and_export_same_pinned_cycle(self):
        f = self.fixture(); expected = self.read(f)
        stream=StringIO()
        args=['--root',str(f[0]),'--bundle',str(f[1]),'--sha256',f[2],'--ciclo-analitico']
        with redirect_stdout(stream):
            rc=query.main([*args,'--texto'])
        self.assertEqual(rc,0); self.assertIn('CICLO_ANALITICO=',stream.getvalue())
        with TemporaryDirectory() as tmp:
            dest=Path(tmp).resolve()/'cycle.json'
            self.assertEqual(query.export_query(*f[:3],dest,include_cycle=True),expected)
            self.assertEqual(dest.read_bytes(),canonical(expected))
        self.assertEqual(f[3],query.scan(f[0]))

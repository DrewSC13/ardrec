"""Staged preparation uses the existing native A9 publisher; no service execution."""
from contextlib import redirect_stdout, redirect_stderr
from copy import deepcopy
from io import StringIO
from unittest import TestCase
from unittest.mock import patch
from ardrec.analytics.exact_preview import canonical, digest
from ardrec.coordination import native_dev_query as cli
import test_al06_reviewed_preparation as fixtures
import test_cii_native_result_successor as shared


class NativePreparationSuccessorTests(TestCase):
    def fixture(self, mode='staged'):
        return shared.NativeResultSuccessorTests.fixture(self, mode,
            factory=fixtures.ReviewedPreparationTests, preparation=True)

    def spec(self,x,doc=None):
        return shared.NativeResultSuccessorTests.spec(self,x,doc)

    def source_unchanged(self,x):
        shared.NativeResultSuccessorTests.source_unchanged(self,x)

    def call(self,x,spec):
        return cli.advance_retained_recovery(*x[:4],expected_checkpoint=x[4]['checkpoint_sha256'],
                                             reviewed_preparation_input=spec)

    def check_success(self,x,spec,r):
        self.assertEqual(r['schema'],cli.SCHEMA+'-reviewed-preparation-successor-1')
        self.assertEqual(r['sha256'],digest({k:v for k,v in r.items() if k!='sha256'}))
        self.assertEqual(r['reviewed_input_sha256'],spec[1]); self.assertFalse(r['operational_dispatch'])
        self.assertIsNone(r['confirmed_rf']); self.assertEqual(r['action']['generation'],x[5]['generation']+1)
        self.assertEqual(r['publication_recovery']['head_sha256'],r['action']['head_sha256'])
        self.assertEqual(r['publication_recovery']['event'],'A9R-'+x[4]['arguments']['expected_report_sha256'])
        self.assertEqual((x[3]/'reviewed-preparation-input.json').read_bytes(),spec[0].read_bytes())
        self.assertEqual((x[3]/'recovery-receipt.json').read_bytes(),canonical(r))
        after=cli.query(x[3],x[3]/'bundle.json',r['bundle_sha256'],include_cycle=True)
        self.assertEqual(after['sha256'],r['successor_report_sha256']); self.assertEqual(after['recovery_action'],'NONE')
        self.assertEqual(after['generation'],x[5]['generation']+1);self.assertEqual(after['attempts'],[])
        self.assertEqual(after['pending_attempts'],[]); self.assertIsNone(after['confirmed_rf']);self.assertEqual(after['a6'],'ND')
        old={u['service_scenario_id']:u for u in x[5]['services']}
        self.assertTrue(any(u['confirmed_phase']=='PENDIENTE' and old[u['service_scenario_id']]['confirmed_phase']=='PREPARADO' for u in after['services']))
        for u in after['services']:
            before=old[u['service_scenario_id']]
            self.assertEqual(u['confirmed_phase'],before['candidate_phase'])
            self.assertEqual(u['incorporated_case_executions'],0)
            self.assertEqual(u['incorporated_receipt_count'],0)
            self.assertEqual(u['declared_r0'],before['declared_r0']);self.assertEqual(u['declared_criticality'],before['declared_criticality'])
        self.assertEqual((x[3]/'bundle.json').stat().st_nlink,1);self.assertFalse((x[3]/'bundle.pending.json').exists())
        self.source_unchanged(x)

    def test_cli_native_preparation_publication(self):
        x=self.fixture();spec=self.spec(x)
        with redirect_stdout(StringIO()) as out:
            rc=cli.main(['--root',str(x[0]),'--bundle',str(x[1]),'--sha256',x[2],
                '--avanzar-recuperacion',str(x[3]),'--checkpoint-sha256',x[4]['checkpoint_sha256'],
                '--preparacion-revisada',str(spec[0]),'--preparacion-revisada-sha256',spec[1]])
        self.assertEqual(rc,0);self.check_success(x,spec,cli.parse(out.getvalue().encode().strip()))

    def test_lost_ack_and_no_reapplication(self):
        x=self.fixture();spec=self.spec(x);original=cli.read_private
        def fail(path,*args,**kwargs):
            if path==x[3]/'bundle.json':raise OSError('fixture lost ack')
            return original(path,*args,**kwargs)
        with patch.object(cli,'read_private',side_effect=fail),self.assertRaisesRegex(OSError,'lost ack'):
            self.call(x,spec)
        self.check_success(x,spec,cli.parse((x[3]/'recovery-receipt.json').read_bytes()))
        with self.assertRaisesRegex(ValueError,'A10_RECOVERY_DESTINATION_EXISTS'):self.call(x,spec)

    def test_wrong_candidate_preserves_original(self):
        x=self.fixture();doc=deepcopy(x[4]);doc['arguments']['expected_candidate_sha256']='0'*64
        with self.assertRaisesRegex(ValueError,'AL06_A9_CANDIDATE_PIN'):self.call(x,self.spec(x,doc))
        self.assertFalse((x[3]/'bundle.json').exists());self.source_unchanged(x)

    def test_wrong_scope_path_and_crossed_mode(self):
        x=self.fixture();spec=self.spec(x)
        with self.assertRaisesRegex(ValueError,'A10_REVIEWED_MODE_CONFLICT'):
            cli.advance_retained_recovery(*x[:4],expected_checkpoint=x[4]['checkpoint_sha256'],reviewed_input=spec,reviewed_preparation_input=spec)
        doc=deepcopy(x[4]);doc['scope']='RETAINED_STRUCTURAL_RESULT_ONLY'
        with self.assertRaisesRegex(ValueError,'A10_RESULT_INPUT_SCHEMA'):self.call(x,self.spec(x,doc))
        doc=deepcopy(x[4]);doc['arguments']['lifecycle_kwargs']['chain_kwargs']['family_kwargs']['support_kwargs']['support_root']='/tmp/foreign'
        with self.assertRaisesRegex(ValueError,'A10_RESULT_PATH_OVERRIDE'):self.call(x,self.spec(x,doc))
        self.assertFalse(x[3].exists());self.source_unchanged(x)

    def test_cli_incomplete_and_conflicting_modes(self):
        with redirect_stderr(StringIO()):
            self.assertEqual(cli.main(['--tui','--preparacion-revisada','/tmp/input.json']),2)
            self.assertEqual(cli.main(['--tui','--preparacion-revisada','/tmp/input.json','--preparacion-revisada-sha256','0'*64]),2)
            self.assertEqual(cli.main(['--avanzar-recuperacion','/tmp/dest','--checkpoint-sha256','0'*64,
                '--preparacion-revisada','/tmp/input.json','--preparacion-revisada-sha256','0'*64,
                '--incorporacion-revisada','/tmp/other.json','--incorporacion-revisada-sha256','0'*64]),2)

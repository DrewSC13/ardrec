"""Retained A1-A10 presentation, with real local replay fixtures only."""
from copy import deepcopy
from contextlib import redirect_stdout
from io import StringIO
import json
import unittest
from unittest.mock import patch

from ardrec.analytics.exact_preview import digest
from ardrec.coordination import native_dev_query as cli
import test_al06_retained_cycle as fixtures


class RetainedTuiTests(unittest.TestCase):
    def fixture(self, state='genesis', **kw):
        f=fixtures.RetainedCycleTests()
        self.addCleanup(f.doCleanups)
        return f.fixture(state, **kw)

    def session(self, f, actions):
        args=['--root',str(f[0]),'--bundle',str(f[1]),'--sha256',f[2],
              '--ciclo-analitico','--tui']
        stream=StringIO()
        with patch('builtins.input',side_effect=actions), redirect_stdout(stream):
            self.assertEqual(cli.main(args),0)
        self.assertEqual(cli.scan(f[0]),f[3])
        return stream.getvalue()

    def test_genesis_cycle_tui_matches_real_query(self):
        f=self.fixture(); report=cli.query(*f[:3],include_cycle=True)
        output=self.session(f,['c','1','g','k','q'])
        self.assertIn('REPORT_SHA256='+report['sha256'],output)
        self.assertIn('MODO=CICLO_RETENIDO_SOLO_LECTURA',output)
        rows=[json.loads(x) for x in output.splitlines() if x.startswith('{')]
        self.assertIn(report['analytical_cycle']['services'][0],rows)
        self.assertIn(report['services'][0],rows)
        self.assertIn(report['analytical_history'],rows)
        self.assertIn(report['analytical_cycle']['a5_recovery'],rows)

    def test_pending_recovery_is_readonly(self):
        f=self.fixture('pending'); report=cli.query(*f[:3],include_cycle=True)
        output=self.session(f,['k','c','q'])
        self.assertIn('RECONCILE_ATTEMPT',output)
        self.assertIn('ATT-1',output)
        self.assertIn('"operational_dispatch":false',output)
        self.assertIn('REPORT_SHA256='+report['sha256'],output)

    def test_incorporated_material_and_no_numeric_promotion(self):
        f=self.fixture('completed',material=True)
        report=cli.query(*f[:3],include_cycle=True)
        output=self.session(f,['1','c','q'])
        rows=[json.loads(x) for x in output.splitlines() if x.startswith('{')]
        self.assertIn(report['analytical_cycle']['services'][0],rows)
        self.assertIn('"parameter_pair_content_verified":true',output)
        self.assertIn('RF_CONFIRMADO=ND DESPACHO=NO',output)

    def test_changed_report_rejected_before_presentation(self):
        f=self.fixture(); report=cli.query(*f[:3],include_cycle=True)
        report['analytical_cycle']['a9_new_publication']=True
        with self.assertRaisesRegex(ValueError,'A10_TUI_REPORT_PIN'):
            cli.run_tui(report)
        self.assertEqual(cli.scan(f[0]),f[3])

    def test_resealed_crossed_service_rejected(self):
        f=self.fixture(); report=cli.query(*f[:3],include_cycle=True)
        bad=deepcopy(report); cycle=bad['analytical_cycle']
        cycle['services'][0]['a2_characterization_sha256']='0'*64
        cycle['sha256']=digest({k:v for k,v in cycle.items() if k!='sha256'})
        bad['sha256']=digest({k:v for k,v in bad.items() if k!='sha256'})
        with self.assertRaisesRegex(ValueError,'A10_TUI_SERVICE_BINDING'):
            cli.run_tui(bad)
        self.assertEqual(cli.scan(f[0]),f[3])

"""CII A10 bound DEV cycle: local reconciliation of fixtures, no service dispatch."""
from contextlib import redirect_stdout, redirect_stderr
from copy import deepcopy
from hashlib import sha256
from fractions import Fraction
from ardrec.contracts import parse_magnitude
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
import json
import shutil
import unittest

from ardrec.analytics.exact_preview import canonical, digest
from ardrec.coordination import native_dev_query as cli
from ardrec.coordination import al07_assessment_contract as engine
from ardrec.coordination import native_analytical_consumers as consumers
from ardrec.coordination import native_receipt_material as receipts
from ardrec.evidence import native_evidence_provenance as provenance
from ardrec.persistence import DurableStore
from ardrec.persistence.analytical_archive import AnalyticalArchive
import test_cii_bound_assessment as fixtures


class BoundCycleTests(unittest.TestCase):
    def test_signed_cycle_actual_local_replay(self):
        self._cycle(typed=False)

    def test_typed_signed_cycle_actual_local_replay(self):
        self._cycle(typed=True)

    def test_scoped_signed_cycle_actual_local_replay(self):
        self._cycle(typed=True,scoped=True)

    def test_scoped_ftp_signed_cycle_actual_local_replay(self):
        self._cycle(typed=True,scoped=True,family_id='FTP-T06')

    def test_scoped_smb_signed_cycle_actual_local_replay(self):
        self._cycle(typed=True,scoped=True,family_id='SMB-T07')

    def _cycle(self, *, typed, scoped=False, family_id='SSH-T06'):
        f=fixtures.BoundAssessmentTests(); self.addCleanup(f.doCleanups)
        fixture,args,before=f.prepare(typed=typed,scoped=scoped,family_id=family_id)
        produced=engine.produce(fixture.path,**args)
        if typed:
            self.assertEqual(produced['schema'],engine.SCOPED_BOUND_REPORT if scoped else engine.TYPED_BOUND_REPORT)
            self.assertEqual(produced['decisions'][0]['decision'],'CALIBRATED_SCOPED_DOCUMENTARY_MATCH' if scoped else 'CALIBRATED_TYPED_DOCUMENTARY_MATCH')
            if scoped:
                receipt=produced['bound_reconciliation_reviews'][0]['scoped_case_review']
                self.assertTrue(receipt['historical_signatures_replayed'])
                for key in ('technical_truth_accredited','durable_authorization_consumed','actual_case_execution_accredited','trust_root_accredited','operational_dispatch'):
                    self.assertFalse(receipt[key])
                self.assertIsNone(receipt['confirmed_rf'])
            material=produced['bound_reconciliation_reviews'][0]['typed_profile_material']
            self.assertTrue(material['profile_semantics_verified'])
            self.assertEqual(material['profile_id'],family_id+'-BASE')
            self.assertFalse(material['runtime_binary_identity_verified'])
            self.assertFalse(material['authorization_verified'])
        else:
            self.assertEqual(produced['schema'],engine.BOUND_REPORT)
        signed_args=f.sign_args(args,produced)
        signed=engine.evaluate_signed(fixture.path,**signed_args)
        native=args['lifecycle_kwargs']['chain_kwargs']['family_kwargs']['support_kwargs']['provenance_kwargs']
        tmp=TemporaryDirectory(prefix='ardrec-cii-bound-cycle-'); self.addCleanup(tmp.cleanup)
        root=Path(tmp.name).resolve()
        with AnalyticalArchive(native['archive_path']) as archive:
            with DurableStore.open(fixture.path,record_id=native['catalog']['record_id'],
                    configuration_sha256=native['catalog']['configuration_sha256'],expected_head=native['expected_head'],
                    analytical_archive=archive,semantic_sources=native['semantic_sources'],
                    expected_semantic_source_sha256=native['expected_semantic_source_sha256']) as store:
                consumer=consumers.consume(store,expected_head=native['expected_head'],
                    expected_snapshot=native['expected_snapshot'],expected_source=native['expected_semantic_source_sha256'])
        source=provenance.build(fixture.path,**native)
        material_args=args['lifecycle_kwargs']['read_sufficiency_kwargs']['receipt_kwargs']
        material=receipts.build(fixture.path,**material_args)
        for name,src in zip(cli.DIRS,(fixture.path,native['archive_path'],material_args['support_root'],material_args['parameter_root']),strict=True):
            (root/name).parent.mkdir(mode=0o700,parents=True,exist_ok=True)
            shutil.copytree(src,root/name)
        for name,src in zip(cli.BOUND_DIRS,(f.clock,f.material),strict=True): shutil.copytree(src,root/name)
        pins={'head_sha256':native['expected_head'],'snapshot_sha256':native['expected_snapshot'],
              'source_sha256':native['expected_semantic_source_sha256'],'consumer_sha256':consumer['sha256'],
              'provenance_sha256':source['sha256'],'receipt_material_sha256':material['sha256']}
        inventory=cli.scan(root); supplementary=cli.scan(root,directories=cli.BOUND_DIRS)
        bundle={'schema':cli.SCHEMA+'-input','scope':'RETAINED_DEV_SNAPSHOT_ONLY',
                'sources':cli.source_documents(native['semantic_sources']),'pins':pins,'files':inventory}
        bpath=root/'bundle.json'; raw=canonical(bundle); bpath.write_bytes(raw); bpath.chmod(0o600)
        bp=sha256(raw).hexdigest()
        portable=deepcopy(signed_args);portable['now']=portable['now'].strftime('%Y-%m-%dT%H:%M:%SZ')
        for key in ('receipt_archive_path','material_root'): portable.pop(key)
        life=portable['lifecycle_kwargs']; support=life['chain_kwargs']['family_kwargs']['support_kwargs']
        for key in ('provenance_kwargs','support_root'): support.pop(key)
        life['read_sufficiency_kwargs']['receipt_kwargs']={}
        doc={'schema':cli.BOUND_INPUT,'scope':'RETAINED_SIGNED_DEV_ONLY','bundle_sha256':bp,
             'files':supplementary,'expected_signed_sha256':signed['sha256'],'arguments':portable}
        bound=root/'bound.json'; raw=canonical(doc);bound.write_bytes(raw);bound.chmod(0o600)
        bound_pin=sha256(raw).hexdigest(); spec=(bound,bound_pin)
        # Exercise actual CLI and the same TUI report, not a detached signed assertion.
        seen=[]; original=cli.run_tui
        def display(report):
            seen.append(report);return original(report)
        out=StringIO()
        with patch.object(cli,'run_tui',side_effect=display), patch('builtins.input',side_effect=['b','c','1','q']), redirect_stdout(out):
            self.assertEqual(cli.main(['--root',str(root),'--bundle',str(bpath),'--sha256',bp,
                '--ciclo-analitico','--evaluacion-vinculada',str(bound),'--evaluacion-vinculada-sha256',bound_pin,'--tui']),0)
        self.assertEqual(len(seen),1);report=seen[0];r=report['bound_assessment']
        self.assertEqual(r['signed'],signed);plan=r['numeric_plan']
        self.assertEqual(plan['model_complete_services'],['S01'])
        self.assertEqual(produced['assessment']['observations'][0]['derived_case_id'],family_id+'-S01-01')
        selected=next(x for x in source['attempts'] if x['documentary_link_verified'])
        self.assertEqual(selected['protocol'],family_id.split('-')[0].lower())
        self.assertEqual(len(selected['declared_support_references']),5 if family_id=='FTP-T06' else 4)
        self.assertEqual(len(consumer['services'][0]['role_pins']),7)
        self.assertEqual(plan['head_sha256'],native['expected_head'])
        self.assertFalse(plan['numeric_publication_allowed'])
        self.assertIsNone(plan['published_generation'])
        row=next(u for u in report['analytical_cycle']['services'] if u['service_scenario_id']=='S01')
        self.assertEqual(parse_magnitude(row['a7_dev_candidate_analysis']['recalibrated_risk']),Fraction(7,12))
        self.assertIsNone(row['a7_rf_candidate']); self.assertIsNone(row['a7_confirmed_rf'])
        self.assertFalse(row['a9_numeric_publication_allowed']); self.assertFalse(report['operational_dispatch'])
        self.assertIn('EVALUACION_VINCULADA_DEV=',cli.render(report))
        rows=[json.loads(x) for x in out.getvalue().splitlines() if x.startswith('{')]
        self.assertIn(r,rows);self.assertIn(row,rows)
        self.assertEqual(cli.scan(root),inventory);self.assertEqual(cli.scan(root,directories=cli.BOUND_DIRS),supplementary)
        self.assertEqual(fixture.tree(),before)
        # A shared in-memory row also changes the sealed plan: reject its pin.
        altered=deepcopy(report); cycle=altered['analytical_cycle']
        next(u for u in cycle['services'] if u['service_scenario_id']=='S01')['a7_dev_candidate_analysis']['recalibrated_risk']='1'
        cycle.pop('sha256');cycle['sha256']=digest(cycle);altered.pop('sha256');altered['sha256']=digest(altered)
        with self.assertRaisesRegex(ValueError,'A10_BOUND_REPORT_PIN'):cli._tui_cycle(altered)
        # JSON round-trip represents independent serialized rows, not Python aliases.
        altered=json.loads(canonical(report)); cycle=altered['analytical_cycle']
        next(u for u in cycle['services'] if u['service_scenario_id']=='S01')['a7_dev_candidate_analysis']['recalibrated_risk']='1'
        self.assertEqual(altered['bound_assessment'],report['bound_assessment'])
        cycle.pop('sha256');cycle['sha256']=digest(cycle);altered.pop('sha256');altered['sha256']=digest(altered)
        with self.assertRaisesRegex(ValueError,'A10_TUI_BOUND_ROWS'):cli._tui_cycle(altered)

    def test_input_pin_and_private_path(self):
        with TemporaryDirectory() as d:
            root=Path(d).resolve();p=root/'bound.json';p.write_bytes(b'{}');p.chmod(0o600)
            with self.assertRaisesRegex(ValueError,'A10_BOUND_INPUT_PIN'):cli._read_bound_input(root,(p,'0'*64))
            with self.assertRaisesRegex(ValueError,'A10_BOUND_INPUT_PATH'):cli._read_bound_input(root,(root.parent/'other.json','0'*64))

    def test_path_override_denied(self):
        args={k:'0'*64 for k in ('expected_lifecycle_sha256','expected_review_sha256','expected_calibration_sha256',
                'expected_receipt_set_sha256','expected_trust_sha256','expected_source_sha256','expected_revocation_sha256','expected_producer_sha256')}
        args.update({k:{} for k in ('calibration','receipt_set','trust','source','revocation')})
        args.update(now='2026-12-06T12:00:10Z',lifecycle_kwargs={
          'policy':{},'expected_policy_sha256':'0'*64,'expected_chain_sha256':'0'*64,
          'chain_kwargs':{'references':{},'expected_reference_sha256':'0'*64,'family_kwargs':{
              'plan':{},'expected_plan_sha256':'0'*64,'support_kwargs':{'manifest':{},'expected_manifest_sha256':'0'*64,'support_root':'/tmp/foreign'}}},
          'read_sufficiency_kwargs':{'plan':{},'expected_plan_sha256':'0'*64,'receipt_kwargs':{}}})
        with self.assertRaisesRegex(ValueError,'A10_BOUND_PATH_OVERRIDE'):
            cli._bound_arguments({'arguments':args},{},Path('/tmp/clone'))

    def test_cli_rejects_incomplete_or_incompatible_arguments(self):
        with redirect_stderr(StringIO()):
            self.assertEqual(cli.main(['--tui','--evaluacion-vinculada','/tmp/bound.json']),2)
            self.assertEqual(cli.main(['--tui','--evaluacion-vinculada','/tmp/bound.json','--evaluacion-vinculada-sha256','0'*64]),2)

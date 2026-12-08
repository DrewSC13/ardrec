"""Single native lineage, A9R -> fixture reconciliation -> A9I; no dispatch."""
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
import json
import shutil
import unittest
from unittest.mock import patch

from ardrec.coordination import native_dev_query as cli
from ardrec.persistence.analytical_archive import AnalyticalArchive
import test_al06_semantic_publication as native_fixtures
import test_al06_reviewed_result as result_fixtures
import test_cii_native_preparation_successor as preparation
import test_cii_native_result_successor as result


class NativeLineageAcceptanceTests(unittest.TestCase):
    def trajectory(self, mode, count):
        p = preparation.NativePreparationSuccessorTests()
        self.addCleanup(p.doCleanups)
        first = p.fixture()
        first_spec = p.spec(first)
        prepared = p.call(first, first_spec)
        p.check_success(first, first_spec, prepared)
        prepared_root = first[3]
        prepared_bundle = prepared_root/'bundle.json'
        prepared_pin = prepared['bundle_sha256']
        before = cli.query(prepared_root, prepared_bundle, prepared_pin, include_cycle=True)
        before_inventory = cli.scan(prepared_root)
        before_bundle = prepared_bundle.read_bytes()
        self.assertEqual(before['generation'], 1)
        self.assertEqual(before['head_sha256'], prepared['action']['head_sha256'])

        # The next stage starts from the actual A9R output, not a freshly
        # initialized journal. Only this temporary copy receives fixture events.
        temp = TemporaryDirectory(prefix='ardrec-cii-lineage-')
        self.addCleanup(temp.cleanup)
        f = native_fixtures.AL06SemanticPublicationTests()
        f.root = Path(temp.name).resolve()
        f.path = f.root/'store'
        f.bundle = first[7].bundle
        f.initial = first[7].initial
        f.custody = None
        shutil.copytree(prepared_root/'native-store', f.path)
        shutil.copytree(prepared_root/'native-archive', f.root/'archive')
        f.archive = AnalyticalArchive(f.root/'archive')
        self.addCleanup(f.archive.close)
        store = f.open(expected_head=before['head_sha256'])
        self.addCleanup(store.close)
        self.assertEqual(store.state.confirmed.generation, 1)
        self.assertEqual(store.analytical_snapshot_sha256, before['snapshot_sha256'])
        self.assertEqual(store.analytical_source_sha256, before['source_sha256'])

        class Continuation(result_fixtures.ReviewedResultTests):
            def prepare(self, selected='reconciled'):
                return super().prepare(selected, fixture=f, prepared_store=store)

        r = result.NativeResultSuccessorTests()
        self.addCleanup(r.doCleanups)
        second = r.fixture(mode, factory=Continuation)
        for key in ('record_id','execution_id','configuration_sha256','source_sha256'):
            self.assertEqual(second[5][key], before[key])
        self.assertEqual(second[5]['generation'], 1)
        self.assertEqual(second[5]['snapshot_sha256'], before['snapshot_sha256'])
        self.assertNotEqual(second[5]['head_sha256'], before['head_sha256'])
        second_spec = r.spec(second)
        published = r.call(second, second_spec)
        after = r.check_success(second, published, second_spec, count)
        self.assertEqual(after['generation'], 2)
        self.assertEqual(published['action']['previous_head_sha256'], second[5]['head_sha256'])
        history = after['analytical_history']['generations']
        self.assertEqual([g['generation'] for g in history], [0,1,2])
        self.assertEqual(history[:2], before['analytical_history']['generations'])
        self.assertEqual(history[1]['snapshot_sha256'], prepared['action']['snapshot_sha256'])
        self.assertEqual(history[2]['snapshot_sha256'], published['action']['snapshot_sha256'])
        for key in ('record_id','execution_id','configuration_sha256','source_sha256'):
            self.assertEqual(after[key], before[key])
        by_sid = {u['service_scenario_id']:u for u in before['services']}
        self.assertEqual(set(by_sid), {u['service_scenario_id'] for u in after['services']})
        for u in after['services']:
            old = by_sid[u['service_scenario_id']]
            self.assertEqual(u['declared_r0'],old['declared_r0'])
            self.assertEqual(u['declared_criticality'],old['declared_criticality'])
            self.assertEqual(len(u['role_pins']),7)
            self.assertFalse(u['dispatch_allowed']); self.assertIsNone(u['confirmed_rf'])
        self.assertEqual(sum(u['incorporated_case_executions'] for u in after['services']),count)
        self.assertEqual(sum(u['incorporated_receipt_count'] for u in after['services']),1)
        self.assertEqual(after['physical_observations'],0)
        self.assertFalse(after['analytical_cycle']['a9_new_publication'])
        self.assertFalse(after['analytical_cycle']['a5_new_reservation'])
        self.assertFalse(after['analytical_cycle']['technical_truth_accredited'])
        self.assertEqual(after['analytical_cycle']['a4']['eligible_count'],0)
        self.assertIsNone(after['confirmed_rf']); self.assertEqual(after['p8'],'NO-GO')

        final_root=second[3]; final_bundle=final_root/'bundle.json'; final_pin=published['bundle_sha256']
        final_inventory=cli.scan(final_root)
        with TemporaryDirectory(prefix='ardrec-cii-lineage-export-') as export:
            dest=Path(export).resolve()/'cycle.json'
            exported=cli.export_query(final_root,final_bundle,final_pin,dest,include_cycle=True)
            self.assertEqual(exported,after)
            self.assertEqual(cli.parse(dest.read_bytes()),after)
        with patch('builtins.input',side_effect=['g','k','q']), redirect_stdout(StringIO()) as out:
            self.assertEqual(cli.main(['--root',str(final_root),'--bundle',str(final_bundle),'--sha256',final_pin,
                                      '--ciclo-analitico','--tui']),0)
        self.assertIn('REPORT_SHA256='+after['sha256'],out.getvalue())
        self.assertIn(after['analytical_history'],[json.loads(x) for x in out.getvalue().splitlines() if x.startswith('{')])
        self.assertEqual(cli.scan(final_root),final_inventory)
        self.assertEqual(cli.scan(prepared_root),before_inventory)
        self.assertEqual(prepared_bundle.read_bytes(),before_bundle)
        p.source_unchanged(first)
        r.source_unchanged(second)

    def test_reconciled_result_follows_actual_preparation(self):
        self.trajectory('reconciled',1)

    def test_nonstart_follows_actual_preparation_without_increment(self):
        self.trajectory('no_start',0)

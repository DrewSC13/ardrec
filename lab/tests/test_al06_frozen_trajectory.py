"""Frozen-inventory mathematical replay; no physical observations or dispatch."""
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
from contextlib import redirect_stdout
from io import StringIO
import unittest

from ardrec.analytics.exact_preview import canonical, digest
from ardrec.coordination import integrated_analytical_cycle as engine
from ardrec.coordination import native_dev_query as query
from test_r279_evidence_revision import source, revision, thesis_example
import test_al06_frozen_calculation as fixtures


class FrozenTrajectoryTests(unittest.TestCase):
    def evaluate(self, sources, inventory=('C01', 'C02')):
        return engine.evaluate_frozen(sources, digest(sources), inventory)

    def complete(self):
        return [source(), source([revision('R01')]), thesis_example()]

    def test_genesis_and_partial_do_not_become_samples(self):
        out = self.evaluate(self.complete())
        for row in out['generations'][:2]:
            self.assertIsNone(row['analysis']['recalibrated_risk'])
            self.assertIsNone(row['semantic_projection_sha256'])
            self.assertFalse(row['mathematical_point_available'])
            self.assertEqual(row['window']['computable_updates'], 0)
        self.assertEqual(out['generations'][0]['missing_conditions'], ['C01','C02'])
        self.assertEqual(out['generations'][1]['missing_conditions'], ['C02'])

    def test_exact_complete_oracle(self):
        sources = self.complete()
        out = self.evaluate(sources)
        final = out['generations'][-1]
        self.assertEqual(final['analysis']['recalibrated_risk'], '19/36')
        self.assertEqual(final['window']['variations'], [])
        self.assertIn('MODEL_POINT_RECOVERED',final['reset_reasons'])
        self.assertTrue(engine.verify_frozen(out,sources,digest(sources),['C02','C01']))
        self.assertIsNone(out['confirmed_rf'])
        self.assertIsNone(out['published_generation'])
        self.assertFalse(out['operational_authority'])

    def test_all_negative_is_distinct_from_missing(self):
        sources = [source(), source([revision('R01', classification='NEGATIVO_VALIDO')])]
        out = self.evaluate(sources,('C01',))
        self.assertIsNone(out['generations'][0]['analysis']['accumulated_evidence'])
        self.assertEqual(out['generations'][1]['analysis']['accumulated_evidence'],'0')

    def test_equivalent_revision_not_new_sample(self):
        sources = self.complete()
        later = deepcopy(sources[-1])
        later['revisions'].append(revision('R03',previous='R01'))
        sources.append(later)
        out = self.evaluate(sources)
        before,after = out['generations'][-2:]
        self.assertEqual(before['semantic_projection_sha256'],after['semantic_projection_sha256'])
        self.assertEqual(after['window']['variations'],[])
        self.assertEqual(after['window']['repeated_projections'],1)

    def test_conflict_and_resolution_reset(self):
        sources = self.complete()
        conflict = deepcopy(sources[-1])
        conflict['revisions'].append(revision('R03',previous='R01',classification='NEGATIVO_VALIDO'))
        resolved = deepcopy(conflict)
        resolved['selections'] = [{'condition_id':'C01','candidate_revisions':['R01','R03'],
                                   'selected_revision':'R01','justification':'Explicit model assumption only'}]
        out = self.evaluate(sources+[conflict,resolved])
        before,after = out['generations'][-2:]
        self.assertIsNone(before['analysis']['recalibrated_risk'])
        self.assertIn('MODEL_INDETERMINATE',before['reset_reasons'])
        self.assertEqual(after['analysis']['recalibrated_risk'],'19/36')
        self.assertEqual(after['window']['variations'],[])
        self.assertIn('MODEL_POINT_RECOVERED',after['reset_reasons'])
        self.assertEqual(after['guard']['value'],'FALSO')

    def test_foreign_condition_rejected(self):
        with self.assertRaisesRegex(ValueError,'FOREIGN_FROZEN_CONDITION'):
            self.evaluate(self.complete(),('C01',))

    def test_inventory_and_rewrite_rejected(self):
        for inventory in ([], ['C01','C01']):
            with self.assertRaises(ValueError):
                self.evaluate(self.complete(),inventory)
        sources = self.complete()
        sources[-1]['revisions'][0]['dimensions'] = [2,2,4,4]
        with self.assertRaisesRegex(ValueError,'REVISION_HISTORY_REWRITTEN'):
            self.evaluate(sources)

    def test_rehashed_promotion_rejected(self):
        sources = self.complete()
        out = self.evaluate(sources)
        out['confirmed_rf'] = '19/36'
        out['sha256'] = digest({k:v for k,v in out.items() if k!='sha256'})
        with self.assertRaisesRegex(ValueError,'FROZEN_TRAJECTORY_REPLAY'):
            engine.verify_frozen(out,sources,digest(sources),['C01','C02'])

    def native_input(self):
        f = fixtures.FrozenCalculationTests()
        self.addCleanup(f.doCleanups)
        consumer, chars, doc, sid = f.source()
        final = deepcopy(doc['models'][sid])
        doc.update(schema=query.TRAJECTORY_SCHEMA,scope='FROZEN_INVENTORY_MATHEMATICAL_TRAJECTORY_ONLY')
        doc['models'][sid] = {'steps':[{'revisions':[],'selections':[]},final]}
        return consumer,chars,doc,sid

    def test_native_frozen_trajectory(self):
        consumer,chars,doc,sid = self.native_input()
        out = query.evaluate_hypotheses(consumer,chars,(doc,digest(doc)))
        result = out['services'][0]
        self.assertEqual(result['service_scenario_id'],sid)
        self.assertEqual(result['trajectory']['generations'][-1]['analysis']['accumulated_evidence'],'3/4')
        self.assertIsNone(result['trajectory']['generations'][0]['analysis']['recalibrated_risk'])
        self.assertEqual(out['generation'],consumer['generation'])
        self.assertIsNone(out['published_generation'])
        self.assertFalse(out['operational_dispatch'])

    def test_native_foreign_condition_and_pin_rejected(self):
        consumer,chars,doc,sid = self.native_input()
        with self.assertRaisesRegex(ValueError,'A10_HYPOTHESIS_PIN'):
            query.evaluate_hypotheses(consumer,chars,(doc,'0'*64))
        doc['models'][sid]['steps'][-1]['revisions'][0]['condition_id']='FOREIGN'
        with self.assertRaisesRegex(ValueError,'FOREIGN_FROZEN_CONDITION'):
            query.evaluate_hypotheses(consumer,chars,(doc,digest(doc)))

    def test_native_cli_export_matches_trajectory(self):
        from test_al06_native_query import NativeQueryTests
        NativeQueryTests.setUpClass()
        self.addCleanup(NativeQueryTests.doClassCleanups)
        fixture = NativeQueryTests('test_hypothesis_cli_export_same_report')
        path,pin = fixture.document(fixture.bundle)
        doc,sid = fixture.hypothesis_input(path,pin)
        final = doc['models'][sid]
        doc.update(schema=query.TRAJECTORY_SCHEMA,scope='FROZEN_INVENTORY_MATHEMATICAL_TRAJECTORY_ONLY')
        doc['models'][sid] = {'steps':[{'revisions':[],'selections':[]},final]}
        before = query.scan(fixture.root)
        with TemporaryDirectory(prefix='ardrec-trajectory-export-') as tmp:
            parent = Path(tmp).resolve()
            model, out = parent/'model.json', parent/'report.json'
            model.write_bytes(canonical(doc)); model.chmod(0o600)
            expected = digest(doc)
            with redirect_stdout(StringIO()):
                rc = query.main(['--root',str(fixture.root),'--bundle',str(path),'--sha256',pin,
                    '--exportar',str(out),'--hipotesis',str(model),'--hipotesis-sha256',expected])
            self.assertEqual(rc,0)
            result = query.query(fixture.root,path,pin,include_analysis=True,model_input=(doc,expected))
            self.assertEqual(out.read_bytes(),canonical(result))
            self.assertIsNone(result['confirmed_rf'])
            self.assertEqual(query.scan(fixture.root),before)

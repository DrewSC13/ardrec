"""Synthetic fixtures only; no network, native HEAD, or runtime authority."""
import unittest
from dataclasses import replace
from unittest.mock import patch

from ardrec.analytics.exact_preview import digest
from ardrec.coordination import d05c_prepared_view as view
from ardrec.coordination.e3_characterization_contract import BINDING_SCHEMA
from ardrec.evidence.native_evidence_provenance import CATALOG_SCHEMA
from ardrec.initialization import rule_preflight as r, initial_preview as i, dependency_preview as d, control_preview as c
from ardrec.initialization.integrated_preview import assemble_integrated_preview
from ardrec.experiments.r382_profile_replay import parse
from ardrec.persistence import codec
from ardrec.state import ConfirmedState, GlobalState, ServicePhase, ServiceState, Truth


def fixture():
    services = [('S_' + p, p) for p in ('SSH', 'FTP', 'SMB')]
    cfg = {'scope': 'MODEL_FIXTURE_ONLY'}
    cp = digest(cfg)
    rules = r.preflight_rule_configuration({'format': r.FORMAT, 'fields': {}, 'services': [
        {'id': sid, 'initial_state': 'PREPARADO', 'rules': [{'id': 'DENY', 'condicion': {'op': 'CONSTANTE', 'tipo': 'LOGICO', 'valor': 'FALSO'}}]} for sid, _ in services]})
    initial = i.prepare_initial_preview(rules, {'format': i.FORMAT, 'rule_source_sha256': rules.sha256, 'services': [
        {'id': sid, 'initial_risk': '1/6', 'normalized_criticality': '0', 'cases': [{'id': 'C_READ', 'max_repetitions': 1}]} for sid, _ in services]})
    deps = d.prepare_dependency_preview(rules, initial, {'format': d.FORMAT, 'rule_source_sha256': rules.sha256,
        'initial_snapshot_sha256': initial.sha256, 'services': [{'id': sid, 'protocol': p, 'cases': [{'id': 'C_READ', 'requires': []}]} for sid, p in services]})
    controls = c.prepare_control_preview(rules, initial, deps, {'format': c.FORMAT, 'rule_source_sha256': rules.sha256,
        'initial_snapshot_sha256': initial.sha256, 'dependency_snapshot_sha256': deps.sha256, 'services': [
        {'id': sid, 'controls': [{'id': 'C_GUARD', 'guard_rule_id': 'DENY', 'target_case_id': 'C_READ', 'precedence': 10, 'requires': []}]} for sid, _ in services]})
    integrated = assemble_integrated_preview(rules, initial, deps, controls)
    catalog = {'schema': CATALOG_SCHEMA, 'record_id': 'MODEL-REC', 'execution_id': 'MODEL-EXEC', 'configuration_sha256': cp,
        'bindings': [{'service_scenario_id': sid, 'derived_case_id': 'CASE-'+p, 'condition_id': 'COND-'+p,
                      'profile_reference': 'sha256:'+'1'*64, 'parameters_reference': 'sha256:'+'2'*64} for sid, p in services]}
    binding = {'schema': BINDING_SCHEMA, 'configuration_sha256': cp, 'integrated_sha256': integrated.sha256,
        'catalog_sha256': digest(catalog), 'characterizations': [{'service_scenario_id': sid, 'exposure': 2,
         'probability': 2, 'impact': 1, 'operational_importance': 2, 'data_sensitivity': 1, 'dependencies': 1} for sid, _ in services],
        'case_bindings': [{'service_scenario_id': sid, 'declarative_case_id': 'C_READ', 'derived_case_id': 'CASE-'+p} for sid, p in services]}
    units = tuple(ServiceState(sid, ServicePhase.PREPARADO) for sid, _ in services)
    state = GlobalState(ConfirmedState('MODEL-REC', 0, 'GEN-0', cp, 'MODEL-VERS', units), 'MODEL-EXEC', units, authority=Truth.FALSO)
    docs = {'configuration': cfg, 'catalog': catalog, 'binding': binding, 'state': codec.pack(state),
        **{k: parse(v.source) for k, v in [('rules', rules), ('initial', initial), ('dependencies', deps), ('controls', controls), ('integrated', integrated)]}}
    return docs, dict(configuration_sha256=cp, catalog_sha256=digest(catalog), binding_sha256=digest(binding))


class D05CPreparedViewTests(unittest.TestCase):
    def setUp(self):
        self.docs, self.pins = fixture()

    def test_exact_native_projection(self):
        result = view.replay(self.docs, **self.pins)
        self.assertEqual([r['protocol'] for r in result['services']], ['SSH', 'FTP', 'SMB'])
        self.assertTrue(all(r['initial_risk']=='1/6' and r['normalized_criticality']=='0' for r in result['services']))
        self.assertEqual(result['sha256'], digest({k:v for k,v in result.items() if k!='sha256'}))

    def test_authority_promotion_rejected(self):
        self.docs['state'] = codec.pack(replace(codec.unpack(self.docs['state']), authority=Truth.VERDADERO))
        with self.assertRaisesRegex(ValueError, 'STATE_BOUNDARY'):
            view.replay(self.docs, **self.pins)

    def test_config_drift_rejected(self):
        self.docs['configuration']['extra'] = 1
        with self.assertRaisesRegex(ValueError, 'CONFIG_PIN'):
            view.replay(self.docs, **self.pins)

    def test_binding_drift_rejected(self):
        self.docs['binding']['characterizations'][0]['impact'] = 2
        with self.assertRaisesRegex(ValueError, 'BINDING_PIN'):
            view.replay(self.docs, **self.pins)

    def test_integrated_drift_rejected(self):
        self.docs['integrated']['services'][0]['initial_risk'] = '1/2'
        with self.assertRaisesRegex(ValueError, 'INTEGRATED_MISMATCH'):
            view.replay(self.docs, **self.pins)

    def test_cross_execution_rejected(self):
        self.docs['state'] = codec.pack(replace(codec.unpack(self.docs['state']), execution_id='MODEL-OTHER'))
        with self.assertRaisesRegex(ValueError, 'STATE_IDENTITY'):
            view.replay(self.docs, **self.pins)

    def test_no_promotion_in_outputs(self):
        result = view.replay(self.docs, **self.pins)
        self.assertEqual(result['semantic_ratings_accredited'], 0)
        self.assertFalse(result['prospective_budget_granted'])
        self.assertFalse(result['native_head_created'])
        self.assertTrue(all(r['a3_decision']['combined_guard']=='FALSO' and r['confirmed_rf'] is None for r in result['services']))
        self.assertIn(result['sha256'], view.text(result))
        self.assertIn('VIEW_SHA256='+result['sha256'], view.detail(result, 2, 'ssh', 'algoritmo'))

    def test_cli_routes_same_report(self):
        from ardrec.coordination import r36_product_cli
        result = view.replay(self.docs, **self.pins)
        args=['--d05-preparacion', '--root', '/model-only', '--configuration-sha256', self.pins['configuration_sha256'], '--catalog-sha256', self.pins['catalog_sha256'], '--binding-sha256', self.pins['binding_sha256'], '--tui']
        with patch.object(view, 'load', return_value=result), patch.object(r36_product_cli, 'run_tui') as unused, patch('ardrec.coordination.r36_readonly_dashboard.run_tui') as tui:
            self.assertEqual(r36_product_cli.main(args), 0)
            tui.assert_called_once_with({}, prepared_report=result)
            unused.assert_not_called()

    def test_native_ceiling_not_promoted_to_budget(self):
        result = view.replay(self.docs, **self.pins)
        self.assertTrue(all(r['declared_attempt_ceiling'] == 2 and not r['ceiling_compatible'] for r in result['services']))
        self.assertFalse(result['prospective_budget_granted'])

    def test_missing_document_rejected(self):
        del self.docs['state']
        with self.assertRaisesRegex(ValueError, 'DOCUMENT_SET'):
            view.replay(self.docs, **self.pins)

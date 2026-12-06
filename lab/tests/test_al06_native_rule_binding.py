"""A1 source bindings: local retained fixtures, never physical dispatch."""
from copy import deepcopy
from unittest.mock import patch
import unittest

from ardrec.analytics.exact_preview import digest
from ardrec.coordination import native_dev_query as query
from ardrec.initialization.integrated_preview import assemble_integrated_preview
from ardrec.initialization.rule_preflight import FORMAT, preflight_rule_configuration
from ardrec.initialization.initial_preview import prepare_initial_preview
from ardrec.initialization.dependency_preview import prepare_dependency_preview
from ardrec.initialization.control_preview import prepare_control_preview
import test_al06_native_semantics as native
import test_al06_semantic_publication as publication
import test_al06_retained_cycle as retained


def field(name):
    return {'op':'CAMPO','nombre':name,'opcional':False}


def compare(name, domain, value):
    return {'op':'COMPARAR','relacion':'IGUAL','izq':field(name),
            'der':{'op':'CONSTANTE','tipo':domain,'valor':value}}


def frozen_bundle():
    bundle = native.source_bundle()
    docs = query.source_documents(bundle)
    rd = docs['rules']
    rd['fields'] = dict(query._NATIVE_FIELDS)
    expression = {'op':'Y','args':[field('ardrec_native_no_pending_attempts'),
                                  compare('ardrec_native_r0','RACIONAL','1/2')]}
    for service in rd['services']:
        for row in service['rules']:
            row['condicion'] = deepcopy(expression if row['id']=='ALLOW' else {'op':'NO','arg':expression})
    r = preflight_rule_configuration(rd)
    i = prepare_initial_preview(r, docs['initial'] | {'rule_source_sha256':r.sha256})
    dp = prepare_dependency_preview(r, i, docs['dependencies'] | {
        'rule_source_sha256':r.sha256,'initial_snapshot_sha256':i.sha256})
    c = prepare_control_preview(r,i,dp,docs['controls'] | {
        'rule_source_sha256':r.sha256,'initial_snapshot_sha256':i.sha256,
        'dependency_snapshot_sha256':dp.sha256})
    bundle.update(rules=r,initial=i,dependencies=dp,controls=c)
    bundle['binding']['integrated_sha256'] = assemble_integrated_preview(r,i,dp,c).sha256
    return native.repin(bundle)


class NativeRuleBindingTests(unittest.TestCase):
    def fixture(self, state='genesis'):
        f = retained.RetainedCycleTests()
        self.addCleanup(f.doCleanups)
        with patch.object(publication,'source_bundle',frozen_bundle):
            data = f.fixture(state)
        return data

    def check_cycle(self, state, expected):
        f = self.fixture(state)
        result = query.query(*f[:3],include_cycle=True)
        cycle = result['analytical_cycle']
        self.assertEqual(f[3],query.scan(f[0]))
        self.assertFalse(cycle['operational_dispatch'])
        self.assertFalse(cycle['a5_new_reservation'])
        self.assertFalse(cycle['a9_new_publication'])
        self.assertIsNone(cycle['a4']['selected'])
        for u in cycle['services']:
            a = u['a1']
            self.assertEqual(a['selected_rule'],expected)
            records = {x['name']:x for x in a['native_field_bindings']}
            self.assertEqual(set(records),set(query._NATIVE_FIELDS))
            self.assertEqual(records['ardrec_native_r0']['value'],'1/2')
            self.assertEqual(records['ardrec_native_technical_truth']['value'],'ND')
            self.assertEqual(records['ardrec_native_dispatch_allowed']['value'],'FALSO')
            for record in records.values():
                self.assertEqual(record['consumer_sha256'],result['consumer_sha256'])
                self.assertEqual(record['context']['head_sha256'],result['head_sha256'])
                self.assertEqual(record['sha256'],digest({k:v for k,v in record.items() if k!='sha256'}))
                self.assertFalse(record['operational_authority'])
            self.assertFalse(a['controls'][0]['ready'])
            self.assertEqual(a['controls'][0]['technical_satisfaction'],'ND')
        return cycle

    def test_frozen_rule_evaluates_verified_genesis(self):
        c = self.check_cycle('genesis','ALLOW')
        self.assertEqual(c['generation'],0)

    def test_pending_changes_rule_not_authority(self):
        c = self.check_cycle('pending','DENY')
        self.assertEqual(c['pending_attempts'],['ATT-1'])
        self.assertEqual(c['recovery_action'],'RECONCILE_ATTEMPT')

    def test_incorporated_receipt_changes_source_counter(self):
        c = self.check_cycle('completed','ALLOW')
        u = next(u for u in c['services'] if u['service_scenario_id']=='S01')
        rows = {r['name']:r['value'] for r in u['a1']['native_field_bindings']}
        self.assertEqual(rows['ardrec_native_incorporated_starts'],'1')
        self.assertEqual(rows['ardrec_native_generation'],'2')
        self.assertEqual(rows['ardrec_native_technical_truth'],'ND')

    def test_wrong_reserved_domain_rejected(self):
        with self.assertRaisesRegex(ValueError,'A10_NATIVE_RULE_FIELD_SCHEMA'):
            query._native_rule_environment({'ardrec_native_r0':'TEXTO'}, {}, None, 'a'*64)

    def test_unknown_reserved_field_rejected(self):
        with self.assertRaisesRegex(ValueError,'A10_NATIVE_RULE_FIELD_SCHEMA'):
            query._native_rule_environment({'ardrec_native_unknown':'LOGICO'}, {}, None, 'a'*64)

    def test_unverified_consumer_and_crossed_unit_rejected(self):
        f = self.fixture()
        v = f[4]; unit = v['services'][0]
        fields = {'ardrec_native_r0':'RACIONAL'}
        altered = deepcopy(v); altered['generation'] = 88
        with self.assertRaisesRegex(ValueError,'A10_NATIVE_RULE_CONSUMER'):
            query._native_rule_environment(fields,unit,altered,'a'*64)
        other = deepcopy(unit); other['candidate_phase'] = 'PENDIENTE'
        with self.assertRaisesRegex(ValueError,'A10_NATIVE_RULE_UNIT'):
            query._native_rule_environment(fields,other,v,'a'*64)

    def test_unknown_nonreserved_field_not_inferred(self):
        self.assertEqual(query._native_rule_environment({'reachable':'LOGICO'}, {}, None, 'a'*64), ({}, []))

"""Offline documentary coverage and cross-role consistency. No service I/O."""
from copy import deepcopy
import unittest
from ardrec.analytics.exact_preview import digest
from ardrec.coordination import native_risk_integration as risk
from ardrec.evidence import native_evidence_lifecycle as life


class DocumentaryLineageTests(unittest.TestCase):
    def setUp(self):
        self.unit = {'service_scenario_id':'S01', 'cases':[{'case_id':'CASE-1'}],
            'objective_status':[{'condition_id':'C1','related_cases':['CASE-1'],
                                 'status':'ND','satisfied':None,'active_revision':None}],
            'control_status':[{'control_id':'CTRL-1','target_case_id':'CASE-1',
                'guard_status':'ND','satisfaction':'ND','consumed':None,'ready':False}]}
        self.native = [{'service_scenario_id':'S01','condition_id':'C1','derived_case_id':'CASE-1',
            'attempt_id':'A1','incorporation_event':'E1','incorporation_generation':1,
            'request_sha256':'a'*64,'report_sha256':'b'*64,'documentary_link_verified':True}]
        self.rev = {k:self.native[0][k] for k in risk._RECEIPT_FIELDS}
        self.rev.update(family_id='F1',variant=None,revision_sha256='c'*64,material_sha256='d'*64,
            generation_age=1,documentary_age_status='WITHIN_POLICY',documentary_admission='DOCUMENTARY_MATCH',
            technical_classification='ND',physical_vigencia='ND',confirmed_contribution=None)
        self.rev['receipt_sha256']=digest({k:self.rev[k] for k in risk._REVISION_FIELDS})

    def condition(self,revs):
        return {'service_scenario_id':'S01','condition_id':'C1','related_cases':['CASE-1'],
                'revisions':revs,**life._select(revs)}

    def run_lineage(self,condition=None,generation=2,age=2):
        return risk._documentary_lineage(self.unit,[condition if condition is not None else self.condition([self.rev])],
                                        self.native,generation,age)

    def test_selected_documentary_not_technical(self):
        r=self.run_lineage()
        self.assertEqual(r['linked_receipts'],1)
        self.assertEqual(r['documentary_selected_conditions'],1)
        self.assertEqual(r['technical_objectives_confirmed'],0)
        self.assertEqual(r['technical_controls_resolved'],0)
        self.assertEqual(r['controls'][0]['condition_id'],'C1')
        self.assertEqual(r['controls'][0]['guard_status'],'ND')
        self.assertFalse(r['technical_truth_accredited'])

    def test_missing_receipt_rejected(self):
        with self.assertRaisesRegex(ValueError,'LINEAGE_COVERAGE'):
            self.run_lineage(self.condition([]))

    def test_crossed_report_rejected_even_rehashed(self):
        self.rev['report_sha256']='e'*64
        self.rev['receipt_sha256']=digest({k:self.rev[k] for k in risk._REVISION_FIELDS})
        with self.assertRaisesRegex(ValueError,'LINEAGE_RECEIPT_IDENTITY'):
            self.run_lineage()

    def test_duplicate_receipt_rejected(self):
        with self.assertRaisesRegex(ValueError,'LINEAGE_RECEIPT_SCOPE'):
            self.run_lineage(self.condition([self.rev,deepcopy(self.rev)]))

    def test_expiry_and_forged_age(self):
        self.rev.update(generation_age=3,documentary_age_status='EXPIRED')
        r=self.run_lineage(generation=4)
        self.assertEqual(r['conditions'][0]['documentary_decision'],'EXPIRED')
        self.assertEqual(r['documentary_selected_conditions'],0)
        self.rev['documentary_age_status']='WITHIN_POLICY'
        with self.assertRaisesRegex(ValueError,'LINEAGE_REVISION_AGE'):
            self.run_lineage(generation=4)

    def test_conflict_and_forged_selection(self):
        other=deepcopy(self.native[0]);other.update(attempt_id='A2',incorporation_event='E2')
        self.native.append(other)
        rev=deepcopy(self.rev);rev.update(attempt_id='A2',incorporation_event='E2',revision_sha256='e'*64,
            documentary_admission='DOCUMENTARY_MISMATCH')
        rev['receipt_sha256']=digest({k:rev[k] for k in risk._REVISION_FIELDS})
        cond=self.condition([self.rev,rev]);r=self.run_lineage(cond)
        self.assertEqual(r['conditions'][0]['documentary_decision'],'CONFLICT')
        self.assertIsNone(r['conditions'][0]['active_documentary_revision'])
        cond['active_documentary_revision']=self.rev['revision_sha256']
        with self.assertRaisesRegex(ValueError,'LINEAGE_SELECTION'):
            self.run_lineage(cond)

    def test_objective_and_control_cannot_be_promoted(self):
        self.unit['objective_status'][0]['satisfied']=True
        with self.assertRaisesRegex(ValueError,'LINEAGE_TECHNICAL_BOUNDARY'):
            self.run_lineage()
        self.unit['objective_status'][0]['satisfied']=None
        self.unit['control_status'][0]['ready']=True
        with self.assertRaisesRegex(ValueError,'LINEAGE_CONTROL_BOUNDARY'):
            self.run_lineage()

    def test_nonlinked_attempt_cannot_be_reviewed(self):
        self.native[0]['documentary_link_verified']=False
        with self.assertRaisesRegex(ValueError,'LINEAGE_RECEIPT_SCOPE'):
            self.run_lineage()
        r=self.run_lineage(self.condition([]))
        self.assertEqual(r['linked_receipts'],0)
        self.assertEqual(r['conditions'][0]['documentary_decision'],'NO_REVIEWABLE_RECEIPT')

    def test_native_genesis_report_and_replay(self):
        from test_al06_native_risk_integration import NativeRiskIntegrationTests
        fixture=NativeRiskIntegrationTests()
        self.addCleanup(fixture.doCleanups)
        f,tree,kw=fixture.prepare()
        r=risk.build(f.path,**kw,include_lineage=True)
        self.assertEqual(r['schema'],risk.SCHEMA+'-lineage')
        self.assertEqual(f.tree(),tree)
        self.assertTrue(all(u['documentary_lineage']['linked_receipts']==0 and
            u['documentary_lineage']['technical_objectives_confirmed']==0 and
            u['confirmed_rf'] is None for u in r['services']))
        self.assertTrue(risk.verify(r,r['sha256'],f.path,**kw,include_lineage=True))
        self.assertEqual(f.tree(),tree)

    def test_native_incorporated_documentary_receipt(self):
        # Reuse the original offline material fixture; no live protocol client.
        from test_al06_read_lifecycle import ReadLifecycleTests
        fixture=ReadLifecycleTests()
        self.addCleanup(fixture.doCleanups)
        f,_,kw=fixture.prepare()
        tree=f.tree()
        a6=life.build(f.path,**kw)
        r=risk.build(f.path,lifecycle_kwargs=kw,expected_lifecycle_sha256=a6['sha256'],include_lineage=True)
        unit=next(u for u in r['services'] if u['service_scenario_id']=='S01')
        self.assertEqual(unit['documentary_lineage']['linked_receipts'],1)
        self.assertEqual(unit['documentary_lineage']['documentary_selected_conditions'],1)
        self.assertEqual(unit['documentary_lineage']['technical_objectives_confirmed'],0)
        self.assertIsNone(unit['confirmed_rf'])
        self.assertFalse(r['operational_dispatch'])
        self.assertEqual(f.tree(),tree)

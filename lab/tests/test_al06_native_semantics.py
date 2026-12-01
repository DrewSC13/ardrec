"""Source-replayed native candidate checks; real temporary stores, fixture inputs."""
from copy import deepcopy
from dataclasses import replace
from fractions import Fraction
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from ardrec.analytical import ObjectReference
from ardrec.analytical_references import ROLES, canonical, decode
from ardrec.analytics.exact_preview import digest as document_digest
from ardrec.contracts import ND
from ardrec.coordination import native_analytical_contract as engine
from ardrec.coordination import e3_characterization_contract as char
from ardrec.evidence.native_evidence_provenance import CATALOG_SCHEMA
from ardrec.initialization.integrated_preview import assemble_integrated_preview
from ardrec.persistence import DurableStore, StorageError
from ardrec.persistence.analytical_archive import AnalyticalArchive
from ardrec.state import Truth
from test_e3_characterization_contract import initialization_sources
from test_persistence import INITIAL, FIXTURES, prepare, reserve, outcome, reopen


def source_bundle():
    rules, initial, dependencies, controls = initialization_sources('CASE-1')
    integrated = assemble_integrated_preview(rules, initial, dependencies, controls)
    catalog = {'schema': CATALOG_SCHEMA, 'record_id': 'REG-1', 'execution_id': 'EXE-1',
               'configuration_sha256': 'a'*64, 'bindings': [
                   {'service_scenario_id': sid, 'derived_case_id': cid,
                    'condition_id': 'COND-'+sid, 'profile_reference': FIXTURES['request']['payload']['profile_reference'],
                    'parameters_reference': FIXTURES['request']['payload']['parameters_reference']}
                   for sid,cid in [('S01','CASE-1'),('S02','OTHER-CASE')]]}
    binding = {'schema': char.BINDING_SCHEMA, 'configuration_sha256': 'a'*64,
               'integrated_sha256': integrated.sha256, 'catalog_sha256': document_digest(catalog),
               'characterizations': [{'service_scenario_id': sid, **{key: 3 for key in char.ORDINAL_FIELDS}}
                                     for sid in ('S01','S02')],
               'case_bindings': [{'service_scenario_id': sid, 'declarative_case_id': alias, 'derived_case_id': cid}
                                 for sid,alias,cid in [('S01','C_PRIMARY','CASE-1'),('S02','C_OTHER','OTHER-CASE')]]}
    return dict(rules=rules, initial=initial, dependencies=dependencies, controls=controls,
                binding=binding, expected_binding_sha256=document_digest(binding),
                catalog=catalog, expected_catalog_sha256=document_digest(catalog))


def clone_bundle(bundle):
    return {**bundle, 'binding': deepcopy(bundle['binding']), 'catalog': deepcopy(bundle['catalog'])}


def repin(bundle):
    bundle['expected_catalog_sha256'] = document_digest(bundle['catalog'])
    bundle['binding']['catalog_sha256'] = bundle['expected_catalog_sha256']
    bundle['expected_binding_sha256'] = document_digest(bundle['binding'])
    return bundle


def payload(candidate, role, sid='S01'):
    return next(obj['payload'] for raw in candidate.references.object_bytes
                for obj in (decode(raw),) if obj['role']==role and obj['service_scenario_id']==sid)


class AL06NativeSemanticsTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory(prefix='ardrec-al06-native-')
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.store = DurableStore.create(self.root/'store', INITIAL)
        self.addCleanup(self.store.close)
        self.bundle = source_bundle()

    def build(self, **kw):
        return engine.build_candidate(self.store.state, **(self.bundle | kw))

    def archived(self, c, archive):
        pin = archive.store(c.projections, c.manifest, expected_manifest_sha256=engine.digest(c.manifest),
                            load_object=dict(c.objects).__getitem__)
        self.assertEqual(pin, c.snapshot_sha256)
        return archive.load(pin)

    def rehashed(self, role, mutate, *, origin=None):
        c = self.build()
        manifest = decode(c.manifest)
        objects = dict(c.objects)
        b = next(b for b in manifest['bindings'] if b['role']==role and b['service_scenario_id']=='S01')
        obj = decode(objects.pop(b['sha256']))
        mutate(obj['payload'])
        if origin is not None:
            obj['context']['generation_index'] = origin
        raw = canonical(obj); pin = engine.digest(raw)
        objects[pin] = raw; b['sha256'] = pin
        ref = ObjectReference(b['reference'], pin)
        p = c.projections[0]
        if role=='characterization':
            p = replace(p, frozen=replace(p.frozen, characterization=ref))
        else:
            refs = list(p.references); refs[ROLES[1:].index(role)] = ref
            p = replace(p, references=tuple(refs))
        projections = (p, *c.projections[1:])
        manifest_raw = canonical(manifest)
        with AnalyticalArchive(self.root/'tampered', create=True) as archive:
            new_pin = archive.store(projections, manifest_raw, expected_manifest_sha256=engine.digest(manifest_raw),
                                    load_object=objects.__getitem__)
            recovered = archive.load(new_pin)
            with self.assertRaisesRegex(engine.NativeSemanticError, 'AL06_NATIVE_RECOVERY_MISMATCH'):
                engine.verify_recovered(recovered, self.store.state, expected_snapshot_sha256=new_pin, **self.bundle)

    def test_initial_source_and_exact_magnitudes(self):
        c = self.build()
        self.assertEqual(len(c.projections),2); self.assertEqual(len(c.objects),14)
        self.assertTrue(c.complete_catalog)
        p = c.projections[0]
        self.assertEqual(p.frozen.initial_risk,Fraction(1,2))
        self.assertEqual(p.frozen.normalized_criticality,Fraction(1,2))
        self.assertEqual(p.analysis.accumulated_evidence,Fraction(0))
        self.assertEqual(p.analysis.recalibrated_risk,Fraction(1,2))
        self.assertIsNone(p.analysis.priority)
        self.assertIsInstance(p.analysis.upper_bound,ND)
        self.assertFalse(c.operational_publication)

    def test_repeat_is_deterministic(self):
        self.assertEqual(self.build(),self.build())

    def test_native_generation_successor_and_frozen_characterization(self):
        old = self.build(); prepare(self.store); new = self.build()
        self.assertTrue(engine.verify_successor(old,new))
        self.assertEqual(old.projections[0].frozen,new.projections[0].frozen)
        self.assertIsInstance(new.projections[0].analysis.recalibrated_risk,ND)
        self.assertIsInstance(new.projections[0].analysis.accumulated_evidence,ND)

    def test_reservation_is_not_execution(self):
        prepare(self.store); reserve(self.store); c=self.build()
        self.assertEqual(payload(c,'execution_counters')['cases'],[])
        self.assertEqual(payload(c,'pending_controls')['pending_attempt_ids'],['ATT-1'])
        self.assertEqual(payload(c,'evidence_repository')['attempt_provenance'][0]['status'],'PENDING_INCORPORATION')

    def test_received_result_not_incorporated(self):
        prepare(self.store); reserve(self.store); outcome(self.store); c=self.build()
        self.assertEqual(payload(c,'execution_counters')['cases'],[])
        self.assertEqual(payload(c,'history')['incorporated_receipts'],[])

    def test_incorporated_start_is_not_technical_truth(self):
        prepare(self.store); reserve(self.store); outcome(self.store)
        self.store.publish(expected_generation=1,reference='GEN-2',event='PUB-2')
        c=self.build(); p=payload(c,'execution_counters')['cases'][0]
        self.assertEqual(p['confirmed_executions'],1)
        self.assertEqual(p['receipts'][0]['event_reference'],'PUB-2')
        self.assertEqual(payload(c,'history')['incorporated_receipts'][0]['incorporation_event'],'PUB-2')
        self.assertEqual(payload(c,'evidence_repository')['conditions'][0]['classification'],'ND')
        self.assertIsNone(payload(c,'evidence_repository')['confirmed_rf'])
        self.assertEqual(payload(c,'objective_status')['objectives'][0]['status'],'ND')
        self.assertEqual(payload(c,'convergence_window')['confirmed_samples'],[])

    def test_non_start_receipt_does_not_increment(self):
        prepare(self.store); reserve(self.store); outcome(self.store,no_start=True)
        self.store.publish(expected_generation=1,reference='GEN-2',event='PUB-2')
        c=self.build(); p=payload(c,'execution_counters')['cases'][0]
        self.assertEqual(p['confirmed_executions'],0)
        self.assertEqual(p['receipts'][0]['start_status'],'NO_INICIADO')

    def test_missing_catalog_is_explicit(self):
        b=clone_bundle(self.bundle); b['catalog']['bindings'].pop(); repin(b)
        c=self.build(**b)
        self.assertFalse(c.complete_catalog)
        self.assertEqual(payload(c,'objective_status','S02')['missing_catalog_cases'],['OTHER-CASE'])
        self.assertFalse(payload(c,'objective_status','S02')['inventory_complete'])
        self.assertFalse(c.dispatch_allowed)

    def test_catalog_context_rejected(self):
        b=clone_bundle(self.bundle); b['catalog']['record_id']='OTHER'; repin(b)
        with self.assertRaisesRegex(ValueError,'AL06_NATIVE_CATALOG_CONTEXT'): self.build(**b)

    def test_catalog_foreign_case_rejected(self):
        b=clone_bundle(self.bundle); b['catalog']['bindings'][0]['derived_case_id']='OTHER'; repin(b)
        with self.assertRaisesRegex(ValueError,'AL06_NATIVE_FOREIGN_CASE'): self.build(**b)

    def test_catalog_pin_rejected(self):
        with self.assertRaises(ValueError): self.build(expected_catalog_sha256='0'*64)

    def test_binding_pin_rejected(self):
        with self.assertRaises(ValueError): self.build(expected_binding_sha256='0'*64)

    def test_wrong_frozen_rating_rejected(self):
        b=clone_bundle(self.bundle); b['binding']['characterizations'][0]['exposure']=4; repin(b)
        with self.assertRaises(ValueError): self.build(**b)

    def test_unverified_state_rejected(self):
        for state in (INITIAL,replace(INITIAL,authority=Truth.FALSO),replace(INITIAL,authority=Truth.VERDADERO,simulation=True)):
            with self.subTest(state=state),self.assertRaisesRegex(ValueError,'AL06_NATIVE_STATE'):
                engine.build_candidate(state,**self.bundle)

    def test_wrong_case_reference_rejected_even_pending(self):
        prepare(self.store); reserve(self.store)
        b=clone_bundle(self.bundle); b['catalog']['bindings'][0]['profile_reference']='OTHER'; repin(b)
        with self.assertRaisesRegex(ValueError,'AL06_NATIVE_CASE_REFERENCE'): self.build(**b)

    def test_rehashed_characterization(self):
        self.rehashed('characterization',lambda p:p.update(initial_risk='0'))

    def test_rehashed_evidence(self):
        self.rehashed('evidence_repository',lambda p:p['conditions'][0].update(confirmed_contribution=0))

    def test_rehashed_counters(self):
        self.rehashed('execution_counters',lambda p:p.update(cases=[{'derived_case_id':'CASE-1','confirmed_executions':1,'receipts':[]}]))

    def test_rehashed_objectives(self):
        self.rehashed('objective_status',lambda p:p['objectives'][0].update(status='VERDADERO',satisfied=True))

    def test_rehashed_history(self):
        self.rehashed('history',lambda p:p.update(confirmed_risk_samples=['1/2']))

    def test_rehashed_convergence(self):
        self.rehashed('convergence_window',lambda p:p.update(criterion='VERDADERO',convergence_accredited=True))

    def test_rehashed_controls(self):
        self.rehashed('pending_controls',lambda p:p['controls'][0].update(ready=True))

    def test_stale_dynamic_generation_rehashed(self):
        prepare(self.store); self.rehashed('history',lambda p:None,origin=0)

    def test_archive_roundtrip_and_partial_recovery(self):
        c=self.build(); token=self.store.head_sha256
        with AnalyticalArchive(self.root/'archive',create=True) as archive:
            self.assertEqual(engine.store_candidate(archive,self.store.state,expected_snapshot_sha256=c.snapshot_sha256,**self.bundle),c)
            self.assertEqual(engine.verify_recovered(archive.load(c.snapshot_sha256),self.store.state,expected_snapshot_sha256=c.snapshot_sha256,**self.bundle),c)
            victim=self.root/'archive'/c.snapshot_sha256/(c.objects[0][0]+'.json')
            victim.unlink()
            with self.assertRaises((ValueError,OSError,StorageError)): archive.load(c.snapshot_sha256)
        self.assertEqual(self.store.head_sha256,token)

    def test_candidate_and_external_pin(self):
        c=self.build()
        self.assertEqual(engine.verify_candidate(c,self.store.state,expected_snapshot_sha256=c.snapshot_sha256,**self.bundle),c)
        with self.assertRaises(ValueError): engine.verify_candidate(c,self.store.state,expected_snapshot_sha256='0'*64,**self.bundle)
        with self.assertRaises(ValueError): engine.verify_candidate(replace(c,dispatch_allowed=0),self.store.state,expected_snapshot_sha256=c.snapshot_sha256,**self.bundle)

    def test_reopen_native_store_replays_candidate(self):
        prepare(self.store); reserve(self.store); outcome(self.store)
        self.store.publish(expected_generation=1,reference='GEN-2',event='PUB-2')
        c=self.build(); token=self.store.head_sha256; self.store.close()
        with reopen(self.root/'store',expected_head=token) as reopened:
            self.assertEqual(engine.build_candidate(reopened.state,**self.bundle),c)

if __name__=='__main__': unittest.main(verbosity=2)

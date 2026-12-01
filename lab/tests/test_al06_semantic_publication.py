"""AL-06: native journal integration, temporary fixtures only; no dispatch."""
from copy import deepcopy
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
import json
import unittest

from ardrec.analytical import ObjectReference
from ardrec.analytical_references import ROLES, canonical, decode, ReferenceError
from ardrec.coordination import native_analytical_contract as engine
from ardrec.persistence import DurableStore, StorageError
from ardrec.persistence.analytical_archive import AnalyticalArchive
from ardrec.persistence.generation_custody import SimulatedAnchor, SimulatedCustody
from ardrec.state import Truth, Transition
from test_persistence import INITIAL, context, reserve, outcome, reopen
from test_al06_native_semantics import source_bundle, clone_bundle, repin, payload
from test_native_generation_custody import Interrupted, interrupt_at


class AL06SemanticPublicationTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory(prefix='ardrec-al06-publish-')
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.path = self.root/'store'
        self.archive = AnalyticalArchive(self.root/'archive', create=True)
        self.addCleanup(self.archive.close)
        self.bundle = source_bundle()
        self.initial = engine.build_candidate(replace(INITIAL, authority=Truth.VERDADERO), **self.bundle)
        self.custody = None

    def install(self, c):
        pin = self.archive.store(c.projections, c.manifest,
            expected_manifest_sha256=engine.digest(c.manifest), load_object=dict(c.objects).__getitem__)
        self.assertEqual(pin, c.snapshot_sha256)
        return pin

    def mode(self, bundle=None, pin=None):
        return {'semantic_sources': self.bundle if bundle is None else bundle,
                'expected_semantic_source_sha256': self.initial.source_sha256 if pin is None else pin}

    def create(self, **kw):
        args = dict(analytical_archive=self.archive, snapshot_sha256=self.install(self.initial),
                    custody=self.custody, **self.mode())
        args.update(kw)
        store = DurableStore.create(self.path, INITIAL, **args)
        self.addCleanup(store.close)
        return store

    def open(self, **kw):
        args = dict(analytical_archive=self.archive, custody=self.custody, **self.mode())
        args.update(kw)
        return reopen(self.path, **args)

    def tree(self):
        return {str(p.relative_to(self.path)):p.read_bytes() for p in self.path.rglob('*') if p.is_file()}

    def init_custody(self):
        for name in ('ledger','anchor'):
            (self.root/name).mkdir(mode=0o700)
        self.anchor = SimulatedAnchor(self.root/'anchor'); self.anchor.initialize()
        self.custody = SimulatedCustody(self.root/'ledger',self.anchor); self.custody.initialize()

    def stage(self, s):
        s.transition('S01',Transition.PREPARAR,context(s,Transition.PREPARAR))
        return self.candidate(s,0)

    def candidate(self,s,g):
        return s.preview_analytical_semantics(expected_generation=g,reference=f'GEN-{g+1}',event=f'PUB-{g+1}')

    def publish(self,s,pin,g=0):
        return s.publish_analytical_semantics(expected_generation=g,reference=f'GEN-{g+1}',event=f'PUB-{g+1}',snapshot_sha256=pin)

    def prepared(self):
        s=self.create(); self.publish(s,self.install(self.stage(s))); return s

    def test_initial_mode_and_generation_pin(self):
        s=self.create(); self.assertEqual(s.analytical_validation,'native_semantics_v1')
        self.assertEqual(s.analytical_source_sha256,self.initial.source_sha256)
        g=json.loads((self.path/'generations'/(s._head['generation_digest']+'.json')).read_bytes())
        self.assertEqual(g['analytical_validation'],'native_semantics_v1')
        self.assertEqual(g['semantic_source_sha256'],self.initial.source_sha256)
        self.assertEqual(s.analytical_snapshot_sha256,self.initial.snapshot_sha256)
        s.close()
        with self.open() as recovered:
            self.assertEqual(recovered.analytical_validation,'native_semantics_v1')
            self.assertEqual(recovered.analytical_source_sha256,self.initial.source_sha256)

    def test_wrong_initial_source_pin_before_creation(self):
        with self.assertRaisesRegex(StorageError,'semantic_source_pin_mismatch'):
            self.create(expected_semantic_source_sha256='f'*64)
        self.assertFalse(self.path.exists())

    def test_source_pair_required(self):
        with self.assertRaisesRegex(StorageError,'semantic_sources_pin_pair_required'):
            self.create(semantic_sources=None)
        self.assertFalse(self.path.exists())

    def test_incomplete_catalog_rejected_before_creation(self):
        bundle=clone_bundle(self.bundle);bundle['catalog']['bindings'].pop();repin(bundle)
        c=engine.build_candidate(replace(INITIAL,authority=Truth.VERDADERO),**bundle)
        self.assertFalse(c.complete_catalog)
        with self.assertRaisesRegex(StorageError,'semantic_catalog_incomplete'):
            self.create(snapshot_sha256=self.install(c),**self.mode(bundle,c.source_sha256))
        self.assertFalse(self.path.exists())

    def test_preview_and_archive_install_do_not_publish(self):
        s=self.create();s.transition('S01',Transition.PREPARAR,context(s,Transition.PREPARAR))
        before=self.tree(); c=self.candidate(s,0)
        self.assertEqual(c,self.candidate(s,0)); self.install(c)
        self.assertEqual(before,self.tree());self.assertEqual(s.state.confirmed.generation,0)
        self.publish(s,c.snapshot_sha256);self.assertEqual(s.state.confirmed.generation,1)

    def test_pending_changes_keep_published_snapshot_and_recover(self):
        s=self.prepared();pin=s.analytical_snapshot_sha256;reserve(s)
        self.assertEqual(s.analytical_snapshot_sha256,pin);self.assertEqual(s.state.pending_attempts,('ATT-1',))
        self.assertEqual(payload(s.analytical_snapshot,'pending_controls')['pending_attempt_ids'],[])
        outcome(s);self.assertEqual(s.analytical_snapshot_sha256,pin)
        head=s.head_sha256;s.close()
        with self.open(expected_head=head) as r:
            self.assertEqual(r.analytical_snapshot_sha256,pin)
            self.assertEqual(r.state.pending_attempts,('ATT-1',))
            self.assertEqual(payload(r.analytical_snapshot,'execution_counters')['cases'],[])
            self.assertEqual(self.candidate(r,1).projections[0].generation_index,2)

    def test_incorporated_receipt_and_all_seven_loads_replay(self):
        s=self.prepared();reserve(s);outcome(s);c=self.candidate(s,1)
        self.publish(s,self.install(c),1);state=s.state;head=s.head_sha256;s.close()
        with self.open(expected_head=head) as r:
            self.assertEqual(r.state,state);self.assertEqual(r.analytical_snapshot.references,c.references)
            self.assertEqual(payload(r.analytical_snapshot,'execution_counters')['cases'][0]['confirmed_executions'],1)
            self.assertEqual(payload(r.analytical_snapshot,'evidence_repository')['conditions'][0]['classification'],'ND')
            self.assertIsNone(payload(r.analytical_snapshot,'evidence_repository')['confirmed_rf'])
            self.assertFalse(payload(r.analytical_snapshot,'pending_controls')['dispatch_allowed'])
            self.assertEqual(len(r.analytical_snapshot.references.object_bytes),14)

    def test_no_start_receipt_preserves_zero(self):
        s=self.prepared();reserve(s);outcome(s,no_start=True);c=self.candidate(s,1)
        self.publish(s,self.install(c),1);s.close()
        with self.open() as r:
            case=payload(r.analytical_snapshot,'execution_counters')['cases'][0]
            self.assertEqual(case['confirmed_executions'],0)
            self.assertEqual(case['receipts'][0]['start_status'],'NO_INICIADO')

    def test_downgrade_rejected_without_write(self):
        s=self.create();pin=self.install(self.stage(s));before=self.tree()
        for method in (s.publish,s.publish_analytical,s.publish_analytical_counters):
            args=dict(expected_generation=0,reference='GEN-1',event='PUB-1')
            if method!=s.publish:args['snapshot_sha256']=pin
            with self.assertRaises(StorageError):method(**args)
            self.assertEqual(before,self.tree())

    def test_stale_snapshot_rejected_without_write(self):
        s=self.create();self.stage(s);before=self.tree()
        with self.assertRaises(ReferenceError):self.publish(s,self.initial.snapshot_sha256)
        self.assertEqual(before,self.tree());self.assertEqual(s.state.confirmed.generation,0)

    def test_rehashed_objective_rejected_before_native_write(self):
        s=self.create();c=self.stage(s);objects=dict(c.objects);manifest=decode(c.manifest)
        b=next(x for x in manifest['bindings'] if x['service_scenario_id']=='S01' and x['role']=='objective_status')
        obj=decode(objects.pop(b['sha256']));obj['payload']['objectives'][0]['status']='VERDADERO'
        raw=canonical(obj);pin=engine.digest(raw);objects[pin]=raw;b['sha256']=pin
        p=c.projections[0];refs=list(p.references);refs[ROLES[1:].index('objective_status')]=ObjectReference(b['reference'],pin)
        ps=(replace(p,references=tuple(refs)),*c.projections[1:]);raw=canonical(manifest)
        bad=self.archive.store(ps,raw,expected_manifest_sha256=engine.digest(raw),load_object=objects.__getitem__)
        before=self.tree()
        with self.assertRaisesRegex(engine.NativeSemanticError,'AL06_NATIVE_RECOVERY_MISMATCH'):self.publish(s,bad)
        self.assertEqual(before,self.tree())

    def test_open_without_semantic_sources_rejected(self):
        s=self.create();s.close();before=self.tree()
        with self.assertRaisesRegex(StorageError,'semantic_sources_required'):
            reopen(self.path,analytical_archive=self.archive)
        self.assertEqual(before,self.tree())

    def test_open_wrong_source_pin_rejected(self):
        s=self.create();s.close();before=self.tree()
        with self.assertRaisesRegex(StorageError,'semantic_source_pin_mismatch'):
            self.open(expected_semantic_source_sha256='f'*64)
        self.assertEqual(before,self.tree())

    def test_legacy_store_cannot_implicitly_adopt_semantic_mode(self):
        with DurableStore.create(self.path,INITIAL) as s:
            with self.assertRaisesRegex(StorageError,'semantic_initialization_required'):
                s.preview_analytical_semantics(expected_generation=0,reference='GEN-1',event='PUB-1')
            with self.assertRaisesRegex(StorageError,'semantic_initialization_required'):
                self.publish(s,self.initial.snapshot_sha256)
        with self.assertRaisesRegex(StorageError,'semantic_mode_mismatch'):self.open()
        with reopen(self.path) as s:self.assertEqual(s.analytical_validation,'structural_only')

    def test_missing_historical_snapshot_blocks_replay(self):
        s=self.prepared();s.close();before=self.tree()
        (self.root/'archive'/self.initial.snapshot_sha256).rename(self.root/'archive/retained-genesis')
        with self.assertRaises(FileNotFoundError):self.open()
        self.assertEqual(before,self.tree())

    def interrupted(self,point):
        self.init_custody();s=self.create();pin=self.install(self.stage(s));s.close()
        with self.open(fault=interrupt_at(point)) as r:
            with self.assertRaises(Interrupted):self.publish(r,pin)
        return pin

    def test_custody_pending_intent_replays_semantics_before_extension(self):
        pin=self.interrupted('custody:intent_durable');old=self.anchor.read()
        with self.open() as r:
            self.assertEqual(r.analytical_snapshot_sha256,pin)
            self.assertEqual(r.analytical_validation,'native_semantics_v1')
        new=self.anchor.read();self.assertNotEqual(old,new)
        with self.open():pass
        self.assertEqual(self.anchor.read(),new)

    def test_custody_lost_ack_no_duplicate_extension(self):
        pin=self.interrupted('custody:extended');old=self.anchor.read()
        with self.open() as r:
            self.assertEqual(r.analytical_snapshot_sha256,pin)
            self.assertEqual(r.custody_status,'SIMULATED_MATCH')
        self.assertEqual(old,self.anchor.read())

    def test_missing_pending_snapshot_blocks_custody_extension(self):
        pin=self.interrupted('custody:intent_durable');old=self.anchor.read();before=self.tree()
        (self.root/'archive'/pin).rename(self.root/'archive/retained-pending')
        with self.assertRaises(FileNotFoundError):self.open()
        self.assertEqual(old,self.anchor.read());self.assertEqual(before,self.tree())


if __name__=='__main__':unittest.main(verbosity=2)

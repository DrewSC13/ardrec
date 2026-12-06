"""DEV successor of a verified native snapshot; no physical actions or authority."""
from copy import deepcopy
from fractions import Fraction
from pathlib import Path
from unittest import TestCase
from unittest.mock import patch
from ardrec.analytical_references import ROLES, decode, canonical, check_operational_alignment
from ardrec.analytics.exact_preview import digest
from ardrec.contracts import ND
from ardrec.coordination import al07_assessment_contract as engine
from ardrec.persistence import analytical_archive as storage
from ardrec.state import InvocationPhase
import test_al07_numeric_transition as fixture


class SemanticSuccessorTests(TestCase):
    def setUp(self):
        self.n = fixture.NumericTransitionTests(); self.n.setUp(); self.addCleanup(self.n.doCleanups)
        self.f=self.n.f; self.store=self.n.store; self.signed=self.n.signed
        self.material=(self.n.plan(), self.n.consumer, self.store.analytical_snapshot,
                       self.store.state.invocation is InvocationPhase.EN_CURSO)
        self.dest=self.f.root/'numeric-successor'
        self.args={'expected_signed_sha256':self.signed['sha256'],
                   'expected_plan_sha256':self.material[0]['sha256'], 'lifecycle_kwargs':{}}

    def build(self):
        return engine._successor_snapshot(self.signed,self.material)

    def archive(self, **kwargs):
        with patch.object(engine,'evaluate_signed',return_value=self.signed), \
             patch.object(engine,'_material_from_native',return_value=self.material):
            return engine.archive_numeric_successor(self.f.path,self.dest,**(self.args|kwargs))

    def test_seven_roles_exact_and_disjoint(self):
        before=self.f.tree(); projections,manifest,objects,resolved,body,pin=self.build()
        self.assertEqual(len(objects),2*len(ROLES)); self.assertEqual(body['scope'],engine.SUCCESSOR_SCOPE)
        self.assertEqual(projections[0].analysis.recalibrated_risk,Fraction(7,12))
        self.assertIsInstance(projections[1].analysis.recalibrated_risk,ND)
        self.assertEqual(projections[0].frozen.initial_risk,self.material[2].projections[0].frozen.initial_risk)
        self.assertEqual(body['candidate_context']['generation_index'],self.n.consumer['generation']+1)
        originals={digest(decode(raw)):raw for raw in self.material[2].references.object_bytes}
        for raw in resolved.object_bytes:
            payload=decode(raw)['payload']; self.assertEqual(payload['schema'],engine.SUCCESSOR_ROLE)
            self.assertEqual(canonical(payload['native_object']),originals[payload['native_role_sha256']])
            self.assertFalse(payload['operational_publication']); self.assertIsNone(payload['confirmed_rf'])
        with self.assertRaises(ValueError): check_operational_alignment(projections,self.store.state)
        self.assertIsNone(body['published_generation']); self.assertEqual(before,self.f.tree())
        self.assertEqual(self.build()[-1],pin)

    def test_resealed_candidate_magnitude_rejected(self):
        plan=deepcopy(self.material[0]); plan['services'][0]['candidate_analysis']['recalibrated_risk']={'status':'DETERMINADO','value':{'numerator':1,'denominator':1}}
        fixture.seal(plan); self.material=(plan,*self.material[1:])
        with self.assertRaisesRegex(ValueError,'SUCCESSOR_NUMERIC_REPLAY'): self.build()

    def test_crossed_snapshot_and_roles(self):
        plan=deepcopy(self.material[0]); plan['snapshot_sha256']='a'*64; fixture.seal(plan)
        with self.assertRaisesRegex(ValueError,'SUCCESSOR_PREDECESSOR'):
            engine._successor_snapshot(self.signed,(plan,*self.material[1:]))
        plan=deepcopy(self.material[0]); plan['services'][0]['predecessor_role_pins']['history']='a'*64;fixture.seal(plan)
        with self.assertRaisesRegex(ValueError,'SUCCESSOR_NUMERIC_REPLAY'):
            engine._successor_snapshot(self.signed,(plan,*self.material[1:]))

    def test_commit_recovery_idempotence(self):
        before=self.f.tree(); result=self.archive()
        self.assertEqual(self.archive(expected_commit_sha256=result['sha256']),result)
        self.assertEqual(self.archive(),result); self.assertFalse((self.dest/'HEAD').exists())
        self.assertEqual(before,self.f.tree())
        self.assertIsNone(result['confirmed_rf']); self.assertFalse(result['operational_publication'])
        with storage.AnalyticalArchive(self.dest) as a:
            self.assertEqual(a.load(result['snapshot_sha256']).projections[0].analysis.recalibrated_risk,Fraction(7,12))

    def test_wrong_pins_and_overlap_before_write(self):
        with self.assertRaisesRegex(ValueError,'REPORT_PIN'):
            self.archive(expected_plan_sha256='0'*64)
        self.assertFalse(self.dest.exists()); self.dest=self.f.path/'subarchive'
        with self.assertRaisesRegex(ValueError,'SUCCESSOR_SOURCE_OVERLAP'): self.archive()
        self.assertFalse(self.dest.exists())

    def test_native_destination_denied_before_write(self):
        self.dest.mkdir(mode=0o700); (self.dest/'HEAD').write_bytes(b'native')
        with self.assertRaisesRegex(ValueError,'SUCCESSOR_NATIVE_DESTINATION'): self.archive()
        self.assertEqual(list(self.dest.iterdir()),[self.dest/'HEAD'])

    def test_corrupted_snapshot_recovery_denied(self):
        result=self.archive(); p=self.dest/result['snapshot_sha256']/(result['snapshot_sha256']+'.json'); p.unlink()
        with self.assertRaises((OSError,ValueError)): self.archive(expected_commit_sha256=result['sha256'])

    def test_source_replay_drift_no_commit(self):
        value=self.build(); changed=(*value[:-1],'f'*64)
        with patch.object(engine,'_successor_replay',side_effect=[value,changed]):
            with self.assertRaisesRegex(ValueError,'SUCCESSOR_SOURCE_DRIFT'):
                engine.archive_numeric_successor(self.f.path,self.dest,**self.args)
        self.assertFalse((self.dest/(value[-1]+'.json')).exists())
        self.assertEqual(self.archive()['sha256'],value[-1])

    def test_lost_ack_can_recover(self):
        pin=self.build()[-1]; original=storage.AnalyticalArchive.__init__
        def fault(point):
            if point=='after_model_commit': raise RuntimeError('TEST_LOST_ACK')
        with patch.object(storage.AnalyticalArchive,'__init__',lambda archive,path,**kw: original(archive,path,fault=fault,**kw)):
            with self.assertRaisesRegex(RuntimeError,'TEST_LOST_ACK'): self.archive()
        self.assertEqual(self.archive(expected_commit_sha256=pin)['sha256'],pin)


class NativeSignedSuccessorTests(TestCase):
    def test_ssh_signed_native_successor(self):
        import test_al07_assessment_contract as assessment
        f=assessment.AssessmentContractTests(); f.setUpClass(); f.setUp(); self.addCleanup(f.doCleanups)
        original=engine.evaluate_signed
        checked=[]
        def signed_then_successor(path, **kwargs):
            signed=original(path,**kwargs)
            material=engine._material_from_native(path,signed,kwargs)
            destination=Path(path).parent/'native-bound-model-successor'
            # The real signed producer was evaluated immediately above, in the
            # existing full native fixture. Reuse its result here to avoid
            # multiplying expensive producer replays; each native material
            # replay and the archive transaction still execute independently.
            args=dict(expected_signed_sha256=signed['sha256'],expected_plan_sha256=material[0]['sha256'],**kwargs)
            with patch.object(engine,'evaluate_signed',return_value=signed):
                result=engine.archive_numeric_successor(path,destination,**args)
                self.assertEqual(engine.archive_numeric_successor(path,destination,expected_commit_sha256=result['sha256'],**args),result)
            with storage.AnalyticalArchive(destination) as archive:
                recovered=archive.load(result['snapshot_sha256'])
                self.assertEqual(recovered.projections[0].analysis.recalibrated_risk,Fraction(7,12))
                self.assertIsInstance(recovered.projections[1].analysis.recalibrated_risk,ND)
            self.assertFalse(result['operational_publication']); self.assertIsNone(result['confirmed_rf'])
            checked.append(result['sha256']);return signed
        with patch.object(engine,'evaluate_signed',side_effect=signed_then_successor): f.check_native('SSH-T06')
        self.assertEqual(len(checked),1)

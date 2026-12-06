"""Signed DEV model archive; no live service calls or authority."""
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch
from ardrec.analytics.exact_preview import digest
from ardrec.coordination import native_admission as a, native_risk_integration as risk
from ardrec.persistence.analytical_archive import AnalyticalArchive
import test_al06_attested_candidate as signed

class AttestedTransactionTests(TestCase):
    @classmethod
    def setUpClass(cls):
        signed.AttestedCandidateTests.setUpClass()

    def setUp(self):
        self.fixture = signed.AttestedCandidateTests(); self.fixture.setUp()
        tmp = TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name); self.store = self.root/'native'; self.store.mkdir(mode=0o700)
        self.dest = self.root/'model'
        self.report = self.fixture.evaluate()

    def run_archive(self, **kw):
        args = self.fixture.args(); args.update(kw)
        with patch.object(risk,'build',return_value=self.fixture.review):
            return a.archive_attested_candidate(self.store,self.dest,
                expected_attested_sha256=self.report['sha256'],**args)

    def test_commit_recover_idempotent(self):
        r=self.run_archive()
        self.assertEqual(r['scope'],'ATTESTED_DEV_MATHEMATICAL_BATCH_ONLY')
        self.assertEqual(r['context']['attested_report_sha256'],self.report['sha256'])
        self.assertEqual(r['context']['signed_source_sha256'],self.report['source_sha256'])
        self.assertEqual(r['snapshot_count'],2)
        self.assertEqual(r,self.run_archive(expected_commit_sha256=r['sha256']))
        self.assertEqual(r,self.run_archive())
        self.assertFalse(r['operational_publication']); self.assertIsNone(r['confirmed_rf'])
        self.assertFalse((self.dest/'HEAD').exists());self.assertEqual(list(self.store.iterdir()),[])

    def test_wrong_report_pin_no_write(self):
        self.report['sha256']='0'*64
        with self.assertRaisesRegex(ValueError,'ARCHIVE_REPORT_PIN'):self.run_archive()
        self.assertFalse(self.dest.exists())

    def test_source_overlap_no_write(self):
        self.dest=self.store/'model'
        with self.assertRaisesRegex(ValueError,'SOURCE_OVERLAP'):self.run_archive()
        self.assertFalse(self.dest.exists())

    def test_protected_support_path(self):
        self.dest=self.root/'supports';self.dest.mkdir(mode=0o700)
        with self.assertRaisesRegex(ValueError,'SOURCE_OVERLAP'):
            self.run_archive(lifecycle_kwargs={'support_root':self.dest})
        self.assertEqual(list(self.dest.iterdir()),[])

    def test_wrong_commit_pin(self):
        self.run_archive()
        with self.assertRaisesRegex(ValueError,'MODEL_BATCH_EXPECTED_PIN'):
            self.run_archive(expected_commit_sha256='0'*64)

    def test_drift_before_commit(self):
        review=deepcopy(self.fixture.review);review['generation']+=1
        review['sha256']=digest({k:v for k,v in review.items() if k!='sha256'})
        with patch.object(risk,'build',side_effect=[self.fixture.review,review]):
            with self.assertRaises(ValueError):
                a.archive_attested_candidate(self.store,self.dest,
                    expected_attested_sha256=self.report['sha256'],**self.fixture.args())
        self.assertFalse(list(self.dest.glob('*.json')))

    def test_lost_ack(self):
        from ardrec.coordination import integrated_analytical_cycle as cycle
        def fault(point):
            if point=='after_model_commit':raise RuntimeError('LOST_ACK')
        with patch.object(cycle,'AnalyticalArchive',side_effect=lambda path,**kw: AnalyticalArchive(path,fault=fault,**kw)):
            with self.assertRaisesRegex(RuntimeError,'LOST_ACK'):self.run_archive()
        pins=list(self.dest.glob('*.json'));self.assertEqual(len(pins),1)
        r=self.run_archive(expected_commit_sha256=pins[0].stem)
        self.assertEqual(r['context']['attested_report_sha256'],self.report['sha256'])

    def test_missing_snapshot(self):
        r=self.run_archive();pin=r['services'][0]['archive_receipt']['snapshot_sha256'][-1]
        (self.dest/pin/(pin+'.json')).unlink()
        with self.assertRaises((ValueError,OSError)):
            self.run_archive(expected_commit_sha256=r['sha256'])

    def test_native_store_to_attested_archive(self):
        from test_al06_read_lifecycle import ReadLifecycleTests
        from ardrec.evidence import native_evidence_lifecycle as lifecycle
        import test_al06_candidate_contract as candidate
        fixture=ReadLifecycleTests();self.addCleanup(fixture.doCleanups)
        f,_,kw=fixture.prepare();before=f.tree()
        life=lifecycle.build(f.path,**kw)
        native_args=dict(lifecycle_kwargs=kw,expected_lifecycle_sha256=life['sha256'])
        self.fixture.review=risk.build(f.path,**native_args)
        unit=next(u for u in self.fixture.review['services'] if u['service_scenario_id']=='S01')
        selected=[c for c in unit['documentary_conditions'] if c['decision']=='DOCUMENTARY_SELECTED']
        self.assertEqual(len(selected),1)
        self.fixture.assessment=candidate.assessment(self.fixture.review,[candidate.observation('S01',selected[0])])
        self.fixture.statement['assessment']=self.fixture.assessment;self.fixture.seal()
        args=self.fixture.args();args.update(native_args)
        report=a.evaluate_attested_candidate(f.path,**args)
        receipt=a.archive_attested_candidate(f.path,self.dest,expected_attested_sha256=report['sha256'],**args)
        self.assertEqual(receipt['context']['head_sha256'],self.fixture.review['head_sha256'])
        self.assertEqual(receipt['context']['attested_report_sha256'],report['sha256'])
        self.assertEqual(receipt['snapshot_count'],2*len(report['candidate']['services']))
        self.assertEqual(f.tree(),before);self.assertIsNone(receipt['confirmed_rf'])
        self.assertFalse((self.dest/'HEAD').exists())

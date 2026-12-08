"""0065: isolated orchestration tests; no operational authority or physical I/O."""
import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from ardrec.coordination import native_dev_query as native
from ardrec.coordination import integrated_analytical_cycle as cycle


class ModelTransactionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        base = Path(self.tmp.name)
        self.root = base / 'source'
        self.root.mkdir()
        self.bundle = base / 'bundle.json'
        self.destination = base / 'archive'
        self.files = {'example': 'a'*64}
        self.raw = json.dumps({'files': self.files}).encode()
        self.bundle_pin = hashlib.sha256(self.raw).hexdigest()
        self.hypothesis = {'schema':native.TRAJECTORY_SCHEMA}
        self.model = (self.hypothesis, native.digest(self.hypothesis))
        self.body = {'operational_publication':False, 'confirmed_rf':None,
                     'published_generation':None, 'physical_attempts':0, 'p8':'NO-GO'}
        self.commit = 'b'*64
        self.report = {key:'c'*64 for key in native.MODEL_CONTEXT}
        self.report.update(consumer_sha256='d'*64, sha256='e'*64)
        def fake_query(*args, **kw):
            kw['_archive_inputs']['synthetic'] = ('fixture',)
            return self.report
        def mock(obj, name, **kw):
            p = patch.object(obj, name, **kw)
            self.addCleanup(p.stop)
            return p.start()
        mock(native, 'private_dir', side_effect=lambda p:Path(p))
        mock(native, 'read_private', return_value=self.raw)
        mock(native, 'parse', side_effect=json.loads)
        self.scan = mock(native, 'scan', return_value=self.files)
        self.query = mock(native, 'query', side_effect=fake_query)
        self.native_persist = cycle.persist_model_batch
        self.plan = mock(cycle, 'plan_model_batch', return_value=([], self.body,self.commit))
        self.persist = mock(cycle, 'persist_model_batch', return_value={**self.body,'sha256':self.commit})
        self.recover = mock(cycle, 'recover_model_batch', return_value={**self.body,'sha256':self.commit})
    def call(self, **kw):
        return native.archive_model_batch(self.root,self.bundle,self.bundle_pin,
                                         self.model,self.destination,**kw)
    def test_plan_never_installs(self):
        result = self.call(plan_only=True)
        self.assertEqual(result['expected_commit_sha256'],self.commit)
        self.assertIs(result['archive_written'],False)
        self.assertFalse(self.destination.exists())
        self.persist.assert_not_called()
        self.recover.assert_not_called()
    def test_plan_mismatch_no_write(self):
        with self.assertRaisesRegex(ValueError,'A10_MODEL_TRANSACTION_PIN'):
            self.call(planned_commit='f'*64)
        self.persist.assert_not_called()
    def test_pinned_install_calls_native_archive(self):
        self.assertEqual(self.call(planned_commit=self.commit)['sha256'],self.commit)
        self.persist.assert_called_once()
        self.assertTrue(callable(self.persist.call_args.kwargs['before_commit']))
        self.assertEqual(self.persist.call_args.kwargs['expected_commit'],self.commit)
        self.recover.assert_not_called()
    def test_recovery_is_explicit(self):
        self.assertEqual(self.call(expected_commit=self.commit)['sha256'],self.commit)
        self.recover.assert_called_once()
        self.assertEqual(self.recover.call_args.args[-1],self.commit)
        self.persist.assert_not_called()
    def test_drift_before_install(self):
        self.scan.side_effect=[self.files,{}]
        with self.assertRaisesRegex(ValueError,'A10_MODEL_BATCH_SOURCE_DRIFT'):
            self.call(planned_commit=self.commit)
        self.persist.assert_not_called()
    def test_reject_operational_promotion(self):
        self.body['operational_publication']=True
        with self.assertRaisesRegex(ValueError,'A10_MODEL_TRANSACTION_BOUNDARY'):
            self.call(plan_only=True)
        self.persist.assert_not_called()
    def test_readback_mismatch(self):
        self.persist.return_value={**self.body,'sha256':'f'*64}
        with self.assertRaisesRegex(ValueError,'A10_MODEL_TRANSACTION_READBACK'):
            self.call(planned_commit=self.commit)
    def test_mode_conflict(self):
        with self.assertRaisesRegex(ValueError,'A10_MODEL_TRANSACTION_MODE'):
            self.call(plan_only=True,planned_commit=self.commit)
        self.query.assert_not_called()

    def test_native_pin_mismatch_before_archive_open(self):
        with patch.object(cycle,'AnalyticalArchive') as archive:
            with self.assertRaisesRegex(ValueError,'MODEL_BATCH_EXPECTED_PIN'):
                self.native_persist(self.destination,{}, {}, expected_commit='f'*64)
            archive.assert_not_called()

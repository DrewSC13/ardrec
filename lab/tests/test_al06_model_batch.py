"""Atomic multi-unit mathematical batch, native source replay, no dispatch."""
from copy import deepcopy
from contextlib import redirect_stdout
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from ardrec.analytics.exact_preview import canonical, digest
from ardrec.coordination import integrated_analytical_cycle as engine
from ardrec.coordination import native_dev_query as query
from ardrec.persistence.analytical_archive import AnalyticalArchive
from test_r279_evidence_revision import source, revision, thesis_example


class ModelBatchTests(TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / 'archive'
        self.context = {k:'a'*64 for k in (*query.MODEL_CONTEXT, 'consumer_sha256',
            'input_sha256','hypotheses_sha256','query_sha256')}
        self.context.update(record_id='REG-TEST',execution_id='EXE-TEST',generation=0)
        self.inputs = {}
        for sid in ('S01-MODEL','S02-MODEL'):
            sources = [source(), source([revision('R01')]), thesis_example()]
            for src in sources:
                src['unit_id'] = sid
                for rev in src['revisions']:
                    rev['unit_id'] = sid
            inventory = ['C01','C02']
            self.inputs[sid] = (sources, inventory, engine.evaluate_frozen(sources,digest(sources),inventory)['sha256'])

    def plan(self):
        return engine.plan_model_batch(self.context,self.inputs)

    def persist(self, **kw):
        return engine.persist_model_batch(self.path,self.context,self.inputs,**kw)

    def recover(self,pin):
        return engine.recover_model_batch(self.path,self.context,self.inputs,pin)

    def test_multiunit_commit_and_recovery(self):
        receipt = self.persist()
        self.assertEqual(receipt['snapshot_count'],6)
        self.assertEqual(len(receipt['services']),2)
        self.assertEqual(self.recover(receipt['sha256']),receipt)
        self.assertIsNone(receipt['confirmed_rf'])
        self.assertIsNone(receipt['published_generation'])
        self.assertFalse((self.path/'HEAD').exists())
        self.assertFalse(receipt['operational_publication'])
        self.assertEqual(self.persist(),receipt)

    def test_failure_before_commit_no_marker(self):
        _,_,pin = self.plan()
        def fault(point):
            if point == 'before_model_commit':
                raise RuntimeError('TEST_INTERRUPTED')
        with patch.object(engine,'AnalyticalArchive',side_effect=lambda path,**kw: AnalyticalArchive(path,fault=fault,**kw)):
            with self.assertRaisesRegex(RuntimeError,'TEST_INTERRUPTED'):
                self.persist()
        self.assertFalse((self.path/(pin+'.json')).exists())
        with self.assertRaises(OSError):
            self.recover(pin)
        self.assertEqual(self.persist()['sha256'],pin)

    def test_lost_ack_after_commit_recover(self):
        _,_,pin = self.plan()
        def fault(point):
            if point == 'after_model_commit':
                raise RuntimeError('TEST_LOST_ACK')
        with patch.object(engine,'AnalyticalArchive',side_effect=lambda path,**kw: AnalyticalArchive(path,fault=fault,**kw)):
            with self.assertRaisesRegex(RuntimeError,'TEST_LOST_ACK'):
                self.persist()
        self.assertEqual(self.recover(pin)['sha256'],pin)
        self.assertEqual(self.persist()['sha256'],pin)

    def test_source_drift_no_commit_and_previous_preserved(self):
        original = self.persist()
        self.context['query_sha256'] = 'b'*64
        _,_,pin = self.plan()
        def changed():
            raise ValueError('TEST_SOURCE_DRIFT')
        with self.assertRaisesRegex(ValueError,'TEST_SOURCE_DRIFT'):
            self.persist(before_commit=changed)
        self.assertFalse((self.path/(pin+'.json')).exists())
        self.context['query_sha256'] = 'a'*64
        self.assertEqual(self.recover(original['sha256']),original)

    def test_missing_snapshot_rejects_committed_batch(self):
        receipt = self.persist()
        snapshot = receipt['services'][-1]['archive_receipt']['snapshot_sha256'][-1]
        (self.path/snapshot/(snapshot+'.json')).unlink()
        with self.assertRaises((OSError,ValueError)):
            self.recover(receipt['sha256'])

    def test_marker_corruption_and_wrong_pin(self):
        receipt = self.persist()
        with self.assertRaisesRegex(ValueError,'MODEL_BATCH_EXPECTED_PIN'):
            self.recover('f'*64)
        marker = self.path/(receipt['sha256']+'.json')
        marker.chmod(0o600);marker.write_bytes(b'{}');marker.chmod(0o400)
        with self.assertRaises(ValueError):
            self.recover(receipt['sha256'])
        with self.assertRaises(ValueError):
            self.persist()

    def test_crossed_unit_and_trajectory_rejected_before_write(self):
        item = self.inputs['S01-MODEL']
        self.inputs['S01-MODEL'] = self.inputs['S02-MODEL']
        with self.assertRaisesRegex(ValueError,'MODEL_BATCH_UNIT_CONTEXT'):
            self.persist()
        self.inputs['S01-MODEL'] = (*item[:2], 'f'*64)
        with self.assertRaisesRegex(ValueError,'MODEL_BATCH_TRAJECTORY_PIN'):
            self.persist()
        self.assertFalse(self.path.exists())

    def test_write_lock_conflict(self):
        receipt = self.persist()
        with AnalyticalArchive(self.path):
            with self.assertRaisesRegex(ValueError,'writer_busy'):
                self.recover(receipt['sha256'])
        self.assertEqual(self.recover(receipt['sha256']),receipt)


class NativeBatchTests(TestCase):
    @classmethod
    def setUpClass(cls):
        from test_al06_native_query import NativeQueryTests
        NativeQueryTests.setUpClass()
        cls.addClassCleanup(NativeQueryTests.doClassCleanups)
        cls.fixture = NativeQueryTests('test_hypothesis_cli_export_same_report')
        cls.root = cls.fixture.root
        cls.bundle, cls.pin = cls.fixture.document(cls.fixture.bundle)
        view = query.query(cls.root,cls.bundle,cls.pin)
        cls.doc = {'schema':query.TRAJECTORY_SCHEMA,'scope':'FROZEN_INVENTORY_MATHEMATICAL_TRAJECTORY_ONLY',
                   **{k:view[k] for k in query.MODEL_CONTEXT},'consumer_sha256':view['consumer_sha256'],'models':{}}
        for unit in view['services']:
            sid = unit['service_scenario_id']
            revs = [{'unit_id':sid,'configuration_sha256':view['configuration_sha256'],
                    'condition_id':condition['condition_id'],'revision_id':'MODEL-'+str(i),
                    'previous_revision_id':None,'classification':'POSITIVO_VALIDO',
                    'dimensions':[3,3,4,4],'substitution':{'probability':None,'impact':None}}
                    for i,condition in enumerate(unit['evidence_conditions'],1)]
            if revs:
                cls.doc['models'][sid]={'steps':[{'revisions':[],'selections':[]},
                                               {'revisions':revs,'selections':[]}]}

    def setUp(self):
        tmp=TemporaryDirectory();self.addCleanup(tmp.cleanup)
        self.parent=Path(tmp.name).resolve();self.path=self.parent/'model'
        self.before=query.scan(self.root)
        self.model=(deepcopy(self.doc),digest(self.doc))
        self.assertEqual(len(self.doc['models']),2)

    def test_native_cli_archive_and_recover(self):
        model=self.parent/'hypotheses.json';model.write_bytes(canonical(self.doc));model.chmod(0o600)
        args=['--root',str(self.root),'--bundle',str(self.bundle),'--sha256',self.pin,
              '--hipotesis',str(model),'--hipotesis-sha256',self.model[1]]
        output=StringIO()
        with redirect_stdout(output):
            self.assertEqual(query.main([*args,'--archivar-modelo',str(self.path)]),0)
        receipt=json.loads(output.getvalue()); self.assertEqual(receipt['snapshot_count'],4)
        output=StringIO()
        with redirect_stdout(output):
            self.assertEqual(query.main([*args,'--recuperar-modelo',str(self.path),
                '--recibo-modelo-sha256',receipt['sha256']]),0)
        self.assertEqual(json.loads(output.getvalue()),receipt)
        self.assertEqual(receipt['context']['head_sha256'],self.doc['head_sha256'])
        self.assertEqual(query.scan(self.root),self.before)

    def test_wrong_model_context_and_source_path_no_write(self):
        self.model[0]['generation']+=1
        with self.assertRaisesRegex(ValueError,'A10_HYPOTHESIS_CONTEXT'):
            query.archive_model_batch(self.root,self.bundle,self.pin,(self.model[0],digest(self.model[0])),self.path)
        self.assertFalse(self.path.exists())
        with self.assertRaisesRegex(ValueError,'A10_MODEL_ARCHIVE_PATH'):
            query.archive_model_batch(self.root,self.bundle,self.pin,self.model,self.root/'forbidden')
        self.assertFalse((self.root/'forbidden').exists())
        self.assertEqual(query.scan(self.root),self.before)

    def test_read_query_does_not_create_commit(self):
        report=query.query(self.root,self.bundle,self.pin,include_cycle=True,model_input=self.model)
        self.assertIsNone(report['confirmed_rf'])
        self.assertFalse(report['operational_dispatch'])
        self.assertFalse(self.path.exists())
        self.assertEqual(query.scan(self.root),self.before)

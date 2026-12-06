"""Frozen mathematical archive: independent replay, never native publication."""
from copy import deepcopy
from fractions import Fraction
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from ardrec.analytical import check_frozen_compatibility
from ardrec.analytical_references import decode, ROLES
from ardrec.analytics.exact_preview import digest
from ardrec.contracts import ND
from ardrec.coordination import integrated_analytical_cycle as engine
from ardrec.persistence.analytical_archive import AnalyticalArchive
from test_r279_evidence_revision import source, revision, thesis_example


class FrozenArchiveTests(TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / 'model'
        self.sources = [source(), source([revision('R01')]), thesis_example()]
        self.inventory = ['C01', 'C02']

    def persist(self):
        return engine.persist_frozen(self.path, self.sources, digest(self.sources), self.inventory)

    def verify(self, receipt, pin=None):
        return engine.verify_frozen_archive(self.path, receipt, self.sources,
            digest(self.sources), self.inventory, pin or receipt['sha256'])

    def load(self, receipt):
        with AnalyticalArchive(self.path) as archive:
            return [archive.load(pin) for pin in receipt['snapshot_sha256']]

    @staticmethod
    def roles(snapshot):
        objects = [decode(raw) for raw in snapshot.references.object_bytes]
        return {obj['role']: obj['payload'] for obj in objects}

    def test_frozen_inventory_nd_and_exact_model(self):
        receipt = self.persist()
        snapshots = self.load(receipt)
        for snap in snapshots[:2]:
            self.assertIsInstance(snap.projections[0].analysis.recalibrated_risk, ND)
        self.assertEqual(snapshots[-1].projections[0].analysis.recalibrated_risk, Fraction(19,36))
        for snap in snapshots:
            check_frozen_compatibility(snapshots[0].projections[0], snap.projections[0])
            self.assertEqual(set(self.roles(snap)), set(ROLES))
            self.assertEqual(self.roles(snap)['characterization']['condition_inventory'], self.inventory)
        self.assertTrue(self.verify(receipt))
        self.assertFalse(receipt['operational_publication'])
        self.assertIsNone(receipt['confirmed_rf'])
        self.assertIsNone(receipt['published_generation'])
        self.assertFalse((self.path/'HEAD').exists())

    def test_history_and_convergence_replayed(self):
        conflict = deepcopy(self.sources[-1])
        conflict['revisions'].append(revision('R03', previous='R01',classification='NEGATIVO_VALIDO'))
        self.sources.append(conflict)
        receipt = self.persist()
        trajectory = engine.evaluate_frozen(self.sources,digest(self.sources),self.inventory)
        for idx, snap in enumerate(self.load(receipt)):
            roles = self.roles(snap)
            row = trajectory['generations'][idx]
            self.assertEqual(roles['history']['events'],trajectory['history'][:idx+1])
            self.assertEqual(roles['history']['predecessor_snapshot_sha256'],
                             None if idx == 0 else receipt['snapshot_sha256'][idx-1])
            self.assertEqual(roles['history']['analysis'],row['analysis'])
            self.assertEqual(roles['convergence_window']['mathematical_window'],row['window'])
            self.assertEqual(roles['pending_controls']['unresolved_model_conditions'],row['pending'])
            self.assertEqual(roles['objective_status']['technical_coverage'],'ND')
        self.assertIsInstance(self.load(receipt)[-1].projections[0].analysis.recalibrated_risk,ND)
        self.assertTrue(self.verify(receipt))

    def test_rehashed_receipt_wrong_order_or_promotion_rejected(self):
        receipt = self.persist()
        for field,value in [('snapshot_sha256',list(reversed(receipt['snapshot_sha256']))),
                            ('confirmed_rf','19/36'),('operational_publication',True),
                            ('condition_inventory_sha256','0'*64)]:
            wrong = deepcopy(receipt)
            wrong[field] = value
            wrong['sha256'] = digest({k:v for k,v in wrong.items() if k!='sha256'})
            with self.subTest(field=field), self.assertRaisesRegex(ValueError,'FROZEN_ARCHIVE_RECEIPT_MISMATCH'):
                self.verify(wrong)
        with self.assertRaisesRegex(ValueError,'FROZEN_ARCHIVE_RECEIPT_MISMATCH'):
            self.verify(receipt,'f'*64)

    def test_invalid_inventory_or_source_before_write(self):
        for inventory in (['C01'], ['C01','C01']):
            with self.assertRaises(ValueError):
                engine.persist_frozen(self.path,self.sources,digest(self.sources),inventory)
            self.assertFalse(self.path.exists())
        with self.assertRaises(ValueError):
            engine.persist_frozen(self.path,self.sources,'0'*64,self.inventory)
        self.assertFalse(self.path.exists())

    def test_idempotent_retry_and_extension(self):
        receipt = self.persist()
        original = self.load(receipt)
        self.assertEqual(receipt,self.persist())
        self.sources.append(deepcopy(self.sources[-1]))
        extended = self.persist()
        self.assertEqual(extended['snapshot_sha256'][:3],receipt['snapshot_sha256'])
        self.assertEqual(self.load(extended)[:3],original)
        self.assertTrue(self.verify(extended))

    def test_interrupted_install_retries_without_promotion(self):
        def fault(point):
            if point == 'after_install':
                raise RuntimeError('TEST_LOST_ACK')
        with patch.object(engine,'AnalyticalArchive',
                          side_effect=lambda path,**kw: AnalyticalArchive(path,fault=fault,**kw)):
            with self.assertRaisesRegex(RuntimeError,'TEST_LOST_ACK'):
                self.persist()
        self.assertFalse((self.path/'HEAD').exists())
        receipt = self.persist()
        self.assertTrue(self.verify(receipt))

    def test_missing_snapshot_or_corrupt_object_rejected(self):
        receipt = self.persist()
        pin = receipt['snapshot_sha256'][-1]
        path = self.path / pin / (pin+'.json')
        raw = path.read_bytes()
        path.chmod(0o600)
        path.write_bytes(b'{}')
        path.chmod(0o400)
        with self.assertRaises((ValueError,OSError)):
            self.verify(receipt)
        path.chmod(0o600)
        path.write_bytes(raw)
        path.chmod(0o400)
        self.assertTrue(self.verify(receipt))
        path.unlink()
        with self.assertRaises((ValueError,OSError)):
            self.verify(receipt)

    def test_legacy_receipt_not_accepted_and_legacy_unchanged(self):
        legacy = engine.persist(self.path,self.sources,digest(self.sources))
        self.assertTrue(engine.verify_archive(self.path,legacy,self.sources,digest(self.sources),legacy['sha256']))
        with self.assertRaisesRegex(ValueError,'FROZEN_ARCHIVE_RECEIPT_MISMATCH'):
            self.verify(legacy)
        frozen = self.persist()
        self.assertTrue(set(legacy['snapshot_sha256']).isdisjoint(frozen['snapshot_sha256']))
        self.assertTrue(self.verify(frozen))
        with self.assertRaises(ValueError):
            engine.verify_archive(self.path,frozen,self.sources,digest(self.sources),frozen['sha256'])

"""R384: native review producer and archive regression (synthetic fixtures only)."""
from copy import deepcopy
from pathlib import Path
import tempfile
import unittest

from ardrec.coordination import r384_dev_cycle as engine
from ardrec.experiments import r382_profile_replay as source
from ardrec.stopping.development_stop import preview_stop
from ardrec.analytical_references import decode


def reseal(doc):
    return engine.seal({k: v for k, v in doc.items() if k != 'sha256'})


def fixture():
    rows = []
    for i, p in enumerate(('ssh', 'ftp', 'smb'), 1):
        receipt = str(i) * 64
        rows.append({'protocol': p, 'receipt_seal': receipt,
             'source_report_seal': 'a' * 64, 'overlay_sha256': 'b' * 64,
             'checks_reviewed': engine.COUNTS[p], 'read_check': source.PROFILES[p][3],
             'fixture_digest_reported': engine.digest_fixture(p),
             'fixture_reference_bytes': len(source.PROFILES[p][4].encode('ascii')),
             'receipt_reports_read_match': True, 'download_bytes_independently_verified': False,
             'native_a5_attempt_created': False, 'family_id': None, 'a6': 'ND',
             'confirmed_rf': None, 'a9': 'NOT_PUBLISHED',
             'session_crypto': ({'dialect': 'SMB3_11',
                 'signing': {'degree': 'full', 'cipher': 'AES-128-GMAC'},
                 'encryption': {'degree': 'full', 'cipher': 'AES-128-GCM'}} if p == 'smb' else None),
             'native_a8': preview_stop(a6_classification='ND', accredited=False,
                 vm_checked=False, operational_dispatch=False, source_sha256=receipt)})
    return engine.seal({'schema': source.SCHEMA, 'scope': 'NATIVE_DEV_RECEIPT_REVIEW_ONLY',
         'source_sha256': 'c' * 64, 'receipt_reads_reviewed': 3, 'checks_reviewed': 39,
         'native_a8_replays': 3, 'raw_downloads_reverified': 0,
         'native_a5_attempts_created': 0, 'native_a9_publications': 0,
         'operational_dispatch': False, 'confirmed_rf': None, 'a6': 'ND',
         'a9': 'NOT_PUBLISHED', 'formal_pilots_admitted': 0, 'experimental_admitted': 0,
         'p7': 'DRAFT_NOT_FROZEN', 'p8': 'NO-GO', 'rows': rows})


class NativeDevCycleTests(unittest.TestCase):
    def model(self):
        doc = fixture()
        return engine.build(doc, doc['sha256'])

    def test_01_native_producer(self):
        projections, manifest, objects, rows, selection = self.model()
        self.assertEqual(len(projections), 3)
        self.assertEqual(len(objects), 21)
        self.assertEqual(len(decode(manifest)['bindings']), 21)
        self.assertIsNone(selection['selected'])
        self.assertEqual(selection['eligible_count'], 0)
        for row in rows:
            self.assertEqual(row['a1_guard'], 'FALSO')
            self.assertEqual(row['a8_closure']['window']['computable_updates'], 0)
            self.assertIsNone(row['a8_closure']['applied_transition'])
            self.assertIsNone(row['confirmed_rf'])

    def test_02_archive_and_reopen(self):
        model = self.model()
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'archive'
            first = engine.archive_model(path, model, create=True)
            self.assertEqual(first['references_verified'], 21)
            second = engine.archive_model(path, model, create=False,
                                          snapshot=first['snapshot_sha256'])
            self.assertEqual(first, second)

    def test_03_wrong_source_pin(self):
        with self.assertRaisesRegex(ValueError, 'SEAL_MISMATCH'):
            engine.build(fixture(), 'f' * 64)

    def test_04_resealed_promotion(self):
        for key, value in (('a6', 'POSITIVO_VALIDO'), ('confirmed_rf', '1/2'),
                           ('p8', 'GO'), ('native_a5_attempts_created', 3)):
            with self.subTest(key=key):
                doc = fixture(); doc[key] = value; doc = reseal(doc)
                with self.assertRaisesRegex(ValueError, 'R384_SOURCE_FIELD'):
                    engine.build(doc, doc['sha256'])

    def test_05_resealed_receipt_transfer(self):
        doc = fixture(); doc['rows'][1]['native_a8'] = deepcopy(doc['rows'][0]['native_a8'])
        doc = reseal(doc)
        with self.assertRaisesRegex(ValueError, 'R384_A8_BINDING'):
            engine.build(doc, doc['sha256'])

    def test_06_wrong_fixture(self):
        doc = fixture(); doc['rows'][0]['fixture_digest_reported'] = 'f' * 64
        doc = reseal(doc)
        with self.assertRaisesRegex(ValueError, 'R384_ROW_SCOPE'):
            engine.build(doc, doc['sha256'])

    def test_07_resealed_smb_downgrade(self):
        doc = fixture(); doc['rows'][2]['session_crypto']['encryption']['degree'] = 'partial'
        doc = reseal(doc)
        with self.assertRaisesRegex(ValueError, 'R384_SMB_CRYPTO'):
            engine.build(doc, doc['sha256'])

    def test_08_foreign_archive(self):
        doc = fixture()
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'archive'
            first = engine.archive_model(path, engine.build(doc, doc['sha256']), create=True)
            doc['source_sha256'] = 'd' * 64; doc = reseal(doc)
            with self.assertRaises(ValueError):
                engine.archive_model(path, engine.build(doc, doc['sha256']), create=False,
                                     snapshot=first['snapshot_sha256'])

    def test_09_duplicate_receipt(self):
        doc = fixture(); doc['rows'][1]['receipt_seal'] = doc['rows'][0]['receipt_seal']
        doc = reseal(doc)
        with self.assertRaisesRegex(ValueError, 'R384_DUPLICATE_RECEIPT'):
            engine.build(doc, doc['sha256'])

    def test_10_no_source_effects_before_validation(self):
        doc = fixture(); doc['rows'][0]['native_a5_attempt_created'] = True; doc = reseal(doc)
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'archive'
            with self.assertRaises(ValueError):
                engine.archive_model(path, engine.build(doc, doc['sha256']), create=True)
            self.assertFalse(path.exists())


if __name__ == '__main__':
    unittest.main()

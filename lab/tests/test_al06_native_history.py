"""Native analytical generation replay; temporary synthetic fixtures only."""
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from ardrec.analytics.exact_preview import digest
from ardrec.persistence import DurableStore
from ardrec.state import Transition
from test_persistence import INITIAL, context
import test_al06_semantic_publication as fixtures
import test_al06_native_query as query_fixtures
from ardrec.coordination import native_dev_query as q


class NativeHistoryTests(unittest.TestCase):
    def setUp(self):
        self.f = fixtures.AL06SemanticPublicationTests()
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)

    def test_genesis_preserves_exact_baseline(self):
        s = self.f.create()
        r = s.analytical_history()
        self.assertEqual(r['generation'], 0)
        self.assertEqual(r['snapshot_sha256'], s.analytical_snapshot_sha256)
        self.assertEqual(r['sha256'], digest({k:v for k,v in r.items() if k!='sha256'}))
        for row in r['generations'][0]['projections']:
            self.assertEqual(row['risk_scope'], 'INITIAL_BASELINE')
            self.assertEqual(row['projection']['analysis']['recalibrated_risk'], row['projection']['frozen']['initial_risk'])
            self.assertFalse(row['eligible_convergence_sample'])
        self.assertEqual(r['convergence']['criterion'], 'ND')

    def test_successor_preserves_original_and_nd(self):
        s = self.f.create()
        initial = s.analytical_history()['generations'][0]
        self.f.publish(s, self.f.install(self.f.stage(s)))
        rows = s.analytical_history()['generations']
        self.assertEqual(rows[0], initial)
        self.assertEqual(rows[1]['previous_generation_sha256'], rows[0]['generation_sha256'])
        self.assertEqual(rows[1]['generation'], 1)
        for row in rows[1]['projections']:
            self.assertEqual(row['projection']['analysis']['recalibrated_risk']['status'], 'ND')
            self.assertFalse(row['technical_risk_accredited'])

    def test_staged_state_is_not_history(self):
        s = self.f.create()
        first = s.analytical_history()
        s.transition('S01',Transition.PREPARAR,context(s,Transition.PREPARAR))
        latest = s.analytical_history()
        self.assertNotEqual(first['head_sha256'], latest['head_sha256'])
        self.assertEqual(first['generations'], latest['generations'])

    def test_recovery_and_read_only(self):
        s = self.f.prepared()
        before = self.f.tree()
        r = s.analytical_history()
        self.assertEqual(r, s.analytical_history())
        self.assertEqual(before, self.f.tree())
        head = s.head_sha256
        s.close()
        with self.f.open(expected_head=head) as recovered:
            self.assertEqual(r,recovered.analytical_history())
        self.assertEqual(before,self.f.tree())

    def test_missing_previous_generation_rejected(self):
        s = self.f.prepared()
        r = s.analytical_history()
        old = self.f.path/'generations'/(r['generations'][0]['generation_sha256']+'.json')
        old.unlink()
        with self.assertRaises((ValueError,OSError)):
            s.analytical_history()

    def test_corrupt_previous_generation_rejected(self):
        s = self.f.prepared()
        r = s.analytical_history()
        old = self.f.path/'generations'/(r['generations'][0]['generation_sha256']+'.json')
        mode = old.stat().st_mode & 0o777
        old.chmod(0o600)
        old.write_bytes(b'{}')
        old.chmod(mode)
        with self.assertRaisesRegex(ValueError,'object_hash_mismatch'):
            s.analytical_history()

    def test_missing_historical_archive_rejected(self):
        s = self.f.prepared()
        r = s.analytical_history()
        folder = self.f.root/'archive'/r['generations'][0]['snapshot_sha256']
        next(folder.glob('*.json')).unlink()
        with self.assertRaises((ValueError,OSError)):
            s.analytical_history()

    def test_legacy_does_not_acquire_history_authority(self):
        with DurableStore.create(self.f.root/'legacy',INITIAL) as s:
            with self.assertRaisesRegex(ValueError,'semantic_history_mode_required'):
                s.analytical_history()


class NativeHistoryQueryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        f = query_fixtures.NativeQueryTests
        f.setUpClass()
        cls.addClassCleanup(f.doClassCleanups)
        cls.fixture = f

    def test_history_query_and_export(self):
        f = self.fixture('test_real_recovery_query')
        path,pin = f.document(f.bundle)
        before = q.scan(f.root)
        plain = q.query(f.root,path,pin)
        r = q.query(f.root,path,pin,include_history=True)
        self.assertNotIn('analytical_history',plain)
        self.assertEqual(r['analytical_history']['head_sha256'],r['head_sha256'])
        self.assertEqual(r['analytical_history']['generation'],r['generation'])
        self.assertEqual(r['schema'],q.SCHEMA+'-history')
        self.assertIn('HISTORIA_ANALITICA=',q.render(r))
        from contextlib import redirect_stdout
        from io import StringIO
        output = StringIO()
        with redirect_stdout(output):
            rc = q.main(['--root',str(f.root),'--bundle',str(path),'--sha256',pin,'--historial','--texto'])
        self.assertEqual(rc,0)
        self.assertIn('HISTORIA_ANALITICA=',output.getvalue())
        with TemporaryDirectory() as tmp:
            out = Path(tmp).resolve()/'history.json'
            exported = q.export_query(f.root,path,pin,out,include_history=True)
            self.assertEqual(exported['analytical_history'],r['analytical_history'])
        self.assertEqual(before,q.scan(f.root))

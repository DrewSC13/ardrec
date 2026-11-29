"""Synthetic software contract fixtures only, never experimental measurements."""
import tempfile
import unittest
from pathlib import Path

from ardrec.experiments import documentary_readiness as ready
from ardrec.experiments import documentary_reconciliation as recon
from ardrec.experiments import r406_admin_inventory as inv
from ardrec.experiments import r415_documentary_session as durable
import test_documentary_readiness as fixture


class ReconciliationTests(unittest.TestCase):
    def setUp(self):
        f = fixture.ReadinessTests()
        f.setUp()
        self.material = inv.seal(f.material)
        self.supports = f.supports
        self.readiness = ready.build(self.material, self.material['sha256'], self.supports.__getitem__)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        with durable.Session(self.root, self.material, self.material['sha256'], create=True) as s:
            self.session = s.replay()

    def open(self):
        return durable.Session(self.root, self.material, self.material['sha256'], excluded=None, read_only=True)

    def join(self, ready_doc=None, session=None, excluded=None):
        r = self.readiness if ready_doc is None else ready_doc
        s = self.session if session is None else session
        return recon.reconcile(r, r['sha256'], self.material, s, s['sha256'],
                               set(self.supports) if excluded is None else excluded)

    def test_readonly_replay(self):
        before = (self.root/'session.sqlite3').read_bytes()
        with self.open() as s:
            self.assertEqual(s.status(self.session['sha256']), self.session)
        self.assertEqual(before, (self.root/'session.sqlite3').read_bytes())
        self.assertEqual(list(self.root.iterdir()), [self.root/'session.sqlite3'])

    def test_readonly_append_denied(self):
        with self.open() as s:
            with self.assertRaisesRegex(ValueError, 'READ_ONLY_SESSION'):
                s.append(self.session['sha256'], [], {})
            with self.assertRaises(durable.sqlite3.OperationalError):
                s.db.execute('DELETE FROM generations')

    def test_readonly_create_denied(self):
        with self.assertRaisesRegex(ValueError, 'READ_ONLY_SESSION'):
            durable.Session(self.root, self.material, self.material['sha256'], create=True, read_only=True)

    def test_writer_cannot_use_unpinned_exclusions(self):
        with self.assertRaisesRegex(ValueError, 'READ_ONLY_SESSION'):
            durable.Session(self.root, self.material, self.material['sha256'], excluded=None)

    def test_stale_session(self):
        with self.open() as s:
            with self.assertRaisesRegex(ValueError, 'STALE'):
                s.status('0'*64)

    def test_join(self):
        doc = self.join()
        self.assertEqual(len(doc['rows']), 54)
        self.assertEqual(doc['closure']['window']['computable_updates'], 0)
        self.assertIsNone(doc['confirmed_rf'])
        self.assertFalse(doc['review_provenance_accredited'])
        self.assertEqual(doc['p8'], 'NO-GO')
        self.assertEqual(doc, self.join())

    def test_missing_exclusion(self):
        with self.assertRaisesRegex(ValueError, 'BASELINE_SUPPORT_REUSE'):
            self.join(excluded=set())

    def test_baseline_context_support_reuse(self):
        session = inv.parse(inv.canonical(self.session))
        session.pop('sha256')
        report = session['report']
        report.pop('sha256')
        context_pin = inv.sha(b'fixture context only')
        session['reviews'] = [{'support_sha256': [context_pin]}]
        report['review_count'] = 1
        report['review_input_sha256'] = inv.sha(inv.canonical(session['reviews']))
        report['support_bytes_verified'] = 1
        session['report'] = inv.seal(report)
        with self.assertRaisesRegex(ValueError, 'BASELINE_SUPPORT_REUSE'):
            self.join(session=inv.seal(session), excluded=set(self.supports) | {context_pin})

    def test_modified_pin(self):
        with self.assertRaises(ValueError):
            recon.reconcile(self.readiness, '0'*64, self.material, self.session,
                            self.session['sha256'], set(self.supports))

    def test_cross_binding(self):
        r = inv.parse(inv.canonical(self.readiness))
        r.pop('sha256')
        r['rows'][0]['main_file_sha256'] = '0'*64
        with self.assertRaisesRegex(ValueError, 'CONFIG_BINDING'):
            self.join(ready_doc=inv.seal(r))

    def test_promoted_readiness(self):
        r = dict(self.readiness); r.pop('sha256'); r['operational_authority'] = True
        with self.assertRaisesRegex(ValueError, 'READINESS_SCOPE'):
            self.join(ready_doc=inv.seal(r))

    def test_render(self):
        output = recon.render(self.join())
        self.assertIn('UNITS=54/54', output)
        self.assertIn('REVIEW_PROVENANCE_ACCREDITED=NO', output)
        self.assertIn('P8=NO-GO', output)

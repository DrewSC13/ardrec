"""Native journal readback of a declared local fixture; no service execution."""
from unittest import TestCase
from unittest.mock import patch
from ardrec.coordination import native_risk_integration as engine
from ardrec.persistence import DurableStore, StorageError
from ardrec.persistence.analytical_archive import AnalyticalArchive
from ardrec.analytics.exact_preview import digest
import test_al06_reviewed_result as fixtures


class ReviewedResultRecoveryTests(TestCase):
    def prepare(self, mode):
        fixture = fixtures.ReviewedResultTests()
        self.addCleanup(fixture.doCleanups)
        f, n, args, _ = fixture.prepare(mode)
        pins = dict(expected_generation=args['report']['generation'], reference=args['reference'],
                    expected_previous_head=n['expected_head'],
                    expected_snapshot=args['expected_candidate_sha256'],
                    expected_source=n['expected_semantic_source_sha256'],
                    **{k:args[k] for k in ('expected_review_sha256', 'expected_request_sha256',
                         'expected_terminal_report_sha256', 'expected_result_sha256')
                       if k in args})
        pins['expected_review_sha256'] = args['expected_report_sha256']
        return f, n, args, pins

    def open(self, f, n, archive):
        return DurableStore.open(f.path, record_id=n['catalog']['record_id'],
            configuration_sha256=n['catalog']['configuration_sha256'],
            analytical_archive=archive, **f.mode())

    def verify_recovered(self, f, n, pins, expected, count):
        before = f.tree()
        with AnalyticalArchive(n['archive_path']) as a, self.open(f, n, a) as s:
            r = engine.recover_reviewed_result_publication(s, **pins)
            self.assertEqual(r, engine.recover_reviewed_result_publication(s, **pins))
            self.assertEqual(r['sha256'], digest({k:v for k,v in r.items() if k!='sha256'}))
            self.assertEqual(r['start_count_increment'], count)
            self.assertEqual(r['result_sha256'], pins['expected_result_sha256'])
            self.assertFalse(r['prepublication_review_replayed'])
            self.assertFalse(r['technical_truth_accredited'])
            self.assertFalse(r['operational_dispatch'])
            self.assertIsNone(r['confirmed_rf'])
            self.assertEqual(r['p8'], 'NO-GO')
            if expected is not None:
                for key in ('attempt_id','service_scenario_id','request_sha256',
                            'terminal_report_sha256','result_sha256','start_count_increment'):
                    self.assertEqual(r[key], expected[key])
                self.assertEqual(r['structural_publication']['head_sha256'], expected['head_sha256'])
        self.assertEqual(before, f.tree())

    def test_direct(self):
        f,n,args,pins = self.prepare('direct')
        self.verify_recovered(f,n,pins,engine.publish_reviewed_result(f.path,**args),1)

    def test_reconciled(self):
        f,n,args,pins = self.prepare('reconciled')
        self.verify_recovered(f,n,pins,engine.publish_reviewed_result(f.path,**args),1)

    def test_non_start(self):
        f,n,args,pins = self.prepare('no_start')
        self.verify_recovered(f,n,pins,engine.publish_reviewed_result(f.path,**args),0)

    def test_missing_publication_and_crossed_pins(self):
        f,n,args,pins = self.prepare('direct')
        before = f.tree()
        with AnalyticalArchive(n['archive_path']) as a, self.open(f,n,a) as s:
            with self.assertRaises(StorageError):
                engine.recover_reviewed_result_publication(s, **pins)
        self.assertEqual(f.tree(), before)
        engine.publish_reviewed_result(f.path,**args)
        before = f.tree()
        with AnalyticalArchive(n['archive_path']) as a, self.open(f,n,a) as s:
            for key in ('expected_previous_head','expected_snapshot','expected_source',
                        'expected_review_sha256','expected_request_sha256',
                        'expected_terminal_report_sha256','expected_result_sha256'):
                with self.subTest(key=key), self.assertRaises(ValueError):
                    engine.recover_reviewed_result_publication(s, **(pins|{key:'0'*64}))
        self.assertEqual(f.tree(), before)

    def test_lost_ack_after_native_commit(self):
        f,n,args,pins = self.prepare('reconciled')
        original = DurableStore.publish_analytical_semantics
        def lose_ack(store, **kwargs):
            original(store, **kwargs)
            raise RuntimeError('FIXTURE_LOST_ACK')
        with patch.object(DurableStore, 'publish_analytical_semantics', lose_ack):
            with self.assertRaisesRegex(RuntimeError,'FIXTURE_LOST_ACK'):
                engine.publish_reviewed_result(f.path,**args)
        self.verify_recovered(f,n,pins,None,1)

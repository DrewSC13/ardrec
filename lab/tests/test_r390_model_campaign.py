"""R390 local campaign: synthetic model, no network or physical execution."""
from copy import deepcopy
import unittest
from ardrec.coordination import r390_model_campaign as c
from ardrec.analytics.exact_preview import digest, canonical
from ardrec.state import Truth


class CampaignTests(unittest.TestCase):
    def setUp(self):
        self.doc = c.demo_input()

    def prepare(self):
        return c.prepare(self.doc, digest(self.doc))

    def test_six_steps_three_trajectories(self):
        p = self.prepare()
        self.assertEqual(len(p['events']), 6)
        self.assertEqual([x['generations'] for x in p['units']], [3, 3, 3])
        self.assertEqual(p['events'][0]['service_id'], 'SMB_MODEL')
        self.assertEqual(p['units'][0]['model_risk'], '19/36')
        self.assertEqual(p['units'][0]['remaining'], 0)
        self.assertEqual(p['p8'], 'NO-GO')

    def test_replay_exact(self):
        self.assertEqual(canonical(self.prepare()), canonical(self.prepare()))

    def test_bad_pin(self):
        with self.assertRaisesRegex(ValueError, 'R390_INPUT_PIN'):
            c.prepare(self.doc, '0'*64)

    def test_operational_scope_refused(self):
        self.doc['scope'] = 'OPERATIONAL'
        with self.assertRaisesRegex(ValueError, 'R390_INPUT_SCHEMA'):
            self.prepare()

    def test_duplicate_service(self):
        self.doc['units'][1] = deepcopy(self.doc['units'][0])
        with self.assertRaisesRegex(ValueError, 'R390_SERVICE'):
            self.prepare()

    def test_foreign_source(self):
        self.doc['units'][0]['sources'][1]['unit_id'] = 'SMB_MODEL'
        with self.assertRaisesRegex(ValueError, 'R390_FOREIGN_UNIT'):
            self.prepare()

    def test_rewritten_baseline(self):
        self.doc['units'][0]['sources'][2]['baseline']['impact'] = 4
        with self.assertRaisesRegex(ValueError, 'FROZEN_CONTEXT_CHANGED'):
            self.prepare()

    def test_rewritten_history(self):
        # Avoid shared references: fixture intentionally repeats the same revision.
        row = deepcopy(self.doc['units'][0]['sources'][2])
        row['revisions'][0]['dimensions'] = [3, 2, 4, 4]
        self.doc['units'][0]['sources'][2] = row
        with self.assertRaisesRegex(ValueError, 'REVISION_HISTORY_REWRITTEN'):
            self.prepare()

    def test_nd_blocks_successor(self):
        seq = self.doc['units'][0]['sources']
        rev = deepcopy(seq[1]['revisions'][0]); rev['classification'] = 'INCONCLUSO'; rev['dimensions'] = None
        seq[1]['revisions'] = [rev]
        seq[2]['revisions'][0] = deepcopy(rev)
        p = self.prepare()
        self.assertEqual(p['units'][0]['generations'], 2)
        self.assertEqual(p['units'][0]['remaining'], 1)
        self.assertIsNone(p['units'][0]['model_risk'])
        self.assertEqual(p['units'][0]['disposition'], 'MODEL_REVIEW_BLOCKED')
        self.assertEqual(len(p['events']), 5)

    def test_native_authority_never_true(self):
        for p in (False, True):
            for a in (False, True):
                self.assertIs(c.guard(p, a, True), Truth.FALSO)
        self.assertIs(c.guard(True, False), Truth.ND)
        self.assertIs(c.guard(True, True), Truth.VERDADERO)

    def test_event_chain_and_payloads(self):
        previous = None
        for e in self.prepare()['events']:
            self.assertEqual(e['previous_event_sha256'], previous)
            raw = c.payload_for(self.doc, e)
            self.assertEqual(c.sha(raw), e['payload_sha256'])
            self.assertEqual(len(raw), e['payload_bytes'])
            previous = e['sha256']

    def test_changed_payload_rejected(self):
        event = self.prepare()['events'][0]
        event['payload_sha256'] = '0'*64
        with self.assertRaisesRegex(ValueError, 'R390_PAYLOAD_DRIFT'):
            c.payload_for(self.doc, event)

    def test_worker_receipt(self):
        raw = b'abc'
        r = {'schema':'ARDREC-R390-LOCAL-DIGEST-v1','sha256':c.sha(raw),'bytes':len(raw)}
        self.assertEqual(c.worker_output(canonical(r), raw), r)
        with self.assertRaisesRegex(ValueError, 'R390_WORKER_RECEIPT'):
            c.worker_output(canonical(r), b'abd')
        r['bytes'] = True
        with self.assertRaisesRegex(ValueError, 'R390_WORKER_RECEIPT'):
            c.worker_output(canonical(r), raw)

    def test_no_operational_promotion(self):
        p = self.prepare()
        self.assertFalse(p['operational_dispatch'])
        self.assertEqual(p['a6'], 'ND')
        self.assertIsNone(p['confirmed_rf'])
        self.assertEqual(p['a9'], 'NOT_PUBLISHED')
        self.assertEqual(p['p8'], 'NO-GO')

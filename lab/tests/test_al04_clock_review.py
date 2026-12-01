import json
import unittest
from ardrec import clock_review as clock


class ClockReviewTests(unittest.TestCase):
    def doc(self):
        return {'schema':clock.SCHEMA,'scope':clock.SCOPE,'pid':7,'query_sha256':'a'*64,
                'boot_id':'12345678-1234-1234-1234-123456789abc',
                'start':[100,1100,10000,110], 'end':[200,1200,10100,210]}

    def review(self, doc=None, raw=None, **kw):
        d=self.doc() if doc is None else doc
        args={'expected_pid':7,'expected_query_sha256':'a'*64,
              'expected_boot_id':'12345678-1234-1234-1234-123456789abc',
              'earliest_monotonic_ns':90,'latest_monotonic_ns':300}
        args.update(kw)
        return clock.review((json.dumps(d)+'\n').encode() if raw is None else raw,**args)

    def test_exact_bounds(self):
        r=self.review(); self.assertEqual(r.monotonic_bounds_ns,(90,110))
        self.assertEqual(r.suspension_bounds_ns,(0,10));self.assertIsNone(r.tool_duration_ms)

    def test_suspension_detected(self):
        d=self.doc();d['end'][1]+=1000;d['end'][2]+=1000
        r=self.review(d);self.assertEqual(r.suspension_bounds_ns,(990,1010))
        self.assertEqual(r.suspension_status,'DETECTED')

    def test_utc_forward(self):
        d=self.doc();d['end'][2]+=100_000_000
        r=self.review(d);self.assertEqual(r.utc_status,'REVIEW_REQUIRED');self.assertEqual(r.monotonic_bounds_ns,(90,110))

    def test_utc_backward(self):
        d=self.doc();d['start'][2]+=100_000_000
        self.assertEqual(self.review(d).utc_status,'REVIEW_REQUIRED')

    def test_wrong_query(self):
        with self.assertRaisesRegex(ValueError,'query'):self.review(expected_query_sha256='b'*64)

    def test_wrong_pid(self):
        with self.assertRaisesRegex(ValueError,'pid'):self.review(expected_pid=8)

    def test_wrong_boot(self):
        with self.assertRaisesRegex(ValueError,'boot'):self.review(expected_boot_id='0'*36)

    def test_wrong_scope(self):
        d=self.doc();d['scope']='TOOL_EXECUTION'
        with self.assertRaisesRegex(ValueError,'schema'):self.review(d)

    def test_invalid_order(self):
        with self.assertRaisesRegex(ValueError,'monotonic_order'):self.review(earliest_monotonic_ns=101)
        with self.assertRaisesRegex(ValueError,'monotonic_order'):self.review(latest_monotonic_ns=209)

    def test_boottime_regression(self):
        d=self.doc();d['end'][1]=1000
        with self.assertRaisesRegex(ValueError,'boottime_regression'):self.review(d)
        d['end'][1]=1110
        with self.assertRaisesRegex(ValueError,'clock_offset_regression'):self.review(d)

    def test_bad_sample(self):
        d=self.doc();d['start'][0]=True
        with self.assertRaisesRegex(ValueError,'sample_domain'):self.review(d)
        d=self.doc();d['start'][3]+=clock.MAX_SAMPLE_NS+1
        with self.assertRaisesRegex(ValueError,'sample_span'):self.review(d)

    def test_duplicate_and_extra_frame(self):
        with self.assertRaisesRegex(ValueError,'duplicate_key'):self.review(raw=b'{"pid":7,"pid":8}\n')
        with self.assertRaisesRegex(ValueError,'receipt_framing'):self.review(raw=b'{}\n{}\n')

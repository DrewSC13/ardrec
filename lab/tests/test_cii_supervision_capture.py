"""AL04 rejected supervisor captures: bounded bytes, replay and no promotion."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from ardrec import supervision_review as m
from ardrec.clock_archive import ClockArchive
from test_cii_supervision_receipt import fixture, inputs


def context(raw):
    return dict(inputs()[1], raw_sha256=m.sha(raw))


class CaptureTests(unittest.TestCase):
    def test_complete_good_and_malformed_are_distinct(self):
        raw, ctx = inputs()
        result = m.capture_document(raw, ctx, 'COMPLETE')
        self.assertEqual(result['classification']['status'], 'REVIEWED_INTERVAL_ONLY')
        self.assertFalse(result['case_receipt_accredited'])
        for raw in (b'', b'NaN', b'\xff', b'{"a":1,"a":2}'):
            result = m.capture_document(raw, context(raw), 'COMPLETE')
            self.assertEqual(result['classification']['status'], 'REJECTED')
            self.assertEqual(result['raw_hex'], raw.hex())
            self.assertIsNone(result['classification']['review'])
            self.assertIsNone(result['confirmed_rf'])

    def test_inconsistent_magnitudes_preserved_as_rejected(self):
        raw, ctx = inputs(dict(fixture(), elapsed_monotonic_bounds_ns=[90,111]))
        result = m.capture_document(raw, ctx, 'COMPLETE')
        self.assertEqual(result['classification']['reason'], 'al04_supervision_derived_mismatch')
        self.assertFalse(result['technical_truth_accredited'])

    def test_explicit_unavailable_and_prefix(self):
        for status in ('WORKER_UNCONFIRMED','READ_FAILED'):
            r = m.capture_document(b'', context(b''), status)
            self.assertEqual(r['classification']['reason'], status)
        raw = b'x' * m.CAPTURE_LIMIT
        r = m.capture_document(raw, context(raw), 'PREFIX_LIMIT')
        self.assertEqual(r['classification']['reason'], 'PREFIX_LIMIT')
        self.assertEqual(r['raw_sha256'], m.sha(raw))

    def test_review_required_is_not_rejection_or_admission(self):
        raw, ctx = inputs(dict(fixture(),terminal_observation='GROUP_ABSENCE_UNPROVEN'))
        result = m.capture_document(raw, ctx, 'COMPLETE')
        self.assertEqual(result['classification']['status'], 'REVIEW_REQUIRED')
        self.assertEqual(result['classification']['reason'], 'CLOCK_OR_TERMINAL_REVIEW_REQUIRED')
        self.assertFalse(result['case_receipt_accredited'])
        self.assertIsNone(result['confirmed_rf'])

    def test_bad_envelopes_denied(self):
        raw, ctx = inputs()
        for capture, data in [('READ_FAILED',raw),('WORKER_UNCONFIRMED',raw),
                              ('PREFIX_LIMIT',raw),('COMPLETE',b'x'*m.CAPTURE_LIMIT),
                              ('PREFIX_LIMIT',b'x'*(m.CAPTURE_LIMIT+1)),('OTHER',raw)]:
            with self.subTest(capture=capture), self.assertRaises(ValueError):
                m.capture_document(data, context(data), capture)
        with self.assertRaises(ValueError):
            m.capture_document(raw, dict(ctx,raw_sha256='0'*64), 'COMPLETE')

    def test_archive_rejection_recovery_and_schema_separation(self):
        raw = b'{broken'
        ctx = context(raw)
        with tempfile.TemporaryDirectory() as d:
            path = Path(d)/'clock'
            with ClockArchive.create(path) as archive:
                ref = archive.record_supervision_capture(raw,context=ctx,capture='COMPLETE')
                self.assertEqual(ref,archive.record_supervision_capture(raw,context=ctx,capture='COMPLETE'))
            with ClockArchive(path) as archive:
                self.assertEqual(archive.recover_supervision_capture(ref),m.capture_document(raw,ctx,'COMPLETE'))
                for reader in (archive.recover,archive.recover_supervision):
                    with self.assertRaises(ValueError): reader(ref)
                good, gctx = inputs()
                old = archive.record_supervision(good,context=gctx)
                with self.assertRaises(ValueError): archive.recover_supervision_capture(old)

    def test_resealed_false_rejection_or_positive_denied(self):
        raw=b'broken'; ctx=context(raw)
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/'clock'
            with ClockArchive.create(path) as archive:
                doc=m.capture_document(raw,ctx,'COMPLETE')
                for change in ({'classification':{'status':'REVIEWED_INTERVAL_ONLY','reason':'NONE','review':None}},
                               {'case_receipt_accredited':True},{'raw_sha256':'0'*64}):
                    tampered=dict(doc,**change); data=m.canonical(tampered); ref=m.sha(data)
                    p=path/(ref+'.json');p.write_bytes(data);p.chmod(0o600)
                    with self.assertRaises(ValueError): archive.recover_supervision_capture(ref)

    def test_lost_ack_rejected_capture_recovers(self):
        raw=b'';ctx=context(raw);expected=m.capture_document(raw,ctx,'READ_FAILED')
        ref=m.sha(m.canonical(expected))
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/'clock'
            with ClockArchive.create(path) as archive:
                with patch.object(archive,'_read',side_effect=OSError('fixture lost ack')):
                    with self.assertRaises(OSError): archive.record_supervision_capture(raw,context=ctx,capture='READ_FAILED')
            with ClockArchive(path) as archive:
                self.assertEqual(archive.recover_supervision_capture(ref),expected)

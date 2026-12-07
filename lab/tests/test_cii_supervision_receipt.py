"""Independent exact Rust replay, private retention, and a benign live fixture."""
import hashlib
import os
from pathlib import Path
import selectors
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch

from ardrec import supervision_review as review
from ardrec.clock_archive import ClockArchive

BOOT = '01234567-89ab-cdef-0123-456789abcdef'


def fixture():
    return {'schema': review.SCHEMA, 'scope': review.SCOPE, 'supervisor_pid': 123,
            'leader_pid': 124, 'boot_id': BOOT,
            'adoption_sample_ns': [100, 200, 300, 110],
            'terminal_sample_ns': [200, 300, 400, 210],
            'terminal_observation': 'LEADER_EXITED', 'elapsed_monotonic_bounds_ns': [90, 110],
            'suspension_bounds_ns': ['-10', '10'], 'utc_drift_bounds_ns': ['-20', '20'],
            'suspension_status': 'NOT_DETECTED_NOT_EXCLUDED',
            'utc_status': 'WITHIN_TOLERANCE_OR_UNCERTAIN', 'p8': 'NO-GO',
            **{key: False for key in review.FLAGS}}


def inputs(doc=None):
    raw = review.canonical(fixture() if doc is None else doc)
    return raw, {'worker_sha256': 'a'*64, 'supervisor_pid': 123, 'boot_id': BOOT,
                 'earliest_monotonic_ns': 0, 'latest_monotonic_ns': 1000,
                 'raw_sha256': review.sha(raw)}


class SupervisionReceiptTests(unittest.TestCase):
    def test_exact_bounds_and_non_authority(self):
        r = review.review(*inputs())
        self.assertEqual(r['status'], 'REVIEWED_INTERVAL_ONLY')
        self.assertFalse(r['case_receipt_accredited'])
        self.assertFalse(r['context_origin_accredited'])
        self.assertIsNone(r['confirmed_rf'])

    def test_exact_pin_context_and_bounds(self):
        raw, ctx = inputs()
        for key, value in [('raw_sha256','0'*64), ('supervisor_pid',124),
                           ('boot_id','0'*36), ('latest_monotonic_ns',209),
                           ('earliest_monotonic_ns',101), ('worker_sha256','not-a-pin')]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                review.review(raw, dict(ctx, **{key:value}))

    def test_resealed_false_arithmetic_and_flags(self):
        for key, value in [('elapsed_monotonic_bounds_ns',[90,111]),
                           ('suspension_bounds_ns',['-010','10']),
                           ('utc_status','REVIEW_REQUIRED'), ('tool_duration_accredited',True),
                           ('operational_dispatch',0), ('leader_pid',123),
                           ('terminal_observation','RUNNING'), ('p8','GO')]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                review.review(*inputs(dict(fixture(), **{key:value})))

    def test_suspension_utc_and_incomplete_group_are_distinct(self):
        doc = dict(fixture(), terminal_sample_ns=[200,400,50,210],
                   suspension_bounds_ns=['90','110'], utc_drift_bounds_ns=['-470','-430'],
                   suspension_status='POSITIVE_LOWER_BOUND',
                   terminal_observation='GROUP_ABSENCE_UNPROVEN')
        result = review.review(*inputs(doc))
        self.assertEqual(result['reasons'], ['POSITIVE_LOWER_BOUND','GROUP_ABSENCE_UNPROVEN'])
        self.assertEqual(result['status'],'REVIEW_REQUIRED')
        doc = dict(fixture(), terminal_sample_ns=[200,300,100_000_400,210],
                   utc_drift_bounds_ns=['99999980','100000020'], utc_status='REVIEW_REQUIRED')
        self.assertEqual(review.review(*inputs(doc))['reasons'],['UTC_REVIEW_REQUIRED'])
        doc = dict(fixture(), terminal_sample_ns=[200,250,350,210],
                   suspension_bounds_ns=['-60','-40'], suspension_status='CLOCK_INCONSISTENCY')
        self.assertEqual(review.review(*inputs(doc))['reasons'],['CLOCK_INCONSISTENCY'])

    def test_malformed_duplicate_and_overlap(self):
        raw, ctx = inputs()
        for bad in [b'{"schema":0,'+raw[1:], b'NaN', b'[]', b'\xff']:
            with self.assertRaises(ValueError):
                review.review(bad,dict(ctx,raw_sha256=review.sha(bad)))
        for sample in [[105,300,400,210], [200,199,400,210], [200,300,400,50_000_201], [True,300,400,210]]:
            with self.assertRaises(ValueError):
                review.review(*inputs(dict(fixture(),terminal_sample_ns=sample)))

    def test_durable_replay_and_schema_separation(self):
        raw, ctx = inputs()
        with tempfile.TemporaryDirectory() as d:
            path = Path(d)/'clock'
            with ClockArchive.create(path) as archive:
                ref = archive.record_supervision(raw,context=ctx)
                self.assertEqual(archive.record_supervision(raw,context=ctx),ref)
                with self.assertRaises(ValueError): archive.recover(ref)
            with ClockArchive(path) as archive:
                self.assertEqual(archive.recover_supervision(ref), review.document(raw,ctx))
                file = path/(ref+'.json')
                file.write_bytes(file.read_bytes()+b' ')
                with self.assertRaises(ValueError): archive.recover_supervision(ref)

    def test_lost_ack_replay(self):
        raw, ctx = inputs()
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/'clock'
            ref=review.sha(review.canonical(review.document(raw,ctx)))
            with ClockArchive.create(path) as archive:
                read=archive._read
                with patch.object(archive,'_read',side_effect=OSError('fixture lost ack')):
                    with self.assertRaises(OSError): archive.record_supervision(raw,context=ctx)
                self.assertEqual(archive._read,read)
            with ClockArchive(path) as archive:
                self.assertEqual(archive.recover_supervision(ref),review.document(raw,ctx))

    def test_actual_rust_fixture_and_durable_python_replay(self):
        # CI/applicator supplies an explicitly built, fixed local fixture.
        path=Path(os.environ['ARDREC_CII_SUPERVISION_FIXTURE']).resolve(strict=True)
        worker=hashlib.sha256(path.read_bytes()).hexdigest()
        boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip()
        earliest=time.monotonic_ns()
        with subprocess.Popen([str(path)],stdin=subprocess.PIPE,stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE) as proc:
            try:
                with selectors.DefaultSelector() as select:
                    select.register(proc.stdout,selectors.EVENT_READ)
                    self.assertTrue(select.select(timeout=5),'fixture handshake timeout')
                    self.assertEqual(proc.stdout.readline(),b'ARDREC_SUPERVISION_FIXTURE_READY\n')
                self.assertEqual(hashlib.sha256(Path(f'/proc/{proc.pid}/exe').read_bytes()).hexdigest(),worker)
                raw,err=proc.communicate(b'1',timeout=10)
                self.assertEqual(proc.returncode,0,err)
            finally:
                if proc.poll() is None:
                    proc.kill(); proc.wait()
        latest=time.monotonic_ns()
        self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(),worker)
        self.assertEqual(Path('/proc/sys/kernel/random/boot_id').read_text().strip(),boot)
        ctx={'worker_sha256':worker,'supervisor_pid':proc.pid,'boot_id':boot,
             'earliest_monotonic_ns':earliest,'latest_monotonic_ns':latest,
             'raw_sha256':review.sha(raw)}
        with tempfile.TemporaryDirectory() as d:
            folder=Path(d)/'clock'
            with ClockArchive.create(folder) as archive: ref=archive.record_supervision(raw,context=ctx)
            with ClockArchive(folder) as archive:
                result=archive.recover_supervision(ref)
                self.assertEqual(result['review']['observation']['supervisor_pid'],proc.pid)
                self.assertEqual(result['review']['observation']['terminal_observation'],'LEADER_EXITED')
                self.assertFalse(result['review']['case_receipt_accredited'])
                self.assertIsNone(result['confirmed_rf'])
                captured=archive.record_supervision_capture(raw,context=ctx,capture='COMPLETE')
                capture=archive.recover_supervision_capture(captured)
                self.assertIn(capture['classification']['status'],('REVIEWED_INTERVAL_ONLY','REVIEW_REQUIRED'))
                self.assertEqual(capture['classification']['review'],result['review'])
                self.assertFalse(capture['case_receipt_accredited'])

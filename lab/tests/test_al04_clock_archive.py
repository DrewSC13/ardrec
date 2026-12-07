import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from ardrec import clock_archive as archive, clock_review as clock


class ClockArchiveTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(); self.addCleanup(temp.cleanup)
        self.path = Path(temp.name)/'archive'
        self.a = archive.ClockArchive.create(self.path); self.addCleanup(self.a.close)
        self.c = dict(record_id='REG-1',execution_id='EXE-1',attempt_id='ATT-1',query_id='QUERY-1',
            configuration_sha256='a'*64,request_sha256='b'*64,query_sha256='c'*64,
            analytical_head_before='d'*64,analytical_head_after='e'*64,technical_head_before='f'*64,
            worker_sha256='1'*64,pid=7,boot_id='12345678-1234-1234-1234-123456789abc',earliest_ns=90,latest_ns=300)
        self.doc = dict(schema=clock.SCHEMA,scope=clock.SCOPE,pid=7,query_sha256='c'*64,
            boot_id=self.c['boot_id'],start=[100,1100,10000,110],end=[200,1200,10100,210])

    def raw(self): return (json.dumps(self.doc)+'\n').encode()
    def record(self, raw=None, capture='COMPLETE'):
        return self.a.record(self.raw() if raw is None else raw,context=self.c,capture=capture)
    def test_reopen_exact(self):
        ref=self.record(); self.a.close()
        with archive.ClockArchive(self.path) as a:
            d=a.recover(ref); self.assertEqual(bytes.fromhex(d['raw_hex']),self.raw())
            self.assertEqual(d['context'],self.c);self.assertEqual(d['classification']['status'],'REVIEWED')
            self.assertFalse(d['tool_duration_accredited']);self.assertFalse(d['operational_dispatch'])
    def test_duplicate_idempotent(self):
        ref=self.record(); self.assertEqual(ref,self.record());self.assertEqual(len(list(self.path.iterdir())),1)
    def test_malformed_retained(self):
        raw=b'{not json\n'; d=self.a.recover(self.record(raw));self.assertEqual(bytes.fromhex(d['raw_hex']),raw)
        self.assertEqual(d['classification']['status'],'REJECTED')
    def test_wrong_query_retained(self):
        self.doc['query_sha256']='0'*64;d=self.a.recover(self.record());self.assertEqual(d['classification']['reason'],'al04_query')
    def test_utc_forward_and_backward_retained(self):
        for offset in (-100_000_000,100_000_000):
            self.doc['start'][2]=200_000_000;self.doc['end'][2]=200_000_100+offset
            d=self.a.recover(self.record());self.assertEqual(d['classification']['status'],'REVIEW_REQUIRED')
            self.assertEqual(bytes.fromhex(d['raw_hex']),self.raw())
    def test_suspension_retained(self):
        self.doc['end'][1]+=1000;self.doc['end'][2]+=1000
        d=self.a.recover(self.record());self.assertEqual(d['classification']['status'],'REVIEW_REQUIRED')
    def test_missing_receipt_retained(self):
        d=self.a.recover(self.record(b'', 'WORKER_UNCONFIRMED'));self.assertEqual(d['classification']['reason'],'WORKER_UNCONFIRMED')
    def test_prefix_explicit(self):
        raw=b'x'*archive.CAPTURE_LIMIT;d=self.a.recover(self.record(raw,'PREFIX_LIMIT'))
        self.assertEqual(d['classification']['reason'],'PREFIX_LIMIT');self.assertEqual(bytes.fromhex(d['raw_hex']),raw)
    def test_oversize_not_mislabeled(self):
        with self.assertRaises(ValueError):self.record(b'x'*archive.CAPTURE_LIMIT)
    def test_tamper_rejected(self):
        ref=self.record();(self.path/(ref+'.json')).write_bytes(b'{}')
        with self.assertRaises(ValueError):self.a.recover(ref)
    def test_rehashed_classification_rejected(self):
        d=self.a.recover(self.record());d['classification']['status']='REJECTED';raw=archive.canonical(d);ref=archive.digest(raw)
        f=self.path/(ref+'.json');f.write_bytes(raw);f.chmod(0o600)
        with self.assertRaisesRegex(ValueError,'reconstruction'):self.a.recover(ref)
    def test_symlink_rejected(self):
        ref=self.record(); f=self.path/(ref+'.json'); f.unlink();f.symlink_to('/dev/null')
        with self.assertRaises(OSError):self.a.recover(ref)
    def test_missing_object_rejected(self):
        ref=self.record();(self.path/(ref+'.json')).unlink()
        with self.assertRaises(FileNotFoundError):self.a.recover(ref)
    def test_failed_publish_no_confirmed_object(self):
        with patch.object(archive,'rename_noreplace',side_effect=OSError('injected')):
            with self.assertRaises(OSError):self.record()
        self.assertEqual(list(self.path.iterdir()),[])
    def test_insecure_directory_rejected(self):
        self.path.chmod(0o755)
        with self.assertRaisesRegex(ValueError,'directory_policy'):archive.ClockArchive(self.path)
    def test_closed_archive_rejected(self):
        ref=self.record();self.a.close()
        with self.assertRaisesRegex(ValueError,'closed'):self.record()
        with self.assertRaisesRegex(ValueError,'closed'):self.a.recover(ref)

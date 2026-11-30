import hashlib
from pathlib import Path
import tempfile
import unittest
from ardrec.persistence.generation_custody import (
    CustodyError, SimulatedAnchor, SimulatedCustody, ZERO, canonical, event_digest, extended,
)


def event(seq=0, previous=None, **changes):
    result = dict(record_id='REG-1', execution_id='EXEC-1', configuration_sha256='a'*64,
                  sequence=seq, operation='initialize' if seq == 0 else 'publish',
                  previous_head_sha256=previous, new_head_sha256=f'{seq+1:064x}',
                  journal_sha256='b'*64, generation_sha256='c'*64,
                  analytical_snapshot_sha256=None)
    result.update(changes)
    return result


class GenerationCustodyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        self.ap, self.cp = root/'anchor', root/'custody'
        self.ap.mkdir(mode=0o700); self.cp.mkdir(mode=0o700)
        self.a = SimulatedAnchor(self.ap); self.a.initialize()
        self.c = SimulatedCustody(self.cp, self.a); self.c.initialize()
        self.e = event(); self.h = self.e['new_head_sha256']

    def commit(self):
        self.c.prepare(self.e, None)
        self.c.extend_pending(None)
        self.c.finalize(self.h)

    def test_formula(self):
        self.assertEqual(extended(ZERO, self.e), hashlib.sha256(bytes(32)+bytes.fromhex(event_digest(self.e))).hexdigest())

    def test_genesis(self):
        self.assertEqual(self.c.inspect(None), 'SIMULATED_MATCH')

    def test_roundtrip(self):
        self.commit()
        self.assertEqual(SimulatedCustody(self.cp, SimulatedAnchor(self.ap)).inspect(self.h), 'SIMULATED_MATCH')

    def test_pending_before_extend(self):
        self.c.prepare(self.e, None)
        self.assertEqual(self.c.inspect(None), 'RETRY_EXTENSION')

    def test_no_duplicate_extend(self):
        self.c.prepare(self.e, None)
        self.assertEqual(self.c.extend_pending(None), 'HEAD_FINALIZATION_REQUIRED')
        before = self.a.read()
        self.c.extend_pending(None)
        self.assertEqual(self.a.read(), before)

    def test_lost_ack(self):
        def fail(point):
            if point == 'after_extend_before_ack': raise OSError('lost ack')
        self.c.prepare(self.e, None)
        with self.assertRaises(OSError):
            SimulatedCustody(self.cp, SimulatedAnchor(self.ap, fault=fail)).extend_pending(None)
        self.assertEqual(self.c.inspect(None), 'HEAD_FINALIZATION_REQUIRED')
        self.c.extend_pending(None)
        self.c.finalize(self.h)
        self.assertEqual(self.a.read(), extended(ZERO, self.e))

    def test_failure_before_extend(self):
        def fail(point):
            if point == 'before_extend': raise OSError('failed')
        self.c.prepare(self.e, None)
        with self.assertRaises(OSError):
            SimulatedCustody(self.cp, SimulatedAnchor(self.ap, fault=fail)).extend_pending(None)
        self.assertEqual(self.c.inspect(None), 'RETRY_EXTENSION')
        self.c.extend_pending(None)

    def test_unanchored_head(self):
        self.c.prepare(self.e, None)
        with self.assertRaisesRegex(CustodyError, 'UNANCHORED_HEAD'):
            self.c.inspect(self.h)

    def test_finalize_requires_observation(self):
        self.c.prepare(self.e, None); self.c.extend_pending(None)
        with self.assertRaisesRegex(CustodyError, 'NOT_READY'):
            self.c.finalize(None)

    def test_rollback_head(self):
        self.commit()
        with self.assertRaisesRegex(CustodyError, 'ROLLBACK'):
            self.c.inspect(None)

    def test_rollback_ledger(self):
        path = self.cp/'custody.json'; old = path.read_bytes()
        self.commit(); path.write_bytes(old)
        with self.assertRaisesRegex(CustodyError, 'ROLLBACK'):
            self.c.inspect(None)

    def test_divergent_anchor(self):
        self.c.prepare(self.e, None)
        self.a.compare_extend(ZERO, event(journal_sha256='f'*64))
        with self.assertRaisesRegex(CustodyError, 'ANCHOR_DIVERGED'):
            self.c.extend_pending(None)

    def test_altered_intent(self):
        self.c.prepare(self.e, None); self.c.extend_pending(None)
        path = self.cp/'custody.json'
        import json
        doc = json.loads(path.read_bytes()); doc['events'][0]['journal_sha256'] = 'e'*64
        path.write_bytes(canonical(doc))
        with self.assertRaisesRegex(CustodyError, 'ANCHOR_DIVERGED'):
            self.c.inspect(None)

    def test_identity_drift(self):
        self.commit()
        with self.assertRaisesRegex(CustodyError, 'IDENTITY_CHANGED'):
            self.c.prepare(event(1, self.h, execution_id='OTHER'), self.h)

    def test_second_event(self):
        self.commit(); e = event(1, self.h)
        self.c.prepare(e, self.h); self.c.extend_pending(self.h); self.c.finalize(e['new_head_sha256'])
        self.assertEqual(self.a.read(), extended(extended(ZERO, self.e), e))

    def test_reject_wrong_sequence(self):
        with self.assertRaises(CustodyError): self.c.prepare(event(sequence=True), None)

    def test_concurrent_lock(self):
        with self.c.directory.locked():
            with self.assertRaisesRegex(CustodyError, 'WRITER_BUSY'): self.c.inspect(None)

    def test_no_hardware_backend(self):
        with self.assertRaisesRegex(CustodyError, 'SIMULATED_BACKEND_REQUIRED'):
            SimulatedCustody(self.cp, object())

    def test_no_overwrite_genesis(self):
        with self.assertRaises(FileExistsError): self.c.initialize()

    def test_no_second_pending(self):
        self.c.prepare(self.e, None)
        with self.assertRaisesRegex(CustodyError, 'PENDING_INTENT'):
            self.c.prepare(self.e, None)

    def test_reject_head_reuse(self):
        self.commit(); e2 = event(1, self.h)
        self.c.prepare(e2, self.h); self.c.extend_pending(self.h); self.c.finalize(e2['new_head_sha256'])
        with self.assertRaisesRegex(CustodyError, 'HEAD_REUSED'):
            self.c.prepare(event(2, e2['new_head_sha256'], new_head_sha256=self.h), e2['new_head_sha256'])

if __name__ == '__main__': unittest.main(verbosity=2)

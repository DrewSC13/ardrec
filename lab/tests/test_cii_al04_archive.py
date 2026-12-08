"""Local file retention tests; no service or operational execution."""
import os
import unittest
from unittest.mock import patch
from ardrec import clock_archive as archive
import test_al04_clock_archive as fixture


class AtomicRetentionTests(unittest.TestCase):
    def setUp(self):
        self.fixture = fixture.ClockArchiveTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.a = self.fixture.a
        self.path = self.fixture.path

    def record(self):
        return self.fixture.record()

    def target(self):
        return self.path / (self.record() + '.json')

    def test_single_link_and_exact_idempotence(self):
        target = self.target()
        before = target.stat()
        self.assertEqual(self.record() + '.json', target.name)
        after = target.stat()
        self.assertEqual((before.st_ino, before.st_mtime_ns), (after.st_ino, after.st_mtime_ns))
        self.assertEqual(after.st_nlink, 1)
        self.assertEqual(list(self.path.iterdir()), [target])

    def test_hardlink_rejected(self):
        target = self.target()
        os.link(target, self.path / 'alias')
        with self.assertRaisesRegex(ValueError, 'object_policy'):
            self.a.recover(target.stem)

    def test_replaced_directory_rejected(self):
        target = self.target()
        self.path.rename(self.path.parent / 'retained')
        self.path.mkdir(mode=0o700)
        with self.assertRaisesRegex(ValueError, 'directory_replaced'):
            self.a.recover(target.stem)
        with self.assertRaisesRegex(ValueError, 'directory_replaced'):
            self.record()
        self.assertEqual(list(self.path.iterdir()), [])

    def test_directory_permission_drift_rejected(self):
        target = self.target()
        self.path.chmod(0o755)
        with self.assertRaisesRegex(ValueError, 'directory_policy'):
            self.a.recover(target.stem)

    def test_same_bytes_replaced_during_sync_rejected(self):
        target = self.target()
        inode = target.stat().st_ino
        original = os.fsync
        changed = False
        def sync(fd):
            nonlocal changed
            original(fd)
            if not changed and os.fstat(fd).st_ino == inode:
                changed = True
                raw = target.read_bytes()
                target.rename(self.path / 'retained-original')
                target.write_bytes(raw)
                target.chmod(0o600)
        with patch.object(os, 'fsync', side_effect=sync):
            with self.assertRaisesRegex(ValueError, 'object_changed'):
                self.a.recover(target.stem)
        self.assertTrue(changed)

    def test_lost_ack_preserves_object_for_exact_recovery(self):
        raw = archive.canonical(archive.document(self.fixture.raw(), self.fixture.c, 'COMPLETE'))
        expected = archive.digest(raw)
        original = os.fsync
        failed = False
        def sync(fd):
            nonlocal failed
            if not failed and fd == self.a._fd and (self.path / (expected + '.json')).exists():
                failed = True
                raise OSError('fixture directory sync failure')
            original(fd)
        with patch.object(os, 'fsync', side_effect=sync):
            with self.assertRaises(OSError):
                self.record()
        self.assertTrue(failed)
        self.a.close()
        with archive.ClockArchive(self.path) as reopened:
            self.assertEqual(archive.canonical(reopened.recover(expected)), raw)
        self.assertEqual((self.path / (expected + '.json')).stat().st_nlink, 1)

    def test_existing_conflict_not_overwritten(self):
        raw = archive.canonical(archive.document(self.fixture.raw(), self.fixture.c, 'COMPLETE'))
        target = self.path / (archive.digest(raw) + '.json')
        target.write_bytes(b'conflict')
        target.chmod(0o600)
        with self.assertRaisesRegex(ValueError, 'object_digest'):
            self.record()
        self.assertEqual(target.read_bytes(), b'conflict')
        self.assertEqual(list(self.path.iterdir()), [target])

    def test_protocol_archive_uses_shared_storage(self):
        import test_al04_protocol_rejection as protocol
        fixture_case = protocol.ProtocolRejectionTests()
        self.addCleanup(fixture_case.doCleanups)
        store, rejected, raw, root, reference = fixture_case.direct()
        before = store.head_sha256
        self.assertEqual(bytes.fromhex(rejected.recover(reference)['objects']['response']['hex']), raw)
        target = root / 'archive' / (reference + '.json')
        os.link(target, root / 'archive' / 'alias')
        with self.assertRaisesRegex(ValueError, 'object_policy'):
            rejected.recover(reference)
        self.assertEqual(store.head_sha256, before)

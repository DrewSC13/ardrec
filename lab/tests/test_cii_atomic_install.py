"""CII A9: filesystem fixtures only; no service, VM or physical operation."""
import errno
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from ardrec.persistence import DurableStore, StorageError
from ardrec.persistence import _atomic_install as atomic
from ardrec.persistence import analytical_archive as archival
from ardrec.analytical_references import canonical
from test_persistence import INITIAL, context, reserve, reopen
from ardrec.state import Transition
from test_analytical_archive import candidate, expected_snapshot, store


class AtomicInstallTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory(prefix='ardrec-cii-a9-')
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def directory_fd(self):
        fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, fd)
        return fd

    def test_file_install_and_collision(self):
        fd = self.directory_fd()
        source, target = self.root/'stage', self.root/'final'
        source.write_bytes(b'original')
        inode = source.stat().st_ino
        atomic.rename_noreplace(fd, 'stage', 'final')
        self.assertFalse(source.exists())
        self.assertEqual((target.stat().st_ino, target.stat().st_nlink), (inode, 1))
        source.write_bytes(b'other')
        with self.assertRaises(FileExistsError):
            atomic.rename_noreplace(fd, 'stage', 'final')
        self.assertEqual(target.read_bytes(), b'original')
        self.assertEqual(source.read_bytes(), b'other')

    def test_empty_directory_collision(self):
        fd = self.directory_fd()
        source, target = self.root/'stage', self.root/'final'
        source.mkdir(); target.mkdir()
        (source/'payload').write_bytes(b'data')
        inode = target.stat().st_ino
        with self.assertRaises(FileExistsError):
            atomic.rename_noreplace(fd, 'stage', 'final')
        self.assertEqual(target.stat().st_ino, inode)
        self.assertEqual(list(target.iterdir()), [])
        self.assertEqual((source/'payload').read_bytes(), b'data')

    def test_unsupported_and_invalid_name_fail_closed(self):
        fd = self.directory_fd()
        (self.root/'stage').write_bytes(b'data')
        with patch.object(atomic.ctypes, 'CDLL', return_value=object()):
            with self.assertRaises(OSError) as error:
                atomic.rename_noreplace(fd, 'stage', 'final')
            self.assertEqual(error.exception.errno, errno.ENOSYS)
        for bad in ('', '..', '../final', 'final/other', 'final\x00'):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                atomic.rename_noreplace(fd, 'stage', bad)
        self.assertEqual((self.root/'stage').read_bytes(), b'data')
        self.assertFalse((self.root/'final').exists())

    def test_journal_interruption_and_retry(self):
        path = self.root/'native'
        with DurableStore.create(path, INITIAL) as native:
            native.transition('S01', Transition.PREPARAR, context(native, Transition.PREPARAR))
            native.publish(expected_generation=0, reference='GEN-1', event='PUB-1')
            before = native.head_sha256
        def interrupt(point):
            if point == 'journal:installed':
                raise OSError('TEST_BEFORE_HEAD')
        with reopen(path, expected_head=before, fault=interrupt) as native:
            with self.assertRaisesRegex(OSError, 'TEST_BEFORE_HEAD'):
                reserve(native)
        for entry in (path/'journal').glob('*.json'):
            self.assertEqual(entry.stat().st_nlink, 1)
        with reopen(path, expected_head=before) as native:
            self.assertEqual(native.state.pending_attempts, ())
            reserve(native)
            head = native.head_sha256
        with reopen(path, expected_head=head) as native:
            self.assertEqual(native.state.pending_attempts, ('ATT-1',))
            self.assertEqual(len(native.state.attempts), 1)

    def test_generation_interruption_and_retry(self):
        path = self.root/'native'
        with DurableStore.create(path, INITIAL) as native:
            native.transition('S01', Transition.PREPARAR, context(native, Transition.PREPARAR))
            before = native.head_sha256
        def interrupt(point):
            if point == 'generations:installed':
                raise OSError('TEST_BEFORE_JOURNAL')
        args = dict(expected_generation=0, reference='GEN-1', event='PUB-1')
        with reopen(path, expected_head=before, fault=interrupt) as native:
            with self.assertRaisesRegex(OSError, 'TEST_BEFORE_JOURNAL'):
                native.publish(**args)
        for entry in (path/'generations').glob('*.json'):
            self.assertEqual(entry.stat().st_nlink, 1)
        with reopen(path, expected_head=before) as native:
            self.assertEqual(native.state.confirmed.generation, 0)
            native.publish(**args)
            head = native.head_sha256
        with reopen(path, expected_head=head) as native:
            self.assertEqual(native.state.confirmed.generation, 1)

    def test_snapshot_collision_at_syscall(self):
        path = self.root/'archive'
        with archival.AnalyticalArchive(path, create=True) as archive:
            old = store(archive, candidate())
        new = candidate(19)
        pin = expected_snapshot(new)
        observed = []
        def collide(fd, src, dst):
            target = path/dst
            target.mkdir(mode=0o700)
            observed.append(target.stat().st_ino)
            return atomic.rename_noreplace(fd, src, dst)
        with archival.AnalyticalArchive(path) as archive:
            with patch.object(archival, 'rename_noreplace', side_effect=collide):
                with self.assertRaisesRegex(StorageError, 'archive_conflict'):
                    store(archive, new)
        self.assertEqual((path/pin).stat().st_ino, observed[0])
        self.assertEqual(list((path/pin).iterdir()), [])
        self.assertTrue(list(path.glob('.pending-*')))
        with archival.AnalyticalArchive(path) as archive:
            self.assertEqual(archive.load(old).snapshot_sha256, old)

    def test_model_marker_collision_at_syscall(self):
        path = self.root/'archive'
        body = {'format':'ardrec-model-batch-commit-1', 'operational_publication':False,
                'confirmed_rf':None, 'p8':'NO-GO'}
        pin = archival.digest(canonical(body))
        def collide(fd, src, dst):
            (path/dst).write_bytes(b'competing')
            (path/dst).chmod(0o400)
            return atomic.rename_noreplace(fd, src, dst)
        with archival.AnalyticalArchive(path, create=True) as archive:
            with patch.object(archival, 'rename_noreplace', side_effect=collide):
                with self.assertRaisesRegex(StorageError, 'model_commit_conflict'):
                    archive.store_model_commit(body, pin)
        self.assertEqual((path/(pin+'.json')).read_bytes(), b'competing')
        self.assertTrue(list(path.glob('.pending-model-commit-*')))


if __name__ == '__main__':
    unittest.main(verbosity=2)

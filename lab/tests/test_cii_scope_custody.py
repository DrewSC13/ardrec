"""Ephemeral signed scopes and private directory readback; no service dispatch."""
from pathlib import Path
from tempfile import TemporaryDirectory
import os
import unittest
from unittest.mock import patch

from ardrec.coordination import dev_case_scope as scope
import test_cii_dev_case_scope as signing


def write_private(path, raw):
    with path.open('xb') as stream:
        stream.write(raw)
    path.chmod(0o600)


def custody(sign, parent):
    root = parent/'custody'
    root.mkdir(mode=0o700)
    write_private(root/'trust.json', sign.trust_raw)
    write_private(root/'authorization.json', sign.auth_raw)
    for i,raw in enumerate(sign.rev_raws,1):
        write_private(root/f'revocation-{i:06d}.json',raw)
    pins={k:v for k,v in sign.inputs().items() if k.startswith('expected_')}
    return root,pins


class ScopeCustodyTests(unittest.TestCase):
    def prepare(self):
        sign=signing.CaseScopeTests();sign.setUp();self.addCleanup(sign.doCleanups)
        sign.append_rev()
        tmp=TemporaryDirectory(prefix='ardrec-cii-custody-');self.addCleanup(tmp.cleanup)
        root,pins=custody(sign,Path(tmp.name))
        return sign,root,pins

    def test_exact_chain_and_signed_replay(self):
        sign,root,pins=self.prepare()
        first=scope.custody_snapshot(root,**pins)
        self.assertEqual(first,scope.custody_snapshot(root,**pins))
        self.assertEqual(first['signed_scope'],sign.inputs())
        self.assertEqual(len(first['inventory']),4)
        result=scope.review(**first['signed_scope'],context=sign.ctx,now=sign.now,monotonic_ns=sign.mono)
        self.assertTrue(result['signed_scope_matches']);self.assertFalse(result['operational_authorization_verified'])

    def test_appended_revocation_rejects_old_pin(self):
        sign,root,pins=self.prepare();sign.append_rev(revoked=True)
        write_private(root/'revocation-000003.json',sign.rev_raws[-1])
        with self.assertRaisesRegex(ValueError,'CUSTODY_REVOCATION_HEAD'):
            scope.custody_snapshot(root,**pins)
        pins['expected_revocation_sha256']=scope.sha(sign.rev_raws[-1])
        current=scope.custody_snapshot(root,**pins)
        with self.assertRaisesRegex(ValueError,'REVOKED'):
            scope.review(**current['signed_scope'],context=sign.ctx,now=sign.now,monotonic_ns=sign.mono)

    def test_missing_sequence_and_unexpected_file(self):
        sign,root,pins=self.prepare();(root/'revocation-000001.json').unlink()
        with self.assertRaisesRegex(ValueError,'CUSTODY_INVENTORY'):
            scope.custody_snapshot(root,**pins)
        write_private(root/'revocation-000001.json',sign.rev_raws[0]);write_private(root/'extra.json',b'{}')
        with self.assertRaisesRegex(ValueError,'CUSTODY_INVENTORY'):
            scope.custody_snapshot(root,**pins)

    def test_root_and_file_permissions_links_and_wrong_pin(self):
        sign,root,pins=self.prepare();target=root/'trust.json';target.chmod(0o644)
        with self.assertRaisesRegex(ValueError,'CUSTODY_FILE_METADATA'):
            scope.custody_snapshot(root,**pins)
        target.chmod(0o600);root.chmod(0o755)
        with self.assertRaisesRegex(ValueError,'CUSTODY_PRIVATE_ROOT'):
            scope.custody_snapshot(root,**pins)
        root.chmod(0o700);alias=root.parent/'alias';alias.symlink_to(root,target_is_directory=True)
        with self.assertRaises(OSError):scope.custody_snapshot(alias,**pins)
        link=root.parent/'hardlink';os.link(target,link)
        with self.assertRaisesRegex(ValueError,'CUSTODY_FILE_METADATA'):
            scope.custody_snapshot(root,**pins)
        link.unlink();target.unlink();target.symlink_to(root/'authorization.json')
        with self.assertRaises(OSError):scope.custody_snapshot(root,**pins)
        target.unlink();write_private(target,sign.trust_raw)
        with self.assertRaisesRegex(ValueError,'CUSTODY_DOCUMENT_PIN'):
            scope.custody_snapshot(root,**(pins|{'expected_trust_sha256':'0'*64}))

    def test_directory_replacement_during_read(self):
        sign,root,pins=self.prepare();original=scope._open_custody
        count=0
        def replaced(path):
            nonlocal count
            count+=1
            if count==2:
                root.rename(root.with_name('original'))
                new,_=custody(sign,root.parent)
                self.assertEqual(new,root)
            return original(path)
        with patch.object(scope,'_open_custody',side_effect=replaced),self.assertRaisesRegex(ValueError,'CUSTODY_PATH_DRIFT'):
            scope.custody_snapshot(root,**pins)

"""A10 explicit recovery successor; local fixtures only, no dispatch."""
from contextlib import redirect_stdout, redirect_stderr
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
import hashlib
import os
from unittest.mock import patch
import unittest
from ardrec.analytics.exact_preview import canonical, digest
from ardrec.coordination import native_dev_query as native
from ardrec.reconciliation import fail_query
from test_reconciliation import query
from test_persistence import reserve
import test_al06_retained_cycle as retained


class RecoverySuccessorTests(unittest.TestCase):
    def fixture(self, exhausted=True):
        f=retained.RetainedCycleTests(); self.addCleanup(f.doCleanups)
        def pending(s):
            reserve(s)
            raw=query(s,limit=1)
            if exhausted:
                fail_query(s,raw,failure='TIMEOUT')
        with patch.object(retained,'reserve',side_effect=pending):
            root,path,pin,inventory,*_ = f.fixture('pending')
        report=native.query(root,path,pin,include_cycle=True)
        return root,path,pin,inventory,report

    def destination(self):
        tmp=TemporaryDirectory();self.addCleanup(tmp.cleanup)
        return Path(tmp.name)/'successor'

    def call(self,f,dest,checkpoint=None):
        if checkpoint is None:
            checkpoint=f[4]['analytical_cycle']['a5_recovery']['reconciliation']['sha256']
        return native.advance_retained_recovery(*f[:3],dest,expected_checkpoint=checkpoint)

    def check_source(self,f):
        self.assertEqual(native.scan(f[0]),f[3])
        self.assertEqual(hashlib.sha256(f[1].read_bytes()).hexdigest(),f[2])

    def test_cli_successor_and_independent_recovery(self):
        f=self.fixture();dest=self.destination()
        checkpoint=f[4]['analytical_cycle']['a5_recovery']['reconciliation']['sha256']
        with redirect_stdout(StringIO()) as out:
            rc=native.main(['--root',str(f[0]),'--bundle',str(f[1]),'--sha256',f[2],
                            '--avanzar-recuperacion',str(dest),'--checkpoint-sha256',checkpoint])
        self.assertEqual(rc,0)
        r=native.parse(out.getvalue().encode().strip())
        self.assertEqual(r['sha256'],digest({k:v for k,v in r.items() if k!='sha256'}))
        self.assertEqual((dest/'recovery-receipt.json').read_bytes(),canonical(r))
        successor=native.query(dest,dest/'bundle.json',r['bundle_sha256'],include_cycle=True)
        self.assertEqual(successor['sha256'],r['successor_report_sha256'])
        self.assertEqual(successor['recovery_action'],'INVOCATION_ENDED')
        self.assertEqual(successor['generation'],f[4]['generation'])
        self.assertEqual(successor['snapshot_sha256'],f[4]['snapshot_sha256'])
        self.assertEqual(successor['pending_attempts'],f[4]['pending_attempts'])
        self.assertFalse(successor['operational_dispatch']);self.assertIsNone(successor['confirmed_rf'])
        self.check_source(f)
        with self.assertRaisesRegex(ValueError,'A10_RECOVERY_DESTINATION_EXISTS'):
            self.call(f,dest)

    def test_wrong_pin_and_open_query_no_destination(self):
        f=self.fixture(False);dest=self.destination()
        with self.assertRaisesRegex(ValueError,'A10_RECOVERY_CHECKPOINT_PIN'):
            self.call(f,dest,checkpoint='0'*64)
        with self.assertRaisesRegex(ValueError,'A10_RECOVERY_NOT_EXHAUSTED'):
            self.call(f,dest)
        self.assertFalse(dest.exists());self.check_source(f)

    def test_failure_before_marker_preserves_original(self):
        f=self.fixture();dest=self.destination();original=native._install_bundle_marker
        def fail(src,dst,*args,**kwargs):
            if str(dst)==str(dest/'bundle.json'):
                raise OSError('fixture marker failure')
            return original(src,dst,*args,**kwargs)
        with patch.object(native,'_install_bundle_marker',side_effect=fail):
            with self.assertRaises(OSError): self.call(f,dest)
        self.assertFalse((dest/'bundle.json').exists())
        self.assertTrue((dest/'bundle.pending.json').is_file())
        self.check_source(f)

    def test_nested_destination_and_unpaired_cli_arguments(self):
        f=self.fixture();dest=f[0]/'invalid'
        with self.assertRaisesRegex(ValueError,'A10_RECOVERY_DESTINATION'):
            self.call(f,dest)
        self.assertFalse(dest.exists())
        with redirect_stderr(StringIO()):
            self.assertEqual(native.main(['--root',str(f[0]),'--bundle',str(f[1]),'--sha256',f[2],
                                          '--json','--checkpoint-sha256','0'*64]),2)
        self.check_source(f)

    def test_copy_corruption_denied_before_action(self):
        f=self.fixture();dest=self.destination();original=native.scan
        def corrupt(root, target=None):
            result=original(root,target)
            if target==dest:
                (dest/native.DIRS[2]/'foreign.bin').write_bytes(b'fixture foreign bytes')
            return result
        with patch.object(native,'scan',side_effect=corrupt):
            with self.assertRaisesRegex(ValueError,'A10_RECOVERY_COPY_INVENTORY'):
                self.call(f,dest)
        self.assertFalse((dest/'bundle.json').exists());self.check_source(f)

    def test_lost_ack_can_read_final_successor(self):
        f=self.fixture();dest=self.destination();original=native.read_private
        def fail(path,*args,**kwargs):
            if path==dest/'bundle.json':
                raise OSError('fixture acknowledgement lost')
            return original(path,*args,**kwargs)
        with patch.object(native,'read_private',side_effect=fail):
            with self.assertRaises(OSError): self.call(f,dest)
        r=native.parse((dest/'recovery-receipt.json').read_bytes())
        successor=native.query(dest,dest/'bundle.json',r['bundle_sha256'],include_cycle=True)
        self.assertEqual(successor['sha256'],r['successor_report_sha256'])
        self.assertEqual(successor['recovery_action'],'INVOCATION_ENDED')
        self.check_source(f)

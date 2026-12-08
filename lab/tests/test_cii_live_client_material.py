"""Real benign child, synthetic typed catalogue substitution ONLY in a test."""
from copy import deepcopy
from pathlib import Path
import os
import hashlib
import subprocess
import time
import unittest
from unittest.mock import patch

from ardrec.coordination import frozen_case_material as typed
from ardrec.coordination import live_client_identity as live
import test_cii_typed_case_material as fixtures


class LiveClientMaterialTests(unittest.TestCase):
    def prepare(self):
        f=fixtures.TypedCaseMaterialTests(); self.addCleanup(f.doCleanups)
        data=f.local(); root, policy, row, ctx, put=data
        exe=Path('/usr/bin/sleep').resolve(strict=True)
        proc=subprocess.Popen([str(exe),'30'], stdin=subprocess.DEVNULL,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        def stop():
            if proc.poll() is None: proc.terminate()
            proc.wait(timeout=5)
        self.addCleanup(stop)
        fd=os.pidfd_open(proc.pid); self.addCleanup(os.close,fd)
        now=time.monotonic_ns()
        guard=live.LocalClientBinding(pid=proc.pid,trusted_pidfd=fd,expected_path=str(exe),
            expected_sha256=hashlib.sha256(exe.read_bytes()).hexdigest(),issued_ns=now,
            expires_ns=now+20_000_000_000)
        self.addCleanup(guard.close)
        return f,data,exe,guard

    def test_real_child_rejected_by_unchanged_historical_catalogue(self):
        f,data,exe,guard=self.prepare(); root,policy,row,ctx,_=data
        expected=f.review(data)['sha256']
        with self.assertRaisesRegex(ValueError,'LIVE_IMAGE_MISMATCH'):
            typed.review_live_client(root,policy=policy,native_row=row,native_context=ctx,
                                     expected_review_sha256=expected,binding=guard)
        with self.assertRaisesRegex(live.IdentityError,'REVOKED'):guard.observe()

    def test_exact_local_binding_with_synthetic_catalogue_fixture(self):
        f,data,exe,guard=self.prepare(); root,policy,row,ctx,put=data
        slots,contracts=typed.catalogue(); contracts=deepcopy(contracts)
        contracts['SSH-T06-BASE']['candidate_binary']=str(exe)
        raw=exe.read_bytes(); ref=put(raw)
        version=put(typed.canonical({'schema':typed.VERSION,'scope':typed.SCOPE,
                    'absolute_path':str(exe),'executable_sha256':ref['sha256'],
                    'version_text':'benign test fixture, not SSH'}))
        f.change(data,'profile',lambda p:p.update(executable={'absolute_path':str(exe),
                    **ref,'version_record':version}))
        # Real process and bytes; artificial slot mapping is explicitly a fixture.
        with patch.object(typed,'catalogue',return_value=(slots,contracts)):
            expected=f.review(data)['sha256']
            result=typed.review_live_client(root,policy=policy,native_row=row,native_context=ctx,
                            expected_review_sha256=expected,binding=guard)
            self.assertEqual(result['material_review_sha256'],expected)
            self.assertEqual(result['before']['identity'],result['after']['identity'])
            self.assertEqual(result['identity'],ctx)
            self.assertFalse(result['actual_case_execution_accredited'])
            self.assertFalse(result['authorization_verified']);self.assertIsNone(result['confirmed_rf'])
            with self.assertRaisesRegex(ValueError,'LIVE_REVIEW_PIN'):
                typed.review_live_client(root,policy=policy,native_row=row,native_context=ctx,
                                     expected_review_sha256='0'*64,binding=guard)
        with self.assertRaisesRegex(live.IdentityError,'REVOKED'):guard.observe()

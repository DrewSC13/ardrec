"""Actual local benign child identity; never contact a service or authorize a case."""
import hashlib
import os
from pathlib import Path
import subprocess
import time
import unittest
from unittest.mock import patch

from ardrec.coordination import live_client_identity as live


class LiveClientIdentityTests(unittest.TestCase):
    def child(self):
        path = Path('/usr/bin/sleep').resolve(strict=True)
        proc = subprocess.Popen([str(path), '15'], stdin=subprocess.DEVNULL,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        def stop():
            if proc.poll() is None:
                proc.terminate()
            proc.wait(timeout=5)
        self.addCleanup(stop)
        fd = os.pidfd_open(proc.pid); self.addCleanup(os.close, fd)
        now = time.monotonic_ns()
        return proc, dict(pid=proc.pid, trusted_pidfd=fd, expected_path=str(path),
            expected_sha256=hashlib.sha256(path.read_bytes()).hexdigest(), issued_ns=now,
            expires_ns=now+10_000_000_000)

    def bind(self, args):
        guard = live.LocalClientBinding(**args); self.addCleanup(guard.close); return guard

    def test_real_image_and_pidfd(self):
        proc, args = self.child(); guard = self.bind(args)
        result = guard.observe(); self.assertEqual(result['identity']['pid'],proc.pid)
        self.assertEqual(result['identity']['executable']['sha256'],args['expected_sha256'])
        self.assertEqual(result['identity']['parent_pid'],os.getpid())
        self.assertEqual(result['sha256'],live.digest({k:v for k,v in result.items() if k!='sha256'}))
        self.assertFalse(result['authorization_verified']); self.assertFalse(result['continuous_identity_accredited'])
        self.assertIsNone(result['confirmed_rf'])
        self.assertEqual(result['identity'],guard.observe()['identity'])

    def test_crossed_pidfd_and_wrong_executable(self):
        _, a = self.child(); _, b = self.child()
        for override, error in (({'trusted_pidfd':b['trusted_pidfd']},'PIDFD'),
                                ({'expected_sha256':'0'*64},'EXECUTABLE_PIN'),
                                ({'expected_path':'/usr/bin/false'},'EXECUTABLE_PATH')):
            with self.subTest(error=error), self.assertRaisesRegex(live.IdentityError,error):
                live.LocalClientBinding(**(a|override))

    def test_dead_child_and_revocation(self):
        proc, args = self.child(); guard=self.bind(args)
        proc.terminate(); proc.wait(timeout=5)
        with self.assertRaisesRegex(live.IdentityError,'DEAD'): guard.observe()
        with self.assertRaisesRegex(live.IdentityError,'REVOKED'): guard.observe()
        _, args = self.child(); guard=self.bind(args); guard.revoke()
        with self.assertRaisesRegex(live.IdentityError,'REVOKED'): guard.observe()

    def test_expiry_and_untrusted_window(self):
        _, args = self.child(); guard=self.bind(args)
        with patch.object(live.time,'monotonic_ns',return_value=args['expires_ns']):
            with self.assertRaisesRegex(live.IdentityError,'EXPIRED'): guard.observe()
        with self.assertRaisesRegex(live.IdentityError,'WINDOW'):
            live.LocalClientBinding(**(args|{'expires_ns':args['issued_ns']+live.MAX_NS+1}))

    def test_drift_revokes_binding(self):
        _, args=self.child(); guard=self.bind(args)
        original=live.process(args['pid']); modified={**original,'start_ticks':original['start_ticks']+1}
        with patch.object(live,'process',side_effect=[original,modified]):
            with self.assertRaisesRegex(live.IdentityError,'PROCESS_DRIFT'): guard.observe()
        with self.assertRaisesRegex(live.IdentityError,'REVOKED'): guard.observe()

"""AL-07 real local kernel observations, no service execution."""
from copy import deepcopy
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from ardrec import live_peer as engine
from ardrec.peer_identity import PeerError
from ardrec.reconciliation import inspect_recovery
from ardrec.reconciliation_transport import ExchangeError, exchange_verified_query
from ardrec.transport import read_frame
import test_reconciliation_transport as fixtures
import test_reconciliation as replies


class LivePeerTests(unittest.TestCase):
    def pair(self):
        c, p = socket.socketpair()
        self.addCleanup(c.close); self.addCleanup(p.close)
        c.settimeout(3); p.settimeout(3)
        return c,p

    def policy(self, c, pfd, pid=None, fixture=None):
        pid = os.getpid() if pid is None else pid
        fd = os.pidfd_open(pid); self.addCleanup(os.close,fd)
        now = time.monotonic_ns()
        d = {'schema':engine.SCHEMA, **engine.measure_process(pid,pfd),
             'local_socket':engine._pair(os.fstat(c.fileno())), 'issued_ns':now,
             'expires_ns':now+30_000_000_000, 'record_id':'REG-1','execution_id':'EXE-1',
             'configuration_sha256':'a'*64,'head_sha256':'b'*64,'request_sha256':'c'*64,'query_sha256':'d'*64}
        if fixture is not None:
            s=fixture.store; d.update(record_id=s.state.confirmed.record_id,execution_id=s.state.execution_id,
                configuration_sha256=s.state.confirmed.configuration_sha256,head_sha256=s.head_sha256,
                request_sha256=engine.digest(s.state.attempts[0].request),query_sha256=engine.digest(fixture.raw))
        return d,fd

    def guard(self, c, d, fd, pin=None):
        g = engine.LivePeerGuard(c,policy=d,expected_policy_sha256=engine.digest(engine.canonical(d)) if pin is None else pin, trusted_pidfd=fd)
        self.addCleanup(g.close); return g

    def prepare(self):
        c,p=self.pair(); d,fd=self.policy(c,p.fileno()); return c,p,d,fd

    def test_real_kernel_peer(self):
        c,p,d,fd=self.prepare();g=self.guard(c,d,fd);g.check(c)
        self.assertEqual(g.expected_peer.pid,os.getpid())
        p.sendall(b'x');g.check(c);self.assertEqual(c.recv(1),b'x')

    def test_wrong_policy_pin(self):
        c,p,d,fd=self.prepare()
        with self.assertRaisesRegex(PeerError,'policy_pin'):self.guard(c,d,fd,'0'*64)

    def test_wrong_executable(self):
        c,p,d,fd=self.prepare();d['executable_sha256']='0'*64
        with self.assertRaisesRegex(PeerError,'process_changed'):self.guard(c,d,fd)

    def test_wrong_start_ticks(self):
        c,p,d,fd=self.prepare();d['start_ticks']+=1
        with self.assertRaisesRegex(PeerError,'process_changed'):self.guard(c,d,fd)

    def test_wrong_namespace(self):
        c,p,d,fd=self.prepare();d['namespaces']['mnt']='mnt:[1]'
        with self.assertRaisesRegex(PeerError,'process_changed'):self.guard(c,d,fd)

    def test_wrong_uid(self):
        c,p,d,fd=self.prepare();d['uid']^=1
        with self.assertRaisesRegex(PeerError,'single_user'):self.guard(c,d,fd)

    def test_revoked(self):
        c,p,d,fd=self.prepare();g=self.guard(c,d,fd);g.revoke()
        with self.assertRaisesRegex(PeerError,'revoked'):g.check(c)

    def test_expired(self):
        c,p,d,fd=self.prepare();d['issued_ns']=time.monotonic_ns()-2000;d['expires_ns']=d['issued_ns']+1
        with self.assertRaisesRegex(PeerError,'expired'):self.guard(c,d,fd)

    def test_socket_substitution(self):
        c,p,d,fd=self.prepare();g=self.guard(c,d,fd);other,_=self.pair()
        with self.assertRaisesRegex(PeerError,'local_socket_changed'):g.check(other)

    def test_remote_descriptor_lost(self):
        c,p,d,fd=self.prepare();g=self.guard(c,d,fd);p.close()
        with self.assertRaises(PeerError):g.check(c)

    def test_remote_descriptor_replaced(self):
        c,p,d,fd=self.prepare();g=self.guard(c,d,fd);old=p.fileno();other,end=self.pair()
        os.dup2(other.fileno(),old)
        with self.assertRaisesRegex(PeerError,'process_changed'):g.check(c)

    def test_kernel_unavailable_no_fallback(self):
        c,p,d,fd=self.prepare()
        with patch.object(engine,'_peer_pidfd',side_effect=OSError('unsupported')):
            with self.assertRaisesRegex(PeerError,'observation_unavailable'):self.guard(c,d,fd)

    def test_untrusted_pidfd(self):
        c,p,d,fd=self.prepare()
        with open('/dev/null','rb') as wrong,self.assertRaises(PeerError):self.guard(c,d,wrong.fileno())

    def test_one_use(self):
        c,p,d,fd=self.prepare();g=self.guard(c,d,fd);g.begin(c)
        with self.assertRaisesRegex(PeerError,'guard_reused'):g.begin(c)

    def test_real_connected_child_exit(self):
        with tempfile.TemporaryDirectory() as td,socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as listener:
            path=str(Path(td)/'s');listener.bind(path);listener.listen(1);listener.settimeout(5)
            code='import socket,sys; s=socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); s.sendall(bytes([s.fileno()])); s.recv(1)'
            child=subprocess.Popen([sys.executable,'-I','-B','-c',code,path],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
            try:
                c,_=listener.accept()
                with c:
                    c.settimeout(5); number=c.recv(1)[0]
                    d,fd=self.policy(c,number,child.pid);g=self.guard(c,d,fd);g.check(c)
                    c.sendall(b'x'); child.communicate(timeout=5);self.assertEqual(child.returncode,0)
                    with self.assertRaises(PeerError):g.check(c)
            finally:
                if child.poll() is None:child.kill()
                child.communicate(timeout=5)

    def fixture(self):
        f=fixtures.ReconciliationTransportTests(); f.setUp();self.addCleanup(f.doCleanups);return f

    def test_revoked_before_store_access(self):
        c,p,d,fd=self.prepare();g=self.guard(c,d,fd);g.revoke()
        with self.assertRaisesRegex(ExchangeError,'revoked'):exchange_verified_query(object(),c,live_peer=g)
        self.assertEqual(p.recv(1),b'')

    def test_context_rejections_preserve_native_journal(self):
        f=self.fixture(); before=f.store.head_sha256
        for key in ('configuration_sha256','head_sha256','request_sha256','query_sha256','record_id','execution_id'):
            with self.subTest(key=key):
                c,p=self.pair();d,fd=self.policy(c,p.fileno(),fixture=f)
                d[key]='0'*64 if key.endswith('sha256') else 'OTHER'
                g=self.guard(c,d,fd)
                with self.assertRaises(ExchangeError):exchange_verified_query(f.store,c,live_peer=g)
                self.assertEqual(p.recv(1),b'');self.assertEqual(f.store.head_sha256,before)
                self.assertEqual(inspect_recovery(f.store).open_query,f.raw)

    def exchange(self, revoked=False):
        f=self.fixture();c,p=self.pair();d,fd=self.policy(c,p.fileno(),fixture=f);g=self.guard(c,d,fd)
        response,result=replies.reply(f.raw); before=f.store.head_sha256
        done=threading.Event(); failures=[]
        def server():
            try:
                with p.makefile('rb',buffering=0) as stream:
                    self.assertEqual(read_frame(stream).encode(),f.raw);self.assertEqual(stream.read(1),b'')
                p.sendall(fixtures.frame(response)+fixtures.frame(result))
                if revoked:g.revoke()
                p.shutdown(socket.SHUT_WR);done.wait(5)
            except BaseException as exc:failures.append(exc)
        thread=threading.Thread(target=server);thread.start()
        try:
            if revoked:
                with self.assertRaisesRegex(ExchangeError,'revoked'):exchange_verified_query(f.store,c,live_peer=g)
                self.assertEqual(f.store.head_sha256,before);self.assertEqual(inspect_recovery(f.store).open_query,f.raw)
            else:
                r=exchange_verified_query(f.store,c,live_peer=g)
                self.assertEqual(r.action,'READY_FOR_VALIDATION');self.assertEqual(r.result,result)
                self.assertFalse(r.new_execution_authorized);self.assertEqual(f.store.state.confirmed.generation,1)
        finally:
            done.set();thread.join(5);self.assertFalse(thread.is_alive())
            if failures:raise failures[0]

    def test_real_reconciliation_positive(self):self.exchange()
    def test_revocation_before_durable_completion(self):self.exchange(revoked=True)

    def test_strict_entry_requires_guard(self):
        c,p=self.pair()
        with self.assertRaisesRegex(ExchangeError,'live_peer_required'):exchange_verified_query(object(),c,live_peer=None)
        self.assertEqual(p.recv(1),b'')

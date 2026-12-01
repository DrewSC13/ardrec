"""AL-07: local Linux live-peer guard for reconciliation, not dispatch authority.

The policy and original pidfd MUST come from a trusted local supervisor, not
from the peer or an untrusted restored file. Same-UID hostile code and socket
transfer while the original owner remains alive are not excluded by this guard.
"""
from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import platform
import select
import socket
import stat
import struct
import sys
import time
from threading import Event

from ardrec.peer_identity import PeerIdentity, PeerError, authenticate_peer

SCHEMA = 'ardrec-al07-live-peer-policy-1'
NS = ('user', 'pid', 'mnt', 'net', 'ipc', 'uts', 'cgroup', 'time')
MAX_NS = 60_000_000_000
MAX_EXE = 128 * 1024 * 1024
FIELDS = {'schema', 'pid', 'uid', 'gid', 'start_ticks', 'namespaces', 'executable_sha256',
          'remote_fd', 'remote_socket', 'local_socket', 'issued_ns', 'expires_ns',
          'record_id', 'execution_id', 'configuration_sha256', 'head_sha256',
          'request_sha256', 'query_sha256'}


def need(ok, code):
    if not ok:
        raise PeerError('al07_' + code)


def canonical(doc):
    return json.dumps(doc, sort_keys=True, separators=(',', ':'), ensure_ascii=True,
                      allow_nan=False).encode('ascii')


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def pin(value):
    need(type(value) is str and len(value) == 64 and all(c in '0123456789abcdef' for c in value), 'pin_invalid')


def _pair(st):
    return [st.st_dev, st.st_ino]


def _alive(fd, pid):
    p = select.poll(); p.register(fd, select.POLLIN | select.POLLHUP | select.POLLERR | select.POLLNVAL)
    need(not p.poll(0), 'process_dead')
    info = Path(f'/proc/self/fdinfo/{fd}').read_text().splitlines()
    need([x.split()[1] for x in info if x.startswith('Pid:')] == [str(pid)], 'pidfd_identity')
    need(not p.poll(0), 'process_dead')


def _peer_pidfd(connection):
    need(sys.platform == 'linux' and hasattr(os, 'pidfd_open'), 'platform_unsupported')
    option = getattr(socket, 'SO_PEERPIDFD', None)
    # Linux x86-64 UAPI asm-generic/socket.h; no guessed option on other ABIs.
    if option is None and platform.machine() == 'x86_64':
        option = 77
    need(option is not None, 'peerpidfd_unsupported')
    raw = connection.getsockopt(socket.SOL_SOCKET, option, struct.calcsize('=i'))
    need(len(raw) == struct.calcsize('=i'), 'peerpidfd_invalid')
    fd = struct.unpack('=i', raw)[0]
    need(fd >= 0, 'peerpidfd_invalid')
    try:
        os.set_inheritable(fd, False)
        return fd
    except BaseException:
        os.close(fd)
        raise


def _exe_hash(path):
    with path.open('rb') as stream:
        before = os.fstat(stream.fileno())
        need(stat.S_ISREG(before.st_mode) and 0 < before.st_size <= MAX_EXE and
             before.st_uid in (0, os.geteuid()) and not before.st_mode & 0o022,
             'executable_permissions')
        h = hashlib.sha256(); total = 0
        while chunk := stream.read(1024 * 1024):
            total += len(chunk); need(total <= MAX_EXE, 'executable_size'); h.update(chunk)
        after = os.fstat(stream.fileno())
        identity = lambda s: (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns, s.st_mode, s.st_uid)
        need(total == before.st_size and identity(before) == identity(after) == identity(path.stat()), 'executable_changed')
        return h.hexdigest()


def _namespace(root, name):
    try:
        return os.readlink(root/'ns'/name)
    except FileNotFoundError:
        # Older kernels/isolated CI may expose no time namespace. Explicitly
        # preserve absence only if also absent for the observing process.
        if name == 'time' and not os.path.lexists('/proc/self/ns/time'):
            return None
        raise


def measure_process(pid, remote_fd):
    """Kernel observations for a trusted supervisor; not proof of authorization."""
    need(type(pid) is int and 0 < pid < 2**31 and type(remote_fd) is int and 0 <= remote_fd < 2**31, 'process_input')
    root = Path('/proc') / str(pid)
    line = (root/'stat').read_text()
    # comm can contain spaces and parentheses; field 22 is index 19 after comm.
    fields = line.rsplit(')', 1)[1].split()
    need(fields[0] not in ('Z', 'X', 'x'), 'process_dead')
    status = dict(x.split(':', 1) for x in (root/'status').read_text().splitlines() if ':' in x)
    uids, gids = [int(x) for x in status['Uid'].split()], [int(x) for x in status['Gid'].split()]
    need(len(uids) == len(gids) == 4 and len(set(uids)) == len(set(gids)) == 1, 'credential_transition')
    ns = {name: _namespace(root, name) for name in NS}
    remote = (root/'fd'/str(remote_fd)).stat()
    need(stat.S_ISSOCK(remote.st_mode), 'remote_fd_not_socket')
    return {'pid':pid, 'uid':uids[0], 'gid':gids[0], 'start_ticks':int(fields[19]),
            'namespaces':ns, 'executable_sha256':_exe_hash(root/'exe'),
            'remote_fd':remote_fd, 'remote_socket':_pair(remote)}


def _validate(doc, expected_sha256):
    pin(expected_sha256)
    need(type(doc) is dict and set(doc) == FIELDS and doc['schema'] == SCHEMA, 'policy_schema')
    need(digest(canonical(doc)) == expected_sha256, 'policy_pin')
    peer = PeerIdentity(doc['pid'], doc['uid'], doc['gid'])
    need(peer.uid == os.getuid() == os.geteuid() and peer.gid == os.getgid() == os.getegid(), 'single_user')
    for key in ('executable_sha256','configuration_sha256','head_sha256','request_sha256','query_sha256'):
        pin(doc[key])
    for key in ('start_ticks','remote_fd','issued_ns','expires_ns'):
        need(type(doc[key]) is int and 0 <= doc[key] < 2**63, 'policy_integer')
    need(doc['start_ticks'] > 0 and doc['remote_fd'] < 2**31, 'policy_integer')
    need(0 < doc['expires_ns'] - doc['issued_ns'] <= MAX_NS, 'policy_duration')
    for key in ('local_socket','remote_socket'):
        need(type(doc[key]) is list and len(doc[key]) == 2 and all(type(x) is int and x > 0 for x in doc[key]), 'socket_identity')
    need(doc['local_socket'] != doc['remote_socket'], 'socket_identity')
    need(type(doc['namespaces']) is dict and set(doc['namespaces']) == set(NS) and
         all((k == 'time' and v is None and not os.path.lexists('/proc/self/ns/time')) or
             (type(v) is str and v.startswith(k+':[') and v.endswith(']') and v[len(k)+2:-1].isdigit())
             for k,v in doc['namespaces'].items()), 'namespace_schema')
    for key in ('user','pid'):
        need(doc['namespaces'][key] == os.readlink('/proc/self/ns/'+key), 'namespace_local')
    for key in ('record_id','execution_id'):
        need(type(doc[key]) is str and 0 < len(doc[key]) <= 128, 'context_identity')
    return peer


class LivePeerGuard:
    """Own duplicated trusted pidfd. One consultation only, no execution authority."""
    def __init__(self, connection, *, policy, expected_policy_sha256, trusted_pidfd, local_snapshot=None):
        self._policy = canonical(deepcopy(policy))
        self._pin = expected_policy_sha256
        self._revoked = Event()
        self._used = False
        self._fd = None
        self._local_snapshot = deepcopy(local_snapshot)
        try:
            self._peer = _validate(json.loads(self._policy), self._pin)
            need(type(trusted_pidfd) is int and trusted_pidfd >= 0, 'trusted_pidfd_required')
            self._fd = os.dup(trusted_pidfd)
            self.check(connection)
        except (OSError, KeyError, IndexError, TypeError, ValueError) as exc:
            self.close()
            if isinstance(exc, PeerError): raise
            raise PeerError('al07_observation_unavailable') from exc

    @property
    def expected_peer(self):
        return self._peer

    def revoke(self):
        self._revoked.set()

    def close(self):
        self.revoke()
        if self._fd is not None:
            os.close(self._fd); self._fd = None

    def __enter__(self): return self
    def __exit__(self, *args): self.close()

    def check(self, connection):
        try:
            d = json.loads(self._policy)
            need(self._fd is not None and not self._revoked.is_set(), 'revoked')
            need(d['issued_ns'] <= time.monotonic_ns() < d['expires_ns'], 'expired')
            if self._local_snapshot is not None:
                local = self._local_snapshot
                need(local['pid'] == os.getpid() and
                     measure_process(os.getpid(), local['remote_fd']) == local, 'local_supervisor_changed')
            authenticate_peer(connection, self._peer)
            need(_pair(os.fstat(connection.fileno())) == d['local_socket'], 'local_socket_changed')
            _alive(self._fd, self._peer.pid)
            fd = _peer_pidfd(connection)
            try:
                _alive(fd, self._peer.pid)
                # pidfs identity is required; no fallback to numeric PID alone.
                need(_pair(os.fstat(fd)) == _pair(os.fstat(self._fd)), 'pidfd_mismatch')
                actual = measure_process(self._peer.pid, d['remote_fd'])
                need(all(actual[k] == d[k] for k in actual), 'process_changed')
                _alive(fd, self._peer.pid); _alive(self._fd, self._peer.pid)
            finally:
                os.close(fd)
            need(not self._revoked.is_set() and time.monotonic_ns() < d['expires_ns'], 'expired_or_revoked')
        except (OSError, KeyError, IndexError, TypeError, ValueError) as exc:
            if isinstance(exc, PeerError): raise
            raise PeerError('al07_observation_unavailable') from exc

    def begin(self, connection):
        need(not self._used, 'guard_reused')
        self._used = True
        self.check(connection)

    def bind_query(self, connection, store, raw_query):
        # Check the exact pinned query and execution request, not peer-provided references.
        from ardrec.messages import decode_message
        self.check(connection)
        d = json.loads(self._policy)
        q = decode_message(raw_query)
        need(q['message_type'] == 'attempt_status_request' and q['scope'] == 'attempt' and
             q['simulation'] is False and digest(raw_query) == d['query_sha256'], 'query_context')
        need(q['record_id'] == d['record_id'] and q['execution_id'] == d['execution_id'] and
             store.state.confirmed.record_id == d['record_id'] and store.state.execution_id == d['execution_id'] and
             store.state.confirmed.configuration_sha256 == d['configuration_sha256'] and
             store.head_sha256 == d['head_sha256'], 'store_context')
        attempts = [a for a in store.state.attempts if a.identity['attempt_id'] == q['attempt_id']]
        need(len(attempts) == 1 and digest(attempts[0].request) == d['request_sha256'], 'request_context')
        r = attempts[0].identity
        need(all(r[k] == q[k] for k in ('record_id','execution_id','service_scenario_id','derived_case_id','attempt_id','correlation_id','decision_index','versions')) and
             r['message_id'] == q['payload']['request_reference'], 'request_binding')
        self.check(connection)

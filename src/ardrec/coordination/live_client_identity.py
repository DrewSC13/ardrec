"""AL-07 kernel observation of a supervisor's existing local child.

No launch, signal, network, privilege change or authorization. The original
pidfd and executable pin must be held by the supervisor, not supplied by the
child. A sampled image is not a continuous memory or execution attestation.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import select
import stat
import time
from threading import RLock

SCHEMA = 'ardrec-al07-local-client-observation-1'
SCOPE = 'LOCAL_CHILD_IMAGE_OBSERVATION_ONLY'
MAX_NS = 60_000_000_000
MAX_IMAGE = 16 * 1024 * 1024
NS = ('user', 'pid', 'mnt', 'net', 'ipc', 'uts', 'cgroup', 'time')


class IdentityError(ValueError):
    pass


def need(ok, code):
    if not ok:
        raise IdentityError('AL07_LIVE_CLIENT_' + code)


def pin(value):
    need(type(value) is str and re.fullmatch(r'[0-9a-f]{64}', value) is not None, 'PIN')
    return value


def digest(doc):
    return hashlib.sha256(json.dumps(doc, sort_keys=True, separators=(',', ':'),
        ensure_ascii=True, allow_nan=False).encode('ascii')).hexdigest()


def boot_id():
    value = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    need(re.fullmatch(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}', value) is not None, 'BOOT')
    return value


def alive(fd, pid):
    poll = select.poll()
    poll.register(fd, select.POLLIN | select.POLLHUP | select.POLLERR | select.POLLNVAL)
    need(not poll.poll(0), 'DEAD')
    lines = Path(f'/proc/self/fdinfo/{fd}').read_text().splitlines()
    need([line.split()[1] for line in lines if line.startswith('Pid:')] == [str(pid)], 'PIDFD')
    need(not poll.poll(0), 'DEAD')


def identity(st):
    return (st.st_dev, st.st_ino, st.st_uid, st.st_gid, st.st_mode,
            st.st_nlink, st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def process(pid):
    root = Path('/proc') / str(pid)
    fields = (root / 'stat').read_text().rsplit(')', 1)[1].split()
    need(fields[0] not in ('Z', 'X', 'x') and int(fields[1]) == os.getpid(), 'NOT_LIVE_CHILD')
    status = dict(line.split(':', 1) for line in (root / 'status').read_text().splitlines() if ':' in line)
    uid, gid = os.geteuid(), os.getegid()
    need(uid != 0 and os.getresuid() == (uid,)*3 and os.getresgid() == (gid,)*3, 'SUPERVISOR_CREDENTIALS')
    need([int(v) for v in status['Uid'].split()] == [uid]*4 and
         [int(v) for v in status['Gid'].split()] == [gid]*4, 'CHILD_CREDENTIALS')
    need(all(int(status[key].strip(), 16) == 0 for key in ('CapInh', 'CapPrm', 'CapEff', 'CapAmb')), 'CHILD_CAPABILITIES')
    namespaces = {}
    for name in NS:
        local = Path('/proc/self/ns') / name
        remote = root / 'ns' / name
        if name == 'time' and not os.path.lexists(local):
            need(not os.path.lexists(remote), 'NAMESPACE')
            namespaces[name] = None
        else:
            value = os.readlink(remote)
            need(value == os.readlink(local), 'NAMESPACE')
            namespaces[name] = value
    ticks = int(fields[19]); need(ticks > 0, 'START_TICKS')
    return {'pid': pid, 'parent_pid': os.getpid(), 'uid': uid, 'gid': gid,
            'start_ticks': ticks, 'namespaces': namespaces, 'boot_id': boot_id()}


def image(pid, expected_path, expected_sha256):
    path = Path(expected_path)
    proc = Path('/proc') / str(pid) / 'exe'
    need(path.is_absolute() and path.resolve(strict=True) == path and
         os.readlink(proc) == str(path), 'EXECUTABLE_PATH')
    with proc.open('rb') as stream:
        before = os.fstat(stream.fileno())
        need(stat.S_ISREG(before.st_mode) and before.st_uid in (0, os.geteuid()) and
             before.st_nlink == 1 and 0 < before.st_size <= MAX_IMAGE and
             not before.st_mode & (stat.S_ISUID | stat.S_ISGID | 0o022), 'EXECUTABLE_METADATA')
        h = hashlib.sha256(); total = 0
        while block := stream.read(65536):
            total += len(block); need(total <= MAX_IMAGE, 'EXECUTABLE_SIZE'); h.update(block)
        need(total == before.st_size and identity(before) == identity(os.fstat(stream.fileno()))
             == identity(proc.stat()) == identity(path.lstat()) and os.readlink(proc) == str(path), 'EXECUTABLE_DRIFT')
    need(h.hexdigest() == expected_sha256, 'EXECUTABLE_PIN')
    return {'absolute_path': str(path), 'sha256': h.hexdigest(), 'byte_count': total,
            'device': before.st_dev, 'inode': before.st_ino, 'mode': stat.S_IMODE(before.st_mode),
            'owner_uid': before.st_uid, 'owner_gid': before.st_gid,
            'mtime_ns': before.st_mtime_ns, 'ctime_ns': before.st_ctime_ns}


class LocalClientBinding:
    """Own a duplicate of the supervisor's original pidfd; fail closed on drift."""
    def __init__(self, *, pid, trusted_pidfd, expected_path, expected_sha256, issued_ns, expires_ns):
        need(type(pid) is int and 1 < pid < 2**31 and pid != os.getpid(), 'PID')
        need(type(trusted_pidfd) is int and trusted_pidfd >= 0, 'PIDFD')
        need(type(expected_path) is str and 0 < len(expected_path) <= 4096, 'EXECUTABLE_PATH')
        pin(expected_sha256)
        need(type(issued_ns) is type(expires_ns) is int and 0 <= issued_ns < expires_ns < 2**63
             and expires_ns-issued_ns <= MAX_NS, 'WINDOW')
        self._pid = pid; self._path = expected_path; self._pin = expected_sha256
        self._issued = issued_ns; self._expires = expires_ns
        self._owner = os.getpid(); self._lock = RLock(); self._fd = os.dup(trusted_pidfd)
        self._baseline = None; self._revoked = False
        try:
            self._baseline = self.observe()['identity']
        except BaseException:
            self.close(); raise

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def revoke(self):
        with self._lock:
            self._revoked = True

    def close(self):
        with self._lock:
            self._revoked = True
            if self._fd is not None:
                os.close(self._fd); self._fd = None

    def _window(self):
        now = time.monotonic_ns()
        need(self._owner == os.getpid() and not self._revoked and self._fd is not None, 'REVOKED_OR_OWNER')
        need(self._issued <= now < self._expires, 'EXPIRED')
        return now

    def observe(self):
        with self._lock:
            try:
                start = self._window()
                alive(self._fd, self._pid)
                before = process(self._pid)
                executable = image(self._pid, self._path, self._pin)
                after = process(self._pid)
                need(before == after, 'PROCESS_DRIFT')
                alive(self._fd, self._pid)
                end = self._window()
                observed = {**before, 'executable': executable}
                need(self._baseline is None or observed == self._baseline, 'PROCESS_DRIFT')
                result = {'schema': SCHEMA, 'scope': SCOPE, 'identity': observed,
                    'issued_ns': self._issued, 'expires_ns': self._expires,
                    'observation_bounds_ns': [start, end], 'pidfd_live_at_observation': True,
                    'local_executable_identity_observed': True, 'continuous_identity_accredited': False,
                    'technical_truth_accredited': False, 'physical_origin_accredited': False,
                    'authorization_verified': False, 'confirmed_rf': None,
                    'operational_dispatch': False, 'p8': 'NO-GO'}
                return {**result, 'sha256': digest(result)}
            except (OSError, ValueError, KeyError, IndexError, TypeError) as exc:
                self._revoked = True
                if isinstance(exc, IdentityError):
                    raise
                raise IdentityError('AL07_LIVE_CLIENT_OBSERVATION_UNAVAILABLE') from exc

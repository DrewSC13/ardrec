"""E3.7 candidate: generation custody protocol, SIMULATED backend only.

No native HEAD mutation, TPM access, operational authority or P8 admission.
The calling layer must supply a separately verified native HEAD observation.
"""
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import uuid

ZERO = '0' * 64
SCHEMA = 'ardrec-generation-custody-1'
MAX_BYTES = 16 * 1024 * 1024
MAX_EVENTS = 10_000
IDENTITY = ('record_id', 'execution_id', 'configuration_sha256')
FIELDS = set(IDENTITY) | {
    'sequence', 'operation', 'previous_head_sha256', 'new_head_sha256',
    'journal_sha256', 'generation_sha256', 'analytical_snapshot_sha256',
}


class CustodyError(ValueError):
    pass


def need(condition, code):
    if not condition:
        raise CustodyError(code)


def pin(value):
    need(type(value) is str and re.fullmatch('[0-9a-f]{64}', value) is not None,
         'INVALID_DIGEST')
    return value


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'),
                      ensure_ascii=True, allow_nan=False).encode('ascii')


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def validate_event(event):
    need(type(event) is dict and set(event) == FIELDS, 'INVALID_EVENT_FIELDS')
    for key in ('record_id', 'execution_id', 'operation'):
        need(type(event[key]) is str and re.fullmatch(
            '[A-Za-z0-9][A-Za-z0-9._:-]{0,127}', event[key]) is not None,
            'INVALID_IDENTIFIER')
    seq = event['sequence']
    need(type(seq) is int and 0 <= seq < MAX_EVENTS, 'INVALID_SEQUENCE')
    for key in ('configuration_sha256', 'new_head_sha256', 'journal_sha256',
                'generation_sha256'):
        pin(event[key])
    for key in ('previous_head_sha256', 'analytical_snapshot_sha256'):
        if event[key] is not None:
            pin(event[key])
    need((event['previous_head_sha256'] is None) == (seq == 0), 'INVALID_GENESIS')
    need(event['previous_head_sha256'] != event['new_head_sha256'], 'HEAD_UNCHANGED')
    return event


def event_digest(event):
    return digest(canonical({'schema': SCHEMA, 'event': validate_event(event)}))


def extended(previous, event):
    return digest(bytes.fromhex(pin(previous)) + bytes.fromhex(event_digest(event)))


def _decode(raw):
    def pairs(items):
        result = {}
        for k, v in items:
            need(k not in result, 'DUPLICATE_FIELD')
            result[k] = v
        return result
    try:
        value = json.loads(raw, object_pairs_hook=pairs)
        need(canonical(value) == raw, 'NONCANONICAL_RECORD')
        return value
    except (ValueError, TypeError, UnicodeError, RecursionError) as exc:
        raise CustodyError('INVALID_RECORD') from exc


class _PrivateDirectory:
    """Cooperative lock; no claim against a privileged filesystem adversary."""
    def __init__(self, path):
        self.path = Path(path)
        need(self.path.is_absolute(), 'ABSOLUTE_PATH_REQUIRED')

    @contextmanager
    def locked(self):
        # Require all path components to be directories, not symlinks.
        folder = os.open('/', os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        lock = None
        try:
            for part in self.path.parts[1:]:
                need(part not in ('.', '..'), 'INVALID_PATH')
                child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW |
                                os.O_CLOEXEC, dir_fd=folder)
                os.close(folder)
                folder = child
            info = os.fstat(folder)
            need(info.st_uid == os.geteuid() and info.st_mode & 0o077 == 0,
                 'DIRECTORY_NOT_PRIVATE')
            lock = os.open('LOCK', os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW |
                           os.O_NONBLOCK | os.O_CLOEXEC, 0o600, dir_fd=folder)
            self._regular(lock)
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise CustodyError('WRITER_BUSY') from exc
            yield folder
        finally:
            if lock is not None:
                os.close(lock)
            os.close(folder)

    @staticmethod
    def _regular(fd):
        s = os.fstat(fd)
        need(stat.S_ISREG(s.st_mode) and s.st_nlink == 1 and
             s.st_uid == os.geteuid() and s.st_mode & 0o077 == 0, 'INVALID_FILE')
        return s

    @classmethod
    def read(cls, folder, name):
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK |
                     os.O_CLOEXEC, dir_fd=folder)
        try:
            s = cls._regular(fd)
            need(s.st_size <= MAX_BYTES, 'RECORD_TOO_LARGE')
            raw = bytearray()
            while chunk := os.read(fd, 65536):
                raw.extend(chunk)
                need(len(raw) <= MAX_BYTES, 'RECORD_TOO_LARGE')
            end = cls._regular(fd)
            need((s.st_size, s.st_mtime_ns, s.st_ctime_ns) ==
                 (end.st_size, end.st_mtime_ns, end.st_ctime_ns) and
                 len(raw) == s.st_size, 'FILE_CHANGED')
            return _decode(bytes(raw))
        finally:
            os.close(fd)

    @classmethod
    def write(cls, folder, name, value, *, create=False):
        raw = canonical(value)
        need(len(raw) <= MAX_BYTES, 'RECORD_TOO_LARGE')
        tmp = '.pending-' + uuid.uuid4().hex
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW |
                     os.O_CLOEXEC, 0o600, dir_fd=folder)
        try:
            view = memoryview(raw)
            while view:
                n = os.write(fd, view)
                need(n > 0, 'WRITE_STALLED')
                view = view[n:]
            os.fsync(fd)
        finally:
            os.close(fd)
        if create:
            os.link(tmp, name, src_dir_fd=folder, dst_dir_fd=folder, follow_symlinks=False)
            os.unlink(tmp, dir_fd=folder)
        else:
            os.replace(tmp, name, src_dir_fd=folder, dst_dir_fd=folder)
        os.fsync(folder)


class SimulatedAnchor:
    """Persistent software stand-in, NOT a hardware anti-rollback boundary."""
    def __init__(self, path, *, fault=None):
        self.directory = _PrivateDirectory(path)
        self.fault = fault or (lambda _: None)

    def initialize(self):
        with self.directory.locked() as folder:
            self.directory.write(folder, 'anchor.json', {'schema': SCHEMA, 'digest': ZERO}, create=True)

    def _read(self, folder):
        value = self.directory.read(folder, 'anchor.json')
        need(type(value) is dict and set(value) == {'schema', 'digest'} and
             value['schema'] == SCHEMA, 'INVALID_ANCHOR')
        return pin(value['digest'])

    def read(self):
        with self.directory.locked() as folder:
            return self._read(folder)

    def compare_extend(self, previous, event):
        expected = extended(previous, event)
        with self.directory.locked() as folder:
            actual = self._read(folder)
            if actual == expected:
                return actual
            need(actual == previous, 'ANCHOR_DIVERGED')
            self.fault('before_extend')
            self.directory.write(folder, 'anchor.json', {'schema': SCHEMA, 'digest': expected})
            self.fault('after_extend_before_ack')
            return self._read(folder)


class SimulatedCustody:
    """Prepare -> extend -> native HEAD observation -> finalize.

    The native publication adapter is deliberately not implemented here.
    A supplied observation is not authentication. No dispatch is permitted.
    """
    def __init__(self, path, anchor):
        need(type(anchor) is SimulatedAnchor, 'SIMULATED_BACKEND_REQUIRED')
        self.directory = _PrivateDirectory(path)
        self.anchor = anchor
        need(self.directory.path.resolve() != anchor.directory.path.resolve(), 'SEPARATE_ANCHOR_REQUIRED')

    def initialize(self):
        with self.directory.locked() as folder:
            need(self.anchor.read() == ZERO, 'NONZERO_GENESIS')
            self.directory.write(folder, 'custody.json', {'schema': SCHEMA, 'events': [], 'committed': 0}, create=True)

    def _load(self, folder):
        doc = self.directory.read(folder, 'custody.json')
        need(type(doc) is dict and set(doc) == {'schema', 'events', 'committed'} and
             doc['schema'] == SCHEMA, 'INVALID_LEDGER')
        events, n = doc['events'], doc['committed']
        need(type(events) is list and type(n) is int and 0 <= n <= len(events) <= MAX_EVENTS
             and len(events) - n <= 1, 'INVALID_LEDGER_LENGTH')
        chain = [ZERO]
        head = None
        seen = set()
        for i, event in enumerate(events):
            validate_event(event)
            need(event['sequence'] == i and event['previous_head_sha256'] == head,
                 'INVALID_CHAIN')
            if i:
                need(all(event[k] == events[0][k] for k in IDENTITY), 'IDENTITY_CHANGED')
            head = event['new_head_sha256']
            need(head not in seen, 'HEAD_REUSED')
            seen.add(head)
            chain.append(extended(chain[-1], event))
        return doc, chain

    @staticmethod
    def _status(doc, chain, actual, observed_head):
        if observed_head is not None:
            pin(observed_head)
        n, events = doc['committed'], doc['events']
        old_head = events[n-1]['new_head_sha256'] if n else None
        if len(events) == n:
            need(actual == chain[n] and observed_head == old_head, 'ROLLBACK_OR_DIVERGENCE')
            return 'SIMULATED_MATCH'
        new_head = events[n]['new_head_sha256']
        if actual == chain[n]:
            need(observed_head == old_head, 'UNANCHORED_HEAD')
            return 'RETRY_EXTENSION'
        need(actual == chain[n+1], 'ANCHOR_DIVERGED')
        need(observed_head in (old_head, new_head), 'HEAD_DIVERGED')
        return 'FINALIZE' if observed_head == new_head else 'HEAD_FINALIZATION_REQUIRED'

    def inspect(self, observed_head):
        with self.directory.locked() as folder:
            doc, chain = self._load(folder)
            return self._status(doc, chain, self.anchor.read(), observed_head)

    def native_snapshot(self, observed_head):
        """Verified ledger and status; caller must hold native writer lock."""
        with self.directory.locked() as folder:
            doc, chain = self._load(folder)
            return self._status(doc, chain, self.anchor.read(), observed_head), doc['events']

    def prepare(self, event, observed_head):
        with self.directory.locked() as folder:
            doc, chain = self._load(folder)
            need(self._status(doc, chain, self.anchor.read(), observed_head) == 'SIMULATED_MATCH', 'PENDING_INTENT')
            event = validate_event(event)
            events = doc['events']
            need(event['sequence'] == len(events) and event['previous_head_sha256'] == observed_head,
                 'INVALID_SUCCESSOR')
            need(event['new_head_sha256'] not in {e['new_head_sha256'] for e in events}, 'HEAD_REUSED')
            if events:
                need(all(event[k] == events[0][k] for k in IDENTITY), 'IDENTITY_CHANGED')
            doc['events'].append(event)
            self.directory.write(folder, 'custody.json', doc)
            return event_digest(event)

    def extend_pending(self, observed_head, *, expected_event=None):
        with self.directory.locked() as folder:
            doc, chain = self._load(folder)
            status = self._status(doc, chain, self.anchor.read(), observed_head)
            need(status != 'SIMULATED_MATCH', 'NO_PENDING_INTENT')
            n = doc['committed']
            if expected_event is not None:
                need(doc['events'][n] == expected_event, 'NATIVE_EVENT_MISMATCH')
            if status == 'RETRY_EXTENSION':
                self.anchor.compare_extend(chain[n], doc['events'][n])
            actual = self.anchor.read()
            need(actual == chain[n+1], 'ANCHOR_READBACK_MISMATCH')
            return self._status(doc, chain, actual, observed_head)

    def finalize(self, observed_head, *, expected_event=None):
        with self.directory.locked() as folder:
            doc, chain = self._load(folder)
            need(self._status(doc, chain, self.anchor.read(), observed_head) == 'FINALIZE', 'NOT_READY_TO_FINALIZE')
            if expected_event is not None:
                need(doc['events'][doc['committed']] == expected_event, 'NATIVE_EVENT_MISMATCH')
            doc['committed'] += 1
            self.directory.write(folder, 'custody.json', doc)
            return 'SIMULATED_MATCH'

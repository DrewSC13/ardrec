"""Private content-addressed reconciliation clock reports; no execution authority."""
from dataclasses import asdict
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat

from ardrec import clock_review

SCHEMA = 'ardrec-al04-clock-archive-1'
MAX_OBJECT = 32768
CAPTURE_LIMIT = clock_review.MAX_RECEIPT_BYTES + 1
CONTEXT = {'record_id', 'execution_id', 'attempt_id', 'query_id',
           'configuration_sha256', 'request_sha256', 'query_sha256',
           'analytical_head_before', 'analytical_head_after', 'technical_head_before',
           'worker_sha256', 'pid', 'boot_id', 'earliest_ns', 'latest_ns'}


def need(ok, code):
    if not ok:
        raise ValueError('al04_archive_' + code)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True,
                      allow_nan=False).encode('ascii')


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def pin(value):
    need(type(value) is str and re.fullmatch('[0-9a-f]{64}', value) is not None, 'pin')


def validate_context(c):
    need(type(c) is dict and set(c) == CONTEXT, 'context')
    for key in ('record_id', 'execution_id', 'attempt_id', 'query_id'):
        need(type(c[key]) is str and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._:-]{0,127}', c[key]) is not None, 'identity')
    for key in CONTEXT - {'record_id','execution_id','attempt_id','query_id','pid','boot_id','earliest_ns','latest_ns'}:
        pin(c[key])
    need(type(c['pid']) is int and 0 < c['pid'] < 2**31, 'pid')
    need(type(c['boot_id']) is str and re.fullmatch(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}', c['boot_id']) is not None, 'boot')
    need(type(c['earliest_ns']) is int and type(c['latest_ns']) is int and
         0 <= c['earliest_ns'] <= c['latest_ns'] < 2**63, 'bounds')


def classify(raw, context, capture):
    """Reconstruct decision using original bytes and the captured local context."""
    validate_context(context)
    need(type(raw) is bytes and len(raw) <= CAPTURE_LIMIT, 'capture_size')
    need(capture in ('COMPLETE', 'PREFIX_LIMIT', 'WORKER_UNCONFIRMED', 'READ_FAILED'), 'capture_status')
    need((capture == 'PREFIX_LIMIT') == (len(raw) == CAPTURE_LIMIT), 'capture_length')
    need(capture not in ('WORKER_UNCONFIRMED','READ_FAILED') or not raw, 'capture_unavailable')
    if capture != 'COMPLETE':
        return {'status':'REJECTED', 'reason':capture, 'review':None}
    try:
        r = clock_review.review(raw, expected_pid=context['pid'],
            expected_query_sha256=context['query_sha256'], expected_boot_id=context['boot_id'],
            earliest_monotonic_ns=context['earliest_ns'], latest_monotonic_ns=context['latest_ns'])
    except (ValueError, TypeError, UnicodeError, RecursionError) as exc:
        reason = str(exc)
        if not re.fullmatch(r'al04_[a-z_]+', reason):
            reason = 'MALFORMED_RECEIPT'
        return {'status':'REJECTED', 'reason':reason, 'review':None}
    status = 'REVIEW_REQUIRED' if r.utc_status == 'REVIEW_REQUIRED' or r.suspension_status == 'DETECTED' else 'REVIEWED'
    # JSON-normalize tuples; preserve original samples separately in raw_hex.
    return {'status':status, 'reason':('CLOCK_DISCREPANCY_OR_SUSPENSION' if status == 'REVIEW_REQUIRED' else 'NONE'),
            'review':json.loads(canonical(asdict(r)))}


def document(raw, context, capture):
    return {'schema':SCHEMA, 'scope':clock_review.SCOPE, 'context':context,
            'capture':capture, 'raw_hex':raw.hex(), 'raw_sha256':digest(raw),
            'classification':classify(raw, context, capture),
            'tool_duration_accredited':False, 'operational_dispatch':False}


class ClockArchive:
    """Owner-only directory. Publish one immutable object with fsync + link.

    Not an independent freshness anchor; same-UID deletion/rollback remains possible.
    A returned digest must be retained independently to detect a missing object.
    """
    def __init__(self, path):
        self.path = Path(path)
        self._fd = os.open(self.path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            s = os.fstat(self._fd)
            need(s.st_uid == os.geteuid() and stat.S_IMODE(s.st_mode) == 0o700, 'directory_policy')
        except BaseException:
            self.close()
            raise

    @classmethod
    def create(cls, path):
        path = Path(path)
        path.mkdir(mode=0o700)
        fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        return cls(path)

    def close(self):
        if self._fd is not None:
            os.close(self._fd)
            self._fd = None

    def __enter__(self): return self
    def __exit__(self, *args): self.close()

    def _read(self, reference):
        need(self._fd is not None, 'closed')
        pin(reference)
        fd = os.open(reference+'.json', os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=self._fd)
        with os.fdopen(fd, 'rb') as f:
            s = os.fstat(f.fileno())
            need(stat.S_ISREG(s.st_mode) and s.st_uid == os.geteuid() and
                 stat.S_IMODE(s.st_mode) == 0o600 and 0 < s.st_size <= MAX_OBJECT, 'object_policy')
            raw = f.read(MAX_OBJECT+1)
            need(len(raw) == s.st_size and digest(raw) == reference, 'object_digest')
        return raw

    def recover(self, reference):
        """Never promote a stored classification without re-running the review."""
        raw = self._read(reference)
        doc = json.loads(raw)
        need(type(doc) is dict and canonical(doc) == raw, 'canonical')
        need(set(doc) == {'schema','scope','context','capture','raw_hex','raw_sha256','classification',
                          'tool_duration_accredited','operational_dispatch'}, 'schema')
        need(type(doc['raw_hex']) is str and len(doc['raw_hex']) <= 2*CAPTURE_LIMIT, 'raw_hex')
        original = bytes.fromhex(doc['raw_hex'])
        need(canonical(document(original,doc['context'],doc['capture'])) == raw, 'reconstruction')
        return doc

    def record(self, raw, *, context, capture):
        need(self._fd is not None, 'closed')
        data = canonical(document(raw, context, capture))
        need(len(data) <= MAX_OBJECT, 'object_size')
        reference = digest(data)
        temp = '.stage-'+secrets.token_hex(16)
        fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                     0o600, dir_fd=self._fd)
        try:
            with os.fdopen(fd, 'wb') as f:
                f.write(data); f.flush(); os.fsync(f.fileno())
            try:
                os.link(temp, reference+'.json', src_dir_fd=self._fd, dst_dir_fd=self._fd, follow_symlinks=False)
            except FileExistsError:
                need(self._read(reference) == data, 'collision')
            os.fsync(self._fd)
            need(self._read(reference) == data, 'readback')
            return reference
        finally:
            os.unlink(temp, dir_fd=self._fd)
            os.fsync(self._fd)

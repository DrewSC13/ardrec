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
from ardrec.persistence._atomic_install import rename_noreplace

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


def validate_material_binding(binding, context):
    from ardrec import frozen_reconciliation as frozen, live_peer
    need(type(binding) is dict and set(binding) == {'policy','policy_sha256','checked_ns',
         'peer_policy','peer_policy_sha256','response_sha256','result_sha256'}, 'binding_fields')
    policy, peer = binding['policy'], binding['peer_policy']
    for doc, key, fields, schema in ((policy,'policy_sha256',frozen.FIELDS|{'materials'},frozen.MATERIAL_SCHEMA),
            (peer,'peer_policy_sha256',live_peer.FIELDS,live_peer.SCHEMA)):
        pin(binding[key])
        need(type(doc) is dict and set(doc)==fields and doc['schema']==schema
             and digest(canonical(doc))==binding[key], 'binding_policy_pin')
    need(policy['scope']=='RECONCILIATION_ONLY', 'binding_scope')
    for key in ('record_id','execution_id','configuration_sha256','request_sha256','query_sha256'):
        need(type(policy[key]) is type(peer[key]) is type(context[key]) and
             policy[key]==peer[key]==context[key], 'binding_context')
    need(policy['analytical_head']==peer['head_sha256']==context['analytical_head_before'] and
         policy['technical_head']==context['technical_head_before'] and
         policy['worker_sha256']==peer['executable_sha256']==context['worker_sha256'] and
         policy['boot_id']==context['boot_id'] and type(peer['pid']) is int and peer['pid']==context['pid'] and
         type(policy['uid']) is int and policy['uid']>0 and policy['uid']==peer['uid'] and
         type(policy['gid']) is int and policy['gid']==peer['gid'], 'binding_identity')
    checked=binding['checked_ns']
    need(type(checked) is int and context['earliest_ns']<=checked<=context['latest_ns'], 'binding_clock')
    for doc in (policy,peer):
        need(type(doc['issued_ns']) is int and type(doc['expires_ns']) is int and
             0<=doc['issued_ns']<=checked<doc['expires_ns']<2**63 and
             doc['expires_ns']-doc['issued_ns']<=frozen.MAX_NS, 'binding_window')
    materials=policy['materials']
    need(type(materials) is dict and set(materials)==frozen.MATERIAL_FIELDS, 'binding_materials')
    for role, key in (('profile','profile_reference'),('parameters','parameters_reference')):
        row=materials[role]
        need(type(row) is dict and set(row)=={'reference','sha256','byte_count'} and
             type(row['reference']) is str and bool(row['reference']) and row['reference']==policy[key] and
             type(row['byte_count']) is int and 0<row['byte_count']<=1024*1024, 'binding_material')
        pin(row['sha256'])
        need(not row['reference'].startswith('sha256:') or row['reference']=='sha256:'+row['sha256'],
             'binding_material_reference')
    pin(binding['response_sha256'])
    if binding['result_sha256'] is not None: pin(binding['result_sha256'])


def document(raw, context, capture, material_binding=None):
    body = {'schema':SCHEMA, 'scope':clock_review.SCOPE, 'context':context,
            'capture':capture, 'raw_hex':raw.hex(), 'raw_sha256':digest(raw),
            'classification':classify(raw, context, capture),
            'tool_duration_accredited':False, 'operational_dispatch':False}
    if material_binding is not None:
        validate_material_binding(material_binding, context)
        body.update(schema='ardrec-al04-clock-archive-2', material_binding=material_binding)
    return body


class ClockArchive:
    """Owner-only directory. Publish one immutable object without replacement.

    Not an independent freshness anchor; same-UID deletion/rollback remains possible.
    A returned digest must be retained independently to detect a missing object.
    """
    def __init__(self, path):
        self.path = Path(os.path.abspath(path))
        self._fd = os.open(self.path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            self._check_directory()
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

    def _check_directory(self):
        need(self._fd is not None, 'closed')
        opened = os.fstat(self._fd)
        current = os.stat(self.path, follow_symlinks=False)
        need(stat.S_ISDIR(opened.st_mode) and opened.st_uid == os.geteuid()
             and stat.S_IMODE(opened.st_mode) == 0o700, 'directory_policy')
        need((opened.st_dev, opened.st_ino) == (current.st_dev, current.st_ino),
             'directory_replaced')

    @staticmethod
    def _identity(s):
        return (s.st_dev, s.st_ino, s.st_mode, s.st_uid, s.st_gid,
                s.st_nlink, s.st_size, s.st_mtime_ns, s.st_ctime_ns)

    def _read_object(self, reference, limit):
        self._check_directory()
        pin(reference)
        name = reference + '.json'
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                     dir_fd=self._fd)
        with os.fdopen(fd, 'rb') as f:
            before = os.fstat(f.fileno())
            need(stat.S_ISREG(before.st_mode) and before.st_uid == os.geteuid()
                 and before.st_nlink == 1 and stat.S_IMODE(before.st_mode) == 0o600
                 and 0 < before.st_size <= limit, 'object_policy')
            raw = f.read(limit + 1)
            need(len(raw) == before.st_size and digest(raw) == reference, 'object_digest')
            os.fsync(f.fileno())
            os.fsync(self._fd)
            after = os.fstat(f.fileno())
            current = os.stat(name, dir_fd=self._fd, follow_symlinks=False)
            need(self._identity(before) == self._identity(after) == self._identity(current),
                 'object_changed')
            self._check_directory()
        return raw

    def _read(self, reference):
        return self._read_object(reference, MAX_OBJECT)

    def _record_bytes(self, data, limit):
        self._check_directory()
        need(type(data) is bytes and 0 < len(data) <= limit, 'object_size')
        reference = digest(data)
        temp = '.stage-' + secrets.token_hex(16)
        fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                     0o600, dir_fd=self._fd)
        installed = False
        try:
            with os.fdopen(fd, 'wb') as stream:
                os.fchmod(stream.fileno(), 0o600)
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            self._check_directory()
            try:
                rename_noreplace(self._fd, temp, reference + '.json')
                installed = True
            except FileExistsError:
                need((self._read(reference) if limit == MAX_OBJECT else self._read_object(reference, limit)) == data, 'collision')
            if not installed:
                os.unlink(temp, dir_fd=self._fd)
                temp = None
            os.fsync(self._fd)
            need((self._read(reference) if limit == MAX_OBJECT else self._read_object(reference, limit)) == data, 'readback')
            return reference
        finally:
            # A successful rename consumed the temporary name. Never unlink
            # the final object on an uncertain acknowledgement or sync failure.
            if not installed and temp is not None:
                os.unlink(temp, dir_fd=self._fd)
                os.fsync(self._fd)

    def recover(self, reference):
        """Never promote a stored classification without re-running the review."""
        raw = self._read(reference)
        doc = json.loads(raw)
        need(type(doc) is dict and canonical(doc) == raw, 'canonical')
        fields = {'schema','scope','context','capture','raw_hex','raw_sha256','classification',
                  'tool_duration_accredited','operational_dispatch'}
        if doc.get('schema')=='ardrec-al04-clock-archive-2': fields.add('material_binding')
        need(set(doc)==fields, 'schema')
        need(type(doc['raw_hex']) is str and len(doc['raw_hex']) <= 2*CAPTURE_LIMIT, 'raw_hex')
        original = bytes.fromhex(doc['raw_hex'])
        need(canonical(document(original,doc['context'],doc['capture'],doc.get('material_binding'))) == raw,
             'reconstruction')
        return doc

    def record(self, raw, *, context, capture, material_binding=None):
        need(self._fd is not None, 'closed')
        return self._record_bytes(canonical(document(raw, context, capture, material_binding)), MAX_OBJECT)

    def record_supervision(self, raw, *, context):
        """Retain a pinned adopted-child interval, not a technical case receipt."""
        from ardrec import supervision_review
        self._check_directory()
        data = supervision_review.document(raw, context)
        return self._record_bytes(canonical(data), MAX_OBJECT)

    def recover_supervision(self, reference):
        """Recover the distinct receipt type and independently replay its review."""
        from ardrec import supervision_review
        raw = self._read(reference)
        doc = json.loads(raw)
        need(type(doc) is dict and canonical(doc) == raw and
             doc.get('schema') == supervision_review.ARCHIVE_SCHEMA and
             set(doc) == {'schema','scope','raw_hex','context','review',
                          'technical_truth_accredited','confirmed_rf',
                          'operational_dispatch','p8'}, 'supervision_schema')
        encoded = doc['raw_hex']
        need(type(encoded) is str and 0 < len(encoded) <= 2*supervision_review.MAX_RAW,
             'supervision_raw_hex')
        original = bytes.fromhex(encoded)
        need(canonical(supervision_review.document(original, doc['context'])) == raw,
             'supervision_reconstruction')
        return doc

    def record_supervision_capture(self, raw, *, context, capture):
        """Retain accepted and rejected bounded supervisor captures atomically."""
        from ardrec import supervision_review
        self._check_directory()
        return self._record_bytes(canonical(supervision_review.capture_document(
            raw, context, capture)), MAX_OBJECT)

    def recover_supervision_capture(self, reference):
        """Replay the raw capture, including its rejection, rather than trusting labels."""
        from ardrec import supervision_review
        raw = self._read(reference)
        doc = json.loads(raw)
        need(type(doc) is dict and canonical(doc) == raw and
             doc.get('schema') == supervision_review.CAPTURE_SCHEMA and
             set(doc) == {'schema','scope','context','capture','raw_hex','raw_sha256',
                          'classification','case_receipt_accredited',
                          'technical_truth_accredited','confirmed_rf',
                          'operational_dispatch','p8'}, 'supervision_capture_schema')
        encoded = doc['raw_hex']
        need(type(encoded) is str and len(encoded) <= 2*supervision_review.CAPTURE_LIMIT,
             'supervision_capture_hex')
        original = bytes.fromhex(encoded)
        need(canonical(supervision_review.capture_document(
            original, doc['context'], doc['capture'])) == raw,
            'supervision_capture_reconstruction')
        return doc

    def record_scoped_case(self, **kwargs):
        """Capture through the existing live custody reviewer, no generic fact import."""
        from ardrec.coordination import scoped_case_receipt
        return scoped_case_receipt.capture(self, **kwargs)

    def recover_scoped_case(self, reference):
        """Strictly replay the distinct historical scoped-review object."""
        from ardrec.coordination import scoped_case_receipt
        raw = self._read_object(reference, scoped_case_receipt.MAX_OBJECT)
        doc = json.loads(raw)
        need(canonical(doc) == raw, 'scoped_case_canonical')
        return scoped_case_receipt.replay(doc)

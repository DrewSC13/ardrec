"""Independent replay of a Rust adopted-child interval; never tool authority."""
from __future__ import annotations

import hashlib
import json
import re

SCHEMA = 'ardrec-al04-supervision-interval-1'
ARCHIVE_SCHEMA = 'ardrec-al04-supervision-archive-1'
SCOPE = 'ADOPTED_CHILD_OBSERVATION_ONLY'
MAX_RAW = 8192
MAX_NS = 2**64 - 1
LIMIT = 50_000_000
FLAGS = {'tool_start_accredited', 'tool_duration_accredited',
         'physical_freshness_accredited', 'global_cleanup_accredited',
         'operational_dispatch'}
FIELDS = {'schema', 'scope', 'supervisor_pid', 'leader_pid', 'boot_id',
          'adoption_sample_ns', 'terminal_sample_ns', 'terminal_observation',
          'elapsed_monotonic_bounds_ns', 'suspension_bounds_ns',
          'utc_drift_bounds_ns', 'suspension_status', 'utc_status', 'p8'} | FLAGS
CONTEXT = {'worker_sha256', 'supervisor_pid', 'boot_id',
           'earliest_monotonic_ns', 'latest_monotonic_ns', 'raw_sha256'}
TERMINALS = {'LEADER_EXITED', 'LEADER_DEADLINE_REAPED', 'GROUP_LEADER_EXITED',
             'GROUP_ABSENCE_UNPROVEN', 'GROUP_DEADLINE_TERMINATED',
             'GROUP_DEADLINE_ESCALATED'}


def need(ok, reason):
    if not ok:
        raise ValueError('al04_supervision_' + reason)


def canonical(doc):
    return json.dumps(doc, sort_keys=True, separators=(',', ':'),
                      ensure_ascii=True, allow_nan=False).encode('ascii')


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _pairs(items):
    out = {}
    for key, value in items:
        need(key not in out, 'duplicate_key')
        out[key] = value
    return out


def _uint(value, upper=MAX_NS):
    return type(value) is int and 0 <= value <= upper


def _pid(value):
    return _uint(value, 2**31 - 1) and value > 1


def _boot(value):
    return type(value) is str and re.fullmatch(
        '[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}', value) is not None


def _pin(value):
    return type(value) is str and re.fullmatch('[0-9a-f]{64}', value) is not None


def validate_context(context):
    need(type(context) is dict and set(context) == CONTEXT, 'context')
    need(_pin(context['worker_sha256']) and _pin(context['raw_sha256']), 'pin')
    need(_pid(context['supervisor_pid']) and _boot(context['boot_id']), 'identity')
    a, b = context['earliest_monotonic_ns'], context['latest_monotonic_ns']
    need(_uint(a) and _uint(b) and a <= b, 'context_bounds')


def _sample(value):
    need(type(value) is list and len(value) == 4 and all(_uint(x) for x in value), 'sample')
    need(0 <= value[3] - value[0] <= LIMIT, 'sample_width')
    return value


def review(raw, context):
    """Exact Rust arithmetic replay, pinned externally supplied observation context.

    Matching a context is not proof of its live origin. A caller must establish
    that origin separately. The result cannot be consumed as a case receipt.
    """
    validate_context(context)
    need(type(raw) is bytes and 0 < len(raw) <= MAX_RAW, 'raw_size')
    need(sha(raw) == context['raw_sha256'], 'raw_pin')
    try:
        doc = json.loads(raw.decode('ascii'), object_pairs_hook=_pairs,
                         parse_constant=lambda _: need(False, 'nonfinite'))
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise ValueError('al04_supervision_invalid_json') from exc
    need(type(doc) is dict and set(doc) == FIELDS and doc['schema'] == SCHEMA and
         doc['scope'] == SCOPE and doc['p8'] == 'NO-GO' and
         all(doc[k] is False for k in FLAGS), 'schema_boundary')
    need(_pid(doc['supervisor_pid']) and _pid(doc['leader_pid']) and
         doc['leader_pid'] != doc['supervisor_pid'] and
         doc['supervisor_pid'] == context['supervisor_pid'] and
         doc['boot_id'] == context['boot_id'], 'context_identity')
    need(type(doc['terminal_observation']) is str and
         doc['terminal_observation'] in TERMINALS, 'terminal')
    a, b = _sample(doc['adoption_sample_ns']), _sample(doc['terminal_sample_ns'])
    need(context['earliest_monotonic_ns'] <= a[0] <= a[3] <= b[0] <= b[3]
         <= context['latest_monotonic_ns'] and a[1] <= b[1], 'interval')
    lo, hi = b[0] - a[3], b[3] - a[0]
    boot = b[1] - a[1]
    drift = b[2] - a[2] - boot
    width = a[3] - a[0] + b[3] - b[0]
    suspend = (boot - hi, boot - lo)
    utc = (drift - width, drift + width)
    ss = ('POSITIVE_LOWER_BOUND' if suspend[0] > 0 else
          'CLOCK_INCONSISTENCY' if suspend[1] < 0 else 'NOT_DETECTED_NOT_EXCLUDED')
    us = 'REVIEW_REQUIRED' if utc[0] > LIMIT or utc[1] < -LIMIT else 'WITHIN_TOLERANCE_OR_UNCERTAIN'
    expected = {'elapsed_monotonic_bounds_ns': [lo, hi],
                'suspension_bounds_ns': [str(x) for x in suspend],
                'utc_drift_bounds_ns': [str(x) for x in utc],
                'suspension_status': ss, 'utc_status': us}
    need(all(canonical(doc[k]) == canonical(v) for k, v in expected.items()), 'derived_mismatch')
    reasons = []
    if ss != 'NOT_DETECTED_NOT_EXCLUDED':
        reasons.append(ss)
    if us == 'REVIEW_REQUIRED':
        reasons.append('UTC_REVIEW_REQUIRED')
    if doc['terminal_observation'] == 'GROUP_ABSENCE_UNPROVEN':
        reasons.append('GROUP_ABSENCE_UNPROVEN')
    return {'status': 'REVIEW_REQUIRED' if reasons else 'REVIEWED_INTERVAL_ONLY',
            'reasons': reasons, 'observation': doc,
            'context_origin_accredited': False, 'case_receipt_accredited': False,
            'technical_truth_accredited': False, 'confirmed_rf': None,
            'operational_dispatch': False, 'p8': 'NO-GO'}


def document(raw, context):
    """Retain exact bytes and derived review, never a detached positive fact."""
    validate_context(context)
    context = dict(context)
    verified = review(raw, context)
    return {'schema': ARCHIVE_SCHEMA, 'scope': SCOPE, 'raw_hex': raw.hex(),
            'context': context, 'review': verified,
            'technical_truth_accredited': False, 'confirmed_rf': None,
            'operational_dispatch': False, 'p8': 'NO-GO'}


CAPTURE_SCHEMA = 'ardrec-al04-supervision-capture-1'
CAPTURE_LIMIT = MAX_RAW + 1
CAPTURE_STATES = {'COMPLETE', 'PREFIX_LIMIT', 'WORKER_UNCONFIRMED', 'READ_FAILED'}


def capture_document(raw, context, capture):
    """Retain bounded observations, including rejected ones; not a case receipt.

    The capture envelope is strict even if the observation is malformed. A
    missing worker/read is not interchangeable with an empty complete response.
    The raw digest pins the retained bytes, not a claimed unobserved suffix.
    """
    validate_context(context)
    context = dict(context)
    need(type(raw) is bytes and len(raw) <= CAPTURE_LIMIT, 'capture_size')
    need(sha(raw) == context['raw_sha256'], 'raw_pin')
    need(type(capture) is str and capture in CAPTURE_STATES, 'capture_status')
    need((capture == 'PREFIX_LIMIT') == (len(raw) == CAPTURE_LIMIT), 'capture_length')
    need(capture not in {'WORKER_UNCONFIRMED', 'READ_FAILED'} or not raw,
         'capture_unavailable')
    result = None
    if capture == 'COMPLETE':
        try:
            result = review(raw, context)
        except (ValueError, TypeError, UnicodeError, RecursionError) as exc:
            reason = str(exc)
            if not re.fullmatch(r'al04_supervision_[a-z_]+', reason):
                reason = 'MALFORMED_RECEIPT'
            classification = {'status': 'REJECTED', 'reason': reason, 'review': None}
        else:
            classification = {'status': result['status'], 'reason': ('CLOCK_OR_TERMINAL_REVIEW_REQUIRED'
                           if result['status'] == 'REVIEW_REQUIRED' else 'NONE'),
                              'review': result}
    else:
        classification = {'status': 'REJECTED', 'reason': capture, 'review': None}
    return {'schema': CAPTURE_SCHEMA, 'scope': SCOPE, 'context': context,
            'capture': capture, 'raw_hex': raw.hex(), 'raw_sha256': sha(raw),
            'classification': classification, 'case_receipt_accredited': False,
            'technical_truth_accredited': False, 'confirmed_rf': None,
            'operational_dispatch': False, 'p8': 'NO-GO'}

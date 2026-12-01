"""AL-04 dual-clock receipt for actual local reconciliation, never tool duration."""
from dataclasses import dataclass
import json
import re

SCHEMA = 'ardrec-al04-reconciliation-clock-1'
SCOPE = 'RUST_DURABLE_ANSWER_ONLY'
MAX_SAMPLE_NS = 50_000_000
UTC_REVIEW_NS = 50_000_000
MAX_RECEIPT_BYTES = 4096


@dataclass(frozen=True, slots=True)
class ClockReview:
    monotonic_bounds_ns: tuple[int, int]
    boottime_delta_ns: int
    suspension_bounds_ns: tuple[int, int]
    suspension_status: str
    utc_delta_minus_boottime_ns: int
    utc_status: str
    # Never promote a reconciliation operation to an execution duration.
    tool_duration_ms: None = None


def need(ok, code):
    if not ok:
        raise ValueError('al04_' + code)


def _unique(pairs):
    result = {}
    for key, value in pairs:
        need(key not in result, 'duplicate_key')
        result[key] = value
    return result


def _sample(values):
    need(type(values) is list and len(values) == 4 and
         all(type(v) is int and 0 <= v < 2**63 for v in values), 'sample_domain')
    before, boot, utc, after = values
    need(0 <= after-before <= MAX_SAMPLE_NS, 'sample_span')
    return before, boot, utc, after


def review(raw, *, expected_pid, expected_query_sha256, expected_boot_id,
           earliest_monotonic_ns, latest_monotonic_ns):
    """Check exact context and bound clock uncertainty; no authority or mutation.

    Each bracket samples M0, B, UTC, M1. The offset B-M is bounded by
    [B-M1, B-M0]. Differences of those intervals bound suspension.
    UTC discrepancy is diagnostic, not a corrected original timestamp.
    """
    need(type(raw) is bytes and 0 < len(raw) <= MAX_RECEIPT_BYTES, 'receipt_size')
    need(raw.endswith(b'\n') and raw.count(b'\n') == 1, 'receipt_framing')
    doc = json.loads(raw, object_pairs_hook=_unique)
    need(type(doc) is dict and set(doc) == {'schema','scope','pid','query_sha256',
         'boot_id','start','end'} and doc['schema'] == SCHEMA and doc['scope'] == SCOPE,
         'receipt_schema')
    need(type(expected_pid) is int and expected_pid > 0 and type(doc['pid']) is int
         and doc['pid'] == expected_pid, 'pid')
    need(type(expected_query_sha256) is str and re.fullmatch('[0-9a-f]{64}',expected_query_sha256)
         and doc['query_sha256'] == expected_query_sha256, 'query')
    need(type(expected_boot_id) is str and re.fullmatch('[0-9a-f-]{36}',expected_boot_id)
         and doc['boot_id'] == expected_boot_id, 'boot')
    a,b,u,c = _sample(doc['start']); d,e,v,f = _sample(doc['end'])
    need(type(earliest_monotonic_ns) is int and type(latest_monotonic_ns) is int and
         0 <= earliest_monotonic_ns <= a <= c <= d <= f <= latest_monotonic_ns,
         'monotonic_order')
    need(e >= b, 'boottime_regression')
    lo,hi = (e-f)-(b-a), (e-d)-(b-c)
    need(hi >= 0, 'clock_offset_regression')
    lower,upper = max(0,lo),hi
    discrepancy = (v-u)-(e-b)
    return ClockReview((d-c,f-a),e-b,(lower,upper),
                       'DETECTED' if lower > 0 else 'NOT_DETECTED_WITHIN_UNCERTAINTY',
                       discrepancy, 'REVIEW_REQUIRED' if abs(discrepancy)>UTC_REVIEW_NS else 'WITHIN_POLICY')

"""TPM 2.0 NV_EXTEND candidate contract, offline only.

No device access, provisioning, credentials, write commands or operational authority.
TPMS_NV_PUBLIC and Name are wire bytes (without their TPM2B length prefixes).
"""
from dataclasses import dataclass
from hashlib import sha256
from hmac import compare_digest
import struct

from .generation_custody import ZERO, event_digest, pin, need, extended

SHA256 = 0x000B
NT_EXTEND = 0x4
NV_UNINITIALIZED = 0x14A
NV_FIRST, NV_LAST = 0x01000000, 0x01FFFFFF
POLICYWRITE = 1 << 3
POLICY_DELETE = 1 << 10
POLICYREAD = 1 << 19
WRITTEN = 1 << 29
PLATFORMCREATE = 1 << 30
# Conservative proposed profile, not a provisioned policy. All other flags fail.
PROFILE = (NT_EXTEND << 4) | POLICYWRITE | POLICY_DELETE | POLICYREAD | PLATFORMCREATE


@dataclass(frozen=True)
class NvPublic:
    handle: int
    name_alg: int
    attributes: int
    auth_policy: bytes
    data_size: int
    raw: bytes

    @property
    def written(self):
        return bool(self.attributes & WRITTEN)

    @property
    def name(self):
        need(self.name_alg == SHA256, 'TPM_NAME_ALG')
        return struct.pack('>H', SHA256) + sha256(self.raw).digest()

    @property
    def static_pin(self):
        # WRITTEN is dynamic, and changes the actual TPM Name on first extend.
        raw = struct.pack('>IHIH', self.handle, self.name_alg,
                          self.attributes & ~WRITTEN, len(self.auth_policy))
        raw += self.auth_policy + struct.pack('>H', self.data_size)
        return sha256(raw).hexdigest()


def parse_public(raw):
    need(type(raw) is bytes and 14 <= len(raw) <= 78, 'TPM_PUBLIC_LENGTH')
    handle, alg, attrs, size = struct.unpack_from('>IHIH', raw)
    need(NV_FIRST <= handle <= NV_LAST, 'TPM_NV_HANDLE')
    need(len(raw) == 14 + size, 'TPM_PUBLIC_LENGTH')
    policy = raw[12:12 + size]
    data_size = struct.unpack_from('>H', raw, 12 + size)[0]
    return NvPublic(handle, alg, attrs, policy, data_size, raw)


def validate_public(raw, name, *, expected_handle, expected_policy, expected_static_pin):
    """Validate an explicitly pinned *candidate*, not TPM authenticity."""
    p = parse_public(raw)
    need(type(expected_handle) is int and p.handle == expected_handle, 'TPM_HANDLE_MISMATCH')
    need(p.name_alg == SHA256, 'TPM_NAME_ALG')
    need((p.attributes >> 4) & 15 == NT_EXTEND, 'TPM_NV_TYPE')
    need(p.data_size == 32, 'TPM_DATA_SIZE')
    need(p.attributes & ~WRITTEN == PROFILE, 'TPM_ATTRIBUTES')
    need(type(expected_policy) is bytes and len(expected_policy) == 32
         and expected_policy != bytes(32) and p.auth_policy == expected_policy, 'TPM_POLICY_MISMATCH')
    need(type(name) is bytes and compare_digest(name, p.name), 'TPM_NAME_MISMATCH')
    need(compare_digest(p.static_pin, pin(expected_static_pin)), 'TPM_PUBLIC_PIN_MISMATCH')
    return p


def assess_pending(*, public_before, name_before, public_after, name_after,
                   expected_handle, expected_policy, expected_static_pin,
                   read_rc, read_data, previous, native_event, ledger_event):
    """Classify a captured read; cannot authorize a retry or any real write.

    The native event must have been independently reconstructed from the native
    journal under its writer lock. This function does not obtain that lock or
    attest provenance. The result is diagnostic, not an admission credential.
    """
    args = dict(expected_handle=expected_handle, expected_policy=expected_policy,
                expected_static_pin=expected_static_pin)
    before = validate_public(public_before, name_before, **args)
    after = validate_public(public_after, name_after, **args)
    need(before.raw == after.raw and name_before == name_after, 'TPM_PUBLIC_CHANGED_DURING_READ')
    need(type(read_rc) is int, 'TPM_READ_STATUS')
    pin(previous)
    # Compute both hashes independently; equality of exact events is also required.
    need(event_digest(native_event) == event_digest(ledger_event) and native_event == ledger_event,
         'TPM_NATIVE_EVENT_MISMATCH')
    expected = extended(previous, native_event)
    genesis = native_event['sequence'] == 0
    need(not genesis or previous == ZERO, 'TPM_GENESIS_PREVIOUS')
    if read_rc == NV_UNINITIALIZED:
        need(not before.written and read_data is None and genesis and previous == ZERO,
             'TPM_UNINITIALIZED_UNEXPECTED')
        classification = 'GENESIS_UNWRITTEN_RETRY_REVIEW'
    elif read_rc == 0:
        need(before.written, 'TPM_WRITTEN_REQUIRED')
        need(type(read_data) is bytes and len(read_data) == 32, 'TPM_DIGEST_LENGTH')
        actual = read_data.hex()
        if compare_digest(actual, expected):
            classification = 'EXPECTED_DIGEST_NO_REPEAT'
        elif compare_digest(actual, previous) and not genesis:
            classification = 'PREVIOUS_DIGEST_RETRY_REVIEW'
        else:
            classification = 'DIVERGENCE_BLOCK'
    else:
        classification = 'READ_ERROR_BLOCK'
    return {
        'classification': classification, 'expected_digest': expected,
        'event_digest': event_digest(native_event), 'backend': 'OFFLINE_TPM_CONTRACT',
        'hardware_freshness_accredited': False, 'retry_authorized': False,
        'write_authorized': False, 'dispatch_allowed': False, 'p8': 'NO-GO',
    }

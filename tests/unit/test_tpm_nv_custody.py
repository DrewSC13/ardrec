"""Wire vectors and simulated read observations; no real TPM calls."""
import struct
import unittest
from hashlib import sha256
from ardrec.persistence.generation_custody import CustodyError, ZERO, extended
from ardrec.persistence.tpm_nv_custody import (
    PROFILE, WRITTEN, SHA256, NV_UNINITIALIZED, parse_public, validate_public, assess_pending,
)

HANDLE = 0x0100F001  # Synthetic fixture only, not an allocation recommendation.
POLICY = bytes.fromhex('ab' * 32)


def public(attrs=PROFILE | WRITTEN, alg=SHA256, size=32, policy=POLICY, handle=HANDLE):
    return struct.pack('>IHIH', handle, alg, attrs, len(policy)) + policy + struct.pack('>H', size)


def name(raw):
    return b'\x00\x0b' + sha256(raw).digest()


def event(seq=1):
    return dict(record_id='R1', execution_id='E1', configuration_sha256='a'*64,
                sequence=seq, operation='publish' if seq else 'initialize',
                previous_head_sha256='b'*64 if seq else None, new_head_sha256='c'*64,
                journal_sha256='d'*64, generation_sha256='e'*64, analytical_snapshot_sha256='f'*64)


class TpmNvCustodyTests(unittest.TestCase):
    def args(self, raw=None):
        raw = public() if raw is None else raw
        return dict(public_before=raw, public_after=raw, name_before=name(raw), name_after=name(raw),
                    expected_handle=HANDLE, expected_policy=POLICY,
                    expected_static_pin=parse_public(public()).static_pin,
                    read_rc=0, read_data=bytes.fromhex('1'*64), previous='1'*64,
                    native_event=event(), ledger_event=event())

    def result(self, **kw):
        return assess_pending(**(self.args() | kw))

    def test_wire_exact(self):
        p = parse_public(public())
        self.assertEqual((p.handle,p.name_alg,p.attributes,p.auth_policy,p.data_size),
                         (HANDLE,SHA256,PROFILE | WRITTEN,POLICY,32))
        self.assertEqual(p.name,name(public()))

    def test_dynamic_name_and_static_pin(self):
        p,q = parse_public(public()),parse_public(public(PROFILE))
        self.assertNotEqual(p.name,q.name)
        self.assertEqual(p.static_pin,q.static_pin)

    def test_malformed_wire(self):
        for raw in (public()[:-1],public()+b'\0',b'',bytearray(public()),public(handle=0x02000000)):
            with self.subTest(raw=raw), self.assertRaises(CustodyError): parse_public(raw)

    def test_wrong_type(self):
        with self.assertRaisesRegex(CustodyError,'TPM_NV_TYPE'):
            assess_pending(**self.args(public((PROFILE & ~0xf0) | 0x10 | WRITTEN)))

    def test_wrong_algorithm(self):
        with self.assertRaisesRegex(CustodyError,'TPM_NAME_ALG'):
            assess_pending(**self.args(public(alg=0x0004)))

    def test_wrong_size(self):
        with self.assertRaisesRegex(CustodyError,'TPM_DATA_SIZE'):
            assess_pending(**self.args(public(size=20)))

    def test_forbidden_attributes(self):
        for bit in (0,1,2,8,9,11,12,13,14,15,16,17,18,20,21,22,23,24,25,26,27,28,31):
            with self.subTest(bit=bit), self.assertRaisesRegex(CustodyError,'TPM_ATTRIBUTES'):
                assess_pending(**self.args(public(PROFILE | WRITTEN | (1<<bit))))

    def test_required_attributes(self):
        for bit in (3,10,19,30):
            with self.subTest(bit=bit), self.assertRaisesRegex(CustodyError,'TPM_ATTRIBUTES'):
                assess_pending(**self.args(public((PROFILE | WRITTEN) & ~(1<<bit))))

    def test_wrong_name(self):
        with self.assertRaisesRegex(CustodyError,'TPM_NAME_MISMATCH'):
            self.result(name_before=b'\0'*34)

    def test_wrong_handle(self):
        with self.assertRaisesRegex(CustodyError,'TPM_HANDLE_MISMATCH'):
            self.result(expected_handle=HANDLE+1)

    def test_wrong_policy(self):
        with self.assertRaisesRegex(CustodyError,'TPM_POLICY_MISMATCH'):
            self.result(expected_policy=b'\0'*32)

    def test_wrong_pin(self):
        with self.assertRaisesRegex(CustodyError,'TPM_PUBLIC_PIN_MISMATCH'):
            self.result(expected_static_pin='0'*64)

    def test_public_changes_during_read(self):
        raw=public(PROFILE)
        with self.assertRaisesRegex(CustodyError,'TPM_PUBLIC_CHANGED_DURING_READ'):
            self.result(public_after=raw,name_after=name(raw))

    def test_previous_requires_review(self):
        self.assertEqual(self.result()['classification'],'PREVIOUS_DIGEST_RETRY_REVIEW')

    def test_expected_no_repeat(self):
        actual=bytes.fromhex(extended('1'*64,event()))
        self.assertEqual(self.result(read_data=actual)['classification'],'EXPECTED_DIGEST_NO_REPEAT')

    def test_divergence(self):
        self.assertEqual(self.result(read_data=b'\x88'*32)['classification'],'DIVERGENCE_BLOCK')

    def test_digest_length(self):
        with self.assertRaisesRegex(CustodyError,'TPM_DIGEST_LENGTH'): self.result(read_data=b'\0')

    def test_native_intent_mismatch(self):
        with self.assertRaisesRegex(CustodyError,'TPM_NATIVE_EVENT_MISMATCH'):
            self.result(ledger_event=event() | {'journal_sha256':'9'*64})

    def test_unwritten_genesis(self):
        args=self.args(public(PROFILE)) | dict(read_rc=NV_UNINITIALIZED,read_data=None,previous=ZERO,
                                              native_event=event(0),ledger_event=event(0))
        self.assertEqual(assess_pending(**args)['classification'],'GENESIS_UNWRITTEN_RETRY_REVIEW')

    def test_unwritten_non_genesis_rejected(self):
        args=self.args(public(PROFILE)) | dict(read_rc=NV_UNINITIALIZED,read_data=None)
        with self.assertRaisesRegex(CustodyError,'TPM_UNINITIALIZED_UNEXPECTED'): assess_pending(**args)

    def test_written_genesis_zero_is_not_unwritten(self):
        self.assertEqual(self.result(previous=ZERO,native_event=event(0),ledger_event=event(0),
                                     read_data=bytes(32))['classification'],'DIVERGENCE_BLOCK')

    def test_written_genesis_expected(self):
        self.assertEqual(self.result(previous=ZERO,native_event=event(0),ledger_event=event(0),
                                     read_data=bytes.fromhex(extended(ZERO,event(0))))['classification'],
                         'EXPECTED_DIGEST_NO_REPEAT')

    def test_read_error_and_no_authority(self):
        result=self.result(read_rc=0x921,read_data=None)
        self.assertEqual(result['classification'],'READ_ERROR_BLOCK')
        for k in ('hardware_freshness_accredited','retry_authorized','write_authorized','dispatch_allowed'):
            self.assertIs(result[k],False)
        self.assertEqual(result['p8'],'NO-GO')

    def test_unwritten_success_rejected(self):
        with self.assertRaisesRegex(CustodyError,'TPM_WRITTEN_REQUIRED'):
            assess_pending(**self.args(public(PROFILE)))

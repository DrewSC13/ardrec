"""R189-F4 journal contract tests; synthetic data only, no root or lab actions."""
from __future__ import annotations

from datetime import datetime, timezone
import copy
import unittest

from ardrec.coordination import r189_f4_journal as m

ATTEMPT = "a" * 32
AUTH = "b" * 64
BUNDLE = "c" * 64
HEAD = "d" * 40
TREE = "e" * 40
BOOT = "00000000-0000-4000-8000-000000000001"
REV = "f" * 64
CHECK = "1" * 64


def records_bytes():
    records = []
    previous = m.ZERO
    for index, (phase, event) in enumerate(zip(m.PHASES, m.EVENTS)):
        record = m.make_record(
            attempt_id=ATTEMPT, authorization_sha256=AUTH,
            bundle_sha256=BUNDLE, head=HEAD, tree=TREE, boot_id=BOOT,
            operator_uid=1000, sequence=index, phase=phase, event=event,
            previous_sha256=previous, monotonic_ns=100 + index,
            revocation_sha256=REV, revocation_sequence=index + 1,
            authority_check_sha256=CHECK,
            result_sha256=("2" * 64 if index == 3 else m.ZERO),
            checked_at=datetime(2026, 11, 29, 23, 0, index, tzinfo=timezone.utc),
        )
        records.append(record)
        previous = record["record_sha256"]
    return b"".join(m.canonical(x) for x in records)


class R189F4JournalTests(unittest.TestCase):
    def test_01_empty_journal_is_initial_state(self):
        result = m.verify_records(b"")
        self.assertEqual(result["count"], 0)
        self.assertFalse(result["complete"])
        self.assertEqual(result["head_sha256"], m.ZERO)

    def test_02_four_records_verify(self):
        result = m.verify_records(records_bytes())
        self.assertEqual(result["count"], 4)
        self.assertTrue(result["complete"])
        self.assertEqual(result["attempt_id"], ATTEMPT)

    def test_03_expected_attempt_is_bound(self):
        with self.assertRaises(m.Refusal):
            m.verify_records(records_bytes(), expected_attempt_id="9" * 32)

    def test_04_expected_authorization_is_bound(self):
        with self.assertRaises(m.Refusal):
            m.verify_records(records_bytes(), expected_authorization_sha256="9" * 64)

    def test_05_expected_bundle_is_bound(self):
        with self.assertRaises(m.Refusal):
            m.verify_records(records_bytes(), expected_bundle_sha256="9" * 64)

    def test_06_truncated_line_is_rejected(self):
        with self.assertRaises(m.Refusal):
            m.verify_records(records_bytes()[:-1])

    def test_07_record_mutation_is_rejected(self):
        raw = records_bytes().replace(b"B4_READBACK_VERIFIED", b"B4_READBACK_VERIFXED", 1)
        with self.assertRaises(m.Refusal):
            m.verify_records(raw)

    def test_08_record_reordering_is_rejected(self):
        lines = records_bytes().splitlines(keepends=True)
        with self.assertRaises(m.Refusal):
            m.verify_records(lines[1] + lines[0] + b"".join(lines[2:]))

    def test_09_duplicate_json_key_is_rejected(self):
        raw = records_bytes().splitlines(keepends=True)[0]
        duplicate = raw[:-1].replace(b'"schema":', b'"schema":"bad","schema":', 1) + b"\n"
        with self.assertRaises(m.Refusal):
            m.verify_records(duplicate)

    def test_10_phase_skip_is_rejected_at_creation(self):
        with self.assertRaises(m.Refusal):
            m.make_record(
                attempt_id=ATTEMPT, authorization_sha256=AUTH,
                bundle_sha256=BUNDLE, head=HEAD, tree=TREE, boot_id=BOOT,
                operator_uid=1000, sequence=1, phase="BEFORE_B9",
                event="B9_READBACK_VERIFIED", previous_sha256=m.ZERO,
                monotonic_ns=100, revocation_sha256=REV,
                revocation_sequence=1, authority_check_sha256=CHECK,
            )

    def test_11_monotonic_regression_is_rejected(self):
        raw = records_bytes()
        lines = raw.splitlines(keepends=True)
        import json
        second = json.loads(lines[1])
        body = {k: v for k, v in second.items() if k != "record_sha256"}
        body["monotonic_ns"] = 1
        second = {**body, "record_sha256": m.sha(m.canonical(body))}
        lines[1] = m.canonical(second)
        with self.assertRaises(m.Refusal):
            m.verify_records(b"".join(lines))

    def test_12_revocation_metadata_is_required(self):
        with self.assertRaises(m.Refusal):
            m.make_record(
                attempt_id=ATTEMPT, authorization_sha256=AUTH,
                bundle_sha256=BUNDLE, head=HEAD, tree=TREE, boot_id=BOOT,
                operator_uid=1000, sequence=0, phase=m.PHASES[0],
                event=m.EVENTS[0], previous_sha256=m.ZERO,
                monotonic_ns=100, revocation_sha256="bad",
                revocation_sequence=1, authority_check_sha256=CHECK,
            )


if __name__ == "__main__":
    unittest.main()

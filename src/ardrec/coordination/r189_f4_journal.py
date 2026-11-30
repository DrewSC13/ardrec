"""R189-F4 durable, hash-chained journal for one-shot DEV source staging.

This module provides integrity and crash-recovery semantics. It is not a
signature, human-independence claim, physical restoration mechanism, or P8 gate.
"""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import re

SCHEMA = "ARDREC-R189-F4-DURABLE-JOURNAL-v1"
ZERO = "0" * 64
HEX64 = re.compile(r"[0-9a-f]{64}\Z")
HEX32 = re.compile(r"[0-9a-f]{32}\Z")
PHASES = ("BEFORE_JOURNAL", "BEFORE_B4", "BEFORE_B9", "BEFORE_RECEIPT")
EVENTS = ("RESERVED", "B4_READBACK_VERIFIED", "B9_READBACK_VERIFIED", "RECEIPT_COMMITTED")
MAX_JOURNAL_BYTES = 256 * 1024
MAX_RECORDS = 4


class Refusal(ValueError):
    """Stable fail-closed journal refusal."""


def need(condition: bool, code: str) -> None:
    if not condition:
        raise Refusal(code)


def canonical(value: object) -> bytes:
    try:
        return (json.dumps(value, sort_keys=True, separators=(",", ":"),
                            ensure_ascii=True, allow_nan=False) + "\n").encode("ascii")
    except (TypeError, ValueError, UnicodeError, OverflowError) as exc:
        raise Refusal("JOURNAL_VALUE_NOT_CANONICAL") from exc


def sha(raw: bytes) -> str:
    need(type(raw) is bytes, "JOURNAL_BYTES_REQUIRED")
    return hashlib.sha256(raw).hexdigest()


def make_record(*, attempt_id: str, authorization_sha256: str,
                bundle_sha256: str, head: str, tree: str, boot_id: str,
                operator_uid: int, sequence: int, phase: str, event: str,
                previous_sha256: str, monotonic_ns: int,
                revocation_sha256: str, revocation_sequence: int,
                authority_check_sha256: str, result_sha256: str = ZERO,
                checked_at: datetime | None = None) -> dict:
    need(type(attempt_id) is str and HEX32.fullmatch(attempt_id), "JOURNAL_ATTEMPT_INVALID")
    for value, code in ((authorization_sha256, "AUTH_SHA_INVALID"),
                        (bundle_sha256, "BUNDLE_SHA_INVALID"),
                        (previous_sha256, "PREVIOUS_SHA_INVALID")):
        need(type(value) is str and HEX64.fullmatch(value), code)
    need(type(head) is str and re.fullmatch(r"[0-9a-f]{40}", head), "JOURNAL_HEAD_INVALID")
    need(type(tree) is str and re.fullmatch(r"[0-9a-f]{40}", tree), "JOURNAL_TREE_INVALID")
    need(type(boot_id) is str and re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", boot_id), "JOURNAL_BOOT_INVALID")
    need(type(operator_uid) is int and operator_uid > 0, "JOURNAL_UID_INVALID")
    need(type(sequence) is int and 0 <= sequence < MAX_RECORDS, "JOURNAL_SEQUENCE_INVALID")
    need(phase == PHASES[sequence] and event == EVENTS[sequence], "JOURNAL_PHASE_ORDER_INVALID")
    need(type(monotonic_ns) is int and monotonic_ns >= 0, "JOURNAL_MONOTONIC_INVALID")
    for value, code in ((revocation_sha256, "JOURNAL_REVOCATION_SHA_INVALID"),
                        (authority_check_sha256, "JOURNAL_AUTHORITY_CHECK_SHA_INVALID"),
                        (result_sha256, "JOURNAL_RESULT_SHA_INVALID")):
        need(type(value) is str and HEX64.fullmatch(value), code)
    need(type(revocation_sequence) is int and revocation_sequence >= 1,
         "JOURNAL_REVOCATION_SEQUENCE_INVALID")
    stamp = checked_at or datetime.now(timezone.utc)
    need(stamp.tzinfo is not None and stamp.utcoffset() is not None, "JOURNAL_CLOCK_NOT_AWARE")
    body = {
        "schema": SCHEMA, "attempt_id": attempt_id,
        "authorization_sha256": authorization_sha256,
        "bundle_sha256": bundle_sha256, "head": head, "tree": tree,
        "boot_id": boot_id, "operator_uid": operator_uid,
        "sequence": sequence, "phase": phase, "event": event,
        "previous_sha256": previous_sha256,
        "revocation_sha256": revocation_sha256,
        "revocation_sequence": revocation_sequence,
        "authority_check_sha256": authority_check_sha256,
        "result_sha256": result_sha256,
        "monotonic_ns": monotonic_ns,
        "checked_at": stamp.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    return {**body, "record_sha256": sha(canonical(body))}


def verify_records(raw: bytes, *, expected_attempt_id: str | None = None,
                   expected_authorization_sha256: str | None = None,
                   expected_bundle_sha256: str | None = None) -> dict:
    need(type(raw) is bytes and len(raw) <= MAX_JOURNAL_BYTES, "JOURNAL_SIZE_INVALID")
    if not raw:
        return {"records": [], "count": 0, "complete": False,
                "head_sha256": ZERO, "attempt_id": None}
    need(raw.endswith(b"\n"), "JOURNAL_TERMINATOR_MISSING")
    lines = raw.splitlines(keepends=True)
    need(0 < len(lines) <= MAX_RECORDS, "JOURNAL_RECORD_COUNT_INVALID")
    previous = ZERO
    attempt_id = None
    authorization_sha256 = None
    bundle_sha256 = None
    records = []
    for index, line in enumerate(lines):
        need(line.endswith(b"\n") and len(line) <= 8192, "JOURNAL_LINE_INVALID")
        try:
            doc = json.loads(line.decode("ascii"), object_pairs_hook=_unique_pairs,
                             parse_constant=lambda _x: need(False, "JOURNAL_NONFINITE"))
        except Refusal:
            raise
        except (ValueError, UnicodeError, TypeError, RecursionError) as exc:
            raise Refusal("JOURNAL_JSON_INVALID") from exc
        need(type(doc) is dict and canonical(doc) == line, "JOURNAL_NOT_CANONICAL")
        need(set(doc) == {"schema", "attempt_id", "authorization_sha256", "bundle_sha256",
             "head", "tree", "boot_id", "operator_uid", "sequence", "phase", "event",
             "previous_sha256", "revocation_sha256", "revocation_sequence",
             "authority_check_sha256", "result_sha256", "monotonic_ns", "checked_at", "record_sha256"},
             "JOURNAL_FIELDS_INVALID")
        body = {k: v for k, v in doc.items() if k != "record_sha256"}
        need(doc["schema"] == SCHEMA and doc["sequence"] == index and
             doc["phase"] == PHASES[index] and doc["event"] == EVENTS[index] and
             doc["previous_sha256"] == previous and
             doc["record_sha256"] == sha(canonical(body)), "JOURNAL_CHAIN_INVALID")
        need(type(doc["attempt_id"]) is str and HEX32.fullmatch(doc["attempt_id"]), "JOURNAL_ATTEMPT_INVALID")
        need(type(doc["authorization_sha256"]) is str and HEX64.fullmatch(doc["authorization_sha256"]), "JOURNAL_AUTH_INVALID")
        need(type(doc["bundle_sha256"]) is str and HEX64.fullmatch(doc["bundle_sha256"]), "JOURNAL_BUNDLE_INVALID")
        need(type(doc["operator_uid"]) is int and doc["operator_uid"] > 0, "JOURNAL_UID_INVALID")
        need(type(doc["revocation_sha256"]) is str and HEX64.fullmatch(doc["revocation_sha256"]),
             "JOURNAL_REVOCATION_SHA_INVALID")
        need(type(doc["revocation_sequence"]) is int and doc["revocation_sequence"] >= 1,
             "JOURNAL_REVOCATION_SEQUENCE_INVALID")
        need(type(doc["authority_check_sha256"]) is str and HEX64.fullmatch(doc["authority_check_sha256"]),
             "JOURNAL_AUTHORITY_CHECK_SHA_INVALID")
        need(type(doc["result_sha256"]) is str and HEX64.fullmatch(doc["result_sha256"]),
             "JOURNAL_RESULT_SHA_INVALID")
        need((index < 3 and doc["result_sha256"] == ZERO) or
             (index == 3 and doc["result_sha256"] != ZERO),
             "JOURNAL_RESULT_PHASE_INVALID")
        need(type(doc["monotonic_ns"]) is int and doc["monotonic_ns"] >= 0, "JOURNAL_MONOTONIC_INVALID")
        need(type(doc["checked_at"]) is str and re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", doc["checked_at"]), "JOURNAL_TIME_INVALID")
        if index == 0:
            attempt_id = doc["attempt_id"]
            authorization_sha256 = doc["authorization_sha256"]
            bundle_sha256 = doc["bundle_sha256"]
        else:
            need(doc["attempt_id"] == attempt_id and
                 doc["authorization_sha256"] == authorization_sha256 and
                 doc["bundle_sha256"] == bundle_sha256 and
                 doc["head"] == records[0]["head"] and
                 doc["tree"] == records[0]["tree"] and
                 doc["boot_id"] == records[0]["boot_id"] and
                 doc["operator_uid"] == records[0]["operator_uid"] and
                 doc["revocation_sequence"] >= records[-1]["revocation_sequence"] and
                 (doc["revocation_sequence"] != records[-1]["revocation_sequence"] or
                  doc["revocation_sha256"] == records[-1]["revocation_sha256"]) and
                 doc["monotonic_ns"] >= records[-1]["monotonic_ns"],
                 "JOURNAL_IDENTITY_DRIFT")
        previous = doc["record_sha256"]
        records.append(doc)
    if expected_attempt_id is not None:
        need(attempt_id == expected_attempt_id, "JOURNAL_ATTEMPT_MISMATCH")
    if expected_authorization_sha256 is not None:
        need(authorization_sha256 == expected_authorization_sha256, "JOURNAL_AUTHORIZATION_MISMATCH")
    if expected_bundle_sha256 is not None:
        need(bundle_sha256 == expected_bundle_sha256, "JOURNAL_BUNDLE_MISMATCH")
    return {"records": records, "count": len(records),
            "complete": len(records) == MAX_RECORDS,
            "head_sha256": previous, "attempt_id": attempt_id,
            "authorization_sha256": authorization_sha256,
            "bundle_sha256": bundle_sha256}


def _unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        need(key not in result, "JOURNAL_DUPLICATE_KEY")
        result[key] = value
    return result

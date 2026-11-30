"""R189-F3: one-human signed scope, freshness, revocation and replay refusal.

All keys and receipts are synthetic fixtures. No root, network, VM or lab
operation is performed by this suite.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import base64
import copy
import hashlib
import os
import sys
from pathlib import Path
import tempfile
import unittest
import uuid
import zipfile
from unittest.mock import patch

from ardrec.coordination import r146_independent_install as crypto
from ardrec.coordination import r163_single_operator_install_policy as legacy
from ardrec.coordination import r189_execution_identity as f2
from ardrec.coordination import r189_single_operator_profile as f1
from ardrec.coordination import r189_single_operator_authority as m

HEAD = "a" * 40
TREE = "b" * 40
BOOT = "00000000-0000-4000-8000-000000000001"
UID = os.geteuid() or 1000
OPERATOR = "r189-f3-test-operator"
NOW = datetime.now(timezone.utc).replace(microsecond=0)
ROOT_RUNTIME = "d" * 64


def sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def stamp(value: datetime) -> str:
    return m.utc(value)


def f2_fixture():
    receipt_id = uuid.uuid4().hex
    files = {"src/ardrec/__main__.py": "1" * 64,
             "src/ardrec/coordination/r189_execution_identity.py": "2" * 64,
             "pyproject.toml": "3" * 64}
    source = {"kind": "CHECKOUT", "head": HEAD, "tree": TREE,
              "files_sha256": files,
              "manifest_sha256": sha(f1.canonical(files))}
    runtime = {"python_exe_sha256": "4" * 64,
               "python_exe": "/usr/bin/python3.14",
               "python_version": "3.14.7", "implementation": "cpython",
               "prefix": "/home/cicada/ardrec/.venv",
               "base_prefix": "/usr",
               "source_manifest_sha256": source["manifest_sha256"]}
    profile = f1.build_profile(head=HEAD, tree=TREE,
                               operator_uid=UID, operator_id=OPERATOR)
    doc = {"schema": f2.SCHEMA, "mode": "DEV_LOCAL_OBSERVATION",
           "receipt_id": receipt_id,
           "observed_at": datetime.now(timezone.utc).isoformat(timespec="microseconds"),
           "monotonic_start_ns": 100, "monotonic_end_ns": 200,
           "identity": {"uid": [UID] * 3, "gid": [UID] * 3,
                        "operator_id": OPERATOR, "pid": 1234,
                        "start_ticks": 50, "boot_id": BOOT,
                        "host": "prometheus-test", "kernel": "6.0-test"},
           "source": source, "runtime": runtime,
           "runtime_sha256": sha(f1.canonical(runtime)),
           "f1_profile": profile,
           "f1_profile_sha256": sha(f1.canonical(profile)),
           "nd": dict(f2.ND), "limits": dict(f2.LIMITS)}
    raw = f1.canonical(doc)
    return doc, raw, "receipt-" + receipt_id + ".json"


def bundle_fixture():
    inventory = {"B4/source.py": crypto.B4_SHA,
                 "B9/source.py": crypto.B9_SHA}
    doc = {"schema": "ARDREC-R189-F4-ROOT-SOURCE-BUNDLE-v2",
           "approved_head": HEAD, "approved_tree": TREE,
           "inventory_sha256": sha(f1.canonical(inventory)),
           "operator_uid": UID, "operator_id": OPERATOR,
           "files": {"source/B4/source.py": crypto.B4_SHA,
                     "source/B9/source.py": crypto.B9_SHA},
           "custody_mode": "SINGLE_HUMAN_OPERATOR", "independent_authority": False,
           "operational_activation": False, "root_install_authorized": False,
           "candidate_only": True, "network_traffic_authorized": False,
           "p8": "NO-GO"}
    return doc, f1.canonical(doc)


class R189F3AuthorityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.auth_private, cls.auth_public = m.generate_keypair()
        cls.rev_private, cls.rev_public = m.generate_keypair()
        cls.auth_id = sha(cls.auth_public)[:24]
        cls.rev_id = sha(cls.rev_public)[:24]
        cls.trust = {"schema": m.TRUST_SCHEMA,
                     "authorization_signer": m._signer(cls.auth_public, cls.auth_id),
                     "revocation_signer": m._signer(cls.rev_public, cls.rev_id),
                     "custody_mode": "SINGLE_HUMAN_OPERATOR",
                     "human_operators": 1, "independent_authority": False,
                     "claims_verified_signer_independence": False}
        cls.trust_raw = m.canonical(cls.trust)

    def setUp(self):
        self.f2_doc, self.f2_raw, self.f2_name = f2_fixture()
        self.f2_sha = sha(self.f2_raw)
        self.bundle_doc, self.bundle_raw = bundle_fixture()
        self.inventory_sha = self.bundle_doc["inventory_sha256"]
        self.now = NOW
        self.auth = {
            "schema": m.AUTH_SCHEMA,
            "authorization_id": uuid.uuid4().hex,
            "session": uuid.uuid4().hex[:16],
            "attempt_id": uuid.uuid4().hex,
            "attempt_number": 1, "maximum_attempts": 1,
            "phase": "DEV", "unit_id": m.STAGE_UNIT, "service": "NONE",
            "scenario_id": m.STAGE_SCENARIO, "operation": m.STAGE_OPERATION,
            "head": HEAD, "tree": TREE, "boot_id": BOOT,
            "operator_uid": UID, "operator_id": OPERATOR,
            "f2_receipt_sha256": self.f2_sha,
            "operator_runtime_sha256": self.f2_doc["runtime_sha256"],
            "root_runtime_sha256": ROOT_RUNTIME,
            "root_runtime_path": m.ROOT_PYTHON.as_posix(),
            "agent_bundle_sha256": sha(self.bundle_raw),
            "inventory_sha256": self.inventory_sha,
            "source_b4_sha256": crypto.B4_SHA,
            "source_b9_sha256": crypto.B9_SHA,
            "destinations": list(m.STAGE_DESTINATIONS),
            "valid_from": stamp(self.now - timedelta(seconds=1)),
            "valid_until": stamp(self.now + timedelta(seconds=59)),
            "limits": {"maximum_attempts": 1, "maximum_duration_seconds": 60,
                        "maximum_output_bytes": 65536, "maximum_transfer_bytes": 0,
                        "maximum_connections": 0, "maximum_vm_starts": 0,
                        "autonomous_restore_seconds": 45, "window_seconds": 60},
            "candidate_only": True, "physical_state_change": False,
            "custody_mode": "SINGLE_HUMAN_OPERATOR", "human_operators": 1,
            "independent_authority": False,
            "claims_verified_signer_independence": False,
            "root_install_authorized": False,
            "network_traffic_authorized": False, "vm_start_authorized": False,
            "automatic_execution_authorized": False,
            "a6": "ND", "a9": "NOT_PUBLISHED",
            "p7": "DRAFT_NOT_FROZEN", "p8": "NO-GO",
        }
        self.auth_raw = m.canonical(m.sign(self.auth_private, m.AUTH_PREFIX, self.auth))
        self.rev = {"schema": m.REV_SCHEMA,
                    "authorization_sha256": sha(self.auth_raw),
                    "authorization_id": self.auth["authorization_id"],
                    "attempt_id": self.auth["attempt_id"],
                    "sequence": 1, "previous_sha256": m.ZERO_SHA,
                    "issued_at": stamp(self.now),
                    "valid_until": stamp(self.now + timedelta(seconds=60)),
                    "revoked": False, "reason_code": "ACTIVE"}
        self.rev_raw = m.canonical(m.sign(self.rev_private, m.REV_PREFIX, self.rev))

    def verify(self, **changes):
        args = {"trust_raw": self.trust_raw,
                "authorization_raw": self.auth_raw,
                "revocation_raw": self.rev_raw,
                "f2_receipt_raw": self.f2_raw,
                "f2_receipt_sha256": self.f2_sha,
                "bundle_manifest_raw": self.bundle_raw,
                "operator_id": OPERATOR, "operator_uid": UID,
                "now": self.now, "root_runtime_sha256": ROOT_RUNTIME,
                "root_runtime_path": m.ROOT_PYTHON.as_posix()}
        args.update(changes)
        return m.validate_authority(**args)

    def denied(self, **changes):
        with self.assertRaises((m.Refusal, crypto.Refusal, f2.Stop)):
            self.verify(**changes)

    def test_01_valid_signed_scope(self):
        result = self.verify()
        self.assertTrue(result["cryptographic_signatures_verified"])
        self.assertEqual(result["attempts_remaining"], 0)
        self.assertEqual(result["unit_id"], m.STAGE_UNIT)
        self.assertFalse(result["human_independence_verified"])
        self.assertFalse(result["root_install_authorized"])
        self.assertEqual(result["p8"], "NO-GO")

    def test_02_f2_receipt_digest_mismatch(self):
        self.denied(f2_receipt_sha256="f" * 64)

    def test_03_operator_uid_mismatch(self):
        self.denied(operator_uid=UID + 1)

    def test_04_operator_id_mismatch(self):
        self.denied(operator_id="different-operator")

    def test_05_root_runtime_mismatch(self):
        self.denied(root_runtime_sha256="e" * 64)

    def test_06_root_runtime_path_mismatch(self):
        self.denied(root_runtime_path="/usr/bin/python3")

    def test_07_bundle_manifest_mismatch(self):
        self.denied(bundle_manifest_raw=self.bundle_raw + b" ")

    def test_08_wrong_head_rejected(self):
        altered = copy.deepcopy(self.auth)
        altered["head"] = "f" * 40
        raw = m.canonical(m.sign(self.auth_private, m.AUTH_PREFIX, altered))
        self.denied(authorization_raw=raw)

    def test_09_wrong_tree_rejected(self):
        altered = copy.deepcopy(self.auth)
        altered["tree"] = "f" * 40
        raw = m.canonical(m.sign(self.auth_private, m.AUTH_PREFIX, altered))
        self.denied(authorization_raw=raw)

    def test_10_wrong_phase_rejected(self):
        altered = copy.deepcopy(self.auth)
        altered["phase"] = "PILOT"
        raw = m.canonical(m.sign(self.auth_private, m.AUTH_PREFIX, altered))
        self.denied(authorization_raw=raw)

    def test_11_wrong_unit_rejected(self):
        altered = copy.deepcopy(self.auth)
        altered["unit_id"] = "SSH-01"
        raw = m.canonical(m.sign(self.auth_private, m.AUTH_PREFIX, altered))
        self.denied(authorization_raw=raw)

    def test_12_wrong_operation_rejected(self):
        altered = copy.deepcopy(self.auth)
        altered["operation"] = "OPEN_NETWORK"
        raw = m.canonical(m.sign(self.auth_private, m.AUTH_PREFIX, altered))
        self.denied(authorization_raw=raw)

    def test_13_attempt_reuse_budget_rejected(self):
        altered = copy.deepcopy(self.auth)
        altered["maximum_attempts"] = 2
        altered["limits"]["maximum_attempts"] = 2
        raw = m.canonical(m.sign(self.auth_private, m.AUTH_PREFIX, altered))
        self.denied(authorization_raw=raw)

    def test_14_network_escalation_rejected(self):
        altered = copy.deepcopy(self.auth)
        altered["network_traffic_authorized"] = True
        raw = m.canonical(m.sign(self.auth_private, m.AUTH_PREFIX, altered))
        self.denied(authorization_raw=raw)

    def test_15_human_independence_claim_rejected(self):
        altered = copy.deepcopy(self.auth)
        altered["independent_authority"] = True
        raw = m.canonical(m.sign(self.auth_private, m.AUTH_PREFIX, altered))
        self.denied(authorization_raw=raw)

    def test_16_bad_authorization_signature_rejected(self):
        envelope = m.parse(self.auth_raw)
        envelope["signature_b64"] = base64.b64encode(bytes(64)).decode("ascii")
        self.denied(authorization_raw=m.canonical(envelope))

    def test_17_bad_revocation_signature_rejected(self):
        envelope = m.parse(self.rev_raw)
        envelope["signature_b64"] = base64.b64encode(bytes(64)).decode("ascii")
        self.denied(revocation_raw=m.canonical(envelope))

    def test_18_expired_authorization_rejected(self):
        self.denied(now=self.now + timedelta(seconds=61))

    def test_19_future_authorization_rejected(self):
        altered = copy.deepcopy(self.auth)
        altered["valid_from"] = stamp(self.now + timedelta(seconds=5))
        altered["valid_until"] = stamp(self.now + timedelta(seconds=55))
        raw = m.canonical(m.sign(self.auth_private, m.AUTH_PREFIX, altered))
        self.denied(authorization_raw=raw)

    def test_20_stale_revocation_rejected(self):
        stale = dict(self.rev, valid_until=stamp(self.now + timedelta(seconds=10)))
        stale_raw = m.canonical(m.sign(self.rev_private, m.REV_PREFIX, stale))
        self.denied(revocation_raw=stale_raw, now=self.now + timedelta(seconds=11))

    def test_21_revoked_authorization_rejected(self):
        altered = dict(self.rev, revoked=True, reason_code="OPERATOR_REVOKED")
        raw = m.canonical(m.sign(self.rev_private, m.REV_PREFIX, altered))
        self.denied(revocation_raw=raw)

    def test_22_revocation_history_chain_and_refresh(self):
        later = self.now + timedelta(seconds=20)
        second = dict(self.rev, sequence=2, previous_sha256=sha(self.rev_raw),
                      issued_at=stamp(later),
                      valid_until=stamp(later + timedelta(seconds=60)),
                      reason_code="ACTIVE_REFRESH")
        second_raw = m.canonical(m.sign(self.rev_private, m.REV_PREFIX, second))
        result = m.validate_revocation_history([self.rev_raw, second_raw],
            trust=self.trust, authorization_raw=self.auth_raw,
            now=later + timedelta(seconds=1))
        self.assertEqual(result["sequence"], 2)
        self.assertEqual(result["head_sha256"], sha(second_raw))

    def test_23_expired_old_history_entry_does_not_invalidate_fresh_head(self):
        first_time = self.now - timedelta(seconds=120)
        first = dict(self.rev, issued_at=stamp(first_time),
                     valid_until=stamp(first_time + timedelta(seconds=60)))
        first_raw = m.canonical(m.sign(self.rev_private, m.REV_PREFIX, first))
        second_time = self.now
        second = dict(self.rev, sequence=2, previous_sha256=sha(first_raw),
                      issued_at=stamp(second_time),
                      valid_until=stamp(second_time + timedelta(seconds=60)),
                      reason_code="ACTIVE_REFRESH")
        second_raw = m.canonical(m.sign(self.rev_private, m.REV_PREFIX, second))
        result = m.validate_revocation_history([first_raw, second_raw],
            trust=self.trust, authorization_raw=self.auth_raw,
            now=second_time + timedelta(seconds=1))
        self.assertEqual(result["sequence"], 2)

    def test_24_revocation_sequence_rollback_rejected(self):
        second = dict(self.rev, sequence=2, previous_sha256=sha(self.rev_raw),
                      issued_at=stamp(self.now + timedelta(seconds=1)),
                      valid_until=stamp(self.now + timedelta(seconds=30)))
        second_raw = m.canonical(m.sign(self.rev_private, m.REV_PREFIX, second))
        self.assertRaises(m.Refusal, m.validate_revocation_history,
            [second_raw, self.rev_raw], trust=self.trust,
            authorization_raw=self.auth_raw, now=self.now + timedelta(seconds=2))

    def test_25_revocation_hash_link_tampering_rejected(self):
        second = dict(self.rev, sequence=2, previous_sha256="f" * 64,
                      issued_at=stamp(self.now + timedelta(seconds=1)),
                      valid_until=stamp(self.now + timedelta(seconds=30)))
        second_raw = m.canonical(m.sign(self.rev_private, m.REV_PREFIX, second))
        self.assertRaises(m.Refusal, m.validate_revocation_history,
            [self.rev_raw, second_raw], trust=self.trust,
            authorization_raw=self.auth_raw, now=self.now + timedelta(seconds=2))

    def test_26_terminal_revocation_cannot_be_resurrected(self):
        revoked = dict(self.rev, sequence=2, previous_sha256=sha(self.rev_raw),
                       issued_at=stamp(self.now + timedelta(seconds=1)),
                       valid_until=stamp(self.now + timedelta(seconds=30)),
                       revoked=True, reason_code="OPERATOR_REVOKED")
        revoked_raw = m.canonical(m.sign(self.rev_private, m.REV_PREFIX, revoked))
        active = dict(self.rev, sequence=3, previous_sha256=sha(revoked_raw),
                      issued_at=stamp(self.now + timedelta(seconds=2)),
                      valid_until=stamp(self.now + timedelta(seconds=30)),
                      reason_code="ACTIVE_REFRESH")
        active_raw = m.canonical(m.sign(self.rev_private, m.REV_PREFIX, active))
        self.assertRaises(m.Refusal, m.validate_revocation_history,
            [self.rev_raw, revoked_raw, active_raw], trust=self.trust,
            authorization_raw=self.auth_raw, now=self.now + timedelta(seconds=3),
            allow_revoked=True)

    def test_27_distinct_keys_do_not_claim_distinct_humans(self):
        result = m.validate_authority(trust_raw=self.trust_raw,
            authorization_raw=self.auth_raw, revocation_raw=self.rev_raw,
            f2_receipt_raw=self.f2_raw, f2_receipt_sha256=self.f2_sha,
            bundle_manifest_raw=self.bundle_raw, operator_id=OPERATOR,
            operator_uid=UID, now=self.now, root_runtime_sha256=ROOT_RUNTIME,
            root_runtime_path=m.ROOT_PYTHON.as_posix())
        self.assertEqual(result["human_operators"], 1)
        self.assertFalse(result["human_independence_verified"])

    def test_28_duplicate_json_key_rejected(self):
        with self.assertRaises(m.Refusal):
            m.parse(b'{"a":1,"a":2}\n')

    def test_29_noncanonical_json_rejected(self):
        with self.assertRaises(m.Refusal):
            m.parse(b'{ "a": 1 }\n')

    def test_30_capabilities_are_deny_only(self):
        result = m.capabilities()
        self.assertEqual(result["human_operators"], 1)
        self.assertEqual(result["phase"], "DEV_ONLY")
        self.assertFalse(result["network_traffic_authorized"])
        self.assertFalse(result["root_install_authorized"])
        self.assertEqual(result["p8"], "NO-GO")


    @unittest.skipIf(os.geteuid() == 0, "private authority store must be tested as the nonroot operator")
    def test_31_private_store_and_key_permissions(self):
        with tempfile.TemporaryDirectory() as folder:
            store = Path(folder) / "authority"
            result = m.initialize_store(store, OPERATOR)
            self.assertEqual(result["status"], "AUTHORITY_STORE_CREATED")
            self.assertEqual(store.stat().st_mode & 0o777, 0o700)
            for name in ("authorization-private.pem", "revocation-private.pem",
                         "trust.json", "r163-trust.json", "store.json"):
                path = store / name
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)
                self.assertEqual(path.stat().st_nlink, 1)
            self.assertNotIn("PRIVATE KEY", str(result))
            with self.assertRaises(m.Refusal):
                m.initialize_store(store, OPERATOR)

    def test_32_root_python_identity_is_canonical(self):
        path, digest = m._root_python_identity()
        self.assertEqual(path, "/usr/bin/python3.14")
        self.assertEqual(path, m.ROOT_PYTHON.as_posix())
        self.assertRegex(digest, r"^[0-9a-f]{64}$")

    def test_33_root_python_symlink_is_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            alias = Path(folder) / "python3.14"
            alias.symlink_to(Path(sys.executable).resolve())
            with patch.object(m, "ROOT_PYTHON", alias):
                with self.assertRaises(m.Refusal) as caught:
                    m._root_python_identity()
            self.assertEqual(str(caught.exception), "ROOT_PYTHON_PATH_UNSAFE")

    @unittest.skipIf(os.geteuid() == 0 or f2.ROOT is None,
                     "requires the nonroot operator and the full repository checkout")
    def test_34_issue_refresh_revoke_and_export(self):
        self._exercise_issue_refresh_revoke_export()

    def _exercise_issue_refresh_revoke_export(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            store = root / "authority"
            m.initialize_store(store, OPERATOR)
            receipt_path = root / self.f2_name
            receipt_path.write_bytes(self.f2_raw)
            os.chmod(receipt_path, 0o600)
            bundle_path = root / "bundle-manifest.json"
            bundle_path.write_bytes(self.bundle_raw)
            os.chmod(bundle_path, 0o600)
            issued = m.issue_f4_stage(directory=store, receipt_path=receipt_path,
                receipt_sha256=self.f2_sha, bundle_manifest_path=bundle_path)
            self.assertEqual(issued["status"], "R189_F3_AUTHORIZATION_ISSUED")
            self.assertFalse(issued["network_traffic_authorized"])
            self.assertEqual(m.verify_store(store)["status"], "VALID")
            refreshed = m.refresh_revocation(store)
            self.assertEqual(refreshed["sequence"], 2)
            self.assertEqual(m.verify_store(store)["revocation_sequence"], 2)
            revoked = m.revoke(store, "OPERATOR_REVOKED")
            self.assertEqual(revoked["sequence"], 3)
            self.assertEqual(m.verify_store(store)["status"], "REVOKED")
            with self.assertRaises(m.Refusal):
                m.refresh_revocation(store)
            output = root / "r189-f4-input.zip"
            exported = m.export_input(store, output)
            self.assertEqual(exported["status"], "R189_F3_ROOT_INPUT_EXPORTED")
            self.assertTrue(exported["revoked"])
            with zipfile.ZipFile(output) as archive:
                names = set(archive.namelist())
                self.assertIn("f2-receipt.json", names)
                self.assertIn("r189-revocation-history/000001.json", names)
                self.assertIn("r189-revocation-history/000003.json", names)
                self.assertNotIn("authorization-private.pem", names)
                self.assertNotIn("revocation-private.pem", names)



    def test_35_historical_bundle_cannot_authorize_v2(self):
        historical = dict(self.bundle_doc)

        historical["schema"] = (
            "ARDREC-R189-F4-ROOT-SOURCE-BUNDLE-v1"
        )

        with self.assertRaisesRegex(
            m.Refusal,
            "R189_BUNDLE_BINDING_INVALID",
        ):
            self.verify(
                bundle_manifest_raw=m.canonical(historical),
            )

    def test_36_signed_historical_destinations_refused(self):
        old_scope = dict(self.auth)

        old_scope["destinations"] = [
            "r163-b4-source-candidate-v1",
            "r163-b9-source-candidate-v1",
        ]

        raw = m.canonical(
            m.sign(
                self.auth_private,
                m.AUTH_PREFIX,
                old_scope,
            ),
        )

        with self.assertRaisesRegex(
            m.Refusal,
            "R189_AUTHORIZATION_SCOPE_INVALID",
        ):
            self.verify(
                authorization_raw=raw,
            )


    def test_37_portable_authority_lifecycle(self):
        # Only the interpreter identity is a synthetic
        # fixture. Signatures and store operations are real.
        with patch.object(
            m,
            "_root_python_identity",
            return_value=(
                m.ROOT_PYTHON.as_posix(),
                ROOT_RUNTIME,
            ),
        ):
            self._exercise_issue_refresh_revoke_export()

    def test_38_missing_root_interpreter_is_refused(self):
        with tempfile.TemporaryDirectory() as folder:
            missing = Path(folder) / "python3.14"

            with patch.object(
                m, "ROOT_PYTHON", missing
            ):
                with self.assertRaisesRegex(
                    m.Refusal,
                    "ROOT_PYTHON_NOT_FOUND",
                ):
                    m._root_python_identity()


if __name__ == "__main__":
    unittest.main()

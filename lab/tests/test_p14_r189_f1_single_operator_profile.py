"""R189-F1: exact profile contract and negative tests; no host mutation."""
from __future__ import annotations

import copy
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from ardrec.coordination import r189_single_operator_profile as m

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "ardrec_p14_r189_f1_profile.py"
HEAD = "a" * 40
TREE = "b" * 40
UID = 1000
OPERATOR = "single-operator-test"


def document():
    return m.build_profile(
        head=HEAD,
        tree=TREE,
        operator_uid=UID,
        operator_id=OPERATOR,
    )


class R189F1ProfileTests(unittest.TestCase):
    def test_01_schema_and_version(self):
        doc = document()
        self.assertEqual(doc["schema"], m.SCHEMA)
        self.assertEqual(doc["version"], m.VERSION)

    def test_02_exact_six_logical_roles(self):
        self.assertEqual(tuple(document()["roles"]), m.ROLE_NAMES)

    def test_03_all_roles_share_one_principal(self):
        roles = document()["roles"].values()
        self.assertEqual({x["principal_id"] for x in roles}, {OPERATOR})
        self.assertEqual({x["principal_uid"] for x in roles}, {UID})

    def test_04_single_human_model(self):
        model = document()["human_model"]
        self.assertEqual(model["human_operators"], 1)
        self.assertEqual(model["researchers"], 1)
        self.assertEqual(model["external_operational_actors"], 0)

    def test_05_logical_and_privilege_separation(self):
        separation = document()["separation"]
        self.assertIs(separation["logical_role_separation"], True)
        self.assertIs(separation["privilege_separation_required"], True)

    def test_06_no_false_human_independence(self):
        separation = document()["separation"]
        self.assertIs(separation["independent_authority"], False)
        self.assertIs(separation["human_independence_verified"], False)
        self.assertIs(
            separation["signer_key_separation_proves_human_separation"],
            False,
        )

    def test_07_methodological_change_not_approved(self):
        methodology = document()["methodology"]
        self.assertIs(methodology["academic_change_approved"], False)
        self.assertEqual(
            methodology["review_mode_proposal"],
            "DOCUMENTED_INTERNAL_CONTENT_REVIEW",
        )

    def test_08_no_external_validation_claim(self):
        methodology = document()["methodology"]
        self.assertIs(
            methodology["external_expert_validation_claimed"], False
        )
        self.assertIs(
            methodology["interobserver_reliability_claimed"], False
        )

    def test_09_prespecified_sample_distribution(self):
        methodology = document()["methodology"]
        self.assertEqual(methodology["planned_observations"], 54)
        self.assertEqual(
            methodology["planned_by_protocol"],
            {"FTP": 18, "SMB": 18, "SSH": 18},
        )
        self.assertEqual(sum(methodology["planned_by_protocol"].values()), 54)

    def test_10_all_required_invariants_declared(self):
        invariants = document()["required_invariants"]
        self.assertEqual(set(invariants), set(m.REQUIRED_INVARIANTS))
        self.assertTrue(all(value is True for value in invariants.values()))

    def test_11_historical_contracts_are_not_replaced(self):
        historical = document()["historical_contracts"]
        self.assertIs(historical["replaced"], False)
        self.assertEqual(
            [(x["path"], x["sha256"]) for x in historical["sources"]],
            list(m.HISTORICAL_SOURCES),
        )

    def test_12_runtime_provenance_is_explicitly_unverified(self):
        runtime = document()["runtime_provenance"]
        self.assertIsNone(runtime["boot_id"])
        self.assertIsNone(runtime["runtime_sha256"])
        self.assertIs(runtime["host_observation_performed"], False)
        self.assertIs(runtime["runtime_provenance_verified"], False)

    def test_13_no_operational_authority(self):
        authority = document()["authority"]
        for key in (
            "cryptographic_authorization_verified",
            "revocation_verified",
            "root_install_authorized",
            "network_traffic_authorized",
            "vm_start_authorized",
            "automatic_execution_authorized",
            "operational_generation_published",
            "physical_evidence_admitted",
        ):
            self.assertIs(authority[key], False)
        self.assertIsNone(authority["confirmed_rf"])
        self.assertEqual(authority["a6"], "ND")
        self.assertEqual(authority["a9"], "NOT_PUBLISHED")
        self.assertEqual(authority["p7"], "DRAFT_NOT_FROZEN")
        self.assertEqual(authority["p8"], "NO-GO")

    def test_14_deterministic_builder_and_canonical_bytes(self):
        self.assertEqual(m.canonical(document()), m.canonical(document()))

    def test_15_canonical_parse_roundtrip(self):
        raw = m.canonical(document())
        self.assertEqual(m.parse_profile(raw), document())

    def test_16_profile_verification_summary(self):
        raw = m.canonical(document())
        result = m.verify_profile(
            raw,
            head=HEAD,
            tree=TREE,
            operator_uid=UID,
            operator_id=OPERATOR,
        )
        self.assertEqual(result["profile_sha256"], m.sha256(raw))
        self.assertEqual(result["role_count"], 6)
        self.assertIs(result["profile_contract_match"], True)
        self.assertIs(result["root_install_authorized"], False)
        self.assertEqual(result["p8"], "NO-GO")

    def test_17_duplicate_top_level_json_key_rejected(self):
        raw = b'{"schema":"a","schema":"b"}\n'
        with self.assertRaisesRegex(m.ProfileError, "DUPLICATE_JSON_KEY"):
            m.parse_profile(raw)

    def test_18_duplicate_nested_json_key_rejected(self):
        raw = b'{"nested":{"x":1,"x":2}}\n'
        with self.assertRaisesRegex(m.ProfileError, "DUPLICATE_JSON_KEY"):
            m.parse_profile(raw)

    def test_19_noncanonical_json_rejected(self):
        raw = json.dumps(document(), indent=2).encode("ascii")
        with self.assertRaisesRegex(m.ProfileError, "PROFILE_JSON_NOT_CANONICAL"):
            m.parse_profile(raw)

    def test_20_invalid_json_rejected(self):
        with self.assertRaisesRegex(m.ProfileError, "PROFILE_JSON_INVALID"):
            m.parse_profile(b"{broken}\n")

    def test_21_nonfinite_json_rejected(self):
        with self.assertRaisesRegex(m.ProfileError, "NONFINITE_JSON"):
            m.parse_profile(b'{"value":NaN}\n')

    def test_22_oversized_profile_rejected(self):
        with self.assertRaisesRegex(m.ProfileError, "PROFILE_SIZE_INVALID"):
            m.parse_profile(b" " * (m.MAX_PROFILE_BYTES + 1))

    def test_23_non_object_root_rejected(self):
        with self.assertRaisesRegex(m.ProfileError, "PROFILE_ROOT_NOT_OBJECT"):
            m.parse_profile(b"[]\n")

    def test_24_invalid_head_rejected(self):
        with self.assertRaisesRegex(m.ProfileError, "SOURCE_HEAD_INVALID"):
            m.build_profile(
                head="A" * 40,
                tree=TREE,
                operator_uid=UID,
                operator_id=OPERATOR,
            )

    def test_25_invalid_tree_rejected(self):
        with self.assertRaisesRegex(m.ProfileError, "SOURCE_TREE_INVALID"):
            m.build_profile(
                head=HEAD,
                tree="z" * 40,
                operator_uid=UID,
                operator_id=OPERATOR,
            )

    def test_26_zero_uid_rejected(self):
        with self.assertRaisesRegex(m.ProfileError, "OPERATOR_UID_INVALID"):
            m.build_profile(
                head=HEAD,
                tree=TREE,
                operator_uid=0,
                operator_id=OPERATOR,
            )

    def test_27_boolean_uid_rejected(self):
        with self.assertRaisesRegex(m.ProfileError, "OPERATOR_UID_INVALID"):
            m.build_profile(
                head=HEAD,
                tree=TREE,
                operator_uid=True,
                operator_id=OPERATOR,
            )

    def test_28_unsafe_operator_id_rejected(self):
        with self.assertRaisesRegex(m.ProfileError, "OPERATOR_ID_INVALID"):
            m.build_profile(
                head=HEAD,
                tree=TREE,
                operator_uid=UID,
                operator_id="../operator",
            )

    def test_29_expected_head_mismatch_rejected(self):
        with self.assertRaisesRegex(m.ProfileError, "PROFILE_CONTRACT_MISMATCH"):
            m.validate_profile(
                document(),
                head="c" * 40,
                tree=TREE,
                operator_uid=UID,
                operator_id=OPERATOR,
            )

    def test_30_expected_tree_mismatch_rejected(self):
        with self.assertRaisesRegex(m.ProfileError, "PROFILE_CONTRACT_MISMATCH"):
            m.validate_profile(
                document(),
                head=HEAD,
                tree="c" * 40,
                operator_uid=UID,
                operator_id=OPERATOR,
            )

    def test_31_expected_uid_mismatch_rejected(self):
        with self.assertRaisesRegex(m.ProfileError, "PROFILE_CONTRACT_MISMATCH"):
            m.validate_profile(
                document(),
                head=HEAD,
                tree=TREE,
                operator_uid=UID + 1,
                operator_id=OPERATOR,
            )

    def test_32_expected_operator_id_mismatch_rejected(self):
        with self.assertRaisesRegex(m.ProfileError, "PROFILE_CONTRACT_MISMATCH"):
            m.validate_profile(
                document(),
                head=HEAD,
                tree=TREE,
                operator_uid=UID,
                operator_id="different-operator",
            )

    def test_33_missing_role_rejected(self):
        altered = copy.deepcopy(document())
        altered["roles"].pop("ASSESSOR")
        with self.assertRaisesRegex(m.ProfileError, "PROFILE_CONTRACT_MISMATCH"):
            m.validate_profile(
                altered,
                head=HEAD,
                tree=TREE,
                operator_uid=UID,
                operator_id=OPERATOR,
            )

    def test_34_extra_role_rejected(self):
        altered = copy.deepcopy(document())
        altered["roles"]["AUDITOR"] = copy.deepcopy(altered["roles"]["OPERATOR"])
        with self.assertRaisesRegex(m.ProfileError, "PROFILE_CONTRACT_MISMATCH"):
            m.validate_profile(
                altered,
                head=HEAD,
                tree=TREE,
                operator_uid=UID,
                operator_id=OPERATOR,
            )

    def test_35_role_principal_mismatch_rejected(self):
        altered = copy.deepcopy(document())
        altered["roles"]["CUSTODIAN"]["principal_uid"] = UID + 1
        with self.assertRaisesRegex(m.ProfileError, "PROFILE_CONTRACT_MISMATCH"):
            m.validate_profile(
                altered,
                head=HEAD,
                tree=TREE,
                operator_uid=UID,
                operator_id=OPERATOR,
            )

    def test_36_authority_escalation_rejected(self):
        altered = copy.deepcopy(document())
        altered["authority"]["network_traffic_authorized"] = True
        with self.assertRaisesRegex(m.ProfileError, "PROFILE_CONTRACT_MISMATCH"):
            m.validate_profile(
                altered,
                head=HEAD,
                tree=TREE,
                operator_uid=UID,
                operator_id=OPERATOR,
            )

    def test_37_invariant_downgrade_rejected(self):
        altered = copy.deepcopy(document())
        altered["required_invariants"]["fail_closed"] = False
        with self.assertRaisesRegex(m.ProfileError, "PROFILE_CONTRACT_MISMATCH"):
            m.validate_profile(
                altered,
                head=HEAD,
                tree=TREE,
                operator_uid=UID,
                operator_id=OPERATOR,
            )

    def test_38_methodology_promotion_rejected(self):
        altered = copy.deepcopy(document())
        altered["methodology"]["academic_change_approved"] = True
        with self.assertRaisesRegex(m.ProfileError, "PROFILE_CONTRACT_MISMATCH"):
            m.validate_profile(
                altered,
                head=HEAD,
                tree=TREE,
                operator_uid=UID,
                operator_id=OPERATOR,
            )

    def test_39_capabilities_are_deny_only(self):
        result = m.capabilities()
        self.assertEqual(result["logical_roles"], 6)
        self.assertEqual(result["human_operators"], 1)
        for key in (
            "cryptographic_authorization",
            "revocation_verification",
            "host_identity_attestation",
            "runtime_provenance_verification",
            "root_install",
            "vm_start",
            "network_traffic",
            "host_mutations",
            "a6_admission",
            "a9_publication",
        ):
            self.assertIs(result[key], False)
        self.assertEqual(result["p8"], "NO-GO")

    def test_40_cli_capabilities_read_only(self):
        with tempfile.TemporaryDirectory() as folder:
            result = subprocess.run(
                (sys.executable, str(SCRIPT), "--capabilities"),
                cwd=folder,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=10,
                check=False,
                env={
                    **os.environ,
                    "PYTHONDONTWRITEBYTECODE": "1",
                },
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(list(Path(folder).iterdir()), [])
            self.assertEqual(json.loads(result.stdout), m.capabilities())

    def test_41_cli_current_identity_and_root_denial(self):
        result = subprocess.run(
            (sys.executable, str(SCRIPT), "--current", "--operator-id", OPERATOR),
            cwd=ROOT,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=15,
            check=False,
            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
        )
        if os.geteuid() == 0:
            self.assertEqual(result.returncode, 2)
            self.assertIn(b"NONROOT_OPERATOR_REQUIRED", result.stderr)
            return
        self.assertEqual(result.returncode, 0, result.stderr)
        current = json.loads(result.stdout)
        self.assertRegex(current["identity"]["source_head"], r"^[0-9a-f]{40}$")
        self.assertRegex(current["identity"]["source_tree"], r"^[0-9a-f]{40}$")
        self.assertEqual(current["identity"]["operator_uid"], os.geteuid())
        self.assertIs(current["identity"]["source_identity_attested"], False)
        self.assertEqual(current["authority"]["p8"], "NO-GO")

    def test_42_cli_current_requires_operator_id(self):
        result = subprocess.run(
            (sys.executable, str(SCRIPT), "--current"),
            cwd=ROOT,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=10,
            check=False,
            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn(b"OPERATOR_ID_REQUIRED_FOR_CURRENT_PROFILE", result.stderr)

    def test_43_boolean_integer_substitution_rejected(self):
        mutations = (
            (("human_model", "human_operators"), True),
            (("human_model", "researchers"), True),
            (("human_model", "external_operational_actors"), False),
            (("authority", "root_install_authorized"), 0),
            (("required_invariants", "fail_closed"), 1),
        )
        for path, value in mutations:
            with self.subTest(path=path):
                altered = copy.deepcopy(document())
                altered[path[0]][path[1]] = value
                with self.assertRaisesRegex(m.ProfileError, "PROFILE_CONTRACT_MISMATCH"):
                    m.verify_profile(m.canonical(altered), head=HEAD, tree=TREE,
                                     operator_uid=UID, operator_id=OPERATOR)

    def test_44_float_integer_substitution_rejected(self):
        altered = copy.deepcopy(document())
        altered["methodology"]["planned_observations"] = 54.0
        with self.assertRaisesRegex(m.ProfileError, "PROFILE_CONTRACT_MISMATCH"):
            m.verify_profile(m.canonical(altered), head=HEAD, tree=TREE,
                             operator_uid=UID, operator_id=OPERATOR)


if __name__ == "__main__":
    unittest.main()

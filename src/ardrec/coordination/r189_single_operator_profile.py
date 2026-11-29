"""R189-F1: versioned single-human-operator profile contract.

This module formalizes logical role assignment and explicit authority limits.
It does not authenticate the host, verify signatures or revocations, install a
runtime, grant privileges, start guests, open sockets, admit A6, publish A9,
or authorize P8. Source identity and operator identity are caller-supplied
claims until a later independently reviewed runtime-attestation increment.
"""
from __future__ import annotations

import hashlib
import json
import re
from typing import Any

SCHEMA = "ARDREC-R189-F1-SINGLE-OPERATOR-PROFILE-v1"
VERSION = "2.0-F1"
MAX_PROFILE_BYTES = 32768

HEAD_RE = re.compile(r"[0-9a-f]{40}\Z")
TREE_RE = HEAD_RE
OPERATOR_ID_RE = re.compile(r"[A-Za-z0-9_.-]{1,64}\Z")

ROLE_NAMES = (
    "RESEARCHER",
    "DEVELOPER",
    "ADMINISTRATOR",
    "OPERATOR",
    "ASSESSOR",
    "CUSTODIAN",
)

HISTORICAL_SOURCES = (
    ("docs/development/R179_SINGLE_OPERATOR_BOUNDARY.md",
     "5edff44b35a7185daba0f6142f871d0e6631f7cc0d4509dce3f85c6af492e1b7"),
    ("docs/development/R163_SINGLE_OPERATOR_INSTALL_POLICY.md",
     "a614c707549ad1982ee98e5cd7d4c2f2a0e7a393ef2cf8d5229345f557aef428"),
    ("docs/development/R163_DURABLE_SOURCE_STAGING.md",
     "55b6db5d3c1dfb3e3cf6e03de95cb9e7399cf6cb52146f79b05834541c2f8df8"),
    ("docs/development/R163_V3_BOOTSTRAP.md",
     "4f4ccb18b885018a36046115df119d30ae2a7afb53e6cf69ad70f9d47c09e832"),
    ("docs/development/p14-r146-agente-instalador-independiente-reconstruido.md",
     "5c71d15d9f8bcb10324e9015daeb6afc2a388e14a01c640c163b0db7875e84a0"),
    ("docs/development/p14-r161-control-monousuario-de-desarrollo-y-merge.md",
     "0d56377e6c492ba5bd60c89019ea9a282b3b8efba424cc5cac9cdb76d87ede0a"),
)

REQUIRED_INVARIANTS = (
    "bounded_authorized_scope",
    "bounded_execution",
    "concurrency_control",
    "durable_audit",
    "explicit_authorization",
    "fail_closed",
    "immutable_runtime_provenance",
    "least_privilege",
    "no_false_human_independence",
    "no_synthetic_evidence_promotion",
    "no_uncontrolled_retries",
    "physical_evidence_provenance",
    "restoration_verification",
    "revocation_validation",
    "separate_privileged_runtime",
)

PLANNED_BY_PROTOCOL = {"FTP": 18, "SMB": 18, "SSH": 18}


class ProfileError(ValueError):
    """Stable fail-closed profile-contract refusal."""


def need(condition: bool, code: str) -> None:
    if not condition:
        raise ProfileError(code)


def canonical(document: Any) -> bytes:
    """Return the one accepted canonical JSON representation."""
    try:
        return (
            json.dumps(
                document,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=True,
                allow_nan=False,
            ) + "\n"
        ).encode("ascii")
    except (TypeError, ValueError, OverflowError, UnicodeError) as exc:
        raise ProfileError("PROFILE_VALUE_NOT_CANONICALIZABLE") from exc


def sha256(raw: bytes) -> str:
    need(type(raw) is bytes, "PROFILE_BYTES_REQUIRED")
    return hashlib.sha256(raw).hexdigest()


def _object_without_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        need(key not in result, "DUPLICATE_JSON_KEY")
        result[key] = value
    return result


def parse_profile(raw: bytes) -> dict[str, Any]:
    """Parse only bounded, duplicate-free, canonical ASCII JSON objects."""
    need(type(raw) is bytes and 0 < len(raw) <= MAX_PROFILE_BYTES,
         "PROFILE_SIZE_INVALID")
    try:
        document = json.loads(
            raw.decode("ascii"),
            object_pairs_hook=_object_without_duplicates,
            parse_constant=lambda _value: need(False, "NONFINITE_JSON"),
        )
    except ProfileError:
        raise
    except (ValueError, UnicodeError, TypeError, OverflowError) as exc:
        raise ProfileError("PROFILE_JSON_INVALID") from exc
    need(type(document) is dict, "PROFILE_ROOT_NOT_OBJECT")
    need(canonical(document) == raw, "PROFILE_JSON_NOT_CANONICAL")
    return document


def _validate_identity(*, head: str, tree: str,
                       operator_uid: int, operator_id: str) -> None:
    need(type(head) is str and HEAD_RE.fullmatch(head) is not None,
         "SOURCE_HEAD_INVALID")
    need(type(tree) is str and TREE_RE.fullmatch(tree) is not None,
         "SOURCE_TREE_INVALID")
    need(type(operator_uid) is int and operator_uid > 0,
         "OPERATOR_UID_INVALID")
    need(type(operator_id) is str and
         OPERATOR_ID_RE.fullmatch(operator_id) is not None,
         "OPERATOR_ID_INVALID")


def build_profile(*, head: str, tree: str,
                  operator_uid: int, operator_id: str) -> dict[str, Any]:
    """Build a deterministic declaration; it is not an attestation or permit."""
    _validate_identity(
        head=head,
        tree=tree,
        operator_uid=operator_uid,
        operator_id=operator_id,
    )

    roles = {
        role: {
            "principal_id": operator_id,
            "principal_uid": operator_uid,
            "assignment_kind": "LOGICAL_ROLE_ONLY",
            "independent_human": False,
        }
        for role in ROLE_NAMES
    }

    return {
        "schema": SCHEMA,
        "version": VERSION,
        "identity": {
            "source_head": head,
            "source_tree": tree,
            "operator_uid": operator_uid,
            "operator_id": operator_id,
            "source_identity_attested": False,
            "operator_identity_attested": False,
        },
        "human_model": {
            "operator_model": "SINGLE_USER",
            "custody_mode": "SINGLE_HUMAN_OPERATOR",
            "human_operators": 1,
            "researchers": 1,
            "external_operational_actors": 0,
        },
        "roles": roles,
        "separation": {
            "logical_role_separation": True,
            "privilege_separation_required": True,
            "independent_authority": False,
            "human_independence_verified": False,
            "signer_key_separation_proves_human_separation": False,
        },
        "runtime_provenance": {
            "boot_id": None,
            "runtime_sha256": None,
            "observed_at": None,
            "host_observation_performed": False,
            "runtime_installed": False,
            "runtime_provenance_verified": False,
        },
        "methodology": {
            "academic_change_approved": False,
            "review_mode_proposal": "DOCUMENTED_INTERNAL_CONTENT_REVIEW",
            "methodological_independence_required": True,
            "external_expert_validation_claimed": False,
            "interobserver_reliability_claimed": False,
            "pilot_required": True,
            "freeze_before_definitive_collection": True,
            "planned_observations": 54,
            "planned_by_protocol": dict(PLANNED_BY_PROTOCOL),
        },
        "historical_contracts": {
            "replaced": False,
            "sources": [
                {"path": path, "sha256": digest}
                for path, digest in HISTORICAL_SOURCES
            ],
        },
        "required_invariants": {
            invariant: True for invariant in REQUIRED_INVARIANTS
        },
        "authority": {
            "cryptographic_authorization_verified": False,
            "revocation_verified": False,
            "root_install_authorized": False,
            "network_traffic_authorized": False,
            "vm_start_authorized": False,
            "automatic_execution_authorized": False,
            "operational_generation_published": False,
            "physical_evidence_admitted": False,
            "confirmed_rf": None,
            "a6": "ND",
            "a9": "NOT_PUBLISHED",
            "p7": "DRAFT_NOT_FROZEN",
            "p8": "NO-GO",
        },
    }


def validate_profile(document: dict[str, Any], *, head: str, tree: str,
                     operator_uid: int, operator_id: str) -> bool:
    """Require exact field/value equality against the versioned contract."""
    expected = build_profile(
        head=head,
        tree=tree,
        operator_uid=operator_uid,
        operator_id=operator_id,
    )
    need(type(document) is dict, "PROFILE_ROOT_NOT_OBJECT")
    need(set(document) == set(expected), "PROFILE_FIELDS_INVALID")
    # Canonical bytes distinguish booleans, integers and floats.
    need(canonical(document) == canonical(expected),
         "PROFILE_CONTRACT_MISMATCH")
    return True


def verify_profile(raw: bytes, *, head: str, tree: str,
                   operator_uid: int, operator_id: str) -> dict[str, Any]:
    """Verify canonical profile consistency, never host authority."""
    document = parse_profile(raw)
    validate_profile(
        document,
        head=head,
        tree=tree,
        operator_uid=operator_uid,
        operator_id=operator_id,
    )
    return {
        "schema": SCHEMA + "-checked",
        "profile_sha256": sha256(raw),
        "role_count": len(ROLE_NAMES),
        "human_operators": 1,
        "profile_contract_match": True,
        "source_identity_attested": False,
        "operator_identity_attested": False,
        "runtime_provenance_verified": False,
        "cryptographic_authorization_verified": False,
        "revocation_verified": False,
        "root_install_authorized": False,
        "network_traffic_authorized": False,
        "a6": "ND",
        "a9": "NOT_PUBLISHED",
        "p7": "DRAFT_NOT_FROZEN",
        "p8": "NO-GO",
    }


def capabilities() -> dict[str, Any]:
    """Static capability declaration for the source-only F1 increment."""
    return {
        "schema": SCHEMA + "-capabilities",
        "source_only": True,
        "logical_roles": len(ROLE_NAMES),
        "human_operators": 1,
        "cryptographic_authorization": False,
        "revocation_verification": False,
        "host_identity_attestation": False,
        "runtime_provenance_verification": False,
        "root_install": False,
        "vm_start": False,
        "network_traffic": False,
        "host_mutations": False,
        "a6_admission": False,
        "a9_publication": False,
        "p7": "DRAFT_NOT_FROZEN",
        "p8": "NO-GO",
    }

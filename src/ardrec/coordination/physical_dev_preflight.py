"""Physical DEV preparation review, never operational authority.

Verifies documentary consistency of the isolated RUNNER/VM design.
Does not launch processes, create requests, reserve attempts,
grant authority, access guests or perform network operations.
"""

from __future__ import annotations

import hashlib
import json
import re

SCHEMA = "ardrec-cii-physical-dev-preflight-v1"

PROTOCOLS = ("ssh", "ftp", "smb")

SOURCE_NAMES = frozenset((
    "prospective_dev_contract.py",
    "prospective_dev_signed_scope.py",
    "prospective_dev_a3.py",
    "native_dev_binding.py",
    "native_dev_configuration.py",
    "dev_case_scope.py",
    "live_client_identity.py",
    "frozen_case_material.py",
    "scoped_case_receipt.py",
    "r36_dev_integrated.py",
    "r36_local_observation.py",
    "native_dev_event_journal.py",
    "r146_independent_install.py",
    "r163_single_operator_install_policy.py",
    "r189_single_operator_authority.py",
))

FACTS = (
    "structural_readiness",
    "technical_eligibility",
    "physical_authority",
    "runtime_policy_approved",
    "trust_provenance_verified",
    "scope_signature_verified",
    "authority_window_current",
    "revocation_source_current",
    "isolation_verified",
    "prospective_budget_available",
    "request_identity_compatible",
    "effective_characterization_verified",
)

APPROVAL = (
    "Apruebo la arquitectura de diseño RUNNER/VM para "
    "desarrollar el contrato sucesor DEV, exclusivamente "
    "para observaciones benignas en mi laboratorio propio "
    "y aislado. Conserva los contratos históricos y todas "
    "las guardas. Esta aprobación es de diseño, no una "
    "autorización automática de ejecución física."
)

DESIGN_BOUNDARY = {
    "runtime_policy_approved": False,
    "operational_authority": False,
    "dispatch_allowed": False,
    "granted_observations": 0,
    "native_a5_reserved": 0,
    "technical_a6": "ND",
    "confirmed_rf": None,
    "a9": "NOT_PUBLISHED",
    "p8": "NO-GO",
    "exp": 0,
    "pilot": 0,
}

BASELINE_BOUNDARY = {
    "a3": "BLOCKED",
    "granted_observations": 0,
    "a5_reserved": 0,
    "a6": "ND",
    "confirmed_rf": None,
    "a9": "NOT_PUBLISHED",
    "physical_executions": 0,
    "p8": "NO-GO",
    "exp": 0,
    "pilot": 0,
}

TOPOLOGY = {
    "one_network_per_service": True,
    "three_distinct_service_networks": True,
    "runner_matches_service_networks": True,
    "dev_pilot_shared_network_count": 0,
    "other_domains_sharing_dev_networks": 0,
    "complete_domain_visibility": True,
}

STORAGE = {
    "chains_read": 7,
    "dev_layers": 13,
    "pilot_layers": 9,
    "shared_layers": 0,
    "dev_top_checks_passed": 4,
    "pilot_checks_executed": 0,
}


class PreflightError(ValueError):
    pass


def need(ok, code):
    if not ok:
        raise PreflightError("PHYSICAL_DEV_" + code)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(doc):
    return json.dumps(
        doc,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("ascii")


def equal(actual, expected, code):
    need(canonical(actual) == canonical(expected), code)


def seal(body):
    need("sha256" not in body, "SEAL_FIELD")
    return {**body, "sha256": sha(canonical(body))}


def pairs(items):
    out = {}
    for key, value in items:
        need(key not in out, "DUPLICATE_KEY")
        out[key] = value
    return out


def parse(raw, pin):
    need(
        type(pin) is str
        and re.fullmatch("[0-9a-f]{64}", pin) is not None,
        "PIN_FORMAT",
    )
    need(
        type(raw) is bytes and 0 < len(raw) <= 2_000_000,
        "DOCUMENT_SIZE",
    )
    need(sha(raw) == pin, "RAW_PIN")

    try:
        doc = json.loads(raw, object_pairs_hook=pairs)
        need(type(doc) is dict, "DOCUMENT_TYPE")
        need(canonical(doc) == raw, "CANONICAL")
    except (TypeError, ValueError) as exc:
        raise PreflightError("PHYSICAL_DEV_DOCUMENT") from exc

    body = {k: v for k, v in doc.items() if k != "sha256"}
    need(doc.get("sha256") == sha(canonical(body)), "SEAL")
    return doc


def review(
    *,
    design_raw,
    design_pin,
    baseline_raw,
    baseline_pin,
    source_bytes,
    head,
    tree,
    approval,
):
    """Return documentary preparation only.

    Expected pins must come from retained custody. This function
    checks consistency but does not accredit custody provenance.
    """

    need(approval == APPROVAL, "DESIGN_APPROVAL")

    design = parse(design_raw, design_pin)
    baseline = parse(baseline_raw, baseline_pin)

    need(
        design.get("schema")
        == "ardrec-cii-dev-physical-design-v1"
        and design.get("status") == "DRAFT_NOT_APPROVED",
        "DESIGN_STATUS",
    )

    need(
        baseline.get("schema")
        == "ardrec-cii-dev-offline-baseline-v1"
        and baseline.get("status")
        == "OFFLINE_BASELINE_VERIFIED",
        "BASELINE_STATUS",
    )

    for name, doc in (
        ("DESIGN", design),
        ("BASELINE", baseline),
    ):
        source = doc.get("source", {})

        need(
            source.get("head") == head
            and source.get("tree") == tree
            and type(source.get("merged_pr")) is int
            and source["merged_pr"] == 316,
            name + "_SOURCE",
        )

    need(
        design["source"].get("offline_baseline_sha256")
        == baseline_pin,
        "BASELINE_BINDING",
    )

    equal(
        design.get("boundary"),
        DESIGN_BOUNDARY,
        "DESIGN_BOUNDARY",
    )

    equal(
        baseline.get("boundary"),
        BASELINE_BOUNDARY,
        "BASELINE_BOUNDARY",
    )

    equal(baseline.get("topology"), TOPOLOGY, "TOPOLOGY")
    equal(baseline.get("storage"), STORAGE, "STORAGE")

    equal(
        design.get("architecture"),
        {
            "proposed": "ISOLATED_DEV_RUNNER_GUESTS",
            "historical_scope": "LOOPBACK",
            "scope_compatibility": "PENDING_REVIEW",
            "operational_scope_approved": False,
            "protocols": list(PROTOCOLS),
            "external_network": False,
            "exploitation": False,
            "automatic_retry": False,
            "read_only_observations": True,
        },
        "ARCHITECTURE",
    )

    requirements = design.get("a3_requirements", [])

    need(
        type(requirements) is list
        and len(requirements) == len(FACTS)
        and tuple(row.get("fact") for row in requirements)
        == FACTS
        and all(
            row.get("source_acceptance") == "PENDING"
            and type(row.get("required_source")) is str
            and bool(row["required_source"])
            for row in requirements
        ),
        "A3_REQUIREMENTS",
    )

    expected_paths = {
        "src/ardrec/coordination/" + name
        for name in SOURCE_NAMES
    }

    need(
        type(source_bytes) is dict
        and set(source_bytes) == expected_paths,
        "SOURCE_INVENTORY",
    )

    references = design.get("source_bindings", [])

    need(
        type(references) is list
        and len(references) == len(expected_paths),
        "SOURCE_COUNT",
    )

    seen = set()

    for reference in references:

        need(
            set(reference) == {"path", "sha256"},
            "SOURCE_FIELDS",
        )

        path = reference["path"]

        need(
            path in expected_paths and path not in seen,
            "SOURCE_IDENTITY",
        )

        material = source_bytes[path]

        need(
            type(material) is bytes
            and sha(material) == reference["sha256"],
            "SOURCE_DIGEST",
        )

        seen.add(path)

    need(seen == expected_paths, "SOURCE_COMPLETENESS")

    facts = {name: "ND" for name in FACTS}

    facts.update(
        structural_readiness="FALSO",
        physical_authority="FALSO",
        runtime_policy_approved="FALSO",
        prospective_budget_available="FALSO",
        request_identity_compatible="FALSO",
    )

    return seal({
        "schema": SCHEMA,
        "status": "DOCUMENTARY_PREPARATION_VERIFIED",
        "source_head": head,
        "source_tree": tree,
        "design_sha256": design_pin,
        "baseline_sha256": baseline_pin,
        "approval_text_sha256": sha(approval.encode("utf-8")),
        "approval_kind": "DESIGN_ONLY_NOT_RUNTIME_AUTHORITY",
        "architecture": "ISOLATED_DEV_RUNNER_GUESTS",
        "historical_scope": "LOOPBACK",
        "scope_compatibility": "NOT_OPERATIONALLY_VERIFIED",
        "source_bindings_verified": len(seen),
        "declared_topology_verified": True,
        "declared_storage_verified": True,
        "effective_isolation": "ND",
        "trust_provenance": "ND",
        "services": [
            {
                "protocol": protocol,
                "facts": dict(facts),
                "combined_guard": "FALSO",
                "dispatch_allowed": False,
            }
            for protocol in PROTOCOLS
        ],
        "boundary": dict(DESIGN_BOUNDARY),
    })

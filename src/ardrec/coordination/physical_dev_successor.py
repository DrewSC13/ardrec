"""RUNNER/VM preparation successor, without operational authority.

This contract binds reviewed documentary inputs to native material identity.
It does not authenticate a physical observation, issue a permit, reserve A5,
execute a client, admit A6 or publish an analytical generation.
"""
from __future__ import annotations

import ipaddress

from ardrec.coordination import physical_dev_preflight as p
from ardrec.coordination import prospective_dev_a3 as a3
from ardrec.coordination.native_receipt_material import reference
from ardrec.rules.kernel import evaluate
from ardrec.state import Truth


SCHEMA = "ardrec-cii-dev-runner-vm-successor-v1"
SCOPE = "DOCUMENTARY_PREPARATION_ONLY"
ARCHITECTURE = "ISOLATED_DEV_RUNNER_GUESTS"
PROTOCOLS = ("ssh", "ftp", "smb")
ROLES = (*PROTOCOLS, "runner")

BOUNDARY = {
    "operational_authority": False,
    "dispatch_allowed": False,
    "native_request_created": False,
    "native_a5_reserved": 0,
    "physical_protocol_observations": 0,
    "technical_a6": "ND",
    "confirmed_rf": None,
    "a9": "NOT_PUBLISHED",
    "p8": "NO-GO",
    "exp": 0,
    "pilot": 0,
}

PENDING = (
    "EFFECTIVE_CHARACTERIZATION_REVIEW",
    "RUNTIME_PARAMETER_MATERIAL",
    "TYPED_NATIVE_CATALOGUE",
    "NATIVE_REQUEST_IDENTITY",
    "OPERATIONAL_POLICY_APPROVAL",
    "TRUST_PROVENANCE",
    "SIGNED_SCOPE",
    "CURRENT_AUTHORITY_WINDOW",
    "CURRENT_REVOCATION_SOURCE",
    "EFFECTIVE_OPERATIONAL_ISOLATION",
    "PROSPECTIVE_BUDGET",
    "RUNTIME_RESTORATION",
)


def need(ok, code):
    if not ok:
        raise ValueError("PHYSICAL_DEV_SUCCESSOR_" + code)


def check_boundary(doc):
    """Reject missing, incorrectly typed or promoted boundary fields."""
    need(type(doc) is dict, "DOCUMENT_TYPE")
    for key, expected in BOUNDARY.items():
        need(
            key in doc
            and type(doc[key]) is type(expected)
            and doc[key] == expected,
            "BOUNDARY:" + key,
        )


def endpoint(protocol, role, data):
    """Validate the admitted private preparation topology."""
    need(protocol in PROTOCOLS, "PROTOCOL")
    need(role in (protocol, "runner"), "ENDPOINT_ROLE")
    need(
        type(data) is dict
        and set(data) == {"interface", "mac", "address"},
        "ENDPOINT_FIELDS",
    )
    index = 30 + PROTOCOLS.index(protocol)
    suffix = 1 if role == "runner" else 2
    expected = ipaddress.ip_interface(
        f"10.203.{index}.{suffix}/28"
    )
    observed = ipaddress.ip_interface(data["address"])
    need(observed == expected, "ENDPOINT_ADDRESS")
    need(
        type(data["interface"]) is str
        and bool(data["interface"]),
        "INTERFACE_NAME",
    )
    parts = data["mac"].split(":")
    need(
        len(parts) == 6
        and all(
            len(x) == 2
            and all(c in "0123456789abcdef" for c in x)
            for x in parts
        ),
        "MAC_ADDRESS",
    )
    return dict(data)


def topology_endpoints(topology):
    """Recover exact endpoint identities from the simultaneous cut."""
    domains = topology["domains"]
    need(set(domains) == set(ROLES), "ROLE_SET")

    result = {protocol: {} for protocol in PROTOCOLS}
    macs = set()

    for role in ROLES:
        row = domains[role]
        guest = row["guest"]

        need(
            row["role"] == role
            and guest["role"] == role
            and row["agent_verified"] is True
            and row["stopped"] is True
            and row["forced_stop"] is False
            and guest["default_routes"] == 0
            and guest["forwarding"] is False
            and guest["fixture_verified"] is True,
            "ROLE_PREPARATION:" + role,
        )

        interfaces = guest["interfaces"]

        need(
            len(interfaces) == (3 if role == "runner" else 1),
            "INTERFACE_COUNT",
        )

        for mac, nic in interfaces.items():
            protocol = nic["segment"]

            need(mac not in macs, "MAC_REUSE")
            macs.add(mac)

            need(
                protocol in PROTOCOLS
                and protocol not in (
                    key for key, value in result.items()
                    if role in value
                )
                and row["expected_interfaces"][mac] == protocol
                and len(nic["ipv4"]) == 1,
                "INTERFACE_BINDING",
            )

            address = nic["ipv4"][0]

            result[protocol][role] = endpoint(
                protocol,
                role,
                {
                    "interface": nic["name"],
                    "mac": mac,
                    "address": (
                        address["address"]
                        + "/" + str(address["prefix"])
                    ),
                },
            )

    need(len(macs) == 6, "TOTAL_MAC_COUNT")

    for protocol, pair in result.items():
        need(set(pair) == {protocol, "runner"}, "PAIR_SET")

    return result


def blocked_decision():
    """Use the historical ternary evaluator without granting authority."""
    facts = {name: "ND" for name in a3.FACTS}
    facts.update(
        structural_readiness="FALSO",
        physical_authority="FALSO",
        runtime_policy_approved="FALSO",
        prospective_budget_available="FALSO",
        request_identity_compatible="FALSO",
    )

    decision = a3.gate_model(facts, Truth, evaluate)

    need(
        decision["native_guard"] == "FALSO"
        and decision["combined_guard"] == "FALSO"
        and decision["dispatch_allowed"] is False,
        "NATIVE_GUARD",
    )

    return facts, decision


def review(
    topology_raw,
    topology_pin,
    acceptance_raw,
    acceptance_pin,
    descriptors,
):
    """Bind pinned preparation sources; never infer operational readiness.

    The expected pins must come from an independently retained cut.
    This review is not signature validation or an authority source.
    """
    topology = p.parse(topology_raw, topology_pin)
    acceptance = p.parse(acceptance_raw, acceptance_pin)

    check_boundary(topology)
    check_boundary(acceptance)

    need(
        topology["schema"]
        == "ardrec-cii-dev-integral-topology-v1"
        and topology["status"]
        == "QUARANTINED_TOPOLOGY_STORAGE_RESTORED"
        and acceptance["schema"]
        == "ardrec-cii-dev-native-preparation-acceptance-v1"
        and acceptance["status"]
        == "NATIVE_PREPARATION_MATERIAL_INTEGRATED"
        and acceptance["topology_sha256"] == topology_pin,
        "SOURCE_RELATION",
    )

    for field in ("source_head", "source_tree"):
        need(
            topology[field] == acceptance[field],
            "SOURCE_IDENTITY:" + field,
        )

    for key in (
        "topology_verified",
        "originals_verified",
        "protected_content_verified",
        "host_cleanup_verified",
    ):
        need(topology[key] is True, "TOPOLOGY:" + key)

    for key in (
        "quarantine_retained",
        "active_protocol_isolation_tested",
        "restoration_runtime_verified",
        "restoration_cycle_verified",
    ):
        need(topology[key] is False, "TOPOLOGY_SCOPE:" + key)

    need(
        acceptance["material_scope"] == "PRIVATE_PREPARATION_ONLY"
        and acceptance["repository_sources_modified"] is False
        and acceptance["historical_contracts_modified"] is False
        and acceptance["native_readbacks"] == 3,
        "ACCEPTANCE_SCOPE",
    )

    need(
        set(topology["networks"]) == set(PROTOCOLS)
        and set(topology["storage_restoration"]) == set(ROLES),
        "TOPOLOGY_INVENTORY",
    )

    for role, restored in topology["storage_restoration"].items():
        need(
            restored["mutated_content_distinct"] is True
            and restored["restored_virtual_content_equal"] is True
            and restored["runtime_reboot_verified"] is False
            and restored["parent"] == topology["domains"][role]["parent"],
            "RESTORATION:" + role,
        )

    need(
        type(descriptors) is dict
        and set(descriptors) == set(PROTOCOLS),
        "MATERIAL_SET",
    )

    accepted = acceptance["services"]

    need(
        tuple(row["protocol"] for row in accepted) == PROTOCOLS,
        "ACCEPTED_PROTOCOLS",
    )

    endpoints = topology_endpoints(topology)
    facts, decision = blocked_decision()
    services = []

    for item in accepted:
        protocol = item["protocol"]
        raw = descriptors[protocol]

        need(
            reference(raw) == item["reference"]
            and len(raw) == item["byte_count"],
            "MATERIAL_REFERENCE:" + protocol,
        )

        for key in (
            "retained_rust_persistence",
            "retained_idempotence",
            "retained_mutation_rejection",
            "independent_native_readback",
        ):
            need(item[key] is True, "MATERIAL_REVIEW:" + key)

        descriptor = p.parse(
            raw, item["reference"].removeprefix("sha256:")
        )

        need(
            descriptor["schema"]
            == "ardrec-cii-dev-preparation-descriptor-v1"
            and descriptor["scope"] == SCOPE
            and descriptor["architecture"] == ARCHITECTURE
            and descriptor["protocol"] == protocol
            and descriptor["topology_sha256"] == topology_pin
            and descriptor["source_head"] == topology["source_head"]
            and descriptor["source_tree"] == topology["source_tree"],
            "DESCRIPTOR_SOURCE",
        )

        for key in (
            "operational_authority",
            "native_request_created",
            "runtime_parameters_verified",
            "physical_observation",
        ):
            need(descriptor[key] is False, "DESCRIPTOR_SCOPE:" + key)

        need(
            descriptor["p8"] == "NO-GO",
            "DESCRIPTOR_P8",
        )

        pair = endpoints[protocol]

        need(
            descriptor["server_endpoint"] == pair[protocol]
            and descriptor["runner_endpoint"] == pair["runner"],
            "DESCRIPTOR_ENDPOINT_BINDING",
        )

        for role, key in (
            (protocol, "server_guest_receipt_sha256"),
            ("runner", "runner_guest_receipt_sha256"),
        ):
            need(
                descriptor[key] == p.sha(
                    p.canonical(topology["domains"][role]["guest"])
                ),
                "GUEST_RECEIPT_BINDING",
            )

        need(
            descriptor["storage_restoration_sha256"] == p.sha(
                p.canonical(topology["storage_restoration"][protocol])
            ),
            "STORAGE_RECEIPT_BINDING",
        )

        services.append({
            "protocol": protocol,
            "preparation_reference": item["reference"],
            "server_endpoint": pair[protocol],
            "runner_endpoint": pair["runner"],
            "preparation_verified": True,
            "runtime_parameters_verified": False,
            "technical_eligibility": "ND",
            "a3_facts": dict(facts),
            "a3_decision": dict(decision),
            "pending_requirements": list(PENDING),
        })

    need(
        len({x["preparation_reference"] for x in services}) == 3,
        "DISTINCT_MATERIAL",
    )

    return p.seal({
        "schema": SCHEMA,
        "scope": SCOPE,
        "architecture": ARCHITECTURE,
        "status": "SUCCESSOR_PREPARATION_BOUND",
        "source_head": topology["source_head"],
        "source_tree": topology["source_tree"],
        "topology_sha256": topology_pin,
        "acceptance_sha256": acceptance_pin,
        "services": services,
        "storage_restoration_verified": True,
        "runtime_restoration_verified": False,
        "operational_isolation_verified": False,
        **BOUNDARY,
    })

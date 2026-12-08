"""Offline physical DEV characterization input.

Package metadata is not effective service configuration.
No risk ratings, dispatch permission or physical facts are inferred.
"""

from __future__ import annotations

import re

from . import physical_dev_preflight as p
from .e3_characterization_contract import ORDINAL_FIELDS

SCHEMA = "ardrec-cii-physical-dev-characterization-v1"

ROLES = ("ssh", "ftp", "smb", "runner")

SERVERS = {
    "ssh": "openssh-server",
    "ftp": "vsftpd",
    "smb": "samba",
}

CLIENTS = {
    "ssh": "openssh-client",
    "ftp": "curl",
    "smb": "smbclient",
}

FIELDS = (
    "exposure",
    "probability",
    "impact",
    "operational_importance",
    "data_sensitivity",
    "dependencies",
)

BOUNDARY = {
    "operational_authority": False,
    "a3": "BLOCKED",
    "a5_reserved": 0,
    "technical_a6": "ND",
    "confirmed_rf": None,
    "p8": "NO-GO",
    "exp": 0,
    "pilot": 0,
}


def need(ok, code):
    if not ok:
        raise ValueError("PHYSICAL_CHARACTERIZATION_" + code)


def pin(value):
    return (
        type(value) is str
        and re.fullmatch("[0-9a-f]{64}", value) is not None
        and value != "0" * 64
    )


def package_index(rows):
    need(type(rows) is list, "PACKAGE_LIST")

    result = {}

    for row in rows:

        need(
            type(row) is dict
            and set(row) == {
                "package", "version", "architecture"
            },
            "PACKAGE_FIELDS",
        )

        name = row["package"]

        need(
            type(name) is str
            and bool(name)
            and name not in result,
            "PACKAGE_IDENTITY",
        )

        for field in ("version", "architecture"):
            value = row[field]

            need(
                type(value) is str
                and 0 < len(value) <= 128
                and value != "ND",
                "PACKAGE_METADATA",
            )

        result[name] = dict(row)

    return result


def review(*, inventory_raw, inventory_pin, head, tree):
    """Produce source-bound inputs, not an effective characterization."""

    doc = p.parse(inventory_raw, inventory_pin)

    need(
        doc.get("schema")
        == "ardrec-cii-dev-guest-inventory-v1"
        and doc.get("scope") == "OFFLINE_PACKAGE_METADATA_ONLY",
        "SCHEMA",
    )

    need(
        doc.get("source_head") == head
        and doc.get("source_tree") == tree,
        "SOURCE",
    )

    need(
        type(doc.get("complete_rows")) is int
        and doc["complete_rows"] == 4
        and type(doc.get("expected_rows")) is int
        and doc["expected_rows"] == 4
        and doc.get("dev_disk_metadata_unchanged") is True
        and doc.get("effective_characterization") == "ND"
        and type(doc.get("target_guest_boots")) is int
        and doc["target_guest_boots"] == 0
        and type(doc.get("pilot_guest_reads")) is int
        and doc["pilot_guest_reads"] == 0,
        "INVENTORY_SCOPE",
    )

    need(
        p.canonical({
            key: doc.get(key)
            for key in BOUNDARY
        }) == p.canonical(BOUNDARY),
        "BOUNDARY",
    )

    rows = doc.get("rows")

    need(
        type(rows) is list
        and len(rows) == 4
        and tuple(row.get("role") for row in rows) == ROLES,
        "ROLE_INVENTORY",
    )

    need(
        set(FIELDS) == ORDINAL_FIELDS,
        "NATIVE_ORDINAL_FIELDS",
    )

    records = {}
    packages = {}
    databases = set()
    disk_pins = set()

    for row in rows:

        role = row["role"]

        need(
            row.get("domain") == "ardrec-r33-dev-" + role
            and row.get("status") == "COLLECTED"
            and row.get("runtime_service_state") == "ND"
            and row.get("effective_configuration") == "ND"
            and row.get("physical_characterization_accredited")
            is False,
            "ROLE_SCOPE",
        )

        need(
            pin(row.get("os_release_sha256"))
            and pin(row.get("package_database_sha256")),
            "METADATA_PINS",
        )

        disk = row.get("disk_binding", {})

        need(
            set(disk) == {"xml_sha256", "metadata_sha256"}
            and all(pin(value) for value in disk.values())
            and disk["metadata_sha256"] not in disk_pins,
            "DISK_BINDING",
        )

        disk_pins.add(disk["metadata_sha256"])

        os_info = row.get("operating_system")

        need(
            type(os_info) is dict
            and os_info.get("ID") == "debian"
            and os_info.get("VERSION_ID") == "13",
            "OPERATING_SYSTEM",
        )

        records[role] = row
        packages[role] = package_index(
            row["installed_packages"]
        )

        databases.add(row["package_database_sha256"])

    # Equal package database digests imply equal metadata
    # for packages present in both filtered views.
    for left in ROLES:
        for right in ROLES:

            if (
                records[left]["package_database_sha256"]
                != records[right]["package_database_sha256"]
            ):
                continue

            overlap = set(packages[left]) & set(packages[right])

            for name in overlap:
                need(
                    packages[left][name] == packages[right][name],
                    "COMMON_DATABASE_CONTRADICTION",
                )

    services = []

    for protocol in SERVERS:

        server = SERVERS[protocol]
        client = CLIENTS[protocol]

        need(server in packages[protocol], "SERVER_PACKAGE")
        need(client in packages["runner"], "CLIENT_PACKAGE")

        services.append({
            "protocol": protocol,
            "declared_server_domain": records[protocol]["domain"],
            "declared_client_domain": records["runner"]["domain"],
            "server_package": packages[protocol][server],
            "client_package": packages["runner"][client],
            "server_disk_binding": records[protocol]["disk_binding"],
            "client_disk_binding": records["runner"]["disk_binding"],
            "architecture": "ISOLATED_DEV_RUNNER_GUESTS",
            "ratings": {
                name: {
                    "ordinal": None,
                    "justification": None,
                    "support_sha256": None,
                }
                for name in FIELDS
            },
            "effective_service": "ND",
            "effective_isolation": "ND",
            "effective_characterization": "ND",
            "r0": None,
        })

    return p.seal({
        "schema": SCHEMA,
        "status": "OFFLINE_INPUTS_BOUND_RATINGS_PENDING",
        "source_head": head,
        "source_tree": tree,
        "inventory_sha256": inventory_pin,
        "declared_roles": 4,
        "package_database_distinct_digests": len(databases),
        "role_exclusivity_accredited": False,
        "runner_rustc_dpkg_observed": (
            "rustc" in packages["runner"]
        ),
        "runner_cargo_dpkg_observed": (
            "cargo" in packages["runner"]
        ),
        "runtime_toolchain_verified": False,
        "services": services,
        "boundary": dict(BOUNDARY),
    })

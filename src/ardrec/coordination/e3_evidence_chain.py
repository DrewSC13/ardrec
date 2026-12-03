"""E3 integrated documentary evidence chain.

Reconcile the existing native E3 contract with R361,
R362 and R363. No technical or operational promotion.
"""

from copy import deepcopy

from ardrec.analytics.exact_preview import canonical, digest
from ardrec.analytical_references import fingerprint

from ardrec.coordination import (
    e3_native_semantic_contract as native,
)

from ardrec.evidence import (
    native_support_integrity as material,
    native_family_review as family,
    native_content_review as content,
)


SCHEMA = "ARDREC-E3-EVIDENCE-CHAIN-v1"

CONTEXT = (
    "record_id",
    "execution_id",
    "configuration_sha256",
    "head_sha256",
    "generation",
)

CONTENT_STATUSES = frozenset({
    "MATCH",
    "MISMATCH",
    "INCOMPLETE",
    "CONTRADICTORY_DIGEST_RECORD",
})


def require(ok, code):

    if not ok:
        raise ValueError(code)


def equal(left, right, code):

    require(
        canonical(left) == canonical(right),
        code,
    )


def sealed(document, schema):

    require(
        type(document) is dict
        and document.get("schema") == schema,
        "E3_CHAIN_SOURCE_SCHEMA",
    )

    pin = document.get("sha256")

    fingerprint(pin)

    require(
        digest({
            key: value
            for key, value in document.items()
            if key != "sha256"
        }) == pin,
        "E3_CHAIN_SOURCE_SEAL",
    )

    return pin


def index(rows, fields):

    result = {}

    for row in rows:

        key = tuple(row[name] for name in fields)

        require(
            key not in result,
            "E3_CHAIN_DUPLICATE_IDENTITY",
        )

        result[key] = row

    return result


def same_context(reference, report):

    for name in CONTEXT:

        equal(
            reference[name],
            report[name],
            "E3_CHAIN_CONTEXT_MISMATCH:" + name,
        )


def _boundary(report):

    require(
        report["operational_dispatch"] is False
        and report["published_generation"] is None
        and report["experimental_admitted"] == 0
        and report["p8"] == "NO-GO",
        "E3_CHAIN_OPERATIONAL_PROMOTION",
    )

    if "confirmed_rf" in report:

        require(
            report["confirmed_rf"] is None,
            "E3_CHAIN_RISK_PROMOTION",
        )

    if "a6" in report:

        require(
            report["a6"] == "ND",
            "E3_CHAIN_A6_PROMOTION",
        )

    if "technical_conditions_accredited" in report:

        require(
            report["technical_conditions_accredited"] == 0,
            "E3_CHAIN_TECHNICAL_PROMOTION",
        )


def reconcile(base, support, families, contents):

    pins = {
        "native_semantic_sha256":
            sealed(base, native.SCHEMA),

        "support_sha256":
            sealed(support, material.SCHEMA),

        "family_sha256":
            sealed(families, family.SCHEMA),

        "content_sha256":
            sealed(contents, content.SCHEMA),
    }

    for report in (
        base,
        support,
        families,
        contents,
    ):

        _boundary(report)
        same_context(base, report)

    require(
        base["provenance_sha256"]
            == support["provenance_sha256"]
            == families["provenance_sha256"]
        and families["support_report_sha256"]
            == pins["support_sha256"]
        and contents["family_report_sha256"]
            == pins["family_sha256"],
        "E3_CHAIN_REPORT_LINK_MISMATCH",
    )

    require(
        base["counter_provenance_reconciled"] is True
        and support["technical_truth_accredited"] is False
        and support["physical_origin_accredited"] is False
        and families["technical_truth_accredited"] is False
        and families["confirmed_rf_count"] == 0
        and contents["physical_origin_accredited"] is False
        and contents["external_reference_custody_accredited"]
            is False,
        "E3_CHAIN_AUTHORITY_MISMATCH",
    )

    linked = {}

    for service in base["services"]:

        sid = service["service_scenario_id"]

        for case in service["cases"]:

            cid = case["derived_case_id"]

            for receipt in case["receipts"]:

                if not receipt["documentary_link_verified"]:
                    continue

                aid = receipt["attempt_id"]

                require(
                    aid not in linked
                    and receipt["start_status"]
                        == "VERIFICADO",
                    "E3_CHAIN_RECEIPT_INVALID",
                )

                linked[aid] = {
                    "attempt_id": aid,
                    "service_scenario_id": sid,
                    "derived_case_id": cid,
                    "condition_id":
                        receipt["catalog_condition_id"],
                    "request_sha256":
                        receipt["request_sha256"],
                    "report_sha256":
                        receipt["report_sha256"],
                    "incorporation_event":
                        receipt["event_reference"],
                    "incorporation_generation":
                        receipt["generation"],
                }

    require(
        len(linked) == base["documentary_links_verified"],
        "E3_CHAIN_LINKED_ATTEMPT_COUNT",
    )

    support_index = index(
        support["supports"],
        ("attempt_id", "support_reference"),
    )

    family_index = index(
        families["attempts"],
        ("attempt_id",),
    )

    content_index = index(
        contents["results"],
        ("attempt_id",),
    )

    require(
        {key[0] for key in family_index}
            == set(linked)
        and len(family_index)
            == families["reviewed_attempts"],
        "E3_CHAIN_FAMILY_INVENTORY",
    )

    require(
        len(support_index) == support["declared_supports"]
        and sum(
            row["bytes_verified"]
            for row in support_index.values()
        ) == support["verified_supports"],
        "E3_CHAIN_SUPPORT_COUNTER_MISMATCH",
    )

    for (aid, _), row in support_index.items():

        require(
            aid in linked,
            "E3_CHAIN_FOREIGN_SUPPORT",
        )

        for key, value in linked[aid].items():

            equal(
                row[key],
                value,
                "E3_CHAIN_SUPPORT_RECEIPT_MISMATCH:" + key,
            )

        require(
            row["technical_truth_accredited"] is False,
            "E3_CHAIN_SUPPORT_TRUTH_PROMOTED",
        )

    expected_content = {
        key
        for key, row in family_index.items()
        if row["family_id"] in content.FAMILIES
    }

    require(
        set(content_index) == expected_content
        and len(content_index)
            == contents["reviewed_attempts"],
        "E3_CHAIN_CONTENT_INVENTORY",
    )

    attempts = []

    for aid, receipt in sorted(linked.items()):

        review = family_index[(aid,)]

        for key, value in receipt.items():

            equal(
                review[key],
                value,
                "E3_CHAIN_FAMILY_RECEIPT_MISMATCH:" + key,
            )

        require(
            review["a6"] == "ND"
            and review["confirmed_rf"] is None
            and review["baseline_accredited"] is False
            and review["downward_replacement_applied"] is False
            and review["required_semantic_supports_accredited"]
                == 0,
            "E3_CHAIN_FAMILY_TRUTH_PROMOTED",
        )

        actual_supports = [
            row for (owner, _), row in support_index.items()
            if owner == aid
        ]

        actual_supports.sort(
            key=lambda row: row["support_reference"]
        )

        required_verified = 0
        mapped = set()

        for role in review["support_roles"]:

            ref = role["support_reference"]

            require(
                role["semantic_truth"] == "ND",
                "E3_CHAIN_ROLE_TRUTH_PROMOTED",
            )

            if ref is None:

                require(
                    role["bytes_verified"] is False
                    and role["support_sha256"] is None,
                    "E3_CHAIN_UNMAPPED_ROLE_PROMOTED",
                )

                continue

            require(
                ref not in mapped
                and (aid, ref) in support_index,
                "E3_CHAIN_ROLE_SOURCE_MISSING",
            )

            mapped.add(ref)

            source = support_index[(aid, ref)]

            equal(
                role["support_sha256"],
                source["support_sha256"],
                "E3_CHAIN_ROLE_HASH_MISMATCH",
            )

            equal(
                role["bytes_verified"],
                source["bytes_verified"],
                "E3_CHAIN_ROLE_VERIFICATION_MISMATCH",
            )

            equal(
                role["material_status"],
                source["status"],
                "E3_CHAIN_ROLE_STATUS_MISMATCH",
            )

            required_verified += int(
                role["bytes_verified"]
            )

        require(
            required_verified
                == review["required_supports_bytes_verified"],
            "E3_CHAIN_REQUIRED_SUPPORT_COUNT",
        )

        known = content_index.get((aid,))

        if known is None:

            content_status = "NOT_APPLICABLE"

        else:

            for field in content.IDENTITY:

                equal(
                    known[field],
                    review[field],
                    "E3_CHAIN_CONTENT_IDENTITY:" + field,
                )

            require(
                known["content_review"] in CONTENT_STATUSES
                and known["technical_condition_truth"] == "ND"
                and known["physical_origin_accredited"] is False
                and known["a6"] == "ND"
                and known["confirmed_rf"] is None,
                "E3_CHAIN_CONTENT_TRUTH_PROMOTED",
            )

            content_status = known["content_review"]

        attempts.append({
            **receipt,
            "family_id": review["family_id"],
            "variant": review["variant"],
            "support_inventory": actual_supports,
            "support_roles": review["support_roles"],
            "required_support_count":
                review["required_support_count"],
            "required_supports_bytes_verified":
                required_verified,
            "required_material_coverage":
                review["required_material_coverage"],
            "acceptance_material_coverage":
                review["acceptance_material_coverage"],
            "content_status": content_status,
            "content_review": known,
            "family_preview": review["family_preview"],
            "hypothetical_interval":
                review["hypothetical_interval"],
            "interval_sha256":
                review["interval_sha256"],
            "a8_preview": review["a8"],
            "technical_classification": "ND",
            "active_evidence_revision": None,
            "confirmed_contribution": None,
            "confirmed_rf": None,
        })

    condition_index = index(
        support["conditions"],
        ("service_scenario_id", "condition_id"),
    )

    native_conditions = index(
        base["documentary_conditions"],
        ("service_scenario_id", "condition_id"),
    )

    require(
        set(condition_index) == set(native_conditions),
        "E3_CHAIN_CONDITION_INVENTORY",
    )

    conditions = []

    for key, row in sorted(condition_index.items()):

        sid, cid = key

        selected = [
            item for item in attempts
            if item["service_scenario_id"] == sid
            and item["condition_id"] == cid
        ]

        declared = sum(
            len(item["support_inventory"])
            for item in selected
        )

        verified = sum(
            entry["bytes_verified"]
            for item in selected
            for entry in item["support_inventory"]
        )

        require(
            declared == row["declared_supports"]
            and verified == row["verified_supports"]
            and row["classification"] == "ND"
            and row["confirmed_contribution"] is None,
            "E3_CHAIN_CONDITION_COUNTER_MISMATCH",
        )

        conditions.append({
            "service_scenario_id": sid,
            "condition_id": cid,
            "attempt_ids": sorted(
                item["attempt_id"]
                for item in selected
            ),
            "declared_supports": declared,
            "verified_supports": verified,
            "documentary_coverage":
                row["documentary_coverage"],
            "content_statuses": sorted(
                item["content_status"]
                for item in selected
            ),
            "classification": "ND",
            "active_evidence_revision": None,
            "confirmed_contribution": None,
        })

    result = {
        "schema": SCHEMA,
        "scope": "PINNED_DOCUMENTARY_EVIDENCE_CHAIN",
        **{
            name: base[name]
            for name in CONTEXT
        },
        "state_sha256": base["state_sha256"],
        "snapshot_sha256": base["snapshot_sha256"],
        "provenance_sha256": base["provenance_sha256"],
        "source_reports": pins,
        "manifest_sha256": support["manifest_sha256"],
        "plan_sha256": families["plan_sha256"],
        "reference_sha256": contents["reference_sha256"],
        "catalog_families": families["catalog_families"],
        "catalog_family_variants":
            families["catalog_family_variants"],
        "incorporated_case_starts":
            base["incorporated_case_starts"],
        "incorporated_case_receipts":
            base["incorporated_case_receipts"],
        "pending_case_attempts":
            base["pending_case_attempts"],
        "declared_supports": support["declared_supports"],
        "verified_supports": support["verified_supports"],
        "verified_logical_bytes":
            support["verified_logical_bytes"],
        "attempts": attempts,
        "conditions": conditions,
        "content_status_counts": {
            name: sum(
                item["content_status"] == name
                for item in attempts
            )
            for name in sorted(
                CONTENT_STATUSES | {"NOT_APPLICABLE"}
            )
        },
        "global_guards": base["global_guards"],
        "source_chain_reconciled": True,
        "physical_origin_accredited": False,
        "external_freshness_accredited": False,
        "technical_truth_accredited": False,
        "technical_conditions_accredited": 0,
        "effective_parameters_accredited": False,
        "new_technical_executions": 0,
        "operational_dispatch": False,
        "a6": "ND",
        "confirmed_rf": None,
        "published_generation": None,
        "experimental_admitted": 0,
        "p8": "NO-GO",
    }

    result["sha256"] = digest(result)

    return result


def build(
    store_path,
    *,
    references,
    expected_reference_sha256,
    family_kwargs,
):
    """Rebuild existing producers and reconcile their outputs."""

    family_kwargs = deepcopy(family_kwargs)
    references = deepcopy(references)

    support_kwargs = family_kwargs["support_kwargs"]

    native_kwargs = support_kwargs["provenance_kwargs"]

    base = native.build(
        store_path,
        **native_kwargs,
    )

    support = material.build(
        store_path,
        **support_kwargs,
    )

    families = family.build(
        store_path,
        **family_kwargs,
    )

    contents = content.build(
        store_path,
        references=references,
        expected_reference_sha256=expected_reference_sha256,
        family_kwargs=family_kwargs,
    )

    report = reconcile(
        base,
        support,
        families,
        contents,
    )

    # Recheck the pinned native source and support inventory.
    # These repeated reads do not certify physical freshness.
    equal(
        native.build(store_path, **native_kwargs),
        base,
        "E3_CHAIN_NATIVE_SOURCE_CHANGED",
    )

    equal(
        material.build(store_path, **support_kwargs),
        support,
        "E3_CHAIN_SUPPORT_SOURCE_CHANGED",
    )

    return report



def _build_compact(store_path, *, references, expected_reference_sha256, family_kwargs):
    """Single E3 composition; historical byte schema and final checks unchanged.

    Not a public report-input API. Nothing persists across calls. The base and
    support producer independently reopen/replay their sources at both ends.
    """
    from ardrec.evidence import native_evidence_provenance as provenance
    family_kwargs = deepcopy(family_kwargs)
    references = deepcopy(references)
    require(type(family_kwargs) is dict and set(family_kwargs) == {
        'plan', 'expected_plan_sha256', 'support_kwargs'}, 'E3_CHAIN_FAMILY_ARGUMENTS')
    support_kwargs = family_kwargs['support_kwargs']
    native_kwargs = support_kwargs['provenance_kwargs']
    base = native.build(store_path, **native_kwargs)
    source = provenance.build(store_path, **native_kwargs)
    support = material.build(store_path, **support_kwargs)
    require(source['sha256'] == base['provenance_sha256'] == support['provenance_sha256'],
            'E3_CHAIN_REPORT_LINK_MISMATCH')
    families = family._build_from_sources(family_kwargs['plan'],
        family_kwargs['expected_plan_sha256'], source, support)
    contents = content._build_from_family(references, expected_reference_sha256,
        families, support_kwargs['manifest'])
    report = reconcile(base, support, families, contents)
    equal(native.build(store_path, **native_kwargs), base, 'E3_CHAIN_NATIVE_SOURCE_CHANGED')
    equal(material.build(store_path, **support_kwargs), support, 'E3_CHAIN_SUPPORT_SOURCE_CHANGED')
    return report


def verify(
    report,
    expected_report_sha256,
    store_path,
    **kwargs,
):

    fingerprint(expected_report_sha256)

    require(
        sealed(report, SCHEMA)
            == expected_report_sha256,
        "E3_CHAIN_EXPECTED_REPORT_MISMATCH",
    )

    equal(
        report,
        build(store_path, **kwargs),
        "E3_CHAIN_REPLAY_MISMATCH",
    )

    return True

"""E3 reconciliation of native counters and evidence provenance.

This contract reviews an existing pinned journal.
It neither creates operational attempts nor establishes
physical truth, operational freshness or A9 publication.
"""

from copy import deepcopy

from ardrec.analytics.exact_preview import canonical, digest
from ardrec.analytical_references import fingerprint
from ardrec.coordination import durable_source_guards as guards
from ardrec.evidence import native_evidence_provenance as provenance


SCHEMA = "ARDREC-E3-NATIVE-SEMANTIC-CONTRACT-v1"

CONTEXT_FIELDS = (
    "record_id",
    "execution_id",
    "configuration_sha256",
    "head_sha256",
    "state_sha256",
    "generation",
    "snapshot_sha256",
)

INCORPORATED_START_STATUSES = frozenset({
    "CASE_BINDING_MISSING",
    "RESULT_NOT_REVIEWABLE",
    "FULL_RESULT_REQUIRED",
    "SUPPORTS_MISSING",
    "SUPPORT_REVIEW_REQUIRED",
})


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def _sealed(document):
    require(
        type(document) is dict,
        "E3_SOURCE_DOCUMENT_INVALID",
    )

    pin = document.get("sha256")

    fingerprint(pin)

    require(
        digest({
            key: value
            for key, value in document.items()
            if key != "sha256"
        }) == pin,
        "E3_SOURCE_SEAL_MISMATCH",
    )

    return pin


def _common_context(diagnostic, evidence):

    require(
        diagnostic.get("schema") == guards.SCHEMA
        and evidence.get("schema") == provenance.SCHEMA,
        "E3_SOURCE_SCHEMA_INVALID",
    )

    for field in CONTEXT_FIELDS:

        require(
            canonical(diagnostic[field])
            == canonical(evidence[field]),
            "E3_NATIVE_CONTEXT_MISMATCH:" + field,
        )

    require(
        diagnostic["dispatch_allowed"] is False
        and diagnostic["published_generation"] is None
        and diagnostic["confirmed_rf"] is None
        and diagnostic["external_freshness_accredited"] is False
        and evidence["technical_truth_accredited"] is False
        and evidence["technical_conditions_accredited"] == 0
        and evidence["published_generation"] is None
        and evidence["operational_dispatch"] is False
        and evidence["a6"] == "ND"
        and evidence["confirmed_rf"] is None
        and diagnostic["p8"] == "NO-GO"
        and evidence["p8"] == "NO-GO",
        "E3_SOURCE_BOUNDARY_INVALID",
    )

    return {
        field: diagnostic[field]
        for field in CONTEXT_FIELDS
    }


def _index_attempts(evidence):

    rows = evidence["attempts"]

    require(
        type(rows) is list
        and len(rows) == evidence["case_attempt_count"],
        "E3_ATTEMPT_INVENTORY_INVALID",
    )

    result = {}

    for row in rows:

        aid = row["attempt_id"]

        require(
            aid not in result,
            "E3_DUPLICATE_ATTEMPT",
        )

        require(
            row["classification"] == "ND"
            and row["technical_truth_accredited"] is False,
            "E3_UNACREDITED_EVIDENCE_PROMOTED",
        )

        result[aid] = row

    return result


def _reconcile(diagnostic, evidence, catalog):

    diagnostic_pin = _sealed(diagnostic)
    evidence_pin = _sealed(evidence)

    context = _common_context(
        diagnostic,
        evidence,
    )

    catalog, bindings = provenance.validate_catalog(
        catalog,
        evidence["catalog_sha256"],
    )

    require(
        all(
            catalog[field] == context[field]
            for field in (
                "record_id",
                "execution_id",
                "configuration_sha256",
            )
        ),
        "E3_CATALOG_CONTEXT_MISMATCH",
    )

    attempts = _index_attempts(evidence)

    seen = set()
    services = []
    service_ids = set()

    pending_ids = set(diagnostic["pending_attempts"])

    require(
        len(pending_ids)
            == len(diagnostic["pending_attempts"])
        and len(pending_ids)
            == evidence["pending_attempt_count"],
        "E3_PENDING_COUNT_MISMATCH",
    )

    for service in diagnostic["services"]:

        sid = service["service_scenario_id"]

        require(
            sid not in service_ids,
            "E3_DUPLICATE_SERVICE",
        )

        service_ids.add(sid)

        counters = service["execution_counters"]

        cases = []
        service_count = 0
        known_cases = set()

        for case in counters["cases"]:

            cid = case["derived_case_id"]

            require(
                cid not in known_cases,
                "E3_DUPLICATE_CASE",
            )

            known_cases.add(cid)

            receipts = []
            case_count = 0

            for receipt in case["receipts"]:

                aid = receipt["attempt_id"]

                require(
                    aid in attempts
                    and aid not in seen,
                    "E3_RECEIPT_ATTEMPT_MISMATCH",
                )

                row = attempts[aid]

                require(
                    row["service_scenario_id"] == sid
                    and row["derived_case_id"] == cid
                    and row["incorporation_event"]
                        == receipt["event_reference"]
                    and type(row["incorporation_generation"]) is int
                    and type(receipt["generation_index"]) is int
                    and row["incorporation_generation"]
                        == receipt["generation_index"]
                    and 0 < receipt["generation_index"]
                        <= context["generation"]
                    and row["request_sha256"]
                        == receipt["request_sha256"]
                    and row["report_sha256"]
                        == receipt["report_sha256"]
                    and aid not in pending_ids,
                    "E3_RECEIPT_PROVENANCE_MISMATCH",
                )

                start = receipt["start_status"]

                if start == "VERIFICADO":

                    require(
                        row["status"]
                            in INCORPORATED_START_STATUSES,
                        "E3_START_STATUS_MISMATCH",
                    )

                    case_count += 1

                elif start == "NO_INICIADO":

                    require(
                        row["status"] == "VERIFIED_NON_START"
                        and not row["documentary_link_verified"],
                        "E3_NON_START_MISMATCH",
                    )

                else:

                    raise ValueError(
                        "E3_UNRESOLVED_START"
                    )

                binding = bindings.get((sid, cid))

                if row["documentary_link_verified"]:

                    require(
                        start == "VERIFICADO"
                        and binding is not None
                        and row["condition_id"]
                            == binding["condition_id"],
                        "E3_CONDITION_BINDING_MISMATCH",
                    )

                receipts.append({
                    "attempt_id": aid,
                    "generation": receipt["generation_index"],
                    "event_reference": receipt["event_reference"],
                    "start_status": start,
                    "request_sha256": receipt["request_sha256"],
                    "report_sha256": receipt["report_sha256"],
                    "catalog_condition_id": (
                        None if binding is None
                        else binding["condition_id"]
                    ),
                    "documentary_status": row["status"],
                    "documentary_link_verified":
                        row["documentary_link_verified"],
                    "technical_classification": "ND",
                    "confirmed_contribution": None,
                })

                seen.add(aid)

            require(
                type(case["confirmed_executions"]) is int
                and case_count
                    == case["confirmed_executions"],
                "E3_CASE_COUNTER_MISMATCH",
            )

            service_count += case_count

            cases.append({
                "derived_case_id": cid,
                "incorporated_starts": case_count,
                "incorporated_receipts": len(receipts),
                "receipts": receipts,
            })

        require(
            type(
                service["incorporated_case_executions"]
            ) is int
            and service_count
                == service["incorporated_case_executions"],
            "E3_SERVICE_COUNTER_MISMATCH",
        )

        services.append({
            "service_scenario_id": sid,
            "confirmed_phase": service["confirmed_phase"],
            "candidate_phase": service["candidate_phase"],
            "candidate_differs": service["candidate_differs"],
            "incorporated_starts": service_count,
            "cases": cases,
            "pending_attempt_ids":
                service["pending_attempt_ids"],
            "ordinary_criteria":
                service["ordinary_criteria"],
            "ordinary_gate":
                service["ordinary_gate"],
            "objective_status": "ND",
            "technical_classification": "ND",
            "confirmed_rf": None,
        })

    incorporated = {
        aid for aid, row in attempts.items()
        if row["incorporation_event"] is not None
    }

    require(
        seen == incorporated,
        "E3_INCORPORATED_RECEIPT_COVERAGE_MISMATCH",
    )

    require(
        all(
            sid in service_ids
            for sid, _ in bindings
        ),
        "E3_CATALOG_SERVICE_SCOPE_MISMATCH",
    )

    pending = []

    for aid, row in sorted(attempts.items()):

        require(
            row["service_scenario_id"] in service_ids,
            "E3_ATTEMPT_SERVICE_SCOPE_MISMATCH",
        )

        if aid in incorporated:
            continue

        require(
            aid in pending_ids
            and row["status"] == "PENDING_INCORPORATION"
            and row["incorporation_generation"] is None
            and row["documentary_link_verified"] is False,
            "E3_PENDING_ATTEMPT_MISMATCH",
        )

        pending.append({
            "attempt_id": aid,
            "service_scenario_id":
                row["service_scenario_id"],
            "derived_case_id": row["derived_case_id"],
            "result_received":
                row["report_sha256"] is not None,
            "incorporated": False,
            "counter_increment": 0,
            "technical_classification": "ND",
        })

    documentary_links = sum(
        row["documentary_link_verified"]
        for row in attempts.values()
    )

    require(
        documentary_links
            == evidence["documentary_links_verified"],
        "E3_DOCUMENTARY_LINK_COUNT_MISMATCH",
    )

    result = {
        "schema": SCHEMA,
        "scope": "PINNED_NATIVE_DOCUMENTARY_REVIEW",
        **context,
        "catalog_sha256": evidence["catalog_sha256"],
        "diagnostic_sha256": diagnostic_pin,
        "provenance_sha256": evidence_pin,
        "services": services,
        "pending_case_attempts": pending,
        "case_attempts": len(attempts),
        "incorporated_case_receipts": len(seen),
        "incorporated_case_starts": sum(
            row["incorporated_starts"]
            for row in services
        ),
        "documentary_links_verified":
            documentary_links,
        "documentary_conditions":
            deepcopy(evidence["conditions"]),
        "global_guards":
            deepcopy(diagnostic["guards"]),
        "journal_quiescence":
            diagnostic["journal_quiescence"],
        "recovery_action":
            diagnostic["recovery_action"],
        "temporal_status":
            diagnostic["temporal_status"],
        "source_context_verified": True,
        "counter_provenance_reconciled": True,
        "catalog_authority_accredited": False,
        "external_freshness_accredited": False,
        "physical_truth_accredited": False,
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
    catalog,
    expected_catalog_sha256,
    expected_head,
    archive_path=None,
    expected_snapshot=None,
    semantic_sources=None,
    expected_semantic_source_sha256=None,
):
    """Reconstruct both reports from the same expected native source."""

    catalog, _ = provenance.validate_catalog(
        catalog,
        expected_catalog_sha256,
    )

    fingerprint(expected_head)

    diagnostic = guards.inspect(
        store_path,
        record_id=catalog["record_id"],
        configuration_sha256=catalog[
            "configuration_sha256"
        ],
        expected_head=expected_head,
        archive_path=archive_path,
        expected_snapshot=expected_snapshot,
        semantic_sources=semantic_sources,
        expected_semantic_source_sha256=expected_semantic_source_sha256,
    )

    evidence = provenance.build(
        store_path,
        catalog=catalog,
        expected_catalog_sha256=expected_catalog_sha256,
        expected_head=expected_head,
        archive_path=archive_path,
        expected_snapshot=expected_snapshot,
        semantic_sources=semantic_sources,
        expected_semantic_source_sha256=expected_semantic_source_sha256,
    )

    return _reconcile(
        diagnostic,
        evidence,
        catalog,
    )


def verify(
    report,
    expected_report_sha256,
    store_path,
    **kwargs,
):
    """Verify by source replay, not by self-declared booleans."""

    fingerprint(expected_report_sha256)

    require(
        _sealed(report) == expected_report_sha256,
        "E3_REPORT_PIN_MISMATCH",
    )

    reconstructed = build(
        store_path,
        **kwargs,
    )

    require(
        canonical(report)
            == canonical(reconstructed),
        "E3_NATIVE_SEMANTIC_REPLAY_MISMATCH",
    )

    return True

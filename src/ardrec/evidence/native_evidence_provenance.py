"""Native receipt provenance index.

Documentary association only. No technical classification,
physical execution or operational publication.
"""

from contextlib import ExitStack
from copy import deepcopy
import hashlib

from ardrec.analytics.exact_preview import canonical, digest
from ardrec.analytical_references import fingerprint, identifier
from ardrec.coordination.durable_source_guards import path_contract
from ardrec.messages import decode_message
from ardrec.persistence import DurableStore
from ardrec.persistence.analytical_archive import AnalyticalArchive
from ardrec.persistence import codec
from ardrec.state import Truth

SCHEMA = "ARDREC-R360-NATIVE-EVIDENCE-PROVENANCE-v1"
CATALOG_SCHEMA = SCHEMA + "-catalog"

MAX_BINDINGS = 1024
MAX_ATTEMPTS = 4096

BINDING_FIELDS = {
    "service_scenario_id",
    "derived_case_id",
    "condition_id",
    "profile_reference",
    "parameters_reference",
}


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def byte_hash(raw):
    return hashlib.sha256(raw).hexdigest()


def validate_catalog(catalog, expected_catalog_sha256):

    fingerprint(expected_catalog_sha256)

    require(
        type(catalog) is dict
        and set(catalog) == {
            "schema",
            "record_id",
            "execution_id",
            "configuration_sha256",
            "bindings",
        }
        and catalog["schema"] == CATALOG_SCHEMA,
        "CATALOG_SCHEMA_INVALID",
    )

    catalog = deepcopy(catalog)

    require(
        digest(catalog) == expected_catalog_sha256,
        "CATALOG_PIN_MISMATCH",
    )

    identifier(catalog["record_id"])
    identifier(catalog["execution_id"])
    fingerprint(catalog["configuration_sha256"])

    rows = catalog["bindings"]

    require(
        type(rows) is list
        and 1 <= len(rows) <= MAX_BINDINGS,
        "CATALOG_DOMAIN_INVALID",
    )

    index = {}

    for row in rows:

        require(
            type(row) is dict
            and set(row) == BINDING_FIELDS,
            "BINDING_SCHEMA_INVALID",
        )

        for value in row.values():
            identifier(value)

        key = (
            row["service_scenario_id"],
            row["derived_case_id"],
        )

        require(
            key not in index,
            "AMBIGUOUS_CASE_CONDITION_BINDING",
        )

        index[key] = row

    return catalog, index


def _reconciled_full_result(attempt, history):
    """Recover only the exact terminal reply from a replayed journal.

    No search by attempt ID alone and no fallback to an older response.
    The journal reducer has already checked request/result correlation.
    """
    terminal = attempt.reports[-1]
    if terminal.query is None:
        return None
    matches = [entry for entry in history if entry['query'] == terminal.query]
    if not matches:
        return None
    require(len(matches) == 1, "RECONCILED_QUERY_AMBIGUOUS")
    reply = matches[0]['reply']
    if reply is None or reply['response'] != terminal.message or reply['result'] is None:
        return None
    raw = reply['result']
    message = decode_message(raw)
    from ardrec.messages import correlate
    correlate(attempt.identity, message)
    require(message['message_type'] == 'execution_result'
            and message['message_id'] == attempt.snapshot['result']['reference']
            and message['payload']['snapshot']['phase'] == attempt.snapshot['phase'],
            "RECONCILED_RESULT_MISMATCH")
    return raw


def attempt_provenance(attempt, bindings, *, history=()):

    request = attempt.identity

    require(
        request["scope"] == "attempt",
        "NON_CASE_REQUEST",
    )

    key = (
        request["service_scenario_id"],
        request["derived_case_id"],
    )

    binding = bindings.get(key)

    receipt = attempt.incorporation

    row = {
        "service_scenario_id": key[0],
        "derived_case_id": key[1],
        "attempt_id": request["attempt_id"],
        "protocol": request["payload"]["protocol"],
        "decision_index": request["decision_index"],
        "request_sha256": byte_hash(attempt.request),
        "report_sha256": None,
        "incorporation_event": None,
        "incorporation_generation": None,
        "condition_id": None,
        "declared_support_references": [],
        "effective_parameters_reference": None,
        "documentary_link_verified": False,
        "support_bytes_verified": False,
        "technical_truth_accredited": False,
        "classification": "ND",
        "status": None,
    }

    if attempt.reports:

        row["report_sha256"] = byte_hash(
            attempt.reports[-1].message
        )

    if receipt is None:

        row["status"] = "PENDING_INCORPORATION"
        return row

    row["incorporation_event"] = receipt.event_reference
    row["incorporation_generation"] = receipt.generation

    require(
        attempt.technical_resolved,
        "INCORPORATED_ATTEMPT_UNRESOLVED",
    )

    snapshot = attempt.snapshot

    if snapshot["start"]["status"] == "NO_INICIADO":

        row["status"] = "VERIFIED_NON_START"
        return row

    require(
        snapshot["start"]["status"] == "VERIFICADO",
        "INCORPORATED_START_UNRESOLVED",
    )

    if binding is None:

        row["status"] = "CASE_BINDING_MISSING"
        return row

    payload = request["payload"]

    require(
        payload["profile_reference"]
            == binding["profile_reference"]
        and payload["parameters_reference"]
            == binding["parameters_reference"],
        "FROZEN_CASE_REFERENCE_MISMATCH",
    )

    row["condition_id"] = binding["condition_id"]

    if (
        snapshot["phase"] != "completed"
        or snapshot["termination"]["status"] != "VERIFICADO"
        or snapshot["cleanup"]["status"] != "completed"
        or snapshot["result"]["status"] != "DISPONIBLE"
    ):

        row["status"] = "RESULT_NOT_REVIEWABLE"
        return row

    final_message = decode_message(
        attempt.reports[-1].message
    )

    # Preserve the terminal report digest used by A9 counters. The exact
    # reconciled result and query receive independent documentary identities.
    if final_message["message_type"] != "execution_result":
        raw = _reconciled_full_result(attempt, history)
        if raw is None:
            row["status"] = "FULL_RESULT_REQUIRED"
            return row
        final_message = decode_message(raw)
        row["reconciled_result_sha256"] = byte_hash(raw)
        row["reconciliation_query_sha256"] = byte_hash(attempt.reports[-1].query)

    outcome = final_message["payload"]["outcome"]

    supports = outcome["supports"]

    row["declared_support_references"] = sorted(supports)

    row["effective_parameters_reference"] = (
        outcome["effective_parameters_reference"]
    )

    if not supports:

        row["status"] = "SUPPORTS_MISSING"
        return row

    row["documentary_link_verified"] = True

    row["status"] = "SUPPORT_REVIEW_REQUIRED"

    return row


def review_bound_reconciliation(store, archive, *, expected_receipt_sha256, expected_policy_sha256,
                                expected_head, material_root):
    """Correlate an archived local AL07-v2 checkpoint with native reply ancestry.

    The receipt and policy pins must come from local custody. Re-read material
    bytes, not the asserted classification. No claim of physical origin, live
    freshness, authorization or technical A6 sufficiency is made.
    """
    from ardrec.clock_archive import ClockArchive
    from ardrec.evidence.native_support_integrity import open_private_root, read_support
    from ardrec.live_peer import canonical as wire, digest as byte_digest
    require(type(archive) is ClockArchive, 'BOUND_RECONCILIATION_ARCHIVE')
    for pin in (expected_receipt_sha256,expected_policy_sha256,expected_head): fingerprint(pin)
    require(store.head_sha256==expected_head and store.temporal_status=='PASS', 'BOUND_RECONCILIATION_HEAD')
    doc=archive.recover(expected_receipt_sha256)
    require(doc['schema']=='ardrec-al04-clock-archive-2', 'BOUND_RECONCILIATION_VERSION')
    b=doc['material_binding']; c=doc['context']; policy=b['policy']
    require(b['policy_sha256']==expected_policy_sha256, 'BOUND_RECONCILIATION_POLICY')
    state=store.state
    require(c['record_id']==state.confirmed.record_id and c['execution_id']==state.execution_id and
            c['configuration_sha256']==state.confirmed.configuration_sha256, 'BOUND_RECONCILIATION_CONTEXT')
    matches=[a for a in state.attempts if a.identity['attempt_id']==c['attempt_id']]
    require(len(matches)==1, 'BOUND_RECONCILIATION_ATTEMPT')
    attempt=matches[0]; req=attempt.identity; payload=req['payload']
    require(req['scope']=='attempt' and req['simulation'] is False and byte_hash(attempt.request)==c['request_sha256'] and
            payload['profile_reference']==policy['profile_reference'] and
            payload['parameters_reference']==policy['parameters_reference'] and req['versions']==policy['versions'] and
            byte_digest(wire(payload))==policy['payload_sha256'], 'BOUND_RECONCILIATION_REQUEST')
    receipt=store.reconciliation_receipt(c['query_sha256'])
    require(receipt['head_before']==c['analytical_head_before'] and receipt['head_after']==c['analytical_head_after'] and
            receipt['response_sha256']==b['response_sha256'] and receipt['result_sha256']==b['result_sha256'],
            'BOUND_RECONCILIATION_REPLY')
    entries=[e for e in store.reconciliation_history if byte_hash(e['query'])==c['query_sha256']]
    require(len(entries)==1, 'BOUND_RECONCILIATION_QUERY')
    q=decode_message(entries[0]['query'])
    require(q['message_id']==c['query_id'] and q['attempt_id']==c['attempt_id'] and
            q['payload']['request_reference']==req['message_id'], 'BOUND_RECONCILIATION_QUERY')
    with open_private_root(material_root) as fd:
        for row in policy['materials'].values():
            require(read_support(fd,row['sha256'],row['byte_count'])==row['byte_count'], 'BOUND_RECONCILIATION_MATERIAL')
    require(store.head_sha256==expected_head and archive.recover(expected_receipt_sha256)==doc,
            'BOUND_RECONCILIATION_CHANGED')
    report={'schema':'ardrec-al07-bound-native-reconciliation-1','scope':'LOCAL_DOCUMENTARY_CORRELATION_ONLY',
            'head_sha256':expected_head,'receipt_sha256':expected_receipt_sha256,'policy_sha256':expected_policy_sha256,
            'attempt_id':c['attempt_id'],'request_sha256':c['request_sha256'],'query_sha256':c['query_sha256'],
            'reply':receipt,'material_bytes_verified':True,'clock_classification':doc['classification']['status'],
            'physical_origin_accredited':False,'external_freshness_accredited':False,'technical_truth_accredited':False,
            'a6':'ND','confirmed_rf':None,'operational_dispatch':False,'p8':'NO-GO'}
    return {**report,'sha256':digest(report)}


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

    catalog, bindings = validate_catalog(
        catalog, expected_catalog_sha256
    )

    fingerprint(expected_head)

    require(
        (archive_path is None) == (expected_snapshot is None),
        "ARCHIVE_PIN_PAIR_REQUIRED",
    )

    if expected_snapshot is not None:
        fingerprint(expected_snapshot)

    with ExitStack() as stack:

        archive = None

        if archive_path is not None:

            archive = stack.enter_context(
                AnalyticalArchive(
                    path_contract(archive_path)
                )
            )

        store = stack.enter_context(
            DurableStore.open(
                path_contract(store_path),
                record_id=catalog["record_id"],
                configuration_sha256=
                    catalog["configuration_sha256"],
                expected_head=expected_head,
                analytical_archive=archive,
                semantic_sources=semantic_sources,
                expected_semantic_source_sha256=expected_semantic_source_sha256,
            )
        )

        state = store.state

        require(
            state.authority is Truth.VERDADERO
            and not state.simulation
            and state.execution_id == catalog["execution_id"],
            "DURABLE_CONTEXT_MISMATCH",
        )

        require(
            store.head_sha256 == expected_head
            and store.analytical_snapshot_sha256
                == expected_snapshot,
            "DURABLE_ANCHOR_MISMATCH",
        )

        known_services = {
            service.service_scenario_id
            for service in state.confirmed.services
        }

        require(
            all(
                sid in known_services
                for sid, _ in bindings
            ),
            "FOREIGN_CATALOG_SERVICE",
        )

        require(
            len(state.attempts) <= MAX_ATTEMPTS,
            "ATTEMPT_INVENTORY_LIMIT",
        )

        state_pin = codec.digest(
            codec.canonical(codec.pack(state))
        )

        rows = []

        non_case_attempts = 0

        # Only the successfully replayed, temporally current native history
        # supplies reconciled results; older structural reports remain readable.
        history = store.reconciliation_history if store.temporal_status == "PASS" else ()
        for attempt in state.attempts:

            if attempt.identity["scope"] != "attempt":

                non_case_attempts += 1
                continue

            rows.append(
                attempt_provenance(attempt, bindings, history=history)
            )

        rows.sort(
            key=lambda row: (
                row["service_scenario_id"],
                row["derived_case_id"],
                row["attempt_id"],
            )
        )

        conditions = {}

        for row in rows:

            if not row["documentary_link_verified"]:
                continue

            key = (
                row["service_scenario_id"],
                row["condition_id"],
            )

            conditions.setdefault(key, []).append({
                "derived_case_id":
                    row["derived_case_id"],
                "attempt_id": row["attempt_id"],
                "request_sha256": row["request_sha256"],
                "report_sha256": row["report_sha256"],
                "incorporation_event":
                    row["incorporation_event"],
                "incorporation_generation":
                    row["incorporation_generation"],
            })

        condition_rows = [
            {
                "service_scenario_id": sid,
                "condition_id": cid,
                "linked_receipts": entries,
                "classification": "ND",
                "active_evidence_revision": None,
                "confirmed_contribution": None,
            }
            for (sid, cid), entries in sorted(
                conditions.items()
            )
        ]

        counts = {}

        for row in rows:

            status = row["status"]

            counts[status] = counts.get(status, 0) + 1

        report = {
            "schema": SCHEMA,
            "scope": "NATIVE_DOCUMENTARY_PROVENANCE_ONLY",
            "catalog_sha256": expected_catalog_sha256,
            "head_sha256": expected_head,
            "state_sha256": state_pin,
            "record_id": state.confirmed.record_id,
            "execution_id": state.execution_id,
            "configuration_sha256":
                state.confirmed.configuration_sha256,
            "generation": state.confirmed.generation,
            "snapshot_sha256": expected_snapshot,
            "attempts": rows,
            "conditions": condition_rows,
            "status_counts": counts,
            "case_attempt_count": len(rows),
            "non_case_attempt_count": non_case_attempts,
            "documentary_links_verified": sum(
                row["documentary_link_verified"]
                for row in rows
            ),
            "pending_attempt_count": len(
                state.pending_attempts
            ),
            "technical_conditions_accredited": 0,
            "support_bytes_verified": 0,
            "technical_truth_accredited": False,
            "external_catalog_authority_accredited": False,
            "external_freshness_accredited": False,
            "a6": "ND",
            "confirmed_rf": None,
            "operational_dispatch": False,
            "published_generation": None,
            "experimental_admitted": 0,
            "p8": "NO-GO",
        }

        require(
            store.head_sha256 == expected_head
            and codec.digest(
                codec.canonical(codec.pack(store.state))
            ) == state_pin,
            "SOURCE_CHANGED_DURING_REVIEW",
        )

        report["sha256"] = digest(report)

        return report


def verify(
    report,
    expected_report_sha256,
    store_path,
    **kwargs,
):

    fingerprint(expected_report_sha256)

    require(
        type(report) is dict
        and report.get("sha256") == expected_report_sha256
        and digest({
            key: value
            for key, value in report.items()
            if key != "sha256"
        }) == expected_report_sha256,
        "REPORT_PIN_INVALID",
    )

    expected = build(store_path, **kwargs)

    require(
        canonical(report) == canonical(expected),
        "PROVENANCE_REPLAY_MISMATCH",
    )

    return True

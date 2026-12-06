"""Cross-load semantic validation for native AL-06 snapshots.

The validator reconstructs each role from the same native state and checks
cross-role identity, provenance, budgets, objectives, history and A8 bounds.
It is deliberately non-promoting: technical truth, dispatch and P8 stay ND/NO-GO.
"""
from fractions import Fraction
from hashlib import sha256

from ardrec.analytical import REFERENCE_ROLES, check_frozen_compatibility
from ardrec.contracts import ND
from ardrec.analytical_references import (
    MANIFEST_FORMAT, OBJECT_FORMAT, ROLES, ResolvedReferences,
    canonical, decode, fingerprint, resolve_references,
)
from ardrec.analytical_counters import counter_payload
from ardrec.evidence import native_evidence_provenance as provenance
from ardrec.persistence import codec
from ardrec.state import GlobalState, Truth
from ardrec.stopping import ordinary_closure

SCHEMA = "ardrec-al06-native-candidate-1"
BASE_FLAGS = {
    "technical_truth_accredited": False,
    "operational_publication": False,
    "dispatch_allowed": False,
    "p8": "NO-GO",
}
OBJECT_FIELDS = {
    "format", "context", "service_scenario_id", "role", "reference", "payload",
}
CONTEXT_FIELDS = {
    "record_id", "execution_id", "configuration_sha256", "generation_index",
}
CHARACTERIZATION_FIELDS = {
    "schema", "sources", "source_sha256", "protocol", "ordinal_source",
    "initial_risk", "normalized_criticality", "cases", "case_order",
    "control_order", "configuration_custody_accredited",
    "physical_characterization_accredited",
}
CASE_FIELDS = {
    "derived_case_id", "declarative_case_id", "attempt_ceiling",
    "required_cases", "control_references", "catalog_binding",
}
BINDING_FIELDS = {
    "service_scenario_id", "derived_case_id", "condition_id",
    "profile_reference", "parameters_reference",
}
CONDITION_FIELDS = {
    "condition_id", "related_cases", "classification", "active_revision",
    "confirmed_contribution", "vigencia",
}
ATTEMPT_FIELDS = {
    "service_scenario_id", "derived_case_id", "attempt_id", "protocol",
    "decision_index", "request_sha256", "report_sha256", "incorporation_event",
    "incorporation_generation", "condition_id", "declared_support_references",
    "effective_parameters_reference", "documentary_link_verified",
    "support_bytes_verified", "technical_truth_accredited", "classification",
    "status",
}
ATTEMPT_OPTIONAL_FIELDS = {"reconciled_result_sha256", "reconciliation_query_sha256"}
OBJECTIVE_FIELDS = {
    "condition_id", "related_cases", "status", "satisfied", "active_revision",
}
CONTROL_FIELDS = {
    "control_id", "guard_rule_id", "target_case_id", "precedence",
    "required_controls", "guard_status", "satisfaction", "consumed", "ready",
}
BUDGET_FIELDS = {
    "derived_case_id", "confirmed_executions", "remaining_declared_starts",
    "pending_attempt_ids", "remaining_is_not_permission",
}


class NativeSemanticError(ValueError):
    """Fail-closed semantic rejection of a native analytical snapshot."""


def need(condition, code):
    if not condition:
        raise NativeSemanticError(code)


def _same(left, right, code):
    need(canonical(left) == canonical(right), code)


def _unique_rows(rows, field, code):
    need(type(rows) is list, code)
    values = []
    for row in rows:
        need(type(row) is dict and field in row, code)
        value = row[field]
        need(type(value) is str and value, code)
        values.append(value)
    need(len(values) == len(set(values)), code)
    return set(values)


def _fraction(value, code):
    need(type(value) is str, code)
    try:
        result = Fraction(value)
    except (ValueError, ZeroDivisionError, TypeError) as error:
        raise NativeSemanticError(code) from error
    need(str(result) == value and Fraction(0) <= result <= Fraction(1), code)
    return result


def _hash(raw):
    return sha256(raw).hexdigest()


def _attempt_history_row(attempt, request):
    receipt = attempt.incorporation
    return {
        "attempt_id": request["attempt_id"],
        "scope": request["scope"],
        "request_sha256": _hash(attempt.request),
        "report_sha256": _hash(attempt.reports[-1].message) if attempt.reports else None,
        "incorporation_event": None if receipt is None else receipt.event_reference,
        "incorporation_generation": None if receipt is None else receipt.generation,
    }


def _resolve_objects(projections, references):
    need(type(references) is ResolvedReferences, "AL06_SEMANTIC_REFERENCE_TYPE")
    need(type(projections) is tuple and projections, "AL06_SEMANTIC_PROJECTION_SCOPE")
    need(type(references.object_bytes) is tuple
         and len(references.object_bytes) == len(projections) * len(ROLES),
         "AL06_SEMANTIC_OBJECT_COUNT")
    raw_by_hash = {}
    indexed = {}
    for raw in references.object_bytes:
        need(type(raw) is bytes, "AL06_SEMANTIC_OBJECT_BYTES")
        pin = _hash(raw)
        need(pin not in raw_by_hash, "AL06_SEMANTIC_DUPLICATE_OBJECT")
        raw_by_hash[pin] = raw
        obj = decode(raw)
        need(type(obj) is dict and set(obj) == OBJECT_FIELDS
             and obj["format"] == OBJECT_FORMAT, "AL06_SEMANTIC_OBJECT_SCHEMA")
        ctx = obj["context"]
        need(type(ctx) is dict and set(ctx) == CONTEXT_FIELDS,
             "AL06_SEMANTIC_OBJECT_CONTEXT")
        fingerprint(ctx["configuration_sha256"])
        need(type(ctx["generation_index"]) is int and ctx["generation_index"] >= 0,
             "AL06_SEMANTIC_OBJECT_GENERATION")
        sid, role = obj["service_scenario_id"], obj["role"]
        need(type(sid) is str and type(role) is str and role in ROLES,
             "AL06_SEMANTIC_OBJECT_IDENTITY")
        key = (sid, role)
        need(key not in indexed, "AL06_SEMANTIC_DUPLICATE_ROLE")
        indexed[key] = (pin, obj)
    expected_keys = {(p.service_scenario_id, role) for p in projections for role in ROLES}
    need(set(indexed) == expected_keys, "AL06_SEMANTIC_ROLE_COVERAGE")
    manifest = decode(references.manifest_bytes)
    need(type(manifest) is dict and set(manifest) == {"format", "context", "bindings"}
         and manifest["format"] == MANIFEST_FORMAT,
         "AL06_SEMANTIC_MANIFEST_SCHEMA")
    first = projections[0]
    expected_manifest_context = {
        "record_id": first.record_id,
        "execution_id": first.execution_id,
        "configuration_sha256": first.configuration_sha256,
        "generation_index": first.generation_index,
    }
    _same(manifest["context"], expected_manifest_context, "AL06_SEMANTIC_MANIFEST_CONTEXT")
    bindings = []
    for projection in projections:
        sid = projection.service_scenario_id
        refs = {"characterization": projection.frozen.characterization}
        refs.update(dict(zip(REFERENCE_ROLES, projection.references, strict=True)))
        need(set(refs) == set(ROLES), "AL06_SEMANTIC_PROJECTION_ROLE_SET")
        for role in ROLES:
            ref = refs[role]
            pin, obj = indexed[(sid, role)]
            need(ref.sha256 == pin and ref.reference == f"{sid}:{role}"
                 and obj["reference"] == ref.reference,
                 "AL06_SEMANTIC_PROJECTION_REFERENCE")
            expected_generation = 0 if role == "characterization" else projection.generation_index
            expected_context = {
                "record_id": projection.record_id,
                "execution_id": projection.execution_id,
                "configuration_sha256": projection.configuration_sha256,
                "generation_index": expected_generation,
            }
            _same(obj["context"], expected_context, "AL06_SEMANTIC_ROLE_ORIGIN:" + role)
            bindings.append({
                "service_scenario_id": sid,
                "role": role,
                "reference": ref.reference,
                "sha256": pin,
            })
    bindings.sort(key=lambda row: (row["service_scenario_id"], row["role"]))
    _same(manifest["bindings"], bindings, "AL06_SEMANTIC_MANIFEST_BINDINGS")
    resolved = resolve_references(
        projections, references.manifest_bytes,
        expected_manifest_sha256=_hash(references.manifest_bytes),
        load_object=raw_by_hash.__getitem__,
    )
    need(resolved == references, "AL06_SEMANTIC_REFERENCE_REPLAY")
    return {
        sid: {role: indexed[(sid, role)][1] for role in ROLES}
        for sid in {p.service_scenario_id for p in projections}
    }


def _validate_characterization(sid, payload, projection, state):
    need(type(payload) is dict and set(payload) == CHARACTERIZATION_FIELDS
         and payload["schema"] == SCHEMA, "AL06_SEMANTIC_CHARACTERIZATION_SCHEMA")
    need(type(payload["sources"]) is dict and set(payload["sources"]) == {
        "schema", "integrated_sha256", "binding_sha256", "catalog_sha256",
        "configuration_sha256",
    }, "AL06_SEMANTIC_CHARACTERIZATION_SOURCES")
    sources = payload["sources"]
    need(sources["schema"] == SCHEMA
         and sources["configuration_sha256"] == state.confirmed.configuration_sha256,
         "AL06_SEMANTIC_CHARACTERIZATION_SOURCE_CONTEXT")
    for name in ("integrated_sha256", "binding_sha256", "catalog_sha256"):
        fingerprint(sources[name])
    fingerprint(payload["source_sha256"])
    need(payload["source_sha256"] == projection_source_pin(payload),
         "AL06_SEMANTIC_CHARACTERIZATION_SOURCE_PIN")
    need(payload["configuration_custody_accredited"] is False
         and payload["physical_characterization_accredited"] is False,
         "AL06_SEMANTIC_CHARACTERIZATION_AUTHORITY")
    ordinal = payload["ordinal_source"]
    ordinal_fields = {
        "service_scenario_id", "exposure", "probability", "impact",
        "operational_importance", "data_sensitivity", "dependencies",
    }
    need(type(ordinal) is dict and set(ordinal) == ordinal_fields
         and ordinal["service_scenario_id"] == sid,
         "AL06_SEMANTIC_ORDINAL_SCHEMA")
    for name in ordinal_fields - {"service_scenario_id"}:
        need(type(ordinal[name]) is int and 1 <= ordinal[name] <= 5,
             "AL06_SEMANTIC_ORDINAL_DOMAIN")
    r0 = _fraction(payload["initial_risk"], "AL06_SEMANTIC_R0")
    cn = _fraction(payload["normalized_criticality"], "AL06_SEMANTIC_CN")
    # Recompute the baseline from the same ordinal kernel used by A2.
    # Agreement between two copied values is not sufficient.
    from ardrec.experiments.initial_assessment import compute
    derived = compute(ordinal["exposure"], ordinal["probability"], ordinal["impact"],
                      [ordinal[name] for name in ("operational_importance", "data_sensitivity", "dependencies")])
    need(derived["initial_risk"] == str(r0)
         and derived["normalized_criticality"] == str(cn),
         "AL06_SEMANTIC_ORDINAL_DERIVATION")
    need(projection.frozen.initial_risk == r0
         and projection.frozen.normalized_criticality == cn,
         "AL06_SEMANTIC_FROZEN_PROJECTION")
    need(type(payload["protocol"]) is str and payload["protocol"] in {"SSH", "FTP", "SMB"},
         "AL06_SEMANTIC_PROTOCOL")
    cases = payload["cases"]
    case_ids = _unique_rows(cases, "derived_case_id", "AL06_SEMANTIC_CASE_INVENTORY")
    need(type(payload["control_order"]) is list
         and all(type(x) is str and x for x in payload["control_order"]),
         "AL06_SEMANTIC_CONTROL_ORDER")
    control_ids = set(payload["control_order"])
    need(type(payload["case_order"]) is list
         and all(type(x) is str and x for x in payload["case_order"])
         and len(payload["case_order"]) == len(case_ids)
         and set(payload["case_order"]) == case_ids
         and len(payload["case_order"]) == len(set(payload["case_order"])),
         "AL06_SEMANTIC_CASE_ORDER")
    need(type(payload["control_order"]) is list
         and all(type(x) is str and x for x in payload["control_order"])
         and len(control_ids) == len(payload["control_order"]),
         "AL06_SEMANTIC_CONTROL_ORDER")
    missing = []
    condition_cases = {}
    aliases = {}
    case_position = {cid: i for i, cid in enumerate(payload["case_order"])}
    for row in cases:
        need(set(row) == CASE_FIELDS, "AL06_SEMANTIC_CASE_SCHEMA")
        alias = row["declarative_case_id"]
        need(type(alias) is str and alias and alias not in aliases,
             "AL06_SEMANTIC_CASE_ALIAS")
        aliases[alias] = row["derived_case_id"]
        need(type(row["attempt_ceiling"]) is int and row["attempt_ceiling"] >= 0,
             "AL06_SEMANTIC_CASE_CEILING")
        for field in ("required_cases", "control_references"):
            values = row[field]
            need(type(values) is list and all(type(x) is str and x for x in values)
                 and len(values) == len(set(values)), "AL06_SEMANTIC_CASE_REFERENCES")
        need(set(row["required_cases"]) <= case_ids
             and set(row["control_references"]) <= control_ids,
             "AL06_SEMANTIC_CASE_FOREIGN_REFERENCE")
        need(all(case_position[req] < case_position[row["derived_case_id"]]
                 for req in row["required_cases"]), "AL06_SEMANTIC_CASE_DEPENDENCY_ORDER")
        binding = row["catalog_binding"]
        if binding is None:
            missing.append(row["derived_case_id"])
        else:
            need(type(binding) is dict and set(binding) == BINDING_FIELDS
                 and binding["service_scenario_id"] == sid
                 and binding["derived_case_id"] == row["derived_case_id"],
                 "AL06_SEMANTIC_CATALOG_BINDING")
            for value in binding.values():
                need(type(value) is str and value, "AL06_SEMANTIC_CATALOG_VALUE")
            condition_cases.setdefault(binding["condition_id"], []).append(row["derived_case_id"])
    # A2 resolves equal-priority case dependencies by declarative ID, not
    # by the derived identifier. Reuse its deterministic graph kernel.
    from ardrec.initialization.dependency_preview import _order
    reverse = {cid: alias for alias, cid in aliases.items()}
    ordered = _order({row["declarative_case_id"]: tuple(reverse[req] for req in row["required_cases"])
                      for row in cases})
    need(payload["case_order"] == [aliases[alias] for alias in ordered],
         "AL06_SEMANTIC_CASE_CANONICAL_ORDER")
    return case_ids, control_ids, sorted(missing), {
        condition: sorted(case_rows) for condition, case_rows in sorted(condition_cases.items())
    }


def projection_source_pin(payload):
    """The payload source pin is independently recomputed from its declared source tuple."""
    from ardrec.analytics.exact_preview import digest
    return digest(payload["sources"])


def _validate_attempts(sid, payload, case_rows, protocol, indexed_attempts):
    expected = []
    case_ids = {row["derived_case_id"] for row in case_rows}
    condition_ids = {row["catalog_binding"]["condition_id"] for row in case_rows
                     if row["catalog_binding"] is not None}
    bindings = {
        (sid, row["derived_case_id"]): row["catalog_binding"]
        for row in case_rows if row["catalog_binding"] is not None
    }
    for attempt, request in indexed_attempts:
        if request["scope"] != "attempt":
            continue
        cid = request["derived_case_id"]
        need(cid in case_ids,
             "AL06_SEMANTIC_ATTEMPT_FOREIGN_CASE")
        need(request["payload"]["protocol"].upper() == protocol,
             "AL06_SEMANTIC_ATTEMPT_PROTOCOL")
        binding = bindings.get((sid, cid))
        if binding is not None:
            need(request["payload"]["profile_reference"] == binding["profile_reference"]
                 and request["payload"]["parameters_reference"] == binding["parameters_reference"],
                 "AL06_SEMANTIC_ATTEMPT_FROZEN_REFERENCE")
        expected.append(provenance.attempt_provenance(attempt, bindings))
    expected.sort(key=lambda row: row["attempt_id"])
    actual = payload["attempt_provenance"]
    need(type(actual) is list and len(actual) == len(expected),
         "AL06_SEMANTIC_ATTEMPT_COUNT")
    _same(actual, expected, "AL06_SEMANTIC_ATTEMPT_REPLAY")
    attempt_ids = _unique_rows(actual, "attempt_id", "AL06_SEMANTIC_ATTEMPT_DUPLICATE")
    for row in actual:
        need(set(row) in (ATTEMPT_FIELDS, ATTEMPT_FIELDS | ATTEMPT_OPTIONAL_FIELDS)
             and (set(row) == ATTEMPT_FIELDS
                  or (row["reconciled_result_sha256"] is not None
                      and row["reconciliation_query_sha256"] is not None))
             and row["service_scenario_id"] == sid
             and row["derived_case_id"] in case_ids
             and row["classification"] == "ND"
             and row["technical_truth_accredited"] is False
             and row["support_bytes_verified"] is False,
             "AL06_SEMANTIC_ATTEMPT_BOUNDARY")
        if set(row) == ATTEMPT_FIELDS | ATTEMPT_OPTIONAL_FIELDS:
            fingerprint(row["reconciled_result_sha256"])
            fingerprint(row["reconciliation_query_sha256"])
        if row["condition_id"] is not None:
            need(row["condition_id"] in condition_ids, "AL06_SEMANTIC_ATTEMPT_CONDITION")
        if row["documentary_link_verified"]:
            need(row["condition_id"] is not None
                 and row["effective_parameters_reference"] is not None
                 and bool(row["declared_support_references"]),
                 "AL06_SEMANTIC_DOCUMENTARY_LINK")
    return actual, attempt_ids


def _validate_history(history, evidence_attempts, state, indexed_attempts):
    rows = [_attempt_history_row(attempt, request) for attempt, request in indexed_attempts]
    by_id = {row["attempt_id"]: row for row in rows}
    need(len(by_id) == len(rows), "AL06_SEMANTIC_STATE_ATTEMPT_DUPLICATE")
    incorporated_events = set(state.confirmed.incorporated_events)
    receipts = sorted(
        (row for row in rows if row["incorporation_event"] is not None),
        key=lambda row: (row["incorporation_generation"], row["attempt_id"]),
    )
    discoveries = sorted(
        (row for row in rows if row["scope"] != "attempt"),
        key=lambda row: row["attempt_id"],
    )
    pending = sorted(row["attempt_id"] for row in rows if row["incorporation_event"] is None)
    _same(history["incorporated_receipts"], receipts, "AL06_SEMANTIC_HISTORY_RECEIPTS")
    _same(history["discovery_attempts"], discoveries, "AL06_SEMANTIC_HISTORY_DISCOVERIES")
    need(history["receipt_order"] == "GENERATION_THEN_ID_NOT_PHYSICAL_TIME"
         and history["confirmed_risk_samples"] == [],
         "AL06_SEMANTIC_HISTORY_ORDER")
    for row in receipts:
        need(type(row["incorporation_generation"]) is int
             and 0 <= row["incorporation_generation"] <= state.confirmed.generation
             and row["incorporation_event"] in incorporated_events,
             "AL06_SEMANTIC_HISTORY_FUTURE_RECEIPT")
    for row in evidence_attempts:
        history_row = by_id.get(row["attempt_id"])
        need(history_row is not None, "AL06_SEMANTIC_EVIDENCE_HISTORY_MISSING")
        need(row["request_sha256"] == history_row["request_sha256"]
             and row["report_sha256"] == history_row["report_sha256"]
             and row["incorporation_event"] == history_row["incorporation_event"]
             and row["incorporation_generation"] == history_row["incorporation_generation"],
             "AL06_SEMANTIC_EVIDENCE_HISTORY_BINDING")
    return pending, receipts, discoveries


def replay_native_window(history, window):
    """A8 replay of verified native v1 roles; no admission of numeric samples.

    The native profile does not yet carry accredited technical risk. A
    numeric sample, even if supplied consistently in both roles, is rejected.
    The mathematical kernel is reused rather than declaring a window stable
    from the number of generations or receipts.
    """
    samples = history["confirmed_risk_samples"]
    need(type(samples) is list and type(window["confirmed_samples"]) is list,
         "AL06_SEMANTIC_WINDOW_SAMPLE_TYPE")
    _same(samples, window["confirmed_samples"], "AL06_SEMANTIC_WINDOW_HISTORY")
    need(not samples, "AL06_SEMANTIC_WINDOW_UNACCREDITED_SAMPLE")
    need(type(window["window_size"]) is int
         and window["window_size"] == ordinary_closure.WINDOW_SIZE
         and type(window["epsilon"]) is str
         and window["epsilon"] == str(ordinary_closure.EPSILON)
         and window["criterion"] == "ND"
         and window["convergence_accredited"] is False
         and window["reason"] == "NO_ACCREDITED_TECHNICAL_RISK_TRAJECTORY",
         "AL06_SEMANTIC_WINDOW_BOUNDARY")
    computed = ordinary_closure.convergence(samples)
    need(not computed["window_complete"] and not computed["window_stable"]
         and computed["computable_updates"] == 0,
         "AL06_SEMANTIC_WINDOW_PROMOTION")
    return computed


def native_history_window(snapshot):
    """Derive the legacy v1 summary from each service's verified role pair.

    No cross-service numeric aggregation is permitted. V1 deliberately has
    no accredited samples, so all summaries must be identical and ND.
    """
    roles = _indexed(snapshot)
    summaries = []
    for projection in snapshot.projections:
        sid = projection.service_scenario_id
        history = roles[(sid, "history")]
        window = roles[(sid, "convergence_window")]
        computed = replay_native_window(history, window)
        summaries.append({"epsilon": computed["epsilon"],
                          "required_variations": computed["required_variations"],
                          "confirmed_samples": list(history["confirmed_risk_samples"]),
                          "variations": computed["variations"],
                          "criterion": window["criterion"]})
    need(bool(summaries), "AL06_SEMANTIC_WINDOW_SERVICE_SCOPE")
    need(all(summary == summaries[0] for summary in summaries),
         "AL06_SEMANTIC_WINDOW_SERVICE_DIVERGENCE")
    return summaries[0]


def _validate_role_base(payload, source_sha, state_sha, role):
    need(type(payload) is dict and payload.get("schema") == SCHEMA,
         "AL06_SEMANTIC_ROLE_SCHEMA:" + role)
    need(payload.get("source_sha256") == source_sha
         and payload.get("state_sha256") == state_sha,
         "AL06_SEMANTIC_ROLE_PIN:" + role)
    for name, value in BASE_FLAGS.items():
        need(payload.get(name) is value if type(value) is bool else payload.get(name) == value,
             "AL06_SEMANTIC_ROLE_AUTHORITY:" + role)


def _validate_service(sid, roles, projection, state, source_sha, state_sha, indexed_attempts):
    char = roles["characterization"]["payload"]
    case_ids, control_ids, missing, condition_cases = _validate_characterization(
        sid, char, projection, state,
    )
    evidence = roles["evidence_repository"]["payload"]
    _validate_role_base(evidence, source_sha, state_sha, "evidence_repository")
    need(set(evidence) == {
        "schema", "source_sha256", "state_sha256", "technical_truth_accredited",
        "operational_publication", "dispatch_allowed", "p8", "attempt_provenance",
        "conditions", "missing_catalog_cases", "confirmed_rf",
    }, "AL06_SEMANTIC_EVIDENCE_SCHEMA")
    _same(evidence["missing_catalog_cases"], missing, "AL06_SEMANTIC_EVIDENCE_MISSING_CASES")
    need(evidence["confirmed_rf"] is None, "AL06_SEMANTIC_EVIDENCE_RF")
    evidence_attempts, attempt_ids = _validate_attempts(
        sid, evidence, char["cases"], char["protocol"], indexed_attempts,
    )
    expected_conditions = [
        {
            "condition_id": condition,
            "related_cases": case_list,
            "classification": "ND",
            "active_revision": None,
            "confirmed_contribution": None,
            "vigencia": "ND",
        }
        for condition, case_list in condition_cases.items()
    ]
    _same(evidence["conditions"], expected_conditions, "AL06_SEMANTIC_EVIDENCE_CONDITIONS")

    counters = roles["execution_counters"]["payload"]
    _same(counters, counter_payload(state, sid), "AL06_SEMANTIC_COUNTER_REPLAY")
    counter_by_case = {row["derived_case_id"]: row for row in counters["cases"]}
    need(len(counter_by_case) == len(counters["cases"]), "AL06_SEMANTIC_COUNTER_DUPLICATE")
    for cid, row in counter_by_case.items():
        need(cid in case_ids, "AL06_SEMANTIC_COUNTER_FOREIGN_CASE")

    objectives = roles["objective_status"]["payload"]
    _validate_role_base(objectives, source_sha, state_sha, "objective_status")
    need(set(objectives) == {
        "schema", "source_sha256", "state_sha256", "technical_truth_accredited",
        "operational_publication", "dispatch_allowed", "p8", "objectives",
        "inventory_complete", "missing_catalog_cases",
    }, "AL06_SEMANTIC_OBJECTIVE_SCHEMA")
    expected_objectives = [
        {
            "condition_id": condition,
            "related_cases": case_list,
            "status": "ND",
            "satisfied": None,
            "active_revision": None,
        }
        for condition, case_list in condition_cases.items()
    ]
    _same(objectives["objectives"], expected_objectives, "AL06_SEMANTIC_OBJECTIVE_REPLAY")
    need(objectives["inventory_complete"] is (not missing),
         "AL06_SEMANTIC_OBJECTIVE_COVERAGE")
    _same(objectives["missing_catalog_cases"], missing,
          "AL06_SEMANTIC_OBJECTIVE_MISSING_CASES")

    history = roles["history"]["payload"]
    _validate_role_base(history, source_sha, state_sha, "history")
    need(set(history) == {
        "schema", "source_sha256", "state_sha256", "technical_truth_accredited",
        "operational_publication", "dispatch_allowed", "p8", "incorporated_receipts",
        "discovery_attempts", "receipt_order", "confirmed_risk_samples",
    }, "AL06_SEMANTIC_HISTORY_SCHEMA")
    pending, receipts, discoveries = _validate_history(
        history, evidence_attempts, state, indexed_attempts,
    )

    window = roles["convergence_window"]["payload"]
    _validate_role_base(window, source_sha, state_sha, "convergence_window")
    need(set(window) == {
        "schema", "source_sha256", "state_sha256", "technical_truth_accredited",
        "operational_publication", "dispatch_allowed", "p8", "window_size",
        "epsilon", "confirmed_samples", "criterion", "convergence_accredited",
        "reason",
    }, "AL06_SEMANTIC_WINDOW_SCHEMA")
    replay_native_window(history, window)

    controls = roles["pending_controls"]["payload"]
    _validate_role_base(controls, source_sha, state_sha, "pending_controls")
    need(set(controls) == {
        "schema", "source_sha256", "state_sha256", "technical_truth_accredited",
        "operational_publication", "dispatch_allowed", "p8", "controls",
        "case_budgets", "pending_attempt_ids", "missing_catalog_cases", "eligibility",
    }, "AL06_SEMANTIC_CONTROL_SCHEMA")
    _same(controls["pending_attempt_ids"], pending, "AL06_SEMANTIC_PENDING_ATTEMPTS")
    _same(controls["missing_catalog_cases"], missing, "AL06_SEMANTIC_CONTROL_MISSING_CASES")
    need(controls["eligibility"] == "ND", "AL06_SEMANTIC_CONTROL_ELIGIBILITY")
    actual_controls = controls["controls"]
    control_rows = _unique_rows(actual_controls, "control_id", "AL06_SEMANTIC_CONTROL_DUPLICATE")
    need(control_rows == control_ids, "AL06_SEMANTIC_CONTROL_COVERAGE")
    from ardrec.initialization.control_preview import ControlReference, MAX_PRECEDENCE, _topological
    graph = {}
    control_position = {cid: i for i, cid in enumerate(char["control_order"])}
    for row in actual_controls:
        need(set(row) == CONTROL_FIELDS
             and row["target_case_id"] in case_ids
             and type(row["guard_rule_id"]) is str and row["guard_rule_id"]
             and type(row["precedence"]) is int
             and 0 <= row["precedence"] <= MAX_PRECEDENCE
             and type(row["required_controls"]) is list
             and all(type(req) is str for req in row["required_controls"])
             and len(row["required_controls"]) == len(set(row["required_controls"]))
             and set(row["required_controls"]) <= control_ids
             and row["guard_status"] == row["satisfaction"] == "ND"
             and row["consumed"] is None and row["ready"] is False,
             "AL06_SEMANTIC_CONTROL_ROW")
        cid = row["control_id"]
        need(all(control_position[req] < control_position[cid] for req in row["required_controls"]),
             "AL06_SEMANTIC_CONTROL_DEPENDENCY_ORDER")
        graph[cid] = ControlReference(cid, row["guard_rule_id"], row["target_case_id"],
                                      row["precedence"], tuple(row["required_controls"]))
    need(tuple(char["control_order"]) == _topological(graph), "AL06_SEMANTIC_CONTROL_CANONICAL_ORDER")

    budgets = controls["case_budgets"]
    budget_ids = _unique_rows(budgets, "derived_case_id", "AL06_SEMANTIC_BUDGET_DUPLICATE")
    need(budget_ids == case_ids, "AL06_SEMANTIC_BUDGET_COVERAGE")
    case_by_id = {row["derived_case_id"]: row for row in char["cases"]}
    pending_by_case = {}
    for item in evidence_attempts:
        if item["incorporation_generation"] is None:
            pending_by_case.setdefault(item["derived_case_id"], []).append(item["attempt_id"])
    for row in budgets:
        need(set(row) == BUDGET_FIELDS, "AL06_SEMANTIC_BUDGET_SCHEMA")
        cid = row["derived_case_id"]
        case = case_by_id[cid]
        count = counter_by_case[cid]["confirmed_executions"] if cid in counter_by_case else 0
        case_pending = sorted(pending_by_case.get(cid, ()))
        need(type(row["confirmed_executions"]) is int and type(row["remaining_declared_starts"]) is int
             and 0 <= count <= case["attempt_ceiling"]
             and row["confirmed_executions"] == count
             and row["remaining_declared_starts"] == case["attempt_ceiling"] - count
             and row["pending_attempt_ids"] == case_pending
             and row["remaining_is_not_permission"] is True,
             "AL06_SEMANTIC_BUDGET_REPLAY")

    return {
        "case_ids": case_ids,
        "condition_ids": set(condition_cases),
        "attempt_ids": attempt_ids,
        "pending_attempt_ids": set(pending),
        "receipt_ids": {row["attempt_id"] for row in receipts},
        "discovery_ids": {row["attempt_id"] for row in discoveries},
    }


def _validate_snapshot(projections, references, state, *, expected_source_sha256,
                       expected_state_sha256=None):
    """Validate all seven loads against one native state and each other."""
    need(type(state) is GlobalState and not state.simulation
         and state.authority is Truth.VERDADERO,
         "AL06_SEMANTIC_STATE")
    fingerprint(expected_source_sha256)
    computed_state_sha = codec.digest(codec.canonical(codec.pack(state)))
    if expected_state_sha256 is not None:
        fingerprint(expected_state_sha256)
        need(computed_state_sha == expected_state_sha256,
             "AL06_SEMANTIC_STATE_PIN")
    service_rows = {row.service_scenario_id: row for row in state.confirmed.services}
    need(len(service_rows) == len(state.confirmed.services), "AL06_SEMANTIC_STATE_SERVICE_DUPLICATE")
    projection_rows = {p.service_scenario_id: p for p in projections}
    need(len(projection_rows) == len(projections)
         and set(projection_rows) == set(service_rows),
         "AL06_SEMANTIC_PROJECTION_SERVICE_SCOPE")
    roles_by_service = _resolve_objects(projections, references)
    # Local, per-replay index only: no shared mutable cache or persisted trust.
    attempts_by_service = {sid: [] for sid in service_rows}
    seen_attempts = set()
    for attempt in state.attempts:
        request = attempt.identity
        sid = request["service_scenario_id"]
        aid = request["attempt_id"]
        need(sid in attempts_by_service and aid not in seen_attempts,
             "AL06_SEMANTIC_STATE_ATTEMPT_SCOPE")
        seen_attempts.add(aid)
        attempts_by_service[sid].append((attempt, request))
    embedded_state_pins = set()
    complete_catalog = True
    for sid, projection in projection_rows.items():
        confirmed = service_rows[sid]
        need(
            projection.record_id == state.confirmed.record_id
            and projection.execution_id == state.execution_id
            and projection.configuration_sha256 == state.confirmed.configuration_sha256
            and projection.generation_index == state.confirmed.generation
            and projection.operational_state is confirmed.phase,
            "AL06_SEMANTIC_PROJECTION_CONTEXT",
        )
        genesis = state.confirmed.generation == 0 and not state.attempts
        nd = ND("NATIVE_TECHNICAL_EVIDENCE_UNACCREDITED")
        analysis = projection.analysis
        need(
            analysis.accumulated_evidence == (Fraction(0) if genesis else nd)
            and analysis.substituted_baseline == nd
            and analysis.upper_bound == nd
            and analysis.lower_adjustment_bound == nd
            and analysis.recalibrated_risk == (
                projection.frozen.initial_risk if genesis else nd
            )
            and analysis.priority == (None if confirmed.phase.value == "PREPARADO" else nd),
            "AL06_SEMANTIC_PROJECTION_MAGNITUDES",
        )
        roles = roles_by_service[sid]
        for role in ROLES:
            payload = roles[role]["payload"]
            if role != "characterization" and role != "execution_counters":
                embedded_state_pins.add(payload.get("state_sha256"))
            if role != "execution_counters":
                need(payload.get("source_sha256") == expected_source_sha256,
                     "AL06_SEMANTIC_SOURCE_PIN:" + role)
        _validate_service(sid, roles, projection, state, expected_source_sha256,
                          computed_state_sha, attempts_by_service[sid])
        complete_catalog = complete_catalog and roles["objective_status"]["payload"]["inventory_complete"]
    need(embedded_state_pins == {computed_state_sha},
         "AL06_SEMANTIC_CROSS_STATE_PIN")
    return complete_catalog


def validate_snapshot(projections, references, state, *, expected_source_sha256,
                      expected_state_sha256=None):
    """Preserve the public validation contract, including incomplete catalogs."""
    _validate_snapshot(projections, references, state, expected_source_sha256=expected_source_sha256,
                       expected_state_sha256=expected_state_sha256)
    return True


def validate_candidate(candidate, state):
    """Validate candidate flags, exact state pin and all seven role semantics."""
    need(type(candidate.complete_catalog) is bool
         and candidate.technical_truth_accredited is False
         and candidate.operational_publication is False
         and candidate.dispatch_allowed is False
         and candidate.p8 == "NO-GO",
         "AL06_SEMANTIC_CANDIDATE_AUTHORITY")
    complete = _validate_snapshot(
        candidate.projections, candidate.references, state,
        expected_source_sha256=candidate.source_sha256,
        expected_state_sha256=candidate.state_sha256,
    )
    need(candidate.complete_catalog is complete,
         "AL06_SEMANTIC_CANDIDATE_CATALOG_COMPLETENESS")
    return True


def _indexed(candidate):
    objects = {}
    for raw in candidate.references.object_bytes:
        obj = decode(raw)
        objects[(obj["service_scenario_id"], obj["role"])] = obj["payload"]
    return objects


def _monotonic_history(previous, current, code):
    for field in ("attempt_id", "scope", "request_sha256"):
        need(previous[field] == current[field], code + ":" + field)
    for field in ("report_sha256", "incorporation_event", "incorporation_generation"):
        if previous[field] is not None:
            need(previous[field] == current[field], code + ":" + field)


def _monotonic_attempt(previous, current, code):
    for field in ("service_scenario_id", "derived_case_id", "attempt_id",
                  "protocol", "decision_index", "request_sha256"):
        need(previous[field] == current[field], code + ":" + field)
    for field in ("report_sha256", "incorporation_event", "incorporation_generation",
                  "condition_id", "effective_parameters_reference"):
        if previous[field] is not None:
            need(previous[field] == current[field], code + ":" + field)
    if previous["declared_support_references"]:
        need(previous["declared_support_references"] == current["declared_support_references"],
             code + ":declared_support_references")
    if previous["documentary_link_verified"]:
        need(current["documentary_link_verified"] is True, code + ":documentary_link_verified")
    need(current["technical_truth_accredited"] is False
         and current["support_bytes_verified"] is False
         and current["classification"] == "ND",
         code + ":authority")


def validate_successor(previous, current):
    """Check seven-load lineage: immutable genesis, append-only receipts and budgets."""
    need(previous.source_sha256 == current.source_sha256,
         "AL06_SEMANTIC_SUCCESSOR_SOURCE")
    old, new = _indexed(previous), _indexed(current)
    need(set(old) == set(new), "AL06_SEMANTIC_SUCCESSOR_ROLE_SET")
    old_sids = {p.service_scenario_id: p for p in previous.projections}
    new_sids = {p.service_scenario_id: p for p in current.projections}
    need(set(old_sids) == set(new_sids), "AL06_SEMANTIC_SUCCESSOR_SERVICE_SET")
    for sid in sorted(old_sids):
        before, after = old_sids[sid], new_sids[sid]
        check_frozen_compatibility(before, after)
        need(after.generation_index == before.generation_index + 1,
             "AL06_SEMANTIC_SUCCESSOR_GENERATION")
        a, b = old[(sid, "characterization")], new[(sid, "characterization")]
        _same(a, b, "AL06_SEMANTIC_SUCCESSOR_CHARACTERIZATION")
        old_e, new_e = old[(sid, "evidence_repository")], new[(sid, "evidence_repository")]
        _same(old_e["conditions"], new_e["conditions"],
              "AL06_SEMANTIC_SUCCESSOR_CONDITIONS")
        old_attempts = {r["attempt_id"]: r for r in old_e["attempt_provenance"]}
        new_attempts = {r["attempt_id"]: r for r in new_e["attempt_provenance"]}
        need(set(old_attempts) <= set(new_attempts),
             "AL06_SEMANTIC_SUCCESSOR_ATTEMPT_REMOVED")
        for aid, row in old_attempts.items():
            _monotonic_attempt(row, new_attempts[aid], "AL06_SEMANTIC_SUCCESSOR_ATTEMPT")
        old_obj = old[(sid, "objective_status")]["objectives"]
        new_obj = new[(sid, "objective_status")]["objectives"]
        _same(old_obj, new_obj, "AL06_SEMANTIC_SUCCESSOR_OBJECTIVES")
        old_h, new_h = old[(sid, "history")], new[(sid, "history")]
        for field in ("incorporated_receipts", "discovery_attempts"):
            old_rows = {row["attempt_id"]: row for row in old_h[field]}
            new_rows = {row["attempt_id"]: row for row in new_h[field]}
            need(set(old_rows) <= set(new_rows),
                 "AL06_SEMANTIC_SUCCESSOR_HISTORY_REMOVED:" + field)
            for aid, row in old_rows.items():
                _monotonic_history(row, new_rows[aid], "AL06_SEMANTIC_SUCCESSOR_HISTORY")
            if field == "incorporated_receipts":
                # A new receipt is incorporated atomically at this successor,
                # never introduced retrospectively in an earlier generation.
                for aid in set(new_rows) - set(old_rows):
                    need(new_rows[aid]["incorporation_generation"] == after.generation_index,
                         "AL06_SEMANTIC_SUCCESSOR_RETROACTIVE_RECEIPT")
        need(old_h["confirmed_risk_samples"] == new_h["confirmed_risk_samples"] == [],
             "AL06_SEMANTIC_SUCCESSOR_RISK_HISTORY")
        old_c, new_c = old[(sid, "execution_counters")], new[(sid, "execution_counters")]
        old_counts = {row["derived_case_id"]: row for row in old_c["cases"]}
        new_counts = {row["derived_case_id"]: row for row in new_c["cases"]}
        need(set(old_counts) <= set(new_counts),
             "AL06_SEMANTIC_SUCCESSOR_COUNTER_CASE_REMOVED")
        for cid, row in old_counts.items():
            current_row = new_counts[cid]
            need(current_row["confirmed_executions"] >= row["confirmed_executions"],
                 "AL06_SEMANTIC_SUCCESSOR_COUNTER_DECREASE")
            old_receipts = {r["attempt_id"]: r for r in row["receipts"]}
            new_receipts = {r["attempt_id"]: r for r in current_row["receipts"]}
            need(set(old_receipts) <= set(new_receipts)
                 and all(old_receipts[k] == new_receipts[k] for k in old_receipts),
                 "AL06_SEMANTIC_SUCCESSOR_COUNTER_RECEIPTS")
        old_w, new_w = old[(sid, "convergence_window")], new[(sid, "convergence_window")]
        for field in ("window_size", "epsilon", "confirmed_samples", "criterion",
                      "convergence_accredited", "reason"):
            need(old_w[field] == new_w[field],
                 "AL06_SEMANTIC_SUCCESSOR_WINDOW:" + field)
        old_p, new_p = old[(sid, "pending_controls")], new[(sid, "pending_controls")]
        _same(old_p["controls"], new_p["controls"],
              "AL06_SEMANTIC_SUCCESSOR_CONTROL_DEFINITIONS")
        old_budgets = {row["derived_case_id"]: row for row in old_p["case_budgets"]}
        new_budgets = {row["derived_case_id"]: row for row in new_p["case_budgets"]}
        need(set(old_budgets) == set(new_budgets),
             "AL06_SEMANTIC_SUCCESSOR_BUDGET_CASES")
        for cid, row in old_budgets.items():
            current_row = new_budgets[cid]
            need(row["remaining_is_not_permission"] is True
                 and current_row["remaining_is_not_permission"] is True
                 and current_row["confirmed_executions"] >= row["confirmed_executions"]
                 and current_row["remaining_declared_starts"] <= row["remaining_declared_starts"],
                 "AL06_SEMANTIC_SUCCESSOR_BUDGET_MONOTONIC")
    return True

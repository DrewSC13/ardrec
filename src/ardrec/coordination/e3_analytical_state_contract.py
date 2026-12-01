"""E3.6 source-bound semantic binding for the seven analytical loads.

Native documentary records and synthetic mathematical revisions remain separate.
No operational authority, A6 truth, A9 publication or P8 admission is granted.
"""
from copy import deepcopy
from dataclasses import replace
from fractions import Fraction

from ardrec.analytical import (
    ObjectReference, REFERENCE_ROLES, check_frozen_compatibility,
    encode_projection,
)
from ardrec.analytical_references import (
    ROLES, canonical, decode, fingerprint, resolve_references,
)
from ardrec.analytics.exact_preview import digest
from ardrec.coordination import (
    complete_analytical_review as complete,
    analytical_semantic_contract as semantics,
    e3_characterization_contract as characterization,
    e3_evidence_chain as evidence,
    integrated_analytical_cycle as cycle,
)
from ardrec.evidence import evidence_revision
from ardrec.experiments.initial_assessment import compute
from ardrec.stopping import ordinary_closure
from ardrec.persistence.analytical_archive import (
    AnalyticalArchive, FORMAT as ARCHIVE_FORMAT, digest as bytes_digest,
)

SCHEMA = "ARDREC-E3-ANALYTICAL-STATE-CONTRACT-v1"
SCOPE = "SOURCE_BOUND_SEVEN_LOAD_REVIEW_ONLY"
RECEIPT_SCHEMA = SCHEMA + "-archive"
ROLE_FIELD = {
    "characterization": "e3_native_characterization",
    "evidence_repository": "e3_native_evidence_chain",
    "execution_counters": "e3_native_counters",
    "objective_status": "e3_native_objectives",
    "history": "e3_native_history",
    "convergence_window": "e3_native_convergence",
    "pending_controls": "e3_native_controls",
}


def need(ok, code):
    if not ok:
        raise ValueError(code)


def same(a, b, code):
    need(canonical(a) == canonical(b), code)


def sealed(report, expected, schema, scope, code):
    fingerprint(expected)
    need(
        type(report) is dict and report.get("schema") == schema
        and report.get("scope") == scope
        and report.get("sha256") == expected,
        code,
    )
    body = {k: v for k, v in report.items() if k != "sha256"}
    need(digest(body) == expected, code)


def _native_sources(store, char, char_pin, chain, chain_pin, kwargs):
    sealed(char, char_pin, characterization.SCHEMA,
           "PINNED_CHARACTERIZATION_DOCUMENTARY_REVIEW",
           "E3_6_CHARACTERIZATION_PIN")
    sealed(chain, chain_pin, evidence.SCHEMA,
           "PINNED_DOCUMENTARY_EVIDENCE_CHAIN",
           "E3_6_EVIDENCE_CHAIN_PIN")
    need(char["evidence_chain_sha256"] == chain_pin,
         "E3_6_EVIDENCE_CHAIN_BINDING")

    context = (
        "record_id", "execution_id", "configuration_sha256",
        "head_sha256", "state_sha256", "generation", "snapshot_sha256",
    )
    for field in context:
        same(char[field], chain[field], "E3_6_NATIVE_CONTEXT:" + field)

    need(
        char["case_identity_mapping_verified"]
        and char["configuration_binding_consistent"]
        and char["ordinal_calculation_verified"]
        and char["case_counters_reconciled"]
        and not char["configuration_custody_accredited"]
        and not char["physical_characterization_accredited"]
        and not char["technical_truth_accredited"]
        and not char["external_freshness_accredited"]
        and not char["operational_dispatch"]
        and char["a6"] == "ND" and char["confirmed_rf"] is None
        and char["published_generation"] is None
        and char["experimental_admitted"] == 0 and char["p8"] == "NO-GO",
        "E3_6_CHARACTERIZATION_BOUNDARY",
    )
    need(
        chain["source_chain_reconciled"]
        and not chain["physical_origin_accredited"]
        and not chain["external_freshness_accredited"]
        and not chain["technical_truth_accredited"]
        and chain["technical_conditions_accredited"] == 0
        and not chain["effective_parameters_accredited"]
        and chain["new_technical_executions"] == 0
        and not chain["operational_dispatch"]
        and chain["a6"] == "ND" and chain["confirmed_rf"] is None
        and chain["published_generation"] is None
        and chain["experimental_admitted"] == 0 and chain["p8"] == "NO-GO",
        "E3_6_EVIDENCE_BOUNDARY",
    )

    for row in chain["conditions"]:
        need(row["classification"] == "ND"
             and row["active_evidence_revision"] is None
             and row["confirmed_contribution"] is None,
             "E3_6_NATIVE_CONDITION_PROMOTED")
    for row in chain["attempts"]:
        need(row["technical_classification"] == "ND"
             and row["active_evidence_revision"] is None
             and row["confirmed_contribution"] is None
             and row["confirmed_rf"] is None,
             "E3_6_NATIVE_ATTEMPT_PROMOTED")
    for service in char["services"]:
        need(service["technical_objective_status"] == "ND"
             and service["confirmed_rf"] is None,
             "E3_6_NATIVE_OBJECTIVE_PROMOTED")
        for row in service["controls"]:
            need(row["operational_guard_status"] == "ND"
                 and row["control_satisfaction"] == "ND"
                 and row["control_consumed"] is None
                 and row["operationally_ready"] is False,
                 "E3_6_NATIVE_CONTROL_PROMOTED")

    characterization.verify(char, char_pin, store, **deepcopy(kwargs))
    evidence.verify(chain, chain_pin, store,
                    **deepcopy(kwargs["evidence_kwargs"]))


def _source_binding(sources, source_pin, char, chain):
    sources = cycle.validate_sources(sources, source_pin)
    services = {row["service_scenario_id"]: row for row in char["services"]}
    sid = sources[0]["unit_id"]
    service = services.get(sid)
    need(service is not None, "E3_6_SERVICE_NOT_CHARACTERIZED")

    ordinal = service["characterization"]["ordinal_source"]
    baseline = {
        "exposure": ordinal["exposure"],
        "probability": ordinal["probability"],
        "impact": ordinal["impact"],
        "context": [
            ordinal["operational_importance"],
            ordinal["data_sensitivity"],
            ordinal["dependencies"],
        ],
    }
    calculated = compute(
        ordinal["exposure"], ordinal["probability"], ordinal["impact"],
        baseline["context"],
    )
    same(calculated["initial_risk"], service["frozen_initial_risk"],
         "E3_6_R0_BINDING")
    same(calculated["normalized_criticality"],
         service["frozen_normalized_criticality"], "E3_6_CN_BINDING")

    objective_ids = {
        row["condition_id"] for row in service["objectives"]
        if row["condition_id"] is not None
    }
    chain_ids = {
        row["condition_id"] for row in chain["conditions"]
        if row["service_scenario_id"] == sid
    }
    allowed = objective_ids & chain_ids

    for source in sources:
        need(source["scope"] == evidence_revision.SCOPE
             and source["unit_id"] == sid
             and source["configuration_sha256"] == char["configuration_sha256"],
             "E3_6_MODEL_SOURCE_IDENTITY")
        same(source["baseline"], baseline, "E3_6_BASELINE_MISMATCH")
        for row in source["revisions"]:
            need(row["condition_id"] in allowed,
                 "E3_6_MODEL_CONDITION_UNBOUND")
        for row in source["selections"]:
            need(row["condition_id"] in allowed,
                 "E3_6_MODEL_SELECTION_UNBOUND")
    return service, sources


def _attempt(row):
    names = (
        "attempt_id", "derived_case_id", "condition_id",
        "incorporation_event", "incorporation_generation",
        "request_sha256", "report_sha256", "family_id", "variant",
        "content_status", "technical_classification",
        "active_evidence_revision", "confirmed_contribution", "confirmed_rf",
    )
    return {name: row[name] for name in names}


def _binding(char, chain, sid, char_pin, chain_pin):
    return {
        "schema": SCHEMA,
        "service_scenario_id": sid,
        "characterization_sha256": char_pin,
        "evidence_chain_sha256": chain_pin,
        "native_context": {
            key: char[key] for key in (
                "record_id", "execution_id", "configuration_sha256",
                "head_sha256", "state_sha256", "generation",
                "snapshot_sha256",
            )
        },
        "technical_truth_accredited": False,
        "external_freshness_accredited": False,
        "operational_dispatch": False,
        "a6": "ND", "confirmed_rf": None,
        "a9": "NOT_PUBLISHED", "experimental_admitted": 0,
        "p8": "NO-GO",
    }


def _role_data(role, service, char, chain, trajectory, index):
    sid = service["service_scenario_id"]
    conditions = [deepcopy(x) for x in chain["conditions"]
                  if x["service_scenario_id"] == sid]
    attempts = [_attempt(x) for x in chain["attempts"]
                if x["service_scenario_id"] == sid]
    cases = service["cases"]
    pending = sorted({x for row in cases for x in row["pending_attempt_ids"]})
    counters = [{
        "derived_case_id": row["derived_case_id"],
        "incorporated_starts": row["incorporated_starts"],
        "remaining_declared_starts": row["remaining_declared_starts"],
        "pending_attempt_ids": list(row["pending_attempt_ids"]),
    } for row in cases]

    if role == "characterization":
        return {
            "ordinal_source": deepcopy(service["characterization"]["ordinal_source"]),
            "frozen_initial_risk": service["frozen_initial_risk"],
            "frozen_normalized_criticality": service["frozen_normalized_criticality"],
            "case_identity_bindings": [
                deepcopy(x) for x in char["case_identity_bindings"]
                if x["service_scenario_id"] == sid
            ],
            "case_count": len(cases), "control_count": len(service["controls"]),
        }
    if role == "evidence_repository":
        return {
            "conditions": conditions, "documentary_attempts": attempts,
            "source_chain_reconciled": chain["source_chain_reconciled"],
            "technical_truth_accredited": False,
            "technical_classification": "ND",
            "confirmed_contribution": None, "confirmed_rf": None,
        }
    if role == "execution_counters":
        return {
            "case_counters": counters,
            "historical_incorporated_starts": sum(
                x["incorporated_starts"] for x in counters
            ),
            "documentary_linked_attempts": len(attempts),
            "new_technical_executions": 0,
            "counter_scope": "NATIVE_CASE_STARTS_AND_LINKED_DOCUMENTARY_ATTEMPTS",
            "not_a_physical_campaign_total": True,
        }
    if role == "objective_status":
        return {
            "objectives": deepcopy(service["objectives"]),
            "all_technical_objectives_nd": all(
                x["technical_objective_status"] == "ND"
                and x["satisfied"] is None
                and x["active_evidence_revision"] is None
                for x in service["objectives"]
            ),
        }
    if role == "history":
        return {
            "native_receipt_references": attempts,
            "native_event_order_inferred": False,
            "numeric_convergence_source": "R358_MODEL_REVIEW_EVENTS_ONLY",
            "model_review_events": deepcopy(trajectory["history"][:index + 1]),
        }
    if role == "convergence_window":
        generation = trajectory["generations"][index]
        return {
            "mathematical_window": deepcopy(generation["window"]),
            "reset_reasons": list(generation["reset_reasons"]),
            "undetermined_condition_ids": sorted(
                x["condition_id"] for x in conditions
                if x["classification"] == "ND"
            ),
            "pending_attempt_ids": pending,
            "operational_convergence_eligible": False,
            "convergence_accredited": False,
        }
    if role == "pending_controls":
        return {
            "controls": deepcopy(service["controls"]),
            "global_guards": deepcopy(chain["global_guards"]),
            "pending_attempt_ids": pending,
            "dispatch_allowed": False,
            "operational_authority": False,
            "p8": "NO-GO",
        }
    raise ValueError("E3_6_ROLE_UNKNOWN")


def _enrich(candidate, service, char, chain, trajectory, index, char_pin, chain_pin):
    projections, manifest_raw, objects, _ = candidate
    need(type(projections) is tuple and len(projections) == 1,
         "E3_6_PROJECTION_CARDINALITY")
    projection = projections[0]
    sid = service["service_scenario_id"]
    need(projection.service_scenario_id == sid, "E3_6_PROJECTION_SERVICE")
    manifest = decode(manifest_raw)
    updated, refs = {}, {}
    binding = _binding(char, chain, sid, char_pin, chain_pin)

    for entry in manifest["bindings"]:
        role = entry["role"]
        need(entry["service_scenario_id"] == sid and role in ROLE_FIELD
             and role not in refs, "E3_6_REFERENCE_SCOPE")
        obj = decode(objects[entry["sha256"]])
        need(obj["role"] == role and obj["service_scenario_id"] == sid,
             "E3_6_OBJECT_IDENTITY")
        payload = deepcopy(obj["payload"])
        field = ROLE_FIELD[role]
        need("e3_native_binding" not in payload and field not in payload,
             "E3_6_PAYLOAD_ALREADY_BOUND")
        payload["e3_native_binding"] = deepcopy(binding)
        payload[field] = _role_data(role, service, char, chain, trajectory, index)
        obj["payload"] = payload
        raw = canonical(obj)
        pin = bytes_digest(raw)
        updated[pin] = raw
        entry["sha256"] = pin
        refs[role] = ObjectReference(entry["reference"], pin)

    need(set(refs) == set(ROLES) and len(updated) == len(ROLES),
         "E3_6_SEVEN_ROLE_COVERAGE")
    projection = replace(
        projection,
        frozen=replace(projection.frozen, characterization=refs["characterization"]),
        references=tuple(refs[role] for role in REFERENCE_ROLES),
    )
    manifest_raw = canonical(manifest)
    resolved = resolve_references(
        (projection,), manifest_raw,
        expected_manifest_sha256=bytes_digest(manifest_raw),
        load_object=updated.__getitem__,
    )
    return ((projection,), manifest_raw, updated, resolved)


def prepare(store, char, char_pin, chain, chain_pin, char_kwargs, sources, source_pin):
    need(
        ordinary_closure.EPSILON == Fraction(1, 1000)
        and ordinary_closure.WINDOW_SIZE == 3
        and Fraction(1, 576) > ordinary_closure.EPSILON,
        "E3_6_THESIS_CONVERGENCE_CONTRACT",
    )
    _native_sources(store, char, char_pin, chain, chain_pin, char_kwargs)
    service, sources = _source_binding(sources, source_pin, char, chain)
    trajectory, base = complete.prepare(sources, source_pin)
    generations, previous = [], None
    for index, candidate in enumerate(base):
        current = _enrich(
            candidate, service, char, chain, trajectory, index, char_pin, chain_pin
        )
        # Reconstruct the expected seven loads from the verified producers.
        semantics.validate_generation(
            current[0], current[3], base_projections=candidate[0],
            base_references=candidate[3],
            expected_binding=_binding(char, chain, service["service_scenario_id"], char_pin, chain_pin),
            expected_native={role: _role_data(role, service, char, chain, trajectory, index)
                             for role in ROLES},
        )
        if previous is not None:
            check_frozen_compatibility(previous[0][0], current[0][0])
        generations.append(current)
        previous = current
    need(
        trajectory["unit_id"] == service["service_scenario_id"]
        and trajectory["configuration_sha256"] == char["configuration_sha256"]
        and not trajectory["operational_authority"]
        and not trajectory["technical_truth_accredited"]
        and trajectory["confirmed_rf"] is None
        and trajectory["published_generation"] is None
        and trajectory["physical_attempts"] == 0
        and trajectory["experimental_admitted"] == 0
        and trajectory["p8"] == "NO-GO",
        "E3_6_TRAJECTORY_BOUNDARY",
    )
    return trajectory, generations


def _planned(*args):
    trajectory, generations = prepare(*args)
    pins = []
    for projections, manifest, _, _ in generations:
        metadata = canonical({
            "format": ARCHIVE_FORMAT,
            "manifest_sha256": bytes_digest(manifest),
            "projection_sha256": [
                bytes_digest(encode_projection(p)) for p in projections
            ],
        })
        pins.append(bytes_digest(metadata))
    need(len(set(pins)) == len(pins), "E3_6_GENERATION_COLLISION")
    receipt = {
        "schema": RECEIPT_SCHEMA, "scope": SCOPE,
        "service_scenario_id": trajectory["unit_id"],
        "configuration_sha256": trajectory["configuration_sha256"],
        "characterization_sha256": args[2],
        "evidence_chain_sha256": args[4],
        "source_sha256": args[7],
        "trajectory_sha256": trajectory["sha256"],
        "snapshot_sha256": pins, "generation_count": len(pins),
        "operational_publication": False,
    }
    receipt["sha256"] = digest(receipt)
    return receipt, trajectory, generations


def planned_receipt(*args):
    return _planned(*args)[0]


def persist(archive_path, *args):
    receipt, _, generations = _planned(*args)
    complete._write_prepared(archive_path, receipt, generations, create=True)
    recover(archive_path, receipt, *args)
    return receipt


def resume(archive_path, expected_receipt_sha256, *args):
    fingerprint(expected_receipt_sha256)
    receipt, _, generations = _planned(*args)
    need(receipt["sha256"] == expected_receipt_sha256,
         "E3_6_RESUME_RECEIPT_MISMATCH")
    complete._write_prepared(archive_path, receipt, generations, create=False)
    recover(archive_path, receipt, *args)
    return receipt


def recover(archive_path, receipt, *args):
    expected, trajectory, generations = _planned(*args)
    need(type(receipt) is dict and receipt.get("sha256") == expected["sha256"]
         and canonical(receipt) == canonical(expected),
         "E3_6_RECEIPT_MISMATCH")
    recovered_generations = []
    with AnalyticalArchive(archive_path) as archive:
        for index, (pin, candidate) in enumerate(zip(
            expected["snapshot_sha256"], generations, strict=True
        )):
            projections, _, _, references = candidate
            recovered = archive.load(pin)
            need(recovered.snapshot_sha256 == pin
                 and recovered.projections == projections
                 and recovered.references == references,
                 "E3_6_ARCHIVE_SEMANTIC_MISMATCH")
            semantics.verify_recovered(recovered, projections, references)
            payloads = {}
            for raw in recovered.references.object_bytes:
                obj = decode(raw)
                role = obj["role"]
                need(role not in payloads, "E3_6_DUPLICATE_ROLE")
                payloads[role] = obj["payload"]
            need(set(payloads) == set(ROLES), "E3_6_RECOVERED_ROLE_COVERAGE")
            for role, payload in payloads.items():
                need("e3_native_binding" in payload
                     and ROLE_FIELD[role] in payload,
                     "E3_6_RECOVERED_NATIVE_BINDING")
            recovered_generations.append({
                "generation": index, "snapshot_sha256": pin,
                "payloads": payloads,
            })
    result = {
        "schema": SCHEMA, "scope": SCOPE,
        "receipt_sha256": expected["sha256"],
        "characterization_sha256": expected["characterization_sha256"],
        "evidence_chain_sha256": expected["evidence_chain_sha256"],
        "trajectory_sha256": trajectory["sha256"],
        "generation_count": len(recovered_generations),
        "generations": recovered_generations,
        "semantic_replay_verified": True,
        "native_binding_verified": True,
        "operational_freshness_accredited": False,
        "operational_authority": False,
        "technical_truth_accredited": False,
        "new_physical_attempts": 0,
        "a6": "ND", "confirmed_rf": None,
        "a9": "NOT_PUBLISHED", "published_generation": None,
        "experimental_admitted": 0, "p8": "NO-GO",
    }
    result["sha256"] = digest(result)
    return result

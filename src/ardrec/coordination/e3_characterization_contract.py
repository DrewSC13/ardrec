"""Source-bound characterization, objectives and controls.

Reuses existing initialization and ordinal arithmetic.
Native counters and documentary evidence are reconciled.
No authority, technical truth or publication is inferred.
"""

from copy import deepcopy
import json

from ardrec.analytics.exact_preview import canonical, digest
from ardrec.analytical_references import fingerprint, identifier
from ardrec.rules.kernel import ID

from ardrec.initialization.integrated_preview import (
    assemble_integrated_preview,
)

from ardrec.scheduling.guard_preview import diagnose_guards

from ardrec.experiments.initial_assessment import compute

from ardrec.coordination import (
    e3_native_semantic_contract as native,
    e3_evidence_chain as evidence,
)

from ardrec.evidence import (
    native_evidence_provenance as provenance,
    native_family_review as family,
)


SCHEMA = "ARDREC-E3-CHARACTERIZATION-CONTRACT-v1"

BINDING_SCHEMA = SCHEMA + "-binding"

ORDINAL_FIELDS = {
    "exposure",
    "probability",
    "impact",
    "operational_importance",
    "data_sensitivity",
    "dependencies",
}


def require(ok, code):

    if not ok:
        raise ValueError(code)


def equal(left, right, code):

    require(
        canonical(left) == canonical(right),
        code,
    )


def indexed(rows, fields):

    result = {}

    for row in rows:

        key = tuple(row[field] for field in fields)

        require(
            key not in result,
            "E3_CHARACTERIZATION_DUPLICATE_IDENTITY",
        )

        result[key] = row

    return result


def validate_binding(
    binding,
    expected_binding_sha256,
    integrated,
    catalog,
):

    fingerprint(expected_binding_sha256)

    require(
        type(binding) is dict
        and set(binding) == {
            "schema",
            "configuration_sha256",
            "integrated_sha256",
            "catalog_sha256",
            "characterizations",
            "case_bindings",
        }
        and binding["schema"] == BINDING_SCHEMA,
        "E3_CHARACTERIZATION_BINDING_SCHEMA",
    )

    equal(
        digest(binding),
        expected_binding_sha256,
        "E3_CHARACTERIZATION_BINDING_PIN",
    )

    equal(
        binding["integrated_sha256"],
        integrated.sha256,
        "E3_CHARACTERIZATION_INITIAL_SOURCE",
    )

    equal(
        binding["catalog_sha256"],
        digest(catalog),
        "E3_CHARACTERIZATION_CATALOG_PIN",
    )

    equal(
        binding["configuration_sha256"],
        catalog["configuration_sha256"],
        "E3_CHARACTERIZATION_CONFIGURATION_PIN",
    )

    require(
        type(binding["characterizations"]) is list
        and len(binding["characterizations"])
            == len(integrated.units),
        "E3_CHARACTERIZATION_INVENTORY",
    )

    rows = {}

    for row in binding["characterizations"]:

        require(
            type(row) is dict
            and set(row) == {
                "service_scenario_id",
                *ORDINAL_FIELDS,
            },
            "E3_CHARACTERIZATION_ORDINAL_SCHEMA",
        )

        sid = row["service_scenario_id"]

        require(
            type(sid) is str
            and sid not in rows,
            "E3_CHARACTERIZATION_DUPLICATE_SERVICE",
        )

        calculated = compute(
            row["exposure"],
            row["probability"],
            row["impact"],
            [
                row["operational_importance"],
                row["data_sensitivity"],
                row["dependencies"],
            ],
        )

        rows[sid] = {
            "ordinal_source": deepcopy(row),
            **calculated,
        }

    require(
        set(rows) == {
            unit.service_id
            for unit in integrated.units
        },
        "E3_CHARACTERIZATION_SERVICE_SCOPE",
    )

    for unit in integrated.units:

        result = rows[unit.service_id]

        equal(
            result["initial_risk"],
            unit.initial_risk,
            "E3_CHARACTERIZATION_INITIAL_RISK_MISMATCH",
        )

        equal(
            result["normalized_criticality"],
            unit.normalized_criticality,
            "E3_CHARACTERIZATION_CRITICALITY_MISMATCH",
        )

    return rows


def validate_case_bindings(binding, integrated):
    """A total injective mapping for each service's declared cases.

    Declarative and native identifiers have distinct grammars.
    Never normalize punctuation or infer an identity by spelling.
    """

    declared = {
        (unit.service_id, case[0])
        for unit in integrated.units
        for case in unit.cases
    }

    entries = binding["case_bindings"]

    require(
        type(entries) is list
        and len(entries) == len(declared),
        "E3_CHARACTERIZATION_CASE_MAPPING_INCOMPLETE",
    )

    forward = {}
    reverse = {}

    for row in entries:

        require(
            type(row) is dict
            and set(row) == {
                "service_scenario_id",
                "declarative_case_id",
                "derived_case_id",
            },
            "E3_CHARACTERIZATION_CASE_MAPPING_SCHEMA",
        )

        sid = row["service_scenario_id"]
        alias = row["declarative_case_id"]
        native_id = row["derived_case_id"]

        identifier(sid)
        identifier(native_id)

        require(
            type(alias) is str
            and ID.fullmatch(alias) is not None,
            "E3_CHARACTERIZATION_DECLARATIVE_CASE_ID",
        )

        key = (sid, alias)
        native_key = (sid, native_id)

        require(
            key in declared,
            "E3_CHARACTERIZATION_FOREIGN_DECLARATIVE_CASE",
        )

        require(
            key not in forward
            and native_key not in reverse,
            "E3_CHARACTERIZATION_CASE_MAPPING_AMBIGUOUS",
        )

        forward[key] = native_id
        reverse[native_key] = alias

    require(
        set(forward) == declared,
        "E3_CHARACTERIZATION_CASE_MAPPING_INCOMPLETE",
    )

    return forward, reverse


def build(
    store_path,
    *,
    rules,
    initial,
    dependencies,
    controls,
    environments,
    binding,
    expected_binding_sha256,
    evidence_kwargs,
):

    binding = deepcopy(binding)
    evidence_kwargs = deepcopy(evidence_kwargs)
    environments = deepcopy(environments)

    integrated = assemble_integrated_preview(
        rules,
        initial,
        dependencies,
        controls,
    )

    integrated.verify(
        rules,
        initial,
        dependencies,
        controls,
    )

    require(
        integrated.operational_dispatch_allowed is False
        and integrated.published_generation is None,
        "E3_CHARACTERIZATION_INITIAL_PROMOTION",
    )

    guard_view = diagnose_guards(
        rules,
        initial,
        dependencies,
        controls,
        integrated,
        environments,
    )

    require(
        guard_view.operational_dispatch_allowed is False
        and guard_view.executable_agenda is None,
        "E3_CHARACTERIZATION_GUARD_PROMOTION",
    )

    family_kwargs = evidence_kwargs["family_kwargs"]

    native_kwargs = (
        family_kwargs["support_kwargs"]
        ["provenance_kwargs"]
    )

    catalog, catalog_bindings = provenance.validate_catalog(
        native_kwargs["catalog"],
        native_kwargs["expected_catalog_sha256"],
    )

    characterizations = validate_binding(
        binding,
        expected_binding_sha256,
        integrated,
        catalog,
    )

    base = native.build(
        store_path,
        **native_kwargs,
    )

    chain = evidence.build(
        store_path,
        **evidence_kwargs,
    )

    equal(
        chain["source_reports"]["native_semantic_sha256"],
        base["sha256"],
        "E3_CHARACTERIZATION_NATIVE_CHAIN_MISMATCH",
    )

    for field in (
        "record_id",
        "execution_id",
        "configuration_sha256",
        "head_sha256",
        "state_sha256",
        "generation",
        "snapshot_sha256",
    ):

        equal(
            base[field],
            chain[field],
            "E3_CHARACTERIZATION_CONTEXT:" + field,
        )

    equal(
        base["configuration_sha256"],
        binding["configuration_sha256"],
        "E3_CHARACTERIZATION_NATIVE_CONFIGURATION",
    )

    require(
        base["operational_dispatch"] is False
        and chain["operational_dispatch"] is False
        and chain["technical_truth_accredited"] is False
        and chain["technical_conditions_accredited"] == 0
        and chain["a6"] == "ND"
        and chain["confirmed_rf"] is None
        and chain["published_generation"] is None
        and chain["experimental_admitted"] == 0
        and chain["p8"] == "NO-GO",
        "E3_CHARACTERIZATION_SOURCE_PROMOTION",
    )

    declared = {
        unit.service_id: unit
        for unit in integrated.units
    }

    native_services = indexed(
        base["services"],
        ("service_scenario_id",),
    )

    require(
        set(declared) == {
            key[0]
            for key in native_services
        },
        "E3_CHARACTERIZATION_NATIVE_SERVICE_SCOPE",
    )

    case_forward, case_reverse = validate_case_bindings(
        binding,
        integrated,
    )

    case_scope = set(case_reverse)

    require(
        set(catalog_bindings) <= case_scope,
        "E3_CHARACTERIZATION_FOREIGN_CATALOG_CASE",
    )

    guard_services = {
        row["id"]: row
        for row in json.loads(
            guard_view.source
        )["services"]
    }

    conditions = indexed(
        chain["conditions"],
        ("service_scenario_id", "condition_id"),
    )

    plan_index = indexed(
        family_kwargs["plan"]["attempts"],
        ("attempt_id",),
    )

    specs = family.family_catalog()

    for row in chain["attempts"]:

        sid = row["service_scenario_id"]
        cid = row["derived_case_id"]

        require(
            (sid, cid) in catalog_bindings
            and (sid, cid) in case_scope,
            "E3_CHARACTERIZATION_EVIDENCE_CASE_SCOPE",
        )

        declared_binding = catalog_bindings[(sid, cid)]

        equal(
            row["condition_id"],
            declared_binding["condition_id"],
            "E3_CHARACTERIZATION_CONDITION_MISMATCH",
        )

        plan = plan_index[(row["attempt_id"],)]

        equal(
            plan["initial_risk"],
            declared[sid].initial_risk,
            "E3_CHARACTERIZATION_FAMILY_BASELINE_MISMATCH",
        )

        equal(
            plan["normalized_criticality"],
            declared[sid].normalized_criticality,
            "E3_CHARACTERIZATION_FAMILY_CRITICALITY_MISMATCH",
        )

        spec = specs[(
            row["family_id"],
            row["variant"],
        )]

        equal(
            spec["protocol"].upper(),
            declared[sid].protocol,
            "E3_CHARACTERIZATION_PROTOCOL_MISMATCH",
        )

    pending = base["pending_case_attempts"]

    for row in pending:

        require(
            (
                row["service_scenario_id"],
                row["derived_case_id"],
            ) in case_scope,
            "E3_CHARACTERIZATION_PENDING_CASE_SCOPE",
        )

    services = []
    all_objectives = set()
    case_total = 0
    control_total = 0

    for sid, unit in sorted(declared.items()):

        state = native_services[(sid,)]

        counters = indexed(
            state["cases"],
            ("derived_case_id",),
        )

        wanted_cases = {
            case_forward[(sid, case[0])]
            for case in unit.cases
        }

        require(
            {key[0] for key in counters}
                <= wanted_cases,
            "E3_CHARACTERIZATION_UNDECLARED_COUNTER",
        )

        service_guards = guard_services[sid]

        guard_controls = indexed(
            service_guards["controls"],
            ("id",),
        )

        cases = []
        objectives = {}

        for alias, ceiling, requires, control_refs in unit.cases:

            cid = case_forward[(sid, alias)]

            counter = counters.get((cid,))

            starts = (
                0 if counter is None
                else counter["incorporated_starts"]
            )

            require(
                type(starts) is int
                and 0 <= starts <= ceiling,
                "E3_CHARACTERIZATION_ATTEMPT_CEILING",
            )

            declared_binding = catalog_bindings.get(
                (sid, cid)
            )

            condition_id = (
                None
                if declared_binding is None
                else declared_binding["condition_id"]
            )

            condition = conditions.get(
                (sid, condition_id)
            )

            if condition_id is not None:

                objective_key = (
                    sid,
                    condition_id,
                )

                all_objectives.add(
                    objective_key
                )

                objective = objectives.setdefault(
                    condition_id,
                    {
                        "condition_id": condition_id,
                        "related_cases": [],
                        "documentary_status": (
                            None
                            if condition is None
                            else condition["documentary_coverage"]
                        ),
                        "technical_objective_status": "ND",
                        "satisfied": None,
                        "active_evidence_revision": None,
                    },
                )

                objective["related_cases"].append(cid)

            pending_ids = sorted(
                row["attempt_id"]
                for row in pending
                if row["service_scenario_id"] == sid
                and row["derived_case_id"] == cid
            )

            cases.append({
                "derived_case_id": cid,
                "declarative_case_id": alias,
                "attempt_ceiling": ceiling,
                "incorporated_starts": starts,
                "remaining_declared_starts":
                    ceiling - starts,
                "pending_attempt_ids": pending_ids,
                "required_cases": [
                    case_forward[(sid, dependency)]
                    for dependency in requires
                ],
                "declarative_required_cases": list(requires),
                "control_references": list(control_refs),
                "condition_id": condition_id,
                "catalog_binding_present":
                    declared_binding is not None,
                "dependency_status": (
                    "ND"
                    if requires
                    else "NOT_APPLICABLE"
                ),
                "technical_objective_status": "ND",
                "operationally_ready": False,
            })

        control_rows = []

        for ctrl_id, rule_id, target, precedence, requires in unit.controls:

            diagnostic = guard_controls[(ctrl_id,)]

            equal(
                diagnostic["guard_rule_id"],
                rule_id,
                "E3_CHARACTERIZATION_CONTROL_RULE_MISMATCH",
            )

            equal(
                diagnostic["target_case_id"],
                target,
                "E3_CHARACTERIZATION_CONTROL_TARGET_MISMATCH",
            )

            control_rows.append({
                "control_id": ctrl_id,
                "guard_rule_id": rule_id,
                "target_case_id": case_forward[(sid, target)],
                "declarative_target_case_id": target,
                "precedence": precedence,
                "requires": list(requires),
                "logical_guard_preview":
                    diagnostic["truth"],
                "preview_blockers":
                    diagnostic["blockers"],
                "operational_guard_status": "ND",
                "control_satisfaction": "ND",
                "control_consumed": None,
                "operationally_ready": False,
            })

        case_total += len(cases)
        control_total += len(control_rows)

        services.append({
            "service_scenario_id": sid,
            "protocol": unit.protocol,
            "characterization": characterizations[sid],
            "frozen_initial_risk": unit.initial_risk,
            "frozen_normalized_criticality":
                unit.normalized_criticality,
            "confirmed_phase":
                state["confirmed_phase"],
            "candidate_phase":
                state["candidate_phase"],
            "candidate_differs":
                state["candidate_differs"],
            "case_order": [
                case_forward[(sid, alias)]
                for alias in unit.case_order
            ],
            "declarative_case_order": list(unit.case_order),
            "control_order": list(unit.control_order),
            "cases": cases,
            "objectives": [
                objectives[key]
                for key in sorted(objectives)
            ],
            "controls": control_rows,
            "objective_inventory_complete": all(
                case["catalog_binding_present"]
                for case in cases
            ),
            "technical_objective_status": "ND",
            "confirmed_rf": None,
        })

    require(
        set(conditions) <= all_objectives,
        "E3_CHARACTERIZATION_FOREIGN_CONDITION",
    )

    equal(
        sum(
            row["incorporated_starts"]
            for service in services
            for row in service["cases"]
        ),
        base["incorporated_case_starts"],
        "E3_CHARACTERIZATION_TOTAL_COUNTER_MISMATCH",
    )

    # Recheck the durable source after reconciliation.
    equal(
        native.build(
            store_path,
            **native_kwargs,
        ),
        base,
        "E3_CHARACTERIZATION_NATIVE_SOURCE_CHANGED",
    )

    result = {
        "schema": SCHEMA,
        "scope": "PINNED_CHARACTERIZATION_DOCUMENTARY_REVIEW",
        "record_id": base["record_id"],
        "execution_id": base["execution_id"],
        "configuration_sha256":
            base["configuration_sha256"],
        "head_sha256": base["head_sha256"],
        "state_sha256": base["state_sha256"],
        "generation": base["generation"],
        "snapshot_sha256": base["snapshot_sha256"],
        "binding_sha256": expected_binding_sha256,
        "integrated_sha256": integrated.sha256,
        "rules_sha256": rules.sha256,
        "initial_sha256": initial.sha256,
        "dependency_sha256": dependencies.sha256,
        "control_sha256": controls.sha256,
        "guard_preview_sha256": guard_view.sha256,
        "native_semantic_sha256": base["sha256"],
        "evidence_chain_sha256": chain["sha256"],
        "service_count": len(services),
        "case_count": case_total,
        "case_identity_mapping_verified": True,
        "case_identity_bindings": [
            {
                "service_scenario_id": sid,
                "declarative_case_id": alias,
                "derived_case_id": native_id,
            }
            for (sid, alias), native_id in sorted(case_forward.items())
        ],
        "control_count": control_total,
        "documentary_objective_count":
            len(all_objectives),
        "services": services,
        "global_guards": base["global_guards"],
        "configuration_binding_consistent": True,
        "ordinal_calculation_verified": True,
        "case_counters_reconciled": True,
        "configuration_custody_accredited": False,
        "physical_characterization_accredited": False,
        "technical_truth_accredited": False,
        "external_freshness_accredited": False,
        "operational_dispatch": False,
        "a6": "ND",
        "confirmed_rf": None,
        "published_generation": None,
        "experimental_admitted": 0,
        "p8": "NO-GO",
    }

    result["sha256"] = digest(result)

    return result


def verify(
    report,
    expected_report_sha256,
    store_path,
    **kwargs,
):

    fingerprint(expected_report_sha256)

    equal(
        evidence.sealed(report, SCHEMA),
        expected_report_sha256,
        "E3_CHARACTERIZATION_REPORT_PIN",
    )

    equal(
        report,
        build(store_path, **kwargs),
        "E3_CHARACTERIZATION_REPLAY_MISMATCH",
    )

    return True

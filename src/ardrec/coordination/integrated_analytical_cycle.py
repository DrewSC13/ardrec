"""Integrated source-bound analytical review, without operational authority.

Reuses A6, A7, A8 and A1 kernels. Model values are hypothetical.
Archive persistence is not operational A9 publication.
"""

from copy import deepcopy

from ardrec.analytical import check_frozen_compatibility, encode_projection
from ardrec.analytical_references import resolve_references
from ardrec.persistence.analytical_archive import FORMAT as ARCHIVE_FORMAT, digest as byte_digest
from ardrec.analytics import model_projection
from ardrec.analytics.exact_preview import canonical, digest
from ardrec.evidence import evidence_revision
from ardrec.persistence.analytical_archive import AnalyticalArchive
from ardrec.rules.kernel import evaluate as evaluate_rule
from ardrec.state import Truth, GuardFact
from ardrec.stopping import ordinary_closure

SCHEMA = "ARDREC-R358-INTEGRATED-ANALYTICAL-CYCLE-v1"
SCOPE = "SYNTHETIC_SOURCE_BOUND_REVIEW"
MAX_GENERATIONS = 32
MAX_SOURCE_BYTES = 2 * 1024 * 1024


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def validate_sources(sources, expected_sha256):
    require(
        type(sources) is list
        and 1 <= len(sources) <= MAX_GENERATIONS,
        "GENERATION_DOMAIN_INVALID",
    )

    evidence_revision.fingerprint(expected_sha256)

    raw = canonical(sources)

    require(
        len(raw) <= MAX_SOURCE_BYTES
        and digest(sources) == expected_sha256,
        "TRAJECTORY_SOURCE_PIN_INVALID",
    )

    return deepcopy(sources)


def semantic_projection(report):
    """Exclude revision identifiers and archive generation metadata.

    Equivalent active profiles do not create another convergence sample.
    Different effective conditions remain distinguishable.
    """
    if not report["mathematical_point_available"]:
        return None

    rows = {
        row["revision_id"]: row
        for row in report["source"]["revisions"]
    }

    profiles = []

    for selected in report["active_model_contributions"]:
        revision = rows[selected["revision_id"]]

        profiles.append({
            "condition_id": revision["condition_id"],
            "classification": revision["classification"],
            "dimensions": revision["dimensions"],
            "substitution": revision["substitution"],
        })

    return digest({
        "unit_id": report["source"]["unit_id"],
        "configuration_sha256":
            report["source"]["configuration_sha256"],
        "baseline": report["source"]["baseline"],
        "profiles": sorted(
            profiles,
            key=lambda row: row["condition_id"],
        ),
        "substituted_components":
            report["substituted_components"],
    })


def check_successor(previous, current):
    for field in (
        "scope",
        "unit_id",
        "configuration_sha256",
        "baseline",
    ):
        require(
            canonical(previous[field])
            == canonical(current[field]),
            "FROZEN_CONTEXT_CHANGED:" + field,
        )

    old = previous["revisions"]
    new = current["revisions"]

    require(
        type(old) is list
        and type(new) is list
        and len(new) >= len(old)
        and canonical(new[:len(old)]) == canonical(old),
        "REVISION_HISTORY_REWRITTEN",
    )


def build_guard(report, closure, *, point_available=None):
    # This mathematical model has explicitly no operational authority.
    if point_available is None:
        point_available = report["mathematical_point_available"]
    require(type(point_available) is bool, "MODEL_POINT_DOMAIN")
    env = {
        "model_point": (
            Truth.VERDADERO
            if point_available
            else Truth.ND
        ),
        "closure_gate": Truth(closure["ordinary_gate"]),
        "authority": Truth.FALSO,
    }

    schema = {name: "LOGICO" for name in env}

    rule = {
        "op": "Y",
        "args": [
            {"op": "CAMPO", "nombre": name}
            for name in env
        ],
    }

    result = evaluate_rule(rule, schema, env)

    reference = digest({
        "model_report_sha256": report["sha256"],
        "closure_sha256": closure["sha256"],
        "inputs": {
            name: value.value
            for name, value in env.items()
        },
        "rule": rule,
    })

    fact = GuardFact(
        "synthetic_operational_gate",
        result,
        reference,
    )

    require(
        fact.value is Truth.FALSO,
        "SYNTHETIC_GATE_PROMOTED",
    )

    return {
        "name": fact.name,
        "value": fact.value.value,
        "reference": fact.reference,
        "operationally_accredited": False,
    }


def evaluate(sources, expected_sha256):
    return _evaluate(sources, expected_sha256)


def evaluate_frozen(sources, expected_sha256, condition_inventory):
    """Replay a mathematical trajectory against a separately frozen inventory.

    Missing conditions are ND, never zero; genesis is not a convergence
    observation. No source is promoted to technical evidence. This contract
    intentionally does not write the native store or the legacy model archive.
    """
    require(type(condition_inventory) in (list, tuple)
            and 0 < len(condition_inventory) <= 128,
            "FROZEN_CONDITION_INVENTORY")
    for cid in condition_inventory:
        evidence_revision.identifier(cid)
    require(len(set(condition_inventory)) == len(condition_inventory),
            "FROZEN_CONDITION_DUPLICATE")
    return _evaluate(sources, expected_sha256, tuple(sorted(condition_inventory)))


def verify_frozen(report, sources, expected_sha256, condition_inventory):
    require(canonical(report) == canonical(evaluate_frozen(
        sources, expected_sha256, condition_inventory)), "FROZEN_TRAJECTORY_REPLAY")
    return True


def _evaluate(sources, expected_sha256, inventory=None):
    sources = validate_sources(sources, expected_sha256)

    history = []
    generations = []
    reports = []

    previous_source = None
    previous_report = None
    previous_available = None
    previous_projection = None

    for index, source in enumerate(sources):
        require(
            type(source) is dict,
            "SOURCE_TYPE_INVALID",
        )

        report = evidence_revision.evaluate(source)
        evidence_revision.verify(report)

        if index == 0:
            require(
                source["revisions"] == []
                and source["selections"] == [],
                "INITIAL_REVIEW_MUST_BE_EMPTY",
            )

        else:
            check_successor(previous_source, source)

        native, _, _ = model_projection.build_snapshot(
            report,
            report["sha256"],
            generation=index,
            phase="PENDIENTE",
        )

        projection = native[0]

        if previous_projection is not None:
            check_frozen_compatibility(
                previous_projection,
                projection,
            )

        missing = []
        available = report["mathematical_point_available"]
        if inventory is not None:
            present = {row["condition_id"] for row in report["conditions"]}
            require(present <= set(inventory), "FOREIGN_FROZEN_CONDITION")
            missing = sorted(set(inventory) - present)
            available = available and not missing and index > 0
        semantic_pin = semantic_projection(report) if available else None
        risk = report["analysis"]["recalibrated_risk"] if available else None
        analysis = report["analysis"] if available else {
            key: None for key in report["analysis"]}
        pending = sorted(set(report["pending"]) | {
            "MISSING_FROZEN_CONDITION:" + cid for cid in missing})

        reset_reasons = []

        if previous_report is not None:
            before = previous_available
            after = available

            if before and not after:
                reset_reasons.append("MODEL_INDETERMINATE")

            if not before and after:
                reset_reasons.append("MODEL_POINT_RECOVERED")

            if (
                canonical(previous_source["selections"])
                != canonical(source["selections"])
            ):
                reset_reasons.append("MODEL_SELECTION_CHANGED")

        event = {
            "event_id": "R358-" + str(index),
            "projection_sha256": semantic_pin,
            "risk": risk,
            "reset": bool(reset_reasons),
        }

        history.append(event)

        # Technical evidence and operational facts remain unknown.
        facts = {
            name: Truth.ND.value
            for name in ordinary_closure.FACTS
        }

        closure = ordinary_closure.evaluate(
            facts=facts,
            history=history,
            executions=None,
            budget=None,
            phase="PENDIENTE",
        )

        ordinary_closure.verify(closure)

        guard = build_guard(report, closure, point_available=available)

        require(
            closure["candidate_transition"] is None
            and closure["applied_transition"] is None,
            "CLOSURE_AUTHORITY_PROMOTED",
        )

        generations.append({
            "generation": index,
            "model_report_sha256": report["sha256"],
            "semantic_projection_sha256": semantic_pin,
            "analysis": analysis,
            "pending": pending,
            "reset_reasons": reset_reasons,
            "window": closure["window"],
            "ordinary_criteria": closure["criteria"],
            "ordinary_gate": closure["ordinary_gate"],
            "closure_candidate": None,
            "guard": guard,
            "a6": "ND",
            "confirmed_rf": None,
            "applied_transition": None,
        })

        if inventory is not None:
            generations[-1].update({
                "missing_conditions": missing,
                "frozen_coverage_complete": not missing,
                "mathematical_point_available": available,
                "native_generation": None,
            })
        reports.append(report)
        previous_source = source
        previous_report = report
        previous_available = available
        previous_projection = projection

    result = {
        "schema": SCHEMA,
        "scope": SCOPE,
        "source_sha256": expected_sha256,
        "unit_id": sources[0]["unit_id"],
        "configuration_sha256":
            sources[0]["configuration_sha256"],
        "generation_count": len(generations),
        "generations": generations,
        "history": history,
        "last_model_report_sha256": reports[-1]["sha256"],
        "operational_authority": False,
        "technical_truth_accredited": False,
        "physical_attempts": 0,
        "published_generation": None,
        "confirmed_rf": None,
        "experimental_admitted": 0,
        "p8": "NO-GO",
    }

    if inventory is not None:
        result.update({
            "schema": SCHEMA + "-frozen-2",
            "scope": "FROZEN_INVENTORY_MATHEMATICAL_TRAJECTORY_ONLY",
            "condition_inventory": list(inventory),
            "condition_inventory_sha256": digest(list(inventory)),
        })
    result["sha256"] = digest(result)

    return result


def verify(report, sources, expected_sha256):
    expected = evaluate(sources, expected_sha256)

    require(
        canonical(report) == canonical(expected),
        "INTEGRATED_REPLAY_MISMATCH",
    )

    return True


def verify_archive(
    archive_path,
    receipt,
    sources,
    expected_sha256,
    expected_receipt_sha256,
):
    require(
        type(receipt) is dict
        and set(receipt) == {
            "schema", "trajectory_sha256", "snapshot_sha256",
            "operational_publication", "sha256",
        },
        "ARCHIVE_RECEIPT_SCHEMA",
    )

    body = {
        key: value for key, value in receipt.items()
        if key != "sha256"
    }

    require(
        receipt["schema"] == SCHEMA + "-archive"
        and receipt["sha256"] == expected_receipt_sha256
        and digest(body) == expected_receipt_sha256
        and receipt["operational_publication"] is False,
        "ARCHIVE_RECEIPT_PIN",
    )

    trajectory = evaluate(sources, expected_sha256)

    require(
        receipt["trajectory_sha256"] == trajectory["sha256"]
        and type(receipt["snapshot_sha256"]) is list
        and len(receipt["snapshot_sha256"]) == len(sources)
        and len(set(receipt["snapshot_sha256"])) == len(sources),
        "ARCHIVE_TRAJECTORY_BINDING",
    )

    with AnalyticalArchive(archive_path) as archive:
        for index, (source, pin) in enumerate(
            zip(sources, receipt["snapshot_sha256"])
        ):
            model = evidence_revision.evaluate(source)
            recovered = archive.load(pin)

            require(
                recovered.snapshot_sha256 == pin,
                "ARCHIVE_SNAPSHOT_IDENTITY",
            )

            model_projection.verify_recovered(
                recovered,
                model,
                model["sha256"],
                generation=index,
                phase="PENDIENTE",
            )

    return True


def persist(archive_path, sources, expected_sha256):
    # Validate the complete trajectory before opening storage.
    sources = validate_sources(sources, expected_sha256)
    trajectory = evaluate(sources, expected_sha256)

    pins = []

    with AnalyticalArchive(
        archive_path,
        create=True,
    ) as archive:

        for index, source in enumerate(sources):
            report = evidence_revision.evaluate(source)

            pin = model_projection.store_review(
                archive,
                report,
                report["sha256"],
                generation=index,
                phase="PENDIENTE",
            )

            pins.append(pin)

    receipt = {
        "schema": SCHEMA + "-archive",
        "trajectory_sha256": trajectory["sha256"],
        "snapshot_sha256": pins,
        "operational_publication": False,
    }

    receipt["sha256"] = digest(receipt)

    verify_archive(
        archive_path,
        receipt,
        sources,
        expected_sha256,
        receipt["sha256"],
    )

    return receipt


FROZEN_ARCHIVE_SCHEMA = SCHEMA + "-frozen-archive-2"


def _frozen_archive_plan(sources, expected_sha256, condition_inventory):
    """Rebuild every object before writing; archive only model magnitudes.

    Snapshot identities bind the ordered history, the original inventory and
    each predecessor. The receipt is not a native HEAD or A9 confirmation.
    """
    sources = validate_sources(sources, expected_sha256)
    trajectory = evaluate_frozen(sources, expected_sha256, condition_inventory)
    inventory = trajectory["condition_inventory"]
    plan = []
    pins = []
    previous = None
    for index, (source, row) in enumerate(zip(sources, trajectory["generations"])):
        report = evidence_revision.evaluate(source)
        projections, manifest, objects = model_projection._build_snapshot(
            report, report["sha256"], generation=index, phase="PENDIENTE",
            frozen_step=(row, inventory, trajectory["history"][:index + 1],
                         pins[-1] if pins else None),
        )
        if previous is not None:
            check_frozen_compatibility(previous, projections[0])
        previous = projections[0]
        manifest_pin = byte_digest(manifest)
        resolved = resolve_references(projections, manifest,
            expected_manifest_sha256=manifest_pin, load_object=objects.__getitem__)
        pin = byte_digest(canonical({"format": ARCHIVE_FORMAT,
            "manifest_sha256": manifest_pin,
            "projection_sha256": [byte_digest(encode_projection(p)) for p in projections]}))
        require(pin not in pins, "FROZEN_ARCHIVE_DUPLICATE_SNAPSHOT")
        pins.append(pin)
        plan.append((pin, projections, manifest, objects, resolved))
    receipt = {
        "schema": FROZEN_ARCHIVE_SCHEMA,
        "scope": trajectory["scope"],
        "source_sha256": expected_sha256,
        "condition_inventory_sha256": trajectory["condition_inventory_sha256"],
        "trajectory_sha256": trajectory["sha256"],
        "snapshot_sha256": pins,
        "operational_publication": False,
        "confirmed_rf": None,
        "published_generation": None,
        "p8": "NO-GO",
    }
    receipt["sha256"] = digest(receipt)
    return plan, receipt


def _verify_frozen_readback(archive, plan):
    for pin, projections, _, _, resolved in plan:
        recovered = archive.load(pin)
        require(recovered.snapshot_sha256 == pin
                and recovered.projections == projections
                and recovered.references == resolved,
                "FROZEN_ARCHIVE_SEMANTIC_MISMATCH")


def verify_frozen_archive(archive_path, receipt, sources, expected_sha256,
                          condition_inventory, expected_receipt_sha256):
    """Require an external receipt pin and reproduce all seven roles."""
    evidence_revision.fingerprint(expected_receipt_sha256)
    plan, expected = _frozen_archive_plan(sources, expected_sha256, condition_inventory)
    require(expected["sha256"] == expected_receipt_sha256
            and canonical(receipt) == canonical(expected),
            "FROZEN_ARCHIVE_RECEIPT_MISMATCH")
    with AnalyticalArchive(archive_path) as archive:
        _verify_frozen_readback(archive, plan)
    return True


def persist_frozen(archive_path, sources, expected_sha256, condition_inventory):
    """Install immutable model snapshots; return receipt only after readback.

    Interrupted calls may leave content-addressed snapshots or pending dirs.
    Retrying with identical sources is idempotent; no operational HEAD exists.
    """
    plan, receipt = _frozen_archive_plan(sources, expected_sha256, condition_inventory)
    try:
        archive = AnalyticalArchive(archive_path, create=True)
    except FileExistsError:
        archive = AnalyticalArchive(archive_path)
    with archive:
        for pin, projections, manifest, objects, _ in plan:
            installed = archive.store(projections, manifest,
                expected_manifest_sha256=byte_digest(manifest), load_object=objects.__getitem__)
            require(installed == pin, "FROZEN_ARCHIVE_SNAPSHOT_PIN")
        _verify_frozen_readback(archive, plan)
    verify_frozen_archive(archive_path, receipt, sources, expected_sha256,
                          condition_inventory, receipt["sha256"])
    return receipt


MODEL_BATCH_FORMAT = 'ardrec-model-batch-commit-1'


def plan_model_batch(context, inputs):
    """One immutable commit for all selected units; source context is pinned.

    The native caller must replay its retained sources before calling this
    model-only routine. This function never establishes technical authority.
    """
    from ardrec.analytical_references import canonical as archive_canonical, fingerprint
    fields = {'record_id', 'execution_id', 'configuration_sha256', 'generation',
              'head_sha256', 'snapshot_sha256', 'source_sha256', 'current_state_sha256',
              'consumer_sha256', 'input_sha256', 'hypotheses_sha256', 'query_sha256'}
    attested_fields = (fields - {'consumer_sha256', 'input_sha256', 'hypotheses_sha256', 'query_sha256'}) | {
        'review_sha256', 'candidate_sha256', 'assessment_sha256', 'attested_report_sha256',
        'trust_sha256', 'signed_source_sha256', 'revocation_sha256'}
    require(type(context) is dict and set(context) in (fields, attested_fields), 'MODEL_BATCH_CONTEXT')
    attested = set(context) == attested_fields
    for key in set(context) - {'record_id', 'execution_id', 'generation'}:
        fingerprint(context[key])
    for key in ('record_id', 'execution_id'):
        evidence_revision.identifier(context[key])
    require(type(context['generation']) is int and context['generation'] >= 0, 'MODEL_BATCH_GENERATION')
    require(type(inputs) is dict and 0 < len(inputs) <= 128, 'MODEL_BATCH_UNITS')
    plans = []
    rows = []
    seen = set()
    count = 0
    total_bytes = 0
    for sid in sorted(inputs):
        evidence_revision.identifier(sid)
        sources, inventory, trajectory_pin = inputs[sid]
        require(type(sources) is list and sources and all(type(src) is dict
                and src.get('unit_id') == sid and src.get('configuration_sha256') == context['configuration_sha256']
                for src in sources), 'MODEL_BATCH_UNIT_CONTEXT')
        plan, receipt = _frozen_archive_plan(sources, digest(sources), inventory)
        require(receipt['trajectory_sha256'] == trajectory_pin, 'MODEL_BATCH_TRAJECTORY_PIN')
        count += len(plan)
        total_bytes += sum(len(manifest) + sum(map(len, objects.values()))
                           + sum(len(encode_projection(p)) for p in projections)
                           for _, projections, manifest, objects, _ in plan)
        require(count <= 256 and total_bytes <= 64 * 1024 * 1024, 'MODEL_BATCH_LIMIT')
        require(not seen.intersection(receipt['snapshot_sha256']), 'MODEL_BATCH_DUPLICATE')
        seen.update(receipt['snapshot_sha256'])
        plans.extend(plan)
        rows.append({'service_scenario_id':sid, 'archive_receipt':receipt})
    body = {'format':MODEL_BATCH_FORMAT, 'scope':('ATTESTED_DEV_MATHEMATICAL_BATCH_ONLY' if attested else
                     'RETAINED_NATIVE_MATHEMATICAL_BATCH_ONLY'),
            'context':deepcopy(context), 'services':rows, 'snapshot_count':count,
            'operational_publication':False, 'confirmed_rf':None,
            'published_generation':None, 'physical_attempts':0, 'p8':'NO-GO'}
    # Also enforce the archive's exact canonical representation and byte limit.
    commit = byte_digest(archive_canonical(body))
    return plans, body, commit


def persist_model_batch(archive_path, context, inputs, *, before_commit=None, expected_commit=None):
    plans, body, commit = plan_model_batch(context, inputs)
    require(expected_commit is None or commit == expected_commit, 'MODEL_BATCH_EXPECTED_PIN')
    try:
        archive = AnalyticalArchive(archive_path, create=True)
    except FileExistsError:
        archive = AnalyticalArchive(archive_path)
    with archive:
        for pin, projections, manifest, objects, _ in plans:
            installed = archive.store(projections, manifest,
                expected_manifest_sha256=byte_digest(manifest), load_object=objects.__getitem__)
            require(installed == pin, 'MODEL_BATCH_SNAPSHOT_PIN')
        _verify_frozen_readback(archive, plans)
        if before_commit is not None:
            before_commit()
        require(archive.store_model_commit(body, commit) == commit, 'MODEL_BATCH_COMMIT_PIN')
    return {**body, 'sha256':commit}


def recover_model_batch(archive_path, context, inputs, expected_commit_sha256):
    """No discovery or repair: replay the exact externally selected marker."""
    plans, body, commit = plan_model_batch(context, inputs)
    require(commit == expected_commit_sha256, 'MODEL_BATCH_EXPECTED_PIN')
    with AnalyticalArchive(archive_path) as archive:
        require(archive.load_model_commit(commit) == body, 'MODEL_BATCH_COMMIT_MISMATCH')
        _verify_frozen_readback(archive, plans)
        require(archive.load_model_commit(commit) == body, 'MODEL_BATCH_COMMIT_MISMATCH')
    return {**body, 'sha256':commit}

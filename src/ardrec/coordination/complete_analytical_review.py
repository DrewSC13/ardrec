"""Persist and recover complete source-bound analytical reviews.

Revision-only scope. No executor authority or operational publication.
"""

from copy import deepcopy
from dataclasses import replace

from ardrec.analytical import (
    ObjectReference,
    REFERENCE_ROLES,
    check_frozen_compatibility,
    encode_projection,
)
from ardrec.analytical_references import (
    ROLES,
    canonical,
    decode,
    resolve_references,
)
from ardrec.analytics import model_projection
from ardrec.analytics.exact_preview import digest as document_digest
from ardrec.coordination import integrated_analytical_cycle as cycle
from ardrec.evidence import evidence_revision
from ardrec.persistence.analytical_archive import (
    AnalyticalArchive,
    FORMAT as ARCHIVE_FORMAT,
    digest as bytes_digest,
)


SCHEMA = "ARDREC-E3-COMPLETE-ANALYTICAL-REVIEW-v1"
SCOPE = "SOURCE_BOUND_MATHEMATICAL_REVIEW_ONLY"


def require(condition, code):
    if not condition:
        raise ValueError(code)


def build_generation(source, trajectory, index):
    """Build all seven loads using existing analytical producers."""

    report = evidence_revision.evaluate(source)

    projections, manifest_raw, objects = model_projection.build_snapshot(
        report,
        report["sha256"],
        generation=index,
        phase="PENDIENTE",
    )

    generation = trajectory["generations"][index]

    require(
        generation["model_report_sha256"] == report["sha256"],
        "E3_GENERATION_REPORT_MISMATCH",
    )

    manifest = decode(manifest_raw)
    projection = projections[0]

    updated_objects = {}
    refs = {}

    for binding in manifest["bindings"]:

        role = binding["role"]
        obj = decode(objects[binding["sha256"]])

        payload = deepcopy(obj["payload"])

        if role == "objective_status":
            payload.update({
                "review_schema": SCHEMA,
                "operational_objective_status": "ND",
                "operational_objective_confirmed": False,
            })

        elif role == "history":
            payload.update({
                "review_schema": SCHEMA,
                "review_events": trajectory["history"][:index + 1],
                "semantic_projection_sha256":
                    generation["semantic_projection_sha256"],
                "confirmed_rf": None,
            })

        elif role == "convergence_window":
            payload.update({
                "review_schema": SCHEMA,
                "mathematical_window": generation["window"],
                "reset_reasons": generation["reset_reasons"],
                "confirmed_samples": [],
                "convergence_accredited": False,
            })

        elif role == "pending_controls":
            payload.update({
                "review_schema": SCHEMA,
                "review_guard": generation["guard"],
                "ordinary_criteria": generation["ordinary_criteria"],
                "ordinary_gate": generation["ordinary_gate"],
                "unresolved_model_conditions": generation["pending"],
                "dispatch_allowed": False,
                "operational_authority": False,
                "p8": "NO-GO",
            })

        obj["payload"] = payload

        raw = canonical(obj)
        pin = bytes_digest(raw)

        updated_objects[pin] = raw
        binding["sha256"] = pin

        refs[role] = ObjectReference(
            binding["reference"],
            pin,
        )

    require(
        set(refs) == set(ROLES)
        and len(updated_objects) == len(ROLES),
        "E3_ROLE_COVERAGE_INVALID",
    )

    candidate = replace(
        projection,
        frozen=replace(
            projection.frozen,
            characterization=refs["characterization"],
        ),
        references=tuple(
            refs[role] for role in REFERENCE_ROLES
        ),
    )

    result_projections = (candidate,)
    result_manifest = canonical(manifest)

    resolved = resolve_references(
        result_projections,
        result_manifest,
        expected_manifest_sha256=bytes_digest(result_manifest),
        load_object=updated_objects.__getitem__,
    )

    return (
        result_projections,
        result_manifest,
        updated_objects,
        resolved,
    )


def prepare(sources, expected_source_sha256):
    """Validate the entire trajectory before opening storage."""

    sources = cycle.validate_sources(
        sources,
        expected_source_sha256,
    )

    trajectory = cycle.evaluate(
        sources,
        expected_source_sha256,
    )

    require(
        trajectory["operational_authority"] is False
        and trajectory["technical_truth_accredited"] is False
        and trajectory["confirmed_rf"] is None
        and trajectory["published_generation"] is None
        and trajectory["physical_attempts"] == 0
        and trajectory["experimental_admitted"] == 0
        and trajectory["p8"] == "NO-GO",
        "E3_AUTHORITY_BOUNDARY_INVALID",
    )

    generations = []

    for index, source in enumerate(sources):

        candidate = build_generation(
            source,
            trajectory,
            index,
        )

        if generations:
            previous = generations[-1][0][0]
            current = candidate[0][0]

            check_frozen_compatibility(
                previous,
                current,
            )

        generations.append(candidate)

    return trajectory, generations


def receipt_body(trajectory, pins, source_sha256):

    return {
        "schema": SCHEMA,
        "scope": SCOPE,
        "unit_id": trajectory["unit_id"],
        "configuration_sha256":
            trajectory["configuration_sha256"],
        "source_sha256": source_sha256,
        "trajectory_sha256": trajectory["sha256"],
        "snapshot_sha256": list(pins),
        "generation_count": len(pins),
        "operational_publication": False,
    }


def validate_receipt(
    receipt,
    trajectory,
    expected_source_sha256,
    expected_receipt_sha256,
):

    evidence_revision.fingerprint(
        expected_receipt_sha256,
    )

    require(
        type(receipt) is dict,
        "E3_RECEIPT_TYPE_INVALID",
    )

    pins = receipt.get("snapshot_sha256")

    require(
        type(pins) is list
        and len(pins) == trajectory["generation_count"]
        and all(type(pin) is str for pin in pins)
        and len(set(pins)) == len(pins),
        "E3_RECEIPT_GENERATIONS_INVALID",
    )

    for pin in pins:
        evidence_revision.fingerprint(pin)

    expected = receipt_body(
        trajectory,
        pins,
        expected_source_sha256,
    )

    expected["sha256"] = document_digest(expected)

    require(
        expected["sha256"] == expected_receipt_sha256
        and canonical(receipt) == canonical(expected),
        "E3_RECEIPT_MISMATCH",
    )

    return tuple(pins)


def recover(
    archive_path,
    receipt,
    sources,
    expected_source_sha256,
    expected_receipt_sha256,
):
    """Recover immutable loads and verify their source semantics.

    The supplied pins identify the expected review.
    They do not establish operational freshness by themselves.
    """

    trajectory, generations = prepare(
        sources,
        expected_source_sha256,
    )

    pins = validate_receipt(
        receipt,
        trajectory,
        expected_source_sha256,
        expected_receipt_sha256,
    )

    recovered_generations = []

    with AnalyticalArchive(archive_path) as archive:

        for index, (pin, candidate) in enumerate(
            zip(pins, generations)
        ):

            projections, _, _, references = candidate
            recovered = archive.load(pin)

            require(
                recovered.snapshot_sha256 == pin
                and recovered.projections == projections
                and recovered.references == references,
                "E3_ARCHIVE_SEMANTIC_MISMATCH",
            )

            payloads = {}

            for raw in recovered.references.object_bytes:
                obj = decode(raw)
                role = obj["role"]

                require(
                    role not in payloads,
                    "E3_DUPLICATE_RECOVERED_ROLE",
                )

                payloads[role] = obj["payload"]

            require(
                set(payloads) == set(ROLES),
                "E3_RECOVERED_ROLE_COVERAGE",
            )

            recovered_generations.append({
                "generation": index,
                "snapshot_sha256": pin,
                "payloads": payloads,
            })

    result = {
        "schema": SCHEMA,
        "scope": SCOPE,
        "receipt_sha256": expected_receipt_sha256,
        "trajectory_sha256": trajectory["sha256"],
        "generation_count": len(recovered_generations),
        "generations": recovered_generations,
        "semantic_replay_verified": True,
        "operational_freshness_accredited": False,
        "operational_authority": False,
        "physical_attempts": 0,
        "a6": "ND",
        "confirmed_rf": None,
        "published_generation": None,
        "experimental_admitted": 0,
        "p8": "NO-GO",
    }

    result["sha256"] = document_digest(result)

    return result


def _planned_review(sources, expected_source_sha256):
    """Calculate expected archive identities without writing."""

    trajectory, generations = prepare(
        sources,
        expected_source_sha256,
    )

    pins = []

    for projections, manifest, _, _ in generations:

        metadata = canonical({
            "format": ARCHIVE_FORMAT,
            "manifest_sha256": bytes_digest(manifest),
            "projection_sha256": [
                bytes_digest(encode_projection(item))
                for item in projections
            ],
        })

        pins.append(bytes_digest(metadata))

    require(
        len(set(pins)) == len(generations),
        "E3_PLANNED_GENERATION_COLLISION",
    )

    receipt = receipt_body(
        trajectory,
        pins,
        expected_source_sha256,
    )

    receipt["sha256"] = document_digest(receipt)

    return receipt, generations


def planned_receipt(sources, expected_source_sha256):
    """Return a deterministic receipt before any archive write.

    The receipt describes the expected content, not the completion
    of a persistence transaction or its operational freshness.
    """

    receipt, _ = _planned_review(
        sources,
        expected_source_sha256,
    )

    return receipt


def _write_prepared(
    archive_path,
    receipt,
    generations,
    *,
    create,
):
    """Store exact candidates using the native archive writer."""

    with AnalyticalArchive(
        archive_path,
        create=create,
    ) as archive:

        for expected_pin, candidate in zip(
            receipt["snapshot_sha256"],
            generations,
            strict=True,
        ):

            projections, manifest, objects, _ = candidate

            actual_pin = archive.store(
                projections,
                manifest,
                expected_manifest_sha256=bytes_digest(
                    manifest
                ),
                load_object=objects.__getitem__,
            )

            require(
                actual_pin == expected_pin,
                "E3_PLANNED_SNAPSHOT_MISMATCH",
            )


def resume(
    archive_path,
    sources,
    expected_source_sha256,
    expected_receipt_sha256,
):
    """Resume only an explicitly identified mathematical review.

    Installed snapshots are revalidated by the native archive.
    Missing snapshots are written from the original source.
    Pending directories are never promoted or deleted here.
    """

    evidence_revision.fingerprint(
        expected_receipt_sha256,
    )

    receipt, generations = _planned_review(
        sources,
        expected_source_sha256,
    )

    require(
        receipt["sha256"] == expected_receipt_sha256,
        "E3_RESUME_RECEIPT_PIN_MISMATCH",
    )

    _write_prepared(
        archive_path,
        receipt,
        generations,
        create=False,
    )

    recover(
        archive_path,
        receipt,
        sources,
        expected_source_sha256,
        expected_receipt_sha256,
    )

    return receipt


def persist(
    archive_path,
    sources,
    expected_source_sha256,
):
    """Create and verify a source-bound analytical review."""

    receipt, generations = _planned_review(
        sources,
        expected_source_sha256,
    )

    _write_prepared(
        archive_path,
        receipt,
        generations,
        create=True,
    )

    recover(
        archive_path,
        receipt,
        sources,
        expected_source_sha256,
        receipt["sha256"],
    )

    return receipt

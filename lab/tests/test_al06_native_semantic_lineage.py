"""Cross-role semantic and generation-lineage tests for native AL-06."""
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from ardrec.analytical import ObjectReference, REFERENCE_ROLES
from ardrec.analytical_references import canonical, decode, resolve_references
from ardrec.coordination import native_analytical_contract as contract
from ardrec.coordination import native_analytical_semantics as semantics
from ardrec.persistence import DurableStore
from test_al06_native_semantics import source_bundle
from test_persistence import INITIAL, prepare, reserve, outcome


def reseal_role(candidate, role, mutate, service="S01"):
    manifest = decode(candidate.manifest)
    objects = dict(candidate.objects)
    projections = list(candidate.projections)
    target = next(
        row for row in manifest["bindings"]
        if row["service_scenario_id"] == service and row["role"] == role
    )
    obj = decode(objects[target["sha256"]])
    mutate(obj["payload"])
    raw = canonical(obj)
    pin = sha256(raw).hexdigest()
    objects[pin] = raw
    target["sha256"] = pin
    index = next(i for i, row in enumerate(projections)
                 if row.service_scenario_id == service)
    projection = projections[index]
    ref = ObjectReference(target["reference"], pin)
    if role == "characterization":
        projection = replace(
            projection,
            frozen=replace(projection.frozen, characterization=ref),
        )
    else:
        refs = list(projection.references)
        refs[REFERENCE_ROLES.index(role)] = ref
        projection = replace(projection, references=tuple(refs))
    projections[index] = projection
    manifest_raw = canonical(manifest)
    projections = tuple(projections)
    resolved = resolve_references(
        projections,
        manifest_raw,
        expected_manifest_sha256=sha256(manifest_raw).hexdigest(),
        load_object=objects.__getitem__,
    )
    return projections, resolved


class NativeSemanticLineageTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory(prefix="ardrec-al06-lineage-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.bundle = source_bundle()
        self.store = DurableStore.create(self.root / "store", INITIAL)
        self.addCleanup(self.store.close)

    def candidate(self):
        return contract.build_candidate(self.store.state, **self.bundle)

    def validate(self, candidate, projections=None, references=None):
        return semantics.validate_snapshot(
            candidate.projections if projections is None else projections,
            candidate.references if references is None else references,
            self.store.state,
            expected_source_sha256=candidate.source_sha256,
            expected_state_sha256=candidate.state_sha256,
        )

    def test_all_seven_roles_validate_together(self):
        candidate = self.candidate()
        self.assertTrue(semantics.validate_candidate(candidate, self.store.state))
        self.assertTrue(self.validate(candidate))

    def test_rehashed_semantic_tampering_rejected_for_every_role(self):
        candidate = self.candidate()
        mutations = {
            "characterization": lambda p: p.update(initial_risk="0"),
            "evidence_repository": lambda p: p["conditions"][0].update(related_cases=[]),
            "execution_counters": lambda p: p.update(cases=[
                {"derived_case_id": "CASE-1", "confirmed_executions": 0, "receipts": []}
            ]),
            "objective_status": lambda p: p["objectives"][0].update(
                status="VERDADERO", satisfied=True
            ),
            "history": lambda p: p.update(confirmed_risk_samples=["1/2"]),
            "convergence_window": lambda p: p.update(epsilon="1/2"),
            "pending_controls": lambda p: p["controls"][0].update(ready=True),
        }
        for role, mutate in mutations.items():
            with self.subTest(role=role):
                projections, references = reseal_role(candidate, role, mutate)
                with self.assertRaises(semantics.NativeSemanticError):
                    self.validate(candidate, projections, references)

    def test_pending_attempt_is_bound_across_evidence_history_and_controls(self):
        prepare(self.store)
        reserve(self.store)
        candidate = contract.build_candidate(self.store.state, **self.bundle)
        self.assertTrue(semantics.validate_candidate(candidate, self.store.state))
        roles = {
            decode(raw)["role"]: decode(raw)["payload"]
            for raw in candidate.references.object_bytes
            if decode(raw)["service_scenario_id"] == "S01"
        }
        self.assertEqual(
            roles["evidence_repository"]["attempt_provenance"][0]["attempt_id"],
            "ATT-1",
        )
        self.assertEqual(
            roles["history"]["discovery_attempts"], [],
        )
        self.assertEqual(roles["pending_controls"]["pending_attempt_ids"], ["ATT-1"])
        self.assertEqual(
            roles["pending_controls"]["case_budgets"][0]["pending_attempt_ids"],
            ["ATT-1"],
        )

    def test_successor_preserves_genesis_and_appends_receipt_history(self):
        first = self.candidate()
        prepare(self.store)
        second = self.candidate()
        self.assertTrue(contract.verify_successor(first, second))
        reserve(self.store)
        outcome(self.store)
        self.store.publish(expected_generation=1, reference="GEN-2", event="PUB-2")
        third = self.candidate()
        self.assertTrue(contract.verify_successor(second, third))
        self.assertEqual(
            first.projections[0].frozen,
            third.projections[0].frozen,
        )

    def test_successor_rejects_generation_reuse_and_source_change(self):
        first = self.candidate()
        with self.assertRaises(semantics.NativeSemanticError):
            semantics.validate_successor(first, first)
        prepare(self.store)
        second = self.candidate()
        altered = replace(second, source_sha256="0" * 64)
        with self.assertRaises(semantics.NativeSemanticError):
            semantics.validate_successor(first, altered)


if __name__ == "__main__":
    unittest.main(verbosity=2)

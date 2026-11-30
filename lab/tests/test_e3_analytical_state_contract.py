"""E3.6: bind native E3.4/E3.5 sources to all seven analytical loads."""
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
from fractions import Fraction
import unittest

from ardrec.analytics.exact_preview import digest
from ardrec.analytical_references import ROLES, decode
from ardrec.coordination import (
    complete_analytical_review as complete,
    e3_analytical_state_contract as engine,
    e3_characterization_contract as characterization,
    e3_evidence_chain as evidence,
)
from test_r279_evidence_revision import source as model_source, revision
from ardrec.stopping import ordinary_closure


class E3AnalyticalStateContractTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        from test_e3_characterization_contract import (
            CharacterizationContractTests,
        )
        cls.fixture = CharacterizationContractTests(
            "test_01_exact_characterization"
        )
        cls.store_path, cls.characterization_kwargs = cls.fixture.prepare()
        cls.characterization_report = characterization.build(
            cls.store_path, **cls.characterization_kwargs
        )
        cls.evidence_chain_report = evidence.build(
            cls.store_path,
            **cls.characterization_kwargs["evidence_kwargs"]
        )
        matches = [
            row["condition_id"]
            for row in cls.evidence_chain_report["conditions"]
            if row["service_scenario_id"] == "S01"
        ]
        if not matches:
            raise RuntimeError("E3_6_FIXTURE_CONDITION_MISSING")
        cls.condition_id = matches[0]

    @classmethod
    def tearDownClass(cls):
        cls.fixture.doCleanups()

    def source(self, revisions=None, selections=None, unit_id="S01"):
        row = model_source(revisions or [], selections or [])
        row["unit_id"] = unit_id
        row["configuration_sha256"] = (
            self.characterization_report["configuration_sha256"]
        )
        for item in row["revisions"]:
            item["unit_id"] = unit_id
            item["configuration_sha256"] = (
                self.characterization_report["configuration_sha256"]
            )
        return row

    def invoke(self, sources, char=None, chain=None, kwargs=None,
               char_pin=None, chain_pin=None):
        char = deepcopy(char or self.characterization_report)
        chain = deepcopy(chain or self.evidence_chain_report)
        kwargs = deepcopy(kwargs or self.characterization_kwargs)
        return engine.prepare(
            self.store_path,
            char,
            char_pin or char["sha256"],
            chain,
            chain_pin or chain["sha256"],
            kwargs,
            sources,
            digest(sources),
        )

    def payloads(self, candidate):
        return {
            obj["role"]: obj["payload"]
            for raw in candidate[3].object_bytes
            for obj in (decode(raw),)
        }

    def test_01_all_seven_loads_bind_to_native_sources(self):
        _, generations = self.invoke([self.source()])
        payloads = self.payloads(generations[0])
        self.assertEqual(set(payloads), set(ROLES))
        for payload in payloads.values():
            self.assertEqual(
                payload["e3_native_binding"]["characterization_sha256"],
                self.characterization_report["sha256"],
            )
            self.assertEqual(
                payload["e3_native_binding"]["evidence_chain_sha256"],
                self.evidence_chain_report["sha256"],
            )

    def test_02_frozen_baseline_substitution_rejected(self):
        source = self.source()
        source["baseline"]["exposure"] = 4
        with self.assertRaisesRegex(ValueError, "E3_6_BASELINE_MISMATCH"):
            self.invoke([source])

    def test_03_foreign_service_identity_rejected(self):
        with self.assertRaisesRegex(
            ValueError, "E3_6_SERVICE_NOT_CHARACTERIZED"
        ):
            self.invoke([self.source(unit_id="S99")])

    def test_04_unbound_model_condition_rejected(self):
        item = revision("R01", condition="FOREIGN-CONDITION")
        with self.assertRaisesRegex(
            ValueError, "E3_6_MODEL_CONDITION_UNBOUND"
        ):
            self.invoke([self.source([item])])

    def test_05_characterization_pin_mismatch_rejected(self):
        with self.assertRaisesRegex(ValueError, "E3_6_CHARACTERIZATION_PIN"):
            self.invoke([self.source()], char_pin="f" * 64)

    def test_06_evidence_chain_pin_mismatch_rejected(self):
        with self.assertRaisesRegex(ValueError, "E3_6_EVIDENCE_CHAIN_PIN"):
            self.invoke([self.source()], chain_pin="f" * 64)

    def test_07_foreign_native_context_rejected(self):
        chain = deepcopy(self.evidence_chain_report)
        chain["state_sha256"] = "f" * 64
        body = {k: v for k, v in chain.items() if k != "sha256"}
        chain["sha256"] = digest(body)
        with self.assertRaisesRegex(
            ValueError, "E3_6_EVIDENCE_CHAIN_BINDING"
        ):
            self.invoke([self.source()], chain=chain)

    def test_08_native_nd_is_never_promoted(self):
        _, generations = self.invoke([self.source()])
        payloads = self.payloads(generations[0])
        native_evidence = payloads[
            "evidence_repository"
        ]["e3_native_evidence_chain"]
        self.assertTrue(all(
            row["classification"] == "ND"
            and row["active_evidence_revision"] is None
            and row["confirmed_contribution"] is None
            for row in native_evidence["conditions"]
        ))
        self.assertEqual(
            payloads["objective_status"]["e3_native_objectives"][
                "all_technical_objectives_nd"
            ],
            True,
        )

    def test_09_native_counters_are_separated_from_new_execution(self):
        _, generations = self.invoke([self.source()])
        counters = self.payloads(generations[0])[
            "execution_counters"
        ]["e3_native_counters"]
        self.assertEqual(counters["new_technical_executions"], 0)
        self.assertTrue(counters["not_a_physical_campaign_total"])
        self.assertIn("historical_incorporated_starts", counters)

    def test_10_equivalent_model_revision_does_not_add_sample(self):
        self.assertEqual(ordinary_closure.EPSILON, Fraction(1, 1000))
        self.assertEqual(ordinary_closure.WINDOW_SIZE, 3)
        self.assertGreater(Fraction(1, 576), ordinary_closure.EPSILON)
        first = revision("R01", condition=self.condition_id)
        second = revision(
            "R02", condition=self.condition_id, previous="R01"
        )
        sources = [
            self.source(),
            self.source([first]),
            self.source([first, second]),
        ]
        trajectory, _ = self.invoke(sources)
        prior = trajectory["generations"][1]
        current = trajectory["generations"][2]
        self.assertEqual(
            prior["semantic_projection_sha256"],
            current["semantic_projection_sha256"],
        )
        self.assertEqual(current["window"]["repeated_projections"], 1)

    def test_11_archive_persist_and_recovery_are_deterministic(self):
        sources = [self.source(), self.source([
            revision("R01", condition=self.condition_id)
        ])]
        with TemporaryDirectory() as directory:
            archive_path = Path(directory) / "archive"
            receipt = engine.persist(
                archive_path,
                self.store_path,
                self.characterization_report,
                self.characterization_report["sha256"],
                self.evidence_chain_report,
                self.evidence_chain_report["sha256"],
                self.characterization_kwargs,
                sources,
                digest(sources),
            )
            first = engine.recover(
                archive_path, receipt,
                self.store_path,
                self.characterization_report,
                self.characterization_report["sha256"],
                self.evidence_chain_report,
                self.evidence_chain_report["sha256"],
                self.characterization_kwargs,
                sources,
                digest(sources),
            )
            second = engine.recover(
                archive_path, receipt,
                self.store_path,
                self.characterization_report,
                self.characterization_report["sha256"],
                self.evidence_chain_report,
                self.evidence_chain_report["sha256"],
                self.characterization_kwargs,
                sources,
                digest(sources),
            )
            self.assertEqual(first, second)
            self.assertTrue(first["native_binding_verified"])
            self.assertEqual(first["generation_count"], 2)

            # Simulate interruption after the first immutable snapshot.
            partial_path = Path(directory) / "partial-archive"
            planned = engine.planned_receipt(
                self.store_path,
                self.characterization_report,
                self.characterization_report["sha256"],
                self.evidence_chain_report,
                self.evidence_chain_report["sha256"],
                self.characterization_kwargs,
                sources,
                digest(sources),
            )
            _, candidates = engine.prepare(
                self.store_path,
                self.characterization_report,
                self.characterization_report["sha256"],
                self.evidence_chain_report,
                self.evidence_chain_report["sha256"],
                self.characterization_kwargs,
                sources,
                digest(sources),
            )
            partial = deepcopy(planned)
            partial["snapshot_sha256"] = partial["snapshot_sha256"][:1]
            complete._write_prepared(
                partial_path, partial, candidates[:1], create=True
            )
            resumed = engine.resume(
                partial_path,
                planned["sha256"],
                self.store_path,
                self.characterization_report,
                self.characterization_report["sha256"],
                self.evidence_chain_report,
                self.evidence_chain_report["sha256"],
                self.characterization_kwargs,
                sources,
                digest(sources),
            )
            self.assertEqual(resumed, planned)
            self.assertEqual(
                engine.recover(
                    partial_path, planned, self.store_path,
                    self.characterization_report,
                    self.characterization_report["sha256"],
                    self.evidence_chain_report,
                    self.evidence_chain_report["sha256"],
                    self.characterization_kwargs, sources, digest(sources),
                )["generation_count"],
                2,
            )

    def test_12_altered_archive_receipt_rejected(self):
        sources = [self.source(), self.source([
            revision("R01", condition=self.condition_id)
        ])]
        with TemporaryDirectory() as directory:
            archive_path = Path(directory) / "archive"
            receipt = engine.persist(
                archive_path,
                self.store_path,
                self.characterization_report,
                self.characterization_report["sha256"],
                self.evidence_chain_report,
                self.evidence_chain_report["sha256"],
                self.characterization_kwargs,
                sources,
                digest(sources),
            )
            altered = deepcopy(receipt)
            altered["snapshot_sha256"][0] = altered["snapshot_sha256"][1]
            altered.pop("sha256")
            altered["sha256"] = digest(altered)
            with self.assertRaisesRegex(
                ValueError, "E3_6_RECEIPT_MISMATCH"
            ):
                engine.recover(
                    archive_path, altered,
                    self.store_path,
                    self.characterization_report,
                    self.characterization_report["sha256"],
                    self.evidence_chain_report,
                    self.evidence_chain_report["sha256"],
                    self.characterization_kwargs,
                    sources,
                    digest(sources),
                )


if __name__ == "__main__":
    unittest.main(verbosity=2)

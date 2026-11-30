"""E3.5 characterization and control contract regressions."""

from copy import deepcopy
import unittest

from ardrec.analytics.exact_preview import digest

from ardrec.initialization import (
    rule_preflight as r17,
    initial_preview as r18,
    dependency_preview as r19,
    control_preview as r20,
    integrated_preview as r21,
)

from ardrec.coordination import (
    e3_characterization_contract as engine,
)

import test_r363_native_content_review as fixtures


def initialization_sources(
    case_id,
    *,
    initial_risk="1/2",
    criticality="1/2",
    protocol="SSH",
    extra_case=False,
):

    ids = ("S01", "S02")

    rules = r17.preflight_rule_configuration({
        "format": r17.FORMAT,
        "fields": {},
        "services": [
            {
                "id": sid,
                "initial_state": "PREPARADO",
                "rules": [
                    {
                        "id": "ALLOW",
                        "condicion": {
                            "op": "CONSTANTE",
                            "tipo": "LOGICO",
                            "valor": "VERDADERO",
                        },
                    },
                    {
                        "id": "DENY",
                        "condicion": {
                            "op": "CONSTANTE",
                            "tipo": "LOGICO",
                            "valor": "FALSO",
                        },
                    },
                ],
            }
            for sid in ids
        ],
    })

    case_rows = {
        "S01": [
            {
                "id": "C_PRIMARY",
                "max_repetitions": 1,
            },
        ],
        "S02": [
            {
                "id": "C_OTHER",
                "max_repetitions": 0,
            },
        ],
    }

    if extra_case:

        case_rows["S01"].append({
            "id": "C_DEPENDENT",
            "max_repetitions": 0,
        })

    initial = r18.prepare_initial_preview(
        rules,
        {
            "format": r18.FORMAT,
            "rule_source_sha256": rules.sha256,
            "services": [
                {
                    "id": sid,
                    "initial_risk": initial_risk,
                    "normalized_criticality": criticality,
                    "cases": case_rows[sid],
                }
                for sid in ids
            ],
        },
    )

    dependencies = r19.prepare_dependency_preview(
        rules,
        initial,
        {
            "format": r19.FORMAT,
            "rule_source_sha256": rules.sha256,
            "initial_snapshot_sha256": initial.sha256,
            "services": [
                {
                    "id": sid,
                    "protocol": protocol,
                    "cases": [
                        {
                            "id": case["id"],
                            "requires": (
                                ["C_PRIMARY"]
                                if case["id"] == "C_DEPENDENT"
                                else []
                            ),
                        }
                        for case in case_rows[sid]
                    ],
                }
                for sid in ids
            ],
        },
    )

    controls = r20.prepare_control_preview(
        rules,
        initial,
        dependencies,
        {
            "format": r20.FORMAT,
            "rule_source_sha256": rules.sha256,
            "initial_snapshot_sha256": initial.sha256,
            "dependency_snapshot_sha256":
                dependencies.sha256,
            "services": [
                {
                    "id": sid,
                    "controls": [
                        {
                            "id": "CONTROL_A",
                            "guard_rule_id": "ALLOW",
                            "target_case_id":
                                case_rows[sid][0]["id"],
                            "precedence": 10,
                            "requires": [],
                        },
                    ],
                }
                for sid in ids
            ],
        },
    )

    return rules, initial, dependencies, controls


class CharacterizationContractTests(unittest.TestCase):

    def prepare(
        self,
        *,
        family_id="SSH-T06",
        case_id=None,
        initial_risk="1/2",
        criticality="1/2",
        protocol=None,
        extra_case=False,
        ordinal_values=None,
    ):

        fixture = fixtures.NativeContentReviewTests()

        self.addCleanup(fixture.doCleanups)

        path, evidence_kwargs = fixture.prepare(
            family_id
        )

        native_kwargs = (
            evidence_kwargs["family_kwargs"]
            ["support_kwargs"]
            ["provenance_kwargs"]
        )

        catalog = native_kwargs["catalog"]

        cid = (
            case_id
            if case_id is not None
            else catalog["bindings"][0]["derived_case_id"]
        )

        sources = initialization_sources(
            cid,
            initial_risk=initial_risk,
            criticality=criticality,
            protocol=(
                protocol
                if protocol is not None
                else family_id.split("-")[0]
            ),
            extra_case=extra_case,
        )

        rules, initial, dependencies, controls = sources

        integrated = r21.assemble_integrated_preview(
            *sources
        )

        ordinals = (
            (3, 3, 3, 3, 3, 3)
            if ordinal_values is None
            else ordinal_values
        )

        fields = (
            "exposure",
            "probability",
            "impact",
            "operational_importance",
            "data_sensitivity",
            "dependencies",
        )

        case_bindings = [
            {
                "service_scenario_id": "S01",
                "declarative_case_id": "C_PRIMARY",
                "derived_case_id": cid,
            },
            {
                "service_scenario_id": "S02",
                "declarative_case_id": "C_OTHER",
                "derived_case_id": "OTHER-CASE",
            },
        ]

        if extra_case:
            case_bindings.append({
                "service_scenario_id": "S01",
                "declarative_case_id": "C_DEPENDENT",
                "derived_case_id": "DEPENDENT-CASE",
            })

        binding = {
            "schema": engine.BINDING_SCHEMA,
            "case_bindings": case_bindings,
            "configuration_sha256":
                catalog["configuration_sha256"],
            "integrated_sha256": integrated.sha256,
            "catalog_sha256": digest(catalog),
            "characterizations": [
                {
                    "service_scenario_id": sid,
                    **dict(zip(fields, ordinals)),
                }
                for sid in ("S01", "S02")
            ],
        }

        return path, {
            "rules": rules,
            "initial": initial,
            "dependencies": dependencies,
            "controls": controls,
            "environments": {
                "S01": {},
                "S02": {},
            },
            "binding": binding,
            "expected_binding_sha256":
                digest(binding),
            "evidence_kwargs": evidence_kwargs,
        }

    def test_01_exact_characterization(self):

        path, kwargs = self.prepare()

        report = engine.build(path, **kwargs)

        self.assertEqual(
            report["service_count"], 2
        )

        self.assertTrue(
            report["ordinal_calculation_verified"]
        )

        first = report["services"][0]

        self.assertTrue(report["case_identity_mapping_verified"])
        self.assertEqual(
            first["cases"][0]["derived_case_id"],
            "SSH-T06-S01-01",
        )
        self.assertEqual(
            first["cases"][0]["declarative_case_id"],
            "C_PRIMARY",
        )

        self.assertEqual(
            first["frozen_initial_risk"], "1/2"
        )

        self.assertEqual(
            first["frozen_normalized_criticality"],
            "1/2",
        )

        self.assertEqual(
            first["cases"][0]["incorporated_starts"],
            1,
        )

        self.assertEqual(
            first["cases"][0]["remaining_declared_starts"],
            1,
        )

    def test_02_documentary_objectives_remain_nd(self):

        path, kwargs = self.prepare()

        report = engine.build(path, **kwargs)

        objective = (
            report["services"][0]["objectives"][0]
        )

        self.assertEqual(
            objective["technical_objective_status"],
            "ND",
        )

        self.assertIsNone(objective["satisfied"])

        self.assertEqual(
            objective["documentary_status"],
            "COMPLETE",
        )

    def test_03_missing_binding_explicit(self):

        path, kwargs = self.prepare()

        report = engine.build(path, **kwargs)

        second = report["services"][1]

        self.assertFalse(
            second["objective_inventory_complete"]
        )

        self.assertFalse(
            second["cases"][0]["catalog_binding_present"]
        )

        self.assertIsNone(
            second["cases"][0]["condition_id"]
        )

    def test_04_dependencies_and_controls(self):

        path, kwargs = self.prepare(
            extra_case=True
        )

        report = engine.build(path, **kwargs)

        service = report["services"][0]

        dependent = next(
            row
            for row in service["cases"]
            if row["derived_case_id"] ==
                "DEPENDENT-CASE"
        )

        self.assertEqual(
            dependent["dependency_status"], "ND"
        )

        self.assertEqual(
            dependent["required_cases"],
            ["SSH-T06-S01-01"],
        )
        self.assertEqual(
            dependent["declarative_required_cases"],
            ["C_PRIMARY"],
        )

        control = service["controls"][0]

        self.assertEqual(
            control["target_case_id"],
            "SSH-T06-S01-01",
        )
        self.assertEqual(
            control["declarative_target_case_id"],
            "C_PRIMARY",
        )

        self.assertEqual(
            control["logical_guard_preview"],
            "VERDADERO",
        )

        self.assertEqual(
            control["operational_guard_status"],
            "ND",
        )

        self.assertIsNone(
            control["control_consumed"]
        )

        self.assertFalse(
            control["operationally_ready"]
        )

    def test_05_wrong_ordinal_risk_rejected(self):

        path, kwargs = self.prepare(
            initial_risk="1/4"
        )

        with self.assertRaisesRegex(
            ValueError,
            "E3_CHARACTERIZATION_INITIAL_RISK_MISMATCH",
        ):
            engine.build(path, **kwargs)

    def test_06_wrong_criticality_rejected(self):

        path, kwargs = self.prepare(
            criticality="3/4"
        )

        with self.assertRaisesRegex(
            ValueError,
            "E3_CHARACTERIZATION_CRITICALITY_MISMATCH",
        ):
            engine.build(path, **kwargs)

    def test_07_foreign_case_rejected(self):

        path, kwargs = self.prepare(
            case_id="FOREIGN-CASE"
        )

        with self.assertRaisesRegex(
            ValueError,
            "E3_CHARACTERIZATION_FOREIGN_CATALOG_CASE",
        ):
            engine.build(path, **kwargs)

    def test_08_family_baseline_substitution_rejected(self):

        path, kwargs = self.prepare(
            initial_risk="1/4",
            ordinal_values=(2, 2, 2, 3, 3, 3),
        )

        with self.assertRaisesRegex(
            ValueError,
            "E3_CHARACTERIZATION_FAMILY_BASELINE_MISMATCH",
        ):
            engine.build(path, **kwargs)

    def test_09_protocol_mismatch_rejected(self):

        path, kwargs = self.prepare(
            protocol="FTP"
        )

        with self.assertRaisesRegex(
            ValueError,
            "E3_CHARACTERIZATION_PROTOCOL_MISMATCH",
        ):
            engine.build(path, **kwargs)

    def test_10_replay_and_no_operational_promotion(self):

        path, kwargs = self.prepare()

        report = engine.build(path, **kwargs)

        self.assertTrue(engine.verify(
            report,
            report["sha256"],
            path,
            **kwargs,
        ))

        self.assertFalse(
            report["configuration_custody_accredited"]
        )

        self.assertFalse(
            report["physical_characterization_accredited"]
        )

        self.assertFalse(
            report["technical_truth_accredited"]
        )

        self.assertFalse(
            report["operational_dispatch"]
        )

        self.assertIsNone(report["confirmed_rf"])
        self.assertIsNone(report["published_generation"])
        self.assertEqual(report["p8"], "NO-GO")

        forged = deepcopy(report)

        forged["services"][0]["objectives"][0][
            "satisfied"
        ] = True

        forged.pop("sha256")
        forged["sha256"] = digest(forged)

        with self.assertRaisesRegex(
            ValueError,
            "E3_CHARACTERIZATION_REPLAY_MISMATCH",
        ):
            engine.verify(
                forged,
                forged["sha256"],
                path,
                **kwargs,
            )


    def test_11_incomplete_case_mapping_rejected(self):

        path, kwargs = self.prepare()

        kwargs["binding"]["case_bindings"].pop()

        kwargs["expected_binding_sha256"] = digest(
            kwargs["binding"]
        )

        with self.assertRaisesRegex(
            ValueError,
            "E3_CHARACTERIZATION_CASE_MAPPING_INCOMPLETE",
        ):
            engine.build(path, **kwargs)

    def test_12_noninjective_case_mapping_rejected(self):

        path, kwargs = self.prepare(extra_case=True)

        bindings = kwargs["binding"]["case_bindings"]

        primary = next(
            row for row in bindings
            if row["declarative_case_id"] == "C_PRIMARY"
        )

        dependent = next(
            row for row in bindings
            if row["declarative_case_id"] == "C_DEPENDENT"
        )

        dependent["derived_case_id"] = primary["derived_case_id"]

        kwargs["expected_binding_sha256"] = digest(
            kwargs["binding"]
        )

        with self.assertRaisesRegex(
            ValueError,
            "E3_CHARACTERIZATION_CASE_MAPPING_AMBIGUOUS",
        ):
            engine.build(path, **kwargs)


if __name__ == "__main__":
    unittest.main()

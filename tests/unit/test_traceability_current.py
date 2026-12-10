"""Rechazar deriva de trazabilidad y cumplimiento inventado / Reject traceability drift."""
from copy import deepcopy
import importlib.util
import json
from pathlib import Path
import unittest

ROOT=Path(__file__).resolve().parents[2]
spec=importlib.util.spec_from_file_location('ardrec_current_traceability',ROOT/'scripts/verificar_trazabilidad_actual.py')
checker=importlib.util.module_from_spec(spec)
spec.loader.exec_module(checker)

class CurrentTraceabilityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.inventory=checker.discover(ROOT)
    def setUp(self):
        self.registry=json.loads((ROOT/checker.REGISTRY).read_text())
        self.evidence=json.loads((ROOT/checker.EVIDENCE).read_text())
    def validate(self):
        return checker.validate(ROOT,self.registry,self.evidence,discovered=self.inventory,check_note=False)
    def reject(self):
        with self.assertRaises(ValueError):self.validate()
    def test_current_registered_graph(self):
        result=self.validate()
        self.assertEqual((result['requirements'],result['components'],result['development_obligations']),(44,18,7))
        self.assertEqual((result['baseline_python_tests'],result['baseline_rust_tests'],result['integration_scripts']),(405,73,7))
    def test_missing_requirement(self):
        self.registry['requirements'].pop();self.reject()
    def test_duplicate_requirement(self):
        self.registry['requirements'].append(deepcopy(self.registry['requirements'][0]));self.reject()
    def test_unknown_component(self):
        self.registry['requirements'][0]['components'].append('UNKNOWN');self.reject()
    def test_renamed_dynamic_python_test(self):
        t=next(t for t in self.registry['test_inventory'] if t.get('unittest_id','').endswith('test_wrong_object_version'))
        t['unittest_id']+='missing';self.reject()
    def test_missing_rust_test(self):
        self.registry['test_inventory']=[x for x in self.registry['test_inventory'] if x['id']!='crates/ardrec-executor/src/timing.rs::actual_clock_available'];self.reject()
    def test_external_module_path(self):
        self.registry['components'][0]['modules'].append('../outside.py');self.reject()
    def test_changed_source_hash(self):
        self.registry['source_files']['src/ardrec/state.py']='0'*64;self.reject()
    def test_missing_source_hash(self):
        del self.registry['source_files']['src/ardrec/state.py'];self.reject()
    def test_wrong_ci_commit(self):
        self.evidence['items'][0]['commit']='0'*40;self.reject()
    def test_wrong_ci_run(self):
        self.evidence['items'][0]['run_id']+=1;self.reject()
    def test_suite_cannot_be_individual_execution(self):
        self.evidence['items'][0]['per_test_results_available']=True;self.reject()
    def test_no_system_acceptance_promotion(self):
        self.registry['system_functional_acceptance']='PASS';self.reject()
    def test_oracles_are_not_algorithm_execution(self):
        self.registry['reference_cases'][0]['production_verification']='PASS';self.reject()
    def test_methodology_requires_external_owner(self):
        row=next(r for r in self.registry['requirements'] if r['id']=='MET-01')
        row['algorithms']=['A10'];self.reject()
    def test_gate_cannot_be_weakened(self):
        self.registry['development_obligations'][0]['gate']='OPTIONAL';self.reject()
    def test_obligation_cannot_disappear(self):
        self.registry['development_obligations'].pop();self.reject()
    def test_reverse_index_cannot_drift(self):
        self.registry['reverse_indexes']['evidence']['EV-MAIN26-CI']=[];self.reject()
    def test_baseline_evidence_not_new_execution(self):
        self.evidence['new_increment_execution']='PASS';self.reject()
    def test_r7_inventory_is_exact(self):
        observed = sorted(
            x for x in self.inventory
            if x.startswith(checker.R7_TEST_MODULE + '.')
        )
        self.assertEqual(observed, sorted(checker.R7_TEST_IDS))

    def test_missing_r7_method_is_rejected(self):
        missing = 'test_p8_diagnostic.P8DiagnosticTests.test_shared_vectors_exact_codes'
        self.inventory = [x for x in self.inventory if x != missing]
        self.reject()

    def test_unregistered_r7_method_is_rejected(self):
        self.inventory = [
            *self.inventory,
            'test_p8_diagnostic.P8DiagnosticTests.test_unregistered_method'
        ]
        self.reject()

    def test_r8_inventory_is_exact(self):
        observed = sorted(x for x in self.inventory
                          if x.startswith(checker.R8_TEST_MODULE + '.'))
        self.assertEqual(observed, sorted(checker.R8_TEST_IDS))

    def test_missing_r8_method_rejected(self):
        missing = next(iter(checker.R8_TEST_IDS))
        self.inventory = [x for x in self.inventory if x != missing]
        self.reject()

    def test_unregistered_r8_method_rejected(self):
        self.inventory = [*self.inventory,
                          'test_p8_state_bridge.P8StateBridgeTests.test_fake']
        self.reject()

    def test_rendered_document_matches_registry(self):
        self.assertEqual((ROOT/checker.NOTE).read_text(),checker.render(self.registry))


    def test_r99_rust_inventory_exact(self):
        path = ROOT / "crates/ardrec-executor/src/r99_ssh_loopback.rs"
        symbols = checker.re.findall(
            r"#\[test\]\s*fn\s+(\w+)\s*\(",
            path.read_text(encoding="utf-8")
        )
        declared = checker.R99_RUST_TESTS[
            "crates/ardrec-executor/src/r99_ssh_loopback.rs"
        ]
        self.assertEqual(len(symbols), 7)
        self.assertEqual(frozenset(symbols), declared)

    def test_r99_rust_inventory_rejects_missing_and_extra(self):
        checks = checker.indexed(self.registry["test_inventory"])
        observed = {}

        for path in (
            ROOT / "crates/ardrec-executor/src"
        ).rglob("*.rs"):
            for name in checker.re.findall(
                r"#\[test\]\s*fn\s+(\w+)\s*\(",
                path.read_text(encoding="utf-8")
            ):
                test_id = (
                    path.relative_to(ROOT).as_posix()
                    + "::" + name
                )
                self.assertNotIn(test_id, observed)
                observed[test_id] = name

        report = checker.verify_p8_rust_inventory(
            observed, checks
        )
        self.assertEqual(
            report["current_rust_lib_tests"], 137
        )
        self.assertEqual(report["r99_rust_tests"], 7)
        self.assertEqual(report["r105_rust_tests"], 10)
        self.assertEqual(report["al06_receipt_rust_tests"], 3)
        self.assertFalse(report["historical_inventory_changed"])

        missing = dict(observed)
        missing.pop(
            "crates/ardrec-executor/src/"
            "r99_ssh_loopback.rs::r99_eof_rejected"
        )

        with self.assertRaisesRegex(
            ValueError, "Inventario Rust incompleto"
        ):
            checker.verify_p8_rust_inventory(
                missing, checks
            )

        extra = dict(observed)
        extra[
            "crates/ardrec-executor/src/"
            "r99_ssh_loopback.rs::r99_unregistered_test"
        ] = "r99_unregistered_test"

        with self.assertRaisesRegex(
            ValueError, "Inventario Rust incompleto"
        ):
            checker.verify_p8_rust_inventory(
                extra, checks
            )

    def test_r105_rust_inventory_exact(self):
        path = ROOT / "crates/ardrec-executor/src/r105_ssh_kexinit_loopback.rs"
        symbols = checker.re.findall(
            r"#\[test\]\s*fn\s+(\w+)\s*\(",
            path.read_text(encoding="utf-8")
        )
        self.assertEqual(len(symbols), 10)
        self.assertEqual(
            frozenset(symbols),
            checker.R105_RUST_TESTS["crates/ardrec-executor/src/r105_ssh_kexinit_loopback.rs"]
        )

    def test_r105_rust_inventory_rejects_missing_and_extra(self):
        checks = checker.indexed(self.registry["test_inventory"])
        observed = {}
        for path in (ROOT / "crates/ardrec-executor/src").rglob("*.rs"):
            for name in checker.re.findall(
                r"#\[test\]\s*fn\s+(\w+)\s*\(",
                path.read_text(encoding="utf-8")
            ):
                identity = path.relative_to(ROOT).as_posix() + "::" + name
                self.assertNotIn(identity, observed)
                observed[identity] = name
        self.assertEqual(
            checker.verify_p8_rust_inventory(observed, checks)[
                "current_rust_lib_tests"
            ], 137
        )
        target = "crates/ardrec-executor/src/r105_ssh_kexinit_loopback.rs::r105_rejects_non_ssh"
        missing = dict(observed)
        missing.pop(target)
        with self.assertRaisesRegex(ValueError, "Inventario Rust incompleto"):
            checker.verify_p8_rust_inventory(missing, checks)
        extra = dict(observed)
        extra["crates/ardrec-executor/src/r105_ssh_kexinit_loopback.rs::r105_unregistered"] = "r105_unregistered"
        with self.assertRaisesRegex(ValueError, "Inventario Rust incompleto"):
            checker.verify_p8_rust_inventory(extra, checks)


    def test_r236_inventory_is_exact(self):
        observed = sorted(
            x for x in self.inventory
            if x.startswith(checker.R236_TEST_MODULE + ".")
        )
        self.assertEqual(len(observed), 12)
        self.assertEqual(observed, sorted(checker.R236_TEST_IDS))

    def test_r236_missing_method_rejected(self):
        target = next(iter(checker.R236_TEST_IDS))
        self.inventory = [x for x in self.inventory if x != target]
        with self.assertRaisesRegex(ValueError, "Metodos R236"):
            self.validate()

    def test_r236_unregistered_method_rejected(self):
        self.inventory = [
            *self.inventory,
            checker.R236_TEST_MODULE
            + ".NativeRiskPublicationTests.test_unregistered",
        ]
        with self.assertRaisesRegex(ValueError, "Metodos R236"):
            self.validate()

    def test_r236_renamed_method_rejected(self):
        target = next(iter(checker.R236_TEST_IDS))
        self.inventory = [
            target + "_renamed" if x == target else x
            for x in self.inventory
        ]
        with self.assertRaisesRegex(ValueError, "Metodos R236"):
            self.validate()

    def test_r236_does_not_allow_unregistered_modules(self):
        self.inventory = [
            *self.inventory,
            "test_unknown_module.UnknownTests.test_unregistered",
        ]
        with self.assertRaisesRegex(ValueError, "Métodos Python"):
            self.validate()

    def test_r236_does_not_change_historical_baseline(self):
        report = self.validate()
        self.assertEqual(report["baseline_python_tests"], 405)
        self.assertEqual(report["system_functional_acceptance"], "PENDING")
        self.assertEqual(report["experimental_validation"], "NOT_RUN")


    def test_r287_exact_inventory_and_historical_baseline(self):
        result = self.validate()
        self.assertEqual(result["r287_archive_identity_tests"], 5)
        self.assertEqual(result["baseline_python_tests"], 405)
        self.assertEqual(result["r287_reviewed_archive_sha256"], checker.R287_ARCHIVE_CURRENT_SHA256)
        self.assertEqual(result["open_findings"], ["AL-06", "AL-07"])

    def test_r287_missing_method_rejected(self):
        self.inventory = [x for x in self.inventory if x != min(checker.R287_TEST_IDS)]
        with self.assertRaisesRegex(ValueError, "Metodos R287"):
            self.validate()

    def test_r287_extra_method_rejected(self):
        self.inventory = [*self.inventory, checker.R287_TEST_MODULE + ".ArchiveIdentityTests.test_unregistered"]
        with self.assertRaisesRegex(ValueError, "Metodos R287"):
            self.validate()

    def test_r287_cannot_rewrite_historical_archive_pin(self):
        self.registry["source_files"][checker.R287_ARCHIVE_PATH] = checker.R287_ARCHIVE_CURRENT_SHA256
        with self.assertRaisesRegex(ValueError, "Huella histórica R287 alterada"):
            self.validate()

    def test_r287_source_revision_is_exact(self):
        old = checker.R287_ARCHIVE_BASE_SHA256
        self.assertEqual(checker.reviewed_source_digest(checker.R287_ARCHIVE_PATH, old),
                         checker.R287_ARCHIVE_CURRENT_SHA256)
        self.assertEqual(checker.reviewed_source_digest("other.py", old), old)
        with self.assertRaises(ValueError):
            checker.reviewed_source_digest(checker.R287_ARCHIVE_PATH, "0" * 64)



    def test_r294_exact_inventory_and_baseline(self):
        result = self.validate()
        self.assertEqual(result["r294_journal_readback_tests"], 13)
        self.assertEqual(result["r294_reviewed_source_count"], 3)
        self.assertEqual(result["baseline_python_tests"], 405)
        self.assertEqual(result["baseline_rust_tests"], 73)
        self.assertEqual(result["open_findings"], ["AL-06", "AL-07"])
        self.assertEqual(result["system_functional_acceptance"], "PENDING")
        self.assertEqual(result["experimental_validation"], "NOT_RUN")

    def test_r294_missing_method_rejected(self):
        target = min(checker.R294_TEST_IDS)
        self.inventory = [x for x in self.inventory if x != target]
        with self.assertRaisesRegex(ValueError, "Metodos R294"):
            self.validate()

    def test_r294_unregistered_method_rejected(self):
        self.inventory = [
            *self.inventory,
            checker.R294_TEST_MODULE + ".JournalReadbackTests.test_fake",
        ]
        with self.assertRaisesRegex(ValueError, "Metodos R294"):
            self.validate()

    def test_r294_source_pin_mismatch_rejected(self):
        from unittest.mock import patch
        for path in checker.R294_SOURCE_SHA256:
            with self.subTest(path=path):
                with patch.dict(checker.R294_SOURCE_SHA256, {path: "0"*64}):
                    with self.assertRaisesRegex(ValueError, "Fuente R294 modificada"):
                        self.validate()


    def test_e37_inventory_and_historical_baseline(self):
        report = self.validate()
        self.assertEqual(report['e3_7_software_tests'], 66)
        self.assertEqual(report['e3_7_reviewed_source_count'], 7)
        self.assertEqual(report['baseline_python_tests'], 405)
        self.assertFalse(report['e3_7_hardware_freshness_accredited'])
        self.assertEqual(report['open_findings'], ['AL-06', 'AL-07'])
        self.assertEqual(report['system_functional_acceptance'], 'PENDING')
        self.assertEqual(report['experimental_validation'], 'NOT_RUN')

    def test_e37_inventory_rejects_missing_extra_and_renamed(self):
        target = min(checker.E3_7_TEST_IDS)
        original = self.inventory
        for inventory in ([x for x in original if x != target],
                          [*original, target + '_extra'],
                          [target + '_renamed' if x == target else x for x in original]):
            self.inventory = inventory
            with self.assertRaisesRegex(ValueError, 'Metodos E3.7'):
                self.validate()
        self.inventory = original

    def test_e37_historical_native_pin_cannot_be_rewritten(self):
        self.registry['source_files'][checker.E3_7_NATIVE_PATH] = checker.E3_7_NATIVE_CURRENT_SHA256
        with self.assertRaisesRegex(ValueError, 'Huella histórica E3.7 alterada'):
            self.validate()

    def test_e37_source_pins_reject_changes(self):
        from unittest.mock import patch
        for path in checker.E3_7_SOURCE_SHA256:
            with self.subTest(path=path), patch.dict(checker.E3_7_SOURCE_SHA256, {path: '0'*64}):
                with self.assertRaisesRegex(ValueError, 'Fuente E3.7 modificada'):
                    self.validate()


    def test_cii_exact_inventory_and_historical_baseline(self):
        report = self.validate()
        self.assertEqual(report['cii_python_methods'], 34)
        self.assertEqual(report['cii_rust_lib_methods'], 6)
        self.assertEqual(report['current_rust_lib_methods'], 137)
        self.assertEqual(report['cii_reviewed_source_successors'], 20)
        self.assertEqual(report['baseline_python_tests'], 405)
        self.assertEqual(report['baseline_rust_tests'], 73)
        self.assertEqual(report['system_functional_acceptance'], 'PENDING')
        self.assertEqual(report['experimental_validation'], 'NOT_RUN')

    def test_cii_missing_or_extra_python_identity_rejected(self):
        target = min(checker.CII_PYTHON_IDS)
        original = self.inventory
        for inventory in ([x for x in original if x != target],
                          [*original, target + '_extra']):
            self.inventory = inventory
            with self.assertRaisesRegex(ValueError, 'Metodos Python CII'):
                self.validate()
        self.inventory = original

    def test_cii_predecessor_cannot_be_rewritten(self):
        from unittest.mock import patch

        for path, (previous, current) in checker.CII_SOURCE_SUCCESSORS.items():
            with self.subTest(path=path):
                expected = current
                if path == 'src/ardrec/persistence/__init__.py':
                    # Preserve the historical CII -> CP36 -> 0087-A chain.
                    self.assertEqual(
                        previous,
                        'e415f34d29e1f19a3e5c74fdf307e11da490d65164963b65be90cf71f3a768a8',
                    )
                    self.assertEqual(
                        current,
                        '3bdbf411dcbc59cafc4f96093cfd3bb3a1c0385d2489f741d42e6cdbd58d4ac2',
                    )
                    expected = 'cfdf58aee585e8732d9fd6b0af442ade019d856d15b0e50bc61e73152f9cac10'
                    with patch.dict(
                        checker.CII_SOURCE_SUCCESSORS,
                        {path: (previous, '0' * 64)},
                    ):
                        with self.assertRaisesRegex(
                            ValueError, 'Huella CP36 de persistencia alterada'
                        ):
                            checker.cii_successor_digest(path, previous)

                self.assertEqual(
                    checker.cii_successor_digest(path, previous), expected
                )
                for invalid in {current, expected}:
                    with self.assertRaisesRegex(ValueError, 'Huella predecesora CII'):
                        checker.cii_successor_digest(path, invalid)

    def test_cii_new_source_pin_mismatch_rejected(self):
        from unittest.mock import patch
        for path in checker.CII_NEW_SOURCE_SHA256:
            with self.subTest(path=path), patch.dict(checker.CII_NEW_SOURCE_SHA256, {path: '0'*64}):
                with self.assertRaisesRegex(ValueError, 'Fuente CII modificada'):
                    self.validate()

    def test_cii_rust_missing_or_extra_identity_rejected(self):
        checks = checker.indexed(self.registry['test_inventory'])
        observed = {}
        for path in (ROOT / 'crates/ardrec-executor/src').rglob('*.rs'):
            for name in checker.re.findall(r'#\[test\]\s*fn\s+(\w+)\s*\(', path.read_text(encoding='utf-8')):
                observed[path.relative_to(ROOT).as_posix() + '::' + name] = name
        target = checker.CII_RUST_TEST_PATH + '::' + min(checker.CII_RUST_TEST_IDS)
        missing = dict(observed)
        missing.pop(target)
        extra = dict(observed)
        extra[checker.CII_RUST_TEST_PATH + '::unregistered'] = 'unregistered'
        for inventory in (missing, extra):
            with self.assertRaisesRegex(ValueError, 'Inventario Rust incompleto'):
                checker.verify_p8_rust_inventory(inventory, checks)


if __name__=='__main__':unittest.main()

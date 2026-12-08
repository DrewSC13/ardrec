"""P9-R11-R02: inventario exacto, sin ensanchar la aceptación histórica."""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location(
    'ardrec_r11_traceability_gate', ROOT / 'scripts/verificar_trazabilidad_actual.py'
)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError('traceability_checker_unavailable')
CHECKER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CHECKER)


def actual_inventory() -> dict[str, str]:
    out: dict[str, str] = {}
    for source in (ROOT / 'crates/ardrec-executor/src').rglob('*.rs'):
        for name in re.findall(r'#\[test\]\s*fn\s+(\w+)\s*\(',
                               source.read_text(encoding='utf-8')):
            key = source.relative_to(ROOT).as_posix() + '::' + name
            if key in out:
                raise AssertionError('duplicate_rust_test:' + key)
            out[key] = name
    return out


class P9R11InventoryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        registry = json.loads(
            (ROOT / 'docs/traceability/development-v2.json').read_text(encoding='utf-8')
        )
        cls.checks = {item['id']: item for item in registry['test_inventory']}
        cls.observed = actual_inventory()

    def test_exact_historical_p8_and_p9_inventory(self):
        result = CHECKER.verify_p8_rust_inventory(self.observed, self.checks)
        self.assertEqual(result['historical_rust_tests'], 73)
        self.assertEqual(result['p8_r53_r54_rust_tests'], 24)
        self.assertEqual(result['p9_r11_rust_tests'], 4)
        # Las 101 pruebas previas permanecen intactas.
        self.assertEqual(
            result['historical_rust_tests']
            + result['p8_r53_r54_rust_tests']
            + result['p9_r11_rust_tests'],
            101,
        )
        # R99 agrega exactamente siete pruebas nuevas.
        self.assertEqual(result['r99_rust_tests'], 7)
        # R105 incorpora diez pruebas SSHv2, sin modificar las 108 anteriores.
        self.assertEqual(result['r105_rust_tests'], 10)
        # CII: preserve the 131 previous identities and six exact successors.
        self.assertEqual(result['cii_supervision_rust_tests'], 6)
        self.assertEqual(result['current_rust_lib_tests'], 137)
        self.assertEqual(
            result['current_rust_lib_tests']
            - result['cii_supervision_rust_tests'],
            131,
        )
        self.assertEqual(result['al06_receipt_rust_tests'], 3)
        self.assertFalse(result['historical_inventory_changed'])

        # Exercise the exact new extension without changing existing test IDs.
        prefix = 'crates/ardrec-executor/src/receipt_material.rs::'
        names = {'known_reference', 'empty_support_reference', 'bounded_reference'} | set(('bound_result_recovery_and_reconciliation', 'bound_result_rejects_wrong_effective_bytes', 'bound_result_rejects_wrong_or_duplicate_supports', 'bound_result_rejects_stream_mismatch_and_truncation', 'bound_result_legacy_path_remains_compatible'))
        self.assertEqual(result['al06_bound_journal_rust_tests'], 5)
        names |= set(('persisted_result_retains_and_recovers_bytes', 'persisted_result_wrong_material_no_write', 'persisted_result_corrupt_object_blocks_journal', 'persisted_result_rejects_symlink_and_concurrent_root', 'persisted_result_journal_rejection_leaves_uncredited_objects'))
        self.assertEqual(result['al06_persisted_material_rust_tests'], 5)
        self.assertEqual({k[len(prefix):] for k in self.observed if k.startswith(prefix)}, names)
        for name in sorted(names):
            with self.subTest(name=name):
                missing = dict(self.observed)
                missing.pop(prefix + name)
                with self.assertRaisesRegex(ValueError, 'Inventario Rust incompleto'):
                    CHECKER.verify_p8_rust_inventory(missing, self.checks)
                renamed = dict(missing)
                renamed[prefix + name + '_renamed'] = name + '_renamed'
                with self.assertRaisesRegex(ValueError, 'Inventario Rust incompleto'):
                    CHECKER.verify_p8_rust_inventory(renamed, self.checks)
        extra = dict(self.observed)
        extra[prefix + 'unregistered'] = 'unregistered'
        with self.assertRaisesRegex(ValueError, 'Inventario Rust incompleto'):
            CHECKER.verify_p8_rust_inventory(extra, self.checks)

    def test_missing_r105_ssh_method_fails_closed(self):
        minus = dict(self.observed)
        key = ('crates/ardrec-executor/src/r105_ssh_kexinit_loopback.rs::'
               'r105_real_local_handshake_and_kexinit')
        del minus[key]
        with self.assertRaisesRegex(ValueError, 'Inventario Rust incompleto'):
            CHECKER.verify_p8_rust_inventory(minus, self.checks)

    def test_missing_new_scheduler_method_fails_closed(self):
        minus = dict(self.observed)
        key = ('crates/ardrec-executor/src/p9_r11_witness_probe.rs::'
               'process_scheduler_state_transition_preserves_verified_identity')
        del minus[key]
        with self.assertRaisesRegex(ValueError, 'Inventario Rust incompleto'):
            CHECKER.verify_p8_rust_inventory(minus, self.checks)

    def test_missing_new_identity_change_method_fails_closed(self):
        minus = dict(self.observed)
        key = ('crates/ardrec-executor/src/p9_r11_witness_probe.rs::'
               'changed_pid_parent_group_start_or_uid_still_rejected')
        del minus[key]
        with self.assertRaisesRegex(ValueError, 'Inventario Rust incompleto'):
            CHECKER.verify_p8_rust_inventory(minus, self.checks)

    def test_missing_r11_method_fails_closed(self):
        minus = dict(self.observed)
        del minus['crates/ardrec-executor/src/p9_r11_witness_probe.rs::parses_stat_with_inner_parentheses']
        with self.assertRaisesRegex(ValueError, 'Inventario Rust incompleto'):
            CHECKER.verify_p8_rust_inventory(minus, self.checks)

    def test_extra_rust_method_fails_closed(self):
        plus = dict(self.observed)
        plus['crates/ardrec-executor/src/p9_r11_witness_probe.rs::invented'] = 'invented'
        with self.assertRaisesRegex(ValueError, 'Inventario Rust incompleto'):
            CHECKER.verify_p8_rust_inventory(plus, self.checks)

    def test_renamed_r11_method_fails_closed(self):
        shifted = dict(self.observed)
        key = 'crates/ardrec-executor/src/p9_r11_witness_probe.rs::parses_uid_without_accepting_missing_data'
        shifted.pop(key)
        shifted[key + '_renamed'] = 'parses_uid_without_accepting_missing_data_renamed'
        with self.assertRaisesRegex(ValueError, 'Inventario Rust incompleto'):
            CHECKER.verify_p8_rust_inventory(shifted, self.checks)


if __name__ == '__main__':
    unittest.main()

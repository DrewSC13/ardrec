"""R385 pure guards and optional native Rust/Python integration for CI."""
from copy import deepcopy
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from ardrec.analytics.exact_preview import canonical, digest
from ardrec.coordination import r385_rust_benign as engine


def seal(doc):
    body = {k: v for k, v in doc.items() if k != 'sha256'}
    return {**body, 'sha256': digest(body)}


def source_fixture():
    return seal({'schema': 'ARDREC-R384-NATIVE-DEV-CYCLE-v1',
        'scope': 'TWO_DISTINCT_NON_OPERATIONAL_DEV_TRACKS',
        'receipt_profiles': 3, 'historical_checks': 39, 'native_references_verified': 21,
        'native_case_attempts_from_receipts': 0, 'historical_receipts_are_benign_inputs': False,
        'operational_dispatch': False, 'new_physical_protocol_executions': 0,
        'a6': 'ND', 'confirmed_rf': None, 'a9': 'NOT_PUBLISHED',
        'formal_pilots_admitted': 0, 'experimental_admitted': 0,
        'p7': 'DRAFT_NOT_FROZEN', 'p8': 'NO-GO',
        'native_benign_vertical': {'rust_gate': 'DENY_ONLY', 'a5_new_starts': 0}})


def receipt_fixture():
    return {'schema': engine.RUST_SCHEMA, 'child_pid': 123,
            'child_stdout': engine.OUT, 'child_stderr': engine.ERR,
            'exit_code': 0, 'leader_reaped': True, 'p8': 'NO-GO'}


class RustBenignTests(unittest.TestCase):
    def test_01_source(self):
        doc = source_fixture()
        engine.validate_source(doc, doc['sha256'])

    def test_02_source_pin(self):
        with self.assertRaisesRegex(ValueError, 'SEAL_MISMATCH'):
            engine.validate_source(source_fixture(), 'f'*64)

    def test_03_source_promotion(self):
        for key, value in [('a6', 'POSITIVO_VALIDO'), ('p8', 'GO'),
                           ('confirmed_rf', '1/2'), ('native_case_attempts_from_receipts', 3),
                           ('historical_receipts_are_benign_inputs', True)]:
            with self.subTest(key=key):
                doc = source_fixture(); doc[key] = value; doc = seal(doc)
                with self.assertRaisesRegex(ValueError, 'R385_SOURCE_SCOPE'):
                    engine.validate_source(doc, doc['sha256'])

    def test_04_receipt(self):
        doc = receipt_fixture()
        self.assertEqual(engine.rust_receipt(canonical(doc)), doc)

    def test_05_receipt_faults(self):
        for key, value in [('exit_code', 1), ('exit_code', False), ('child_pid', 0),
                           ('leader_reaped', False), ('p8', 'GO'), ('child_stdout', 'forged')]:
            with self.subTest(key=key):
                doc = receipt_fixture(); doc[key] = value
                with self.assertRaisesRegex(ValueError, 'R385_RUST_RECEIPT'):
                    engine.rust_receipt(canonical(doc))

    def test_06_receipt_extra_and_duplicate(self):
        doc = receipt_fixture(); doc['operational_dispatch'] = True
        with self.assertRaisesRegex(ValueError, 'R385_RUST_SCHEMA'):
            engine.rust_receipt(canonical(doc))
        with self.assertRaisesRegex(ValueError, 'JSON_DUPLICATE_KEY'):
            engine.rust_receipt(b'{"p8":"NO-GO","p8":"GO"}')

    def test_07_capture_limit(self):
        for raw in (b'', b'x'*(engine.CAP+1)):
            with self.assertRaisesRegex(ValueError, 'R385_CAPTURE_LIMIT'):
                engine.rust_receipt(raw)

    def test_08_fixed_policy_before_spawn(self):
        worker = object.__new__(engine.RustFixturePipeline)
        with patch.object(engine.subprocess, 'Popen') as spawn:
            for args in [('slow', 3000, engine.CAP), ('ok', 0, engine.CAP),
                         ('ok', 3000, 9999)]:
                with self.assertRaisesRegex(ValueError, 'R385_FIXED_POLICY'):
                    worker._bounded_run(*args, None)
            spawn.assert_not_called()

    def test_09_binary_pin_before_spawn(self):
        with tempfile.TemporaryDirectory() as folder:
            p = Path(folder)/'probe'; p.write_bytes(b'\x7fELFsynthetic'); p.chmod(0o700)
            with self.assertRaisesRegex(ValueError, 'R385_BINARY_PIN'):
                engine.check_binary(p, 'f'*64)
            p.chmod(0o600)
            with self.assertRaisesRegex(ValueError, 'R385_BINARY_PIN'):
                engine.check_binary(p, hashlib.sha256(p.read_bytes()).hexdigest())

    def test_10_source_context(self):
        left = engine.bind_context('a'*64, 'b'*64)
        right = engine.bind_context('a'*64, 'c'*64)
        self.assertNotEqual(canonical(left), canonical(right))
        self.assertEqual(left['p8'], 'NO-GO')
        self.assertEqual(left['request_id'], engine.RID)


def native_ci(binary):
    """Actual compiled Rust child + Python journal; synthetic R384 anchor only."""
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix='r385-native-ci-') as folder:
        root = Path(folder).resolve()
        source_dir, probe_dir, workspace = [root/name for name in ('source', 'probe', 'work')]
        for path in (source_dir, probe_dir, workspace):
            path.mkdir(mode=0o700)
        doc = source_fixture(); src = source_dir/'r384-report.json'
        src.write_bytes(canonical(doc)); src.chmod(0o600)
        probe = probe_dir/'probe'; shutil.copyfile(binary, probe); probe.chmod(0o700)
        pin = hashlib.sha256(probe.read_bytes()).hexdigest()
        rejected = subprocess.run([str(probe)], input=b'INVALID\n', capture_output=True,
                                  timeout=5, check=False)
        if rejected.returncode == 0 or rejected.stdout:
            raise RuntimeError('R385_NATIVE_GATE_NOT_DENIED')
        first = engine.execute(src, doc['sha256'], workspace, probe, pin)
        # Prohibit even starting the Rust supervisor during recovery.
        with patch.object(engine.subprocess, 'Popen', side_effect=AssertionError('unexpected start')):
            second = engine.execute(src, doc['sha256'], workspace, probe, pin, expected=first['sha256'])
            try:
                engine.execute(src, doc['sha256'], workspace, probe, pin)
            except ValueError as exc:
                if str(exc) != 'R385_FRESH_WORKSPACE_REQUIRED':
                    raise
            else:
                raise RuntimeError('R385_REPEAT_ALLOWED')
        if first != second or first['historical_start_reservations'] != 1:
            raise RuntimeError('R385_NATIVE_REPLAY_INVALID')
        print('R385_NATIVE_RUST_CI=PASS')


if __name__ == '__main__':
    if len(sys.argv) == 3 and sys.argv[1] == '--native-probe':
        native_ci(Path(sys.argv[2]))
    else:
        unittest.main()

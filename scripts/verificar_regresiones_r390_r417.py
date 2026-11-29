#!/usr/bin/env python3
"""Explicit R390–R417 regression inventory; no experimental admission."""
import os
import sys
import unittest
from pathlib import Path

SUITES = (('test_r390_model_campaign.py', 14), ('test_r391_dev_capture.py', 16), ('test_r391_partial_recovery.py', 8), ('test_r392_dev_review.py', 18), ('test_r393_smb_successor.py', 12), ('test_r394_dev_registry.py', 14), ('test_r395_baseline_batch.py', 20), ('test_r406_admin_inventory.py', 14), ('test_r407_study_console.py', 13), ('test_r408_reconciliation.py', 15), ('test_r409_observed_exposure.py', 17), ('test_r410_material_i2.py', 11), ('test_r412_static_controls.py', 16), ('test_r414_reviewed_risk.py', 14), ('test_r415_documentary_session.py', 12), ('test_r416_documentary_dashboard.py', 10), ('test_r417_prospective_successor.py', 12))


def run(suites=SUITES, directory="lab/tests", expected_total=236):
    total = 0
    os.environ["ARDREC_TEST_NATIVE"] = "1"
    sys.dont_write_bytecode = True
    for filename, expected in suites:
        loader = unittest.TestLoader()
        suite = loader.discover(directory, pattern=filename)
        if loader.errors or suite.countTestCases() != expected:
            raise SystemExit(f"DISCOVERY_INVALID:{filename}:{suite.countTestCases()}!={expected}")
        result = unittest.TextTestRunner(verbosity=1).run(suite)
        if (not result.wasSuccessful() or result.skipped or result.expectedFailures
                or result.unexpectedSuccesses or result.testsRun != expected):
            raise SystemExit(f"REGRESSION_FAILED:{filename}")
        total += result.testsRun
        print(f"PASS {filename} {result.testsRun}/{expected}", flush=True)
    if total != expected_total:
        raise SystemExit(f"TOTAL_INVALID:{total}!={expected_total}")
    print(f"R390_R417_NATIVE_REGRESSIONS={total}/{expected_total}", flush=True)
    print("EXPERIMENTAL_ADMISSION=NOT_GRANTED; P8=NO-GO", flush=True)
    return total


if __name__ == "__main__":
    if not Path("lab/tests").is_dir() or not Path("src/ardrec").is_dir():
        raise SystemExit("RUN_FROM_REPOSITORY_ROOT")
    run()

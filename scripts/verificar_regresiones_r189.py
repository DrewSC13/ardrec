"""R189 V2: portable and physical-host regression inventories.

Synthetic tests are not experimental evidence.
No privileged staging or operational execution is performed.
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]

SUITES = (
    ("F1", "test_p14_r189_f1_single_operator_profile.py", 44),
    ("F2", "test_p14_r189_f2_execution_identity.py", 22),
    ("F3", "test_p14_r189_f3_single_operator_authority.py", 38),
    ("F4-bootstrap", "test_p14_r189_f4_bootstrap.py", 3),
    ("F4-bundle", "test_p14_r189_f4_bundle.py", 11),
    ("F4-cli", "test_p14_r189_f4_cli.py", 2),
    ("F4-journal", "test_p14_r189_f4_journal.py", 12),
    ("F4-operator", "test_p14_r189_f4_operator_identity.py", 8),
    ("F4-agent", "test_p14_r189_f4_root_agent.py", 7),
)

HOST_ONLY = frozenset({
    "test_p14_r189_f3_single_operator_authority."
    "R189F3AuthorityTests."
    "test_32_root_python_identity_is_canonical",

    "test_p14_r189_f3_single_operator_authority."
    "R189F3AuthorityTests."
    "test_34_issue_refresh_revoke_and_export",
})


def flatten(suite):
    for item in suite:
        if isinstance(item, unittest.TestSuite):
            yield from flatten(item)
        else:
            yield item


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--mode",
        choices=("host", "portable"),
        required=True,
    )
    args = parser.parse_args()

    if os.geteuid() == 0:
        raise RuntimeError("NONROOT_REQUIRED")

    os.chdir(ROOT)

    total_discovered = 0
    total_executed = 0
    failures = []
    excluded = set()
    discovered_ids = set()

    for label, pattern, expected in SUITES:
        loader = unittest.TestLoader()
        discovered = loader.discover(
            str(ROOT / "lab/tests"),
            pattern=pattern,
        )

        tests = list(flatten(discovered))
        ids = {test.id() for test in tests}

        if (
            loader.errors
            or len(tests) != expected
            or len(ids) != expected
            or ids & discovered_ids
        ):
            raise RuntimeError(
                "DISCOVERY_INVALID:" + label
            )

        discovered_ids.update(ids)
        total_discovered += len(tests)

        selected = []

        for test in tests:
            if (
                args.mode == "portable"
                and test.id() in HOST_ONLY
            ):
                excluded.add(test.id())
            else:
                selected.append(test)

        print(
            f"{label}_DISCOVERED={len(tests)}",
            flush=True,
        )

        print(
            f"{label}_SELECTED={len(selected)}",
            flush=True,
        )

        result = unittest.TextTestRunner(
            verbosity=2
        ).run(unittest.TestSuite(selected))

        total_executed += result.testsRun

        valid = (
            result.wasSuccessful()
            and result.testsRun == len(selected)
            and not result.skipped
            and not result.expectedFailures
            and not result.unexpectedSuccesses
        )

        if not valid:
            failures.append(label)

    if total_discovered != 147:
        raise RuntimeError(
            "TOTAL_DISCOVERED_INVALID"
        )

    if not HOST_ONLY <= discovered_ids:
        raise RuntimeError(
            "HOST_ONLY_INVENTORY_INVALID"
        )

    expected_excluded = (
        HOST_ONLY if args.mode == "portable" else set()
    )

    if excluded != expected_excluded:
        raise RuntimeError(
            "EXCLUSION_INVENTORY_INVALID"
        )

    expected_total = (
        145 if args.mode == "portable" else 147
    )

    for test_id in sorted(excluded):
        print("HOST_ONLY_NOT_EXECUTED=" + test_id)

    print("MODE=" + args.mode)
    print(f"TOTAL_DISCOVERED={total_discovered}")
    print(f"TOTAL_EXECUTED={total_executed}")
    print(f"HOST_ONLY_EXCLUDED={len(excluded)}")
    print("FAILED_SUITES=" + str(failures))

    if failures or total_executed != expected_total:
        raise RuntimeError(
            "R189_REGRESSION_GATE_FAILED"
        )

    print(
        f"R189_{args.mode.upper()}="
        f"PASS_{total_executed}/{expected_total}"
    )

    print("OPERATIONAL_AUTHORITY=NOT_GRANTED")
    print("P8=NO-GO")


if __name__ == "__main__":
    main()

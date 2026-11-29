#!/usr/bin/env python3
"""R189-F1: read-only single-operator profile declaration."""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from ardrec.coordination import r189_single_operator_profile as profile


def current_profile(operator_id: str) -> dict:
    profile.need(os.geteuid() > 0, "NONROOT_OPERATOR_REQUIRED")

    def git(revision: str) -> str:
        result = subprocess.run(
            ("/usr/bin/git", "rev-parse", revision),
            cwd=ROOT,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            check=False,
            timeout=10,
            env={"PATH": "/usr/bin:/bin", "LC_ALL": "C", "LANG": "C"},
        )
        profile.need(result.returncode == 0, "GIT_IDENTITY_READ_FAILED")
        value = result.stdout.decode("ascii", "strict").strip()
        return value

    return profile.build_profile(
        head=git("HEAD"),
        tree=git("HEAD^{tree}"),
        operator_uid=os.geteuid(),
        operator_id=operator_id,
    )


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--capabilities", action="store_true")
    mode.add_argument("--current", action="store_true")
    parser.add_argument("--operator-id")
    args = parser.parse_args(argv)

    try:
        if args.capabilities:
            profile.need(args.operator_id is None,
                         "CAPABILITIES_DO_NOT_ACCEPT_OPERATOR_ID")
            document = profile.capabilities()
        else:
            profile.need(
                type(args.operator_id) is str,
                "OPERATOR_ID_REQUIRED_FOR_CURRENT_PROFILE",
            )
            document = current_profile(args.operator_id)
        sys.stdout.buffer.write(profile.canonical(document))
        return 0
    except (profile.ProfileError, OSError, subprocess.SubprocessError,
            UnicodeError, ValueError) as exc:
        code = str(exc) or type(exc).__name__
        print("R189_F1_STOP=" + code[:120], file=sys.stderr)
        print("R189_F1_P8=NO-GO", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

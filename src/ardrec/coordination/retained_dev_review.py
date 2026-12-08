"""Consulta analitica DEV retenida, sin autoridad ni despacho operacional."""

from __future__ import annotations

import argparse
import hashlib
import sys
from collections import Counter
from pathlib import Path

from ardrec.analytics.exact_preview import canonical, digest
from ardrec.coordination.native_dev_query import read_private
from ardrec.coordination.native_risk_integration import envelope
from ardrec.coordination.r166_case_archive_cli import _create_exclusive
from ardrec.coordination.r392_dev_review import conjunction
from ardrec.experiments.r382_profile_replay import parse
from ardrec.state import Truth
from ardrec.stopping.development_stop import verify_stop

SCHEMA = "ardrec-cii-retained-dev-query-1"


def need(ok, code):
    if not ok:
        raise ValueError(code)


def read_pinned(path, expected, *, internal=False):
    raw = read_private(Path(path))
    doc = parse(raw)
    need(type(doc) is dict, "DEV_QUERY_DOCUMENT")
    if internal:
        need(canonical(doc) == raw, "DEV_QUERY_CANONICAL")
        body = {k: v for k, v in doc.items() if k != "sha256"}
        need(
            doc.get("sha256") == expected
            and digest(body) == expected,
            "DEV_QUERY_INTERNAL_PIN",
        )
    else:
        need(
            hashlib.sha256(raw).hexdigest() == expected,
            "DEV_QUERY_FILE_PIN",
        )
    return doc


def build(semantic, semantic_pin, capture, capture_pin,
          handoff, handoff_pin, binding, binding_pin):
    need(
        semantic["schema"]
        == "ardrec-cii-0039-retained-dev-semantic-review-1"
        and semantic["scope"] == "RETAINED_DEV_DECLARATIONS_ONLY",
        "DEV_QUERY_SEMANTIC_SCOPE",
    )
    need(
        semantic["sha256"] == semantic_pin
        and digest({k: v for k, v in semantic.items()
                    if k != "sha256"}) == semantic_pin,
        "DEV_QUERY_SEMANTIC_PIN",
    )
    need(
        capture["sha256"] == capture_pin
        and digest({k: v for k, v in capture.items()
                    if k != "sha256"}) == capture_pin,
        "DEV_QUERY_CAPTURE_PIN",
    )
    need(
        semantic["r391_report_sha256"] == capture_pin
        and semantic["a1a2_handoff_sha256"] == handoff_pin
        and semantic["plan_sha256"] == capture["plan_sha256"]
        == handoff["plan_sha256"],
        "DEV_QUERY_SOURCE_LINK",
    )
    need(
        handoff["a1a2_pins"]["binding_sha256"] == binding_pin
        and digest(binding) == binding_pin,
        "DEV_QUERY_BINDING_PIN",
    )
    need(
        semantic["head"] == handoff["head"]
        and semantic["tree"] == handoff["tree"],
        "DEV_QUERY_REVISION",
    )
    need(
        semantic["technical_a6"] == "ND"
        and semantic["confirmed_rf"] is None
        and semantic["operational_dispatch"] is False
        and semantic["native_a5_reservations"] == 0
        and semantic["a9"] == "NOT_PUBLISHED"
        and semantic["p8"] == "NO-GO"
        and handoff["authority"] == "FALSO"
        and handoff["native_a5_reserved"] is False
        and capture["operational_dispatch"] is False
        and capture["a6"] == "ND"
        and capture["confirmed_rf"] is None
        and capture["p8"] == "NO-GO",
        "DEV_QUERY_OPERATIONAL_BOUNDARY",
    )
    need(
        capture["dev_read_only_sessions_verified"] == 3
        and capture["supports_verified"] == 15
        and capture["rust_supports_verified"] == 15
        and semantic["dev_acquisitions_retained"] == 3
        and semantic["dev_acquisitions_remaining"] == 0,
        "DEV_QUERY_ACQUISITION_SCOPE",
    )
    sem = {row["protocol"]: row for row in semantic["sessions"]}
    cap = {row["protocol"]: row for row in capture["sessions"]}
    initial = {row["protocol"]: row for row in handoff["services"]}
    chars = {
        row["service_scenario_id"]: row
        for row in binding["characterizations"]
    }
    need(
        set(sem) == set(cap) == set(initial) == {"ssh", "ftp", "smb"}
        and len(semantic["sessions"]) == len(capture["sessions"])
        == len(handoff["services"]) == len(chars) == 3,
        "DEV_QUERY_PROTOCOL_SCOPE",
    )
    result = []
    counts = Counter()

    for protocol in ("ssh", "ftp", "smb"):
        row, source, prepared = sem[protocol], cap[protocol], initial[protocol]
        need(
            row["unit_id"] == source["unit_id"]
            and row["attempt_id"] == prepared["attempt_id"]
            and row["receipt_sha256"] == source["capture_receipt_sha256"]
            and row["material_review_sha256"]
            == source["material_review_sha256"]
            and row["supports_verified"] == 5
            and source["supports_verified"] == 5
            and row["effective_runtime_policy_attested"] is False
            and row["operational_guard"] == "FALSO",
            "DEV_QUERY_SESSION_LINK",
        )

        ratings = chars[prepared["service_id"]]

        baseline = {
            "exposure": ratings["exposure"],
            "probability": ratings["probability"],
            "impact": ratings["impact"],
            "context": [
                ratings["operational_importance"],
                ratings["data_sensitivity"],
                ratings["dependencies"],
            ],
        }

        mathematical = envelope(baseline)
        oracle = mathematical["lower_oracle"]

        need(
            oracle["initial_risk"]
            == row["initial_risk"]
            == prepared["declared_values"]["initial_risk"]
            and oracle["criticality"]
            == row["normalized_criticality"]
            == prepared["declared_values"]["normalized_criticality"],
            "DEV_QUERY_INITIAL_VALUES",
        )

        checks = row["declared_policy"]["checks"]

        need(
            len(checks) == {"ssh": 6, "ftp": 6, "smb": 8}[protocol]
            and set(checks.values()) <= {"VERDADERO", "FALSO", "ND"},
            "DEV_QUERY_CONTROLS",
        )

        counts.update(checks.values())

        policy = conjunction({
            key: Truth(value) for key, value in checks.items()
        })

        need(
            policy.value == row["declared_policy"]["declared_policy_guard"],
            "DEV_QUERY_POLICY",
        )

        guard = conjunction({
            "declared_policy": policy,
            "effective_runtime": Truth.ND,
            "operational_authority": Truth.FALSO,
        })

        need(guard is Truth.FALSO, "DEV_QUERY_A3")
        need(verify_stop(row["a8_preview"]), "DEV_QUERY_A8")

        result.append({
            "protocol": protocol,
            "service_id": prepared["service_id"],
            "case_id": prepared["case_id"],
            "attempt_id": row["attempt_id"],
            "receipt_sha256": row["receipt_sha256"],
            "controls": dict(checks),
            "declared_policy": policy.value,
            "a3_guard": guard.value,
            "a4_selection": None,
            "a4_priority_status": "NOT_EVALUATED_INELIGIBLE",
            "a5_new_reservation": False,
            "a6": "ND",
            "initial_risk": oracle["initial_risk"],
            "normalized_criticality": oracle["criticality"],
            "mathematical_envelope": mathematical,
            "confirmed_rf": None,
            "a8_preview": row["a8_preview"],
            "confirmed_phase": prepared["phase"],
        })

    observed = {k: counts[k] for k in ("VERDADERO", "FALSO", "ND")}
    need(
        observed == semantic["declaration_checks"]
        and sum(observed.values()) == 20,
        "DEV_QUERY_CONTROL_TOTAL",
    )

    report = {
        "schema": SCHEMA,
        "scope": "RETAINED_DEV_ANALYSIS_ONLY",
        "sources": {
            "semantic": semantic_pin,
            "capture": capture_pin,
            "handoff": handoff_pin,
            "binding": binding_pin,
        },
        "declaration_checks": observed,
        "services": result,
        "operational_authority": False,
        "operational_dispatch": False,
        "technical_a6": "ND",
        "confirmed_rf": None,
        "weights_frozen": False,
        "native_a9_published": False,
        "new_attempts": 0,
        "p8": "NO-GO",
    }
    report["sha256"] = digest(report)
    return report


def archive_report(destination, report, *, reopen=False):
    path = Path(destination)
    need(path.is_absolute(), "DEV_QUERY_ARCHIVE_PATH")
    raw = canonical(report)

    if reopen:
        need(
            read_private(path) == raw,
            "DEV_QUERY_ARCHIVE_DRIFT",
        )
        return "ARCHIVE_REOPEN_VERIFIED"

    created = _create_exclusive(path, raw)
    need(read_private(path) == raw, "DEV_QUERY_ARCHIVE_WRITEBACK")
    return "ARCHIVE_CREATED" if created else "ALREADY_ARCHIVED"


def render(report):
    lines = [
        "ARDREC / REVISION DEV RETENIDA",
        "PROTOCOLO | R0 | CN | COTA RF | A3 | A6 | RF CONFIRMADO",
    ]

    for row in report["services"]:
        lo, hi = row["mathematical_envelope"]["rf_interval"]

        lines.append(
            f"{row['protocol'].upper()} | "
            f"{row['initial_risk']} | "
            f"{row['normalized_criticality']} | "
            f"[{lo},{hi}] | FALSO | ND | ND"
        )

    lines.extend([
        "A4=ABSTENTION_NO_ELIGIBLE_CASE",
        "A5=NO_NEW_RESERVATION",
        "A9_OPERATIONAL=NOT_PUBLISHED",
        "P8=NO-GO",
        "REPORT_SHA256=" + report["sha256"],
    ])
    return "\n".join(lines)


def run_tui(report):
    print(render(report))

    while True:
        try:
            key = input("DEV [1=SSH,2=FTP,3=SMB,r=resumen,q=salir]> ").strip()
        except EOFError:
            return

        if key == "q":
            return
        if key == "r":
            print(render(report))
        elif key in ("1", "2", "3"):
            row = report["services"][int(key) - 1]
            print(canonical(row).decode("ascii"))
        else:
            print("CONSULTA_NO_RECONOCIDA")


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="ARDREC / analisis DEV retenido sin despacho"
    )

    for name in ("semantic", "capture", "handoff", "binding"):
        parser.add_argument("--" + name, type=Path, required=True)
        parser.add_argument("--" + name + "-sha256", required=True)

    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--json", action="store_true")
    mode.add_argument("--texto", action="store_true")
    mode.add_argument("--tui", action="store_true")
    mode.add_argument("--archivar", type=Path)
    mode.add_argument("--reabrir", type=Path)

    args = parser.parse_args(argv)

    try:
        semantic = read_pinned(
            args.semantic, args.semantic_sha256, internal=True
        )
        capture = read_pinned(
            args.capture, args.capture_sha256, internal=True
        )
        handoff = read_pinned(args.handoff, args.handoff_sha256)
        binding = parse(read_private(args.binding))

        report = build(
            semantic, args.semantic_sha256,
            capture, args.capture_sha256,
            handoff, args.handoff_sha256,
            binding, args.binding_sha256,
        )

        if args.json:
            sys.stdout.buffer.write(canonical(report) + b"\n")
        elif args.tui:
            run_tui(report)
        elif args.archivar is not None or args.reabrir is not None:
            destination = args.archivar or args.reabrir
            print(archive_report(
                destination, report,
                reopen=args.reabrir is not None,
            ))
            print("REPORT_SHA256=" + report["sha256"])
        else:
            print(render(report))

        return 0

    except (ValueError, OSError, RuntimeError, KeyError, TypeError) as exc:
        print("DEV_QUERY_STOP=" + type(exc).__name__, file=sys.stderr)
        return 2

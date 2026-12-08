"""R384: source-bound DEV review and isolated native benign cycle.

The R383 receipts are historical observations, never native A5 attempts.
The R88 fixture is a separate synthetic session, not evidence for those profiles.
"""
from __future__ import annotations

import argparse
from pathlib import Path
import os
import sys

from ardrec.analytics.exact_preview import canonical, digest
from ardrec.analytical import (AnalyticalProjection, AnalysisValues, FrozenValues,
                               ObjectReference)
from ardrec.analytical_references import (ROLES, OBJECT_FORMAT, MANIFEST_FORMAT,
                                         decode)
from ardrec.contracts import ND
from ardrec.state import ServicePhase, Truth
from ardrec.rules.kernel import evaluate as rule_evaluate
from ardrec.selection.greedy_development import select_development, verify_selection
from ardrec.stopping import ordinary_closure
from ardrec.stopping.development_stop import verify_stop
from ardrec.persistence.analytical_archive import AnalyticalArchive
from ardrec.coordination import native_dev_snapshot_binding as binding
from ardrec.coordination import r88_vertical
from ardrec.coordination.demo_session import read_fixed_scenario
from ardrec.experiments import r382_profile_replay as source
from ardrec.experiments.reference_supports import read_file

SCHEMA = 'ARDREC-R384-NATIVE-DEV-CYCLE-v1'
COUNTS = {'ssh': 11, 'ftp': 11, 'smb': 17}
ROOT = Path('lab/p14-r26-session-v1/scenario.json')
DIAG = Path('tests/fixtures/p8-diagnostic-v1.json')


def need(ok, code):
    if not ok:
        raise ValueError(code)


def seal(doc):
    return {**doc, 'sha256': digest(doc)}


def validate(report, expected):
    source.sealed(report, expected)
    required = {'schema': source.SCHEMA, 'scope': 'NATIVE_DEV_RECEIPT_REVIEW_ONLY',
                'receipt_reads_reviewed': 3, 'checks_reviewed': 39,
                'native_a8_replays': 3, 'raw_downloads_reverified': 0,
                'native_a5_attempts_created': 0, 'native_a9_publications': 0,
                'operational_dispatch': False, 'confirmed_rf': None,
                'a6': 'ND', 'a9': 'NOT_PUBLISHED', 'formal_pilots_admitted': 0,
                'experimental_admitted': 0, 'p7': 'DRAFT_NOT_FROZEN', 'p8': 'NO-GO'}
    for key, value in required.items():
        need(type(report.get(key)) is type(value) and report[key] == value,
             'R384_SOURCE_FIELD:' + key)
    source.pin(report['source_sha256'])
    rows = report['rows']
    need(type(rows) is list and len(rows) == 3 and
         {r['protocol'] for r in rows} == set(COUNTS), 'R384_PROFILE_SET')
    need(len({r['receipt_seal'] for r in rows}) == 3, 'R384_DUPLICATE_RECEIPT')
    for row in rows:
        p = row['protocol']
        for key in ('source_report_seal', 'receipt_seal', 'overlay_sha256', 'fixture_digest_reported'):
            source.pin(row[key])
        need(row['checks_reviewed'] == COUNTS[p] and
             row['read_check'] == source.PROFILES[p][3] and
             row['fixture_digest_reported'] == digest_fixture(p) and
             row['fixture_reference_bytes'] == len(source.PROFILES[p][4].encode('ascii')) and
             row['receipt_reports_read_match'] is True and
             row['download_bytes_independently_verified'] is False and
             row['native_a5_attempt_created'] is False and row['family_id'] is None and
             row['a6'] == 'ND' and row['confirmed_rf'] is None and
             row['a9'] == 'NOT_PUBLISHED', 'R384_ROW_SCOPE:' + p)
        need(verify_stop(row['native_a8']) and
             row['native_a8']['source_sha256'] == row['receipt_seal'], 'R384_A8_BINDING')
        crypto = row['session_crypto']
        if p == 'smb':
            need(crypto['dialect'] in ('SMB3_00', 'SMB3_02', 'SMB3_10', 'SMB3_11') and
                 all(crypto[x]['degree'] == 'full' and
                     bool(crypto[x]['cipher']) for x in ('signing', 'encryption')),
                 'R384_SMB_CRYPTO')
        else:
            need(crypto is None, 'R384_FOREIGN_CRYPTO')
    return sorted(rows, key=lambda r: r['protocol'])


def digest_fixture(p):
    import hashlib
    return hashlib.sha256(source.PROFILES[p][4].encode('ascii')).hexdigest()


def read_source(root, expected):
    root = source.private_directory(root)
    return source.document(root, source.manifest(root), 'r383-report.json')


def build(report, expected):
    """Produce native projections from the pinned receipt review, not operational facts."""
    rows = validate(report, expected)
    ctx = {'record_id': 'R384-DEV-RECEIPTS', 'execution_id': 'R384-' + expected[:32],
           'configuration_sha256': digest({'schema': SCHEMA, 'source': expected,
                'authority': 'DEV_REVIEW_ONLY', 'roles': list(ROLES)}), 'generation_index': 0}
    # No numeric candidates exist because no family/case/baseline has been admitted.
    selection = select_development([], expected)
    need(verify_selection(selection, []) and selection['selected'] is None and
         selection['eligible_count'] == 0, 'R384_SELECTION_PROMOTED')
    projections, refs, objects, summaries = [], [], {}, []
    baseline, evidence = ND('BASELINE_NOT_CLOSED'), ND('EVIDENCE_NOT_ACCREDITED')
    for row in rows:
        p = row['protocol']
        uid = 'DEV-RECEIPT-' + p.upper()
        facts = {'receipt_reviewed': Truth.VERDADERO, 'baseline_closed': Truth.ND,
                 'operational_authority': Truth.FALSO, 'technical_evidence': Truth.ND}
        guard = rule_evaluate({'op': 'Y', 'args': [
            {'op': 'CAMPO', 'nombre': key} for key in facts]},
            {key: 'LOGICO' for key in facts}, facts)
        need(guard is Truth.FALSO, 'R384_AUTHORITY_PROMOTED')
        history = [{'event_id': 'R384-REVIEW-' + p.upper(),
                    'projection_sha256': None, 'risk': None, 'reset': False}]
        closure = ordinary_closure.evaluate(facts={k: 'ND' for k in ordinary_closure.FACTS},
                 history=history, executions=None, budget=None, phase='PREPARADO')
        need(ordinary_closure.verify(closure) and closure['applied_transition'] is None and
             closure['candidate_transition'] is None and
             closure['window']['computable_updates'] == 0, 'R384_CLOSURE_PROMOTED')
        base = {'scope': 'NON_OPERATIONAL_DEV_REVIEW', 'source_report_sha256': expected,
                'receipt_seal': row['receipt_seal'], 'operational_authority': False}
        payloads = {
            'characterization': {'protocol': p, 'logical_review_identity': uid,
                'effective_service_identity_accredited': False, 'baseline_status': 'ND',
                'configuration_kind': 'REVIEW_CONTEXT_NOT_SERVICE_CONFIGURATION'},
            'evidence_repository': {'receipt_review': row, 'a6': 'ND',
                'admitted_evidence': [], 'download_bytes_independently_verified': False},
            'execution_counters': {'historical_profile_checks': row['checks_reviewed'],
                'historical_receipts': 1, 'native_case_attempts_incorporated': 0,
                'new_physical_executions': 0},
            'objective_status': {'dev_read_reported': True, 'operational_objectives': 'ND',
                'ordinary_criteria': closure['criteria']},
            'history': {'review_events': history, 'operational_transitions': [],
                'confirmed_rf': None},
            'convergence_window': {'native_window': closure['window'],
                'native_closure_sha256': closure['sha256']},
            'pending_controls': {'guard_inputs': {k: v.value for k, v in facts.items()},
                'a1_guard': guard.value, 'selection_sha256': selection['sha256'],
                'native_a8': row['native_a8'], 'pending': ['EFFECTIVE_IDENTITY',
                'FROZEN_BASELINE', 'A6_SUPPORT_ADMISSION', 'OPERATIONAL_AUTHORITY']},
        }
        local = {}
        for role in ROLES:
            name = uid + ':' + role
            raw = canonical({'format': OBJECT_FORMAT, 'context': ctx,
                'service_scenario_id': uid, 'role': role, 'reference': name,
                'payload': {**base, **payloads[role]}})
            pin = binding.sha(raw)
            objects[pin] = raw
            local[role] = ObjectReference(name, pin)
            refs.append({'service_scenario_id': uid, 'role': role,
                         'reference': name, 'sha256': pin})
        projections.append(AnalyticalProjection(**ctx, service_scenario_id=uid,
             operational_state=ServicePhase.PREPARADO,
             frozen=FrozenValues(baseline, baseline, local['characterization']),
             analysis=AnalysisValues(evidence, baseline, evidence, baseline, evidence, None),
             references=tuple(local[r] for r in ROLES[1:])))
        summaries.append({'protocol': p, 'service_scenario_id': uid,
             'receipt_seal': row['receipt_seal'], 'a1_guard': guard.value,
             'a8_closure': closure, 'historical_checks': row['checks_reviewed'],
             'a6': 'ND', 'confirmed_rf': None})
    manifest = canonical({'format': MANIFEST_FORMAT, 'context': ctx,
                  'bindings': sorted(refs, key=lambda r: (r['service_scenario_id'], r['role']))})
    return tuple(projections), manifest, objects, summaries, selection


def archive_model(path, model, *, create, snapshot=None):
    projections, manifest, objects, summaries, selection = model
    if create:
        with AnalyticalArchive(path, create=True) as arc:
            snapshot = arc.store(projections, manifest, expected_manifest_sha256=binding.sha(manifest),
                                 load_object=objects.__getitem__)
    else:
        source.pin(snapshot)
    m = decode(manifest)
    doc = {'schema': binding.SCHEMA, 'scope': 'NON_OPERATIONAL_DEV_REVIEW',
           'snapshot_sha256': snapshot, 'context': m['context'], 'characterizations': [
             {k: r[k] for k in ('service_scenario_id', 'reference', 'sha256')}
             for r in m['bindings'] if r['role'] == 'characterization']}
    raw = canonical(doc)
    verified = binding.load_bound(path, binding_bytes=raw, expected_binding_sha256=binding.sha(raw))
    with AnalyticalArchive(path) as arc:
        loaded = arc.load(snapshot)
        need(loaded.projections == projections and loaded.references.manifest_bytes == manifest and
             tuple(loaded.references.object_bytes) == tuple(objects[r['sha256']] for r in m['bindings']),
             'R384_NATIVE_SEMANTIC_REPLAY_MISMATCH')
    need(verified['services_verified'] == 3 and verified['references_verified'] == 21 and
         verified['a6'] == 'ND' and verified['confirmed_rf'] is None and
         verified['operational_dispatch'] is False, 'R384_ARCHIVE_SCOPE')
    return verified


def write_new(path, raw):
    with path.open('xb') as out:
        out.write(raw)
        out.flush()
        os.fsync(out.fileno())
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def assemble(expected, model, archived, vertical, shadow):
    need(vertical['status'] == 'PASS_ORIGINAL_MODULES_REPLAY_NO_A5' and
         vertical['a5_new_starts'] == 0 and vertical['rust_gate'] == 'DENY_ONLY' and
         vertical['p8_operational'] == 'NO-GO', 'R384_VERTICAL_REPLAY_SCOPE')
    need(shadow['a5_local_benign_starts'] == 1 and
         shadow['a5_local_benign_outcome'] == 'BENIGN_EXIT_ZERO' and
         shadow['a6_classification'] == 'ND' and shadow['a7_confirmed_rf'] is None and
         shadow['a9_new_generation_published'] is False and
         shadow['physical_observation_attested'] is False and
         shadow['operational_dispatch'] is False, 'R384_SHADOW_SCOPE')
    return seal({'schema': SCHEMA, 'scope': 'TWO_DISTINCT_NON_OPERATIONAL_DEV_TRACKS',
        'r383_sha256': expected, 'archive': archived, 'profile_reviews': model[3],
        'native_a4_no_candidates': model[4], 'native_benign_vertical': vertical,
        'native_benign_shadow': shadow, 'receipt_profiles': 3, 'historical_checks': 39,
        'native_references_verified': 21, 'native_case_attempts_from_receipts': 0,
        'historical_receipts_are_benign_inputs': False, 'operational_dispatch': False,
        'new_physical_protocol_executions': 0, 'a6': 'ND', 'confirmed_rf': None,
        'a9': 'NOT_PUBLISHED', 'formal_pilots_admitted': 0, 'experimental_admitted': 0,
        'p7': 'DRAFT_NOT_FROZEN', 'p8': 'NO-GO'})


def execute(source_root, expected, workspace, probe, probe_pin, *, verify_only=False, expected_result=None):
    need(os.geteuid() != 0, 'ROOT_FORBIDDEN')
    os.umask(0o077)
    workspace = source.private_directory(workspace)
    source_root = source.private_directory(source_root)
    need(workspace != source_root and workspace not in source_root.parents and
         source_root not in workspace.parents, 'R384_ROOT_OVERLAP')
    # The caller must supply an independent R383 pin; no directory discovery.
    model = build(read_source(source_root, expected), expected)
    target = workspace / 'r384-report.json'
    if verify_only:
        previous = source.parse(read_file(target, source.LIMIT))
        source.sealed(previous, expected_result)
        need(previous['schema'] == SCHEMA and previous['r383_sha256'] == expected,
             'R384_REPORT_SOURCE_MISMATCH')
        snapshot = previous['archive']['snapshot_sha256']
    else:
        need(not any(workspace.iterdir()), 'R384_FRESH_WORKSPACE_REQUIRED')
        snapshot = None
    scenario = read_fixed_scenario(ROOT.resolve(strict=True))
    diag = DIAG.resolve(strict=True)
    # Check the native Python/Rust deny contract before writing analytical data.
    r88_vertical.rust_deny_probe(probe, probe_pin, diag)
    archived = archive_model(workspace / 'analytical-archive', model,
                             create=not verify_only, snapshot=snapshot)
    durable, benign = workspace / 'durable', workspace / 'benign'
    if not verify_only:
        started = r88_vertical.run_vertical_once(durable, benign, scenario, probe, probe_pin, diag)
        need(started['status'] == 'PASS_ONE_LOCAL_BENIGN_INTEGRATED' and
             started['a5_new_starts'] == 1, 'R384_LOCAL_START_UNCERTAIN')
        vertical_pin = started['sha256']
    else:
        vertical_pin = previous['native_benign_vertical']['sha256']
    vertical = r88_vertical.verify_vertical(durable, benign, scenario, probe, probe_pin,
                                             diag, expected_sha256=vertical_pin)
    shadow = source.parse(read_file(benign / r88_vertical.FILE, source.LIMIT))['shadow']
    report = assemble(expected, model, archived, vertical, shadow)
    if verify_only:
        need(canonical(previous) == canonical(report), 'R384_COMPLETE_REPLAY_MISMATCH')
    else:
        write_new(target, canonical(report))
    return report


def render(report):
    shadow = report['native_benign_shadow']
    lines = ['ARDREC / R384 / CICLO NATIVO DEV',
             'TRACK_1=REAL_HISTORICAL_RECEIPTS', 'RECEIPT_PROFILES=3/3',
             'HISTORICAL_CHECKS=39/39', 'NATIVE_REFERENCES=21/21',
             'TRACK_2=SEPARATE_SYNTHETIC_BENIGN_SESSION',
             'RUST_GATE=' + report['native_benign_vertical']['rust_gate'],
             'A1_NATIVE_DECISIONS=' + str(len(shadow['a1_decisions'])),
             'A2_CONFIG=' + shadow['configuration_sha256'],
             'A3_OPERATIONAL=' + shadow['a3_operational_guard'],
             'A4_HYPOTHETICAL=' + str(shadow['a4_shadow_selection']),
             'A5_LOCAL_BENIGN=' + shadow['a5_local_benign_outcome'],
             'A5_HISTORICAL_BENIGN_STARTS=1', 'A5_REPLAY_NEW_STARTS=0',
             'A6=ND', 'A7_HYPOTHETICAL_RF=' + shadow['a7_hypothetical_rf'],
             'CONFIRMED_RF=NULL', 'A8=' + shadow['a8_original_stop'],
             'A9_DEV_GENERATION=' + str(shadow['a9_structural_generation']),
             'A9=NOT_PUBLISHED', 'A10_DASHBOARD=' + shadow['a10_dashboard'],
             'P8=NO-GO', 'REPORT_SHA256=' + report['sha256']]
    return '\n'.join(lines) + '\n'


def main(argv=None):
    argv = sys.argv[1:] if argv is None else list(argv)
    if argv[:1] == ['retained-review']:
        from ardrec.coordination.retained_dev_review import main as retained_main
        return retained_main(argv[1:])
    if argv[:1] == ['dev-semantics']:
        from ardrec.coordination.r392_dev_review import main as semantics_main
        return semantics_main(argv[1:])
    if argv[:1] == ['prospective-capture']:
        from ardrec.coordination.r391_dev_capture import main as capture_main
        return capture_main(argv[1:])
    if argv[:1] == ['model-campaign']:
        from ardrec.coordination.r390_model_campaign import main as model_campaign_main
        return model_campaign_main(argv[1:])
    if argv[:1] == ['session-binding']:
        from ardrec.coordination.r389_session_binding import main as session_main
        return session_main(argv[1:])
    if argv[:1] == ['observability']:
        from ardrec.coordination.r388_dev_view import main as observability_main
        return observability_main(argv[1:])
    if argv[:1] == ['characterize-stored']:
        from ardrec.coordination.r387_identity import main as identity_main
        return identity_main(argv[1:])
    if argv[:1] == ['review-supports']:
        from ardrec.coordination.r386_support_admission import main as support_main
        return support_main(argv[1:])
    if argv[:1] == ['rust-benign']:
        from ardrec.coordination.r385_rust_benign import main as rust_main
        return rust_main(argv[1:])
    parser = argparse.ArgumentParser(description='ARDREC R384 / native DEV cycle (no operational dispatch)')
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--run-local-benign', action='store_true')
    mode.add_argument('--verify-only', action='store_true')
    parser.add_argument('--source', required=True, type=Path)
    parser.add_argument('--source-sha256', required=True)
    parser.add_argument('--workspace', required=True, type=Path)
    parser.add_argument('--rust-probe', required=True, type=Path)
    parser.add_argument('--rust-sha256', required=True)
    parser.add_argument('--expected-result-sha256')
    parser.add_argument('--json', action='store_true')
    args = parser.parse_args(argv)
    if args.verify_only != (args.expected_result_sha256 is not None):
        parser.error('verify-only requires an external result pin; run must not supply one')
    try:
        report = execute(args.source, args.source_sha256, args.workspace, args.rust_probe,
                         args.rust_sha256, verify_only=args.verify_only,
                         expected_result=args.expected_result_sha256)
        if args.json:
            sys.stdout.buffer.write(canonical(report) + b'\n')
        else:
            sys.stdout.write(render(report))
        return 0
    except (ValueError, OSError, RuntimeError, TypeError, KeyError) as exc:
        print('R384_STOP=' + type(exc).__name__ + ':' + str(exc)[:180], file=sys.stderr)
        return 2

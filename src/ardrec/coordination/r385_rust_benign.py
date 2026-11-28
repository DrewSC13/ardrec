"""R385: native Rust fixed benign fixture within the existing durable A5 journal.

No arbitrary command, service, network destination or operational admission.
The source R384 is a continuity anchor, not evidence for this new fixture.
"""
from __future__ import annotations

import argparse
import hashlib
import os
from pathlib import Path
import stat
import subprocess
import sys
import time

from ardrec.analytics.exact_preview import canonical, digest
from ardrec.benign_pipeline import BenignPipeline, _start_ticks
from ardrec.experiments import r382_profile_replay as source
from ardrec.experiments.reference_supports import read_file
from ardrec.coordination.r384_dev_cycle import write_new

SCHEMA = 'ARDREC-R385-RUST-BENIGN-v1'
RUST_SCHEMA = 'ARDREC-R385-RUST-FIXTURE-v1'
RID = 'r385.dev.rust.fixed.ok'
OUT = 'ARDREC_RUST_BENIGN_OK\n'
ERR = 'ARDREC_RUST_BENIGN_TRACE\n'
CAP = 4096
LIMIT = 262144


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def validate_source(doc, pin):
    source.sealed(doc, pin)
    expected = {'schema': 'ARDREC-R384-NATIVE-DEV-CYCLE-v1',
                'scope': 'TWO_DISTINCT_NON_OPERATIONAL_DEV_TRACKS',
                'receipt_profiles': 3, 'historical_checks': 39,
                'native_references_verified': 21,
                'native_case_attempts_from_receipts': 0,
                'historical_receipts_are_benign_inputs': False,
                'operational_dispatch': False, 'new_physical_protocol_executions': 0,
                'a6': 'ND', 'confirmed_rf': None, 'a9': 'NOT_PUBLISHED',
                'formal_pilots_admitted': 0, 'experimental_admitted': 0,
                'p7': 'DRAFT_NOT_FROZEN', 'p8': 'NO-GO'}
    for key, value in expected.items():
        need(type(doc.get(key)) is type(value) and doc[key] == value,
             'R385_SOURCE_SCOPE:' + key)
    need(doc['native_benign_vertical']['rust_gate'] == 'DENY_ONLY'
         and doc['native_benign_vertical']['a5_new_starts'] == 0,
         'R385_SOURCE_VERTICAL')


def private_file(path, limit=LIMIT):
    path = Path(path)
    source.private_directory(path.parent)
    need(path.resolve(strict=True) == path, 'R385_FILE_PATH')
    return read_file(path, limit)


def check_binary(path, pin):
    source.pin(pin)
    data = private_file(path, 100_000_000)
    info = path.stat()
    need(stat.S_IMODE(info.st_mode) == 0o700 and data[:4] == b'\x7fELF'
         and hashlib.sha256(data).hexdigest() == pin, 'R385_BINARY_PIN')


def rust_receipt(raw):
    need(type(raw) is bytes and 0 < len(raw) <= CAP, 'R385_CAPTURE_LIMIT')
    doc = source.parse(raw)
    need(type(doc) is dict and set(doc) == {'schema', 'child_pid', 'child_stdout',
         'child_stderr', 'exit_code', 'leader_reaped', 'p8'}, 'R385_RUST_SCHEMA')
    need(doc['schema'] == RUST_SCHEMA and type(doc['child_pid']) is int
         and doc['child_pid'] > 1 and type(doc['exit_code']) is int
         and doc['exit_code'] == 0 and doc['leader_reaped'] is True
         and doc['child_stdout'] == OUT and doc['child_stderr'] == ERR
         and doc['p8'] == 'NO-GO', 'R385_RUST_RECEIPT')
    return doc


class RustFixturePipeline(BenignPipeline):
    """Only this fixed worker changes; reservation, events and storage are native."""

    def __init__(self, root, probe, probe_pin):
        self.probe = probe
        self.probe_pin = probe_pin
        check_binary(probe, probe_pin)
        super().__init__(root)

    def _bounded_run(self, fixture, deadline_ms, cap, on_spawn):
        need((fixture, deadline_ms, cap) == ('ok', 3000, CAP), 'R385_FIXED_POLICY')
        check_binary(self.probe, self.probe_pin)
        start = time.monotonic_ns()
        with subprocess.Popen([str(self.probe)], cwd=self.root, env={'LC_ALL': 'C'},
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, start_new_session=True,
                              close_fds=True) as proc:
            try:
                ticks = _start_ticks(proc.pid)
                need(type(ticks) is int and ticks > 0, 'R385_SUPERVISOR_IDENTITY')
                # Native durable A5 leader event precedes release of the fixed child.
                on_spawn(proc.pid, ticks)
                stdout, stderr = proc.communicate(b'RUN\n', timeout=10)
                need(proc.returncode == 0 and stderr == b'', 'R385_SUPERVISOR_FAILURE')
                native = rust_receipt(stdout)
                need(native['child_pid'] != proc.pid, 'R385_CHILD_IDENTITY')
                check_binary(self.probe, self.probe_pin)
                result = {'fixture': fixture, 'leader_pid': proc.pid,
                    'leader_start_ticks': ticks, 'leader_returncode': proc.returncode,
                    'duration_ns': time.monotonic_ns() - start, 'deadline_exceeded': False,
                    'deadline_signal_sent': False, 'pidfd_observed': False,
                    'bounded_capture': {name: {'observed_bytes': len(data),
                        'stored_bytes': len(data), 'truncated': False, 'eof_observed': True}
                        for name, data in (('stdout', stdout), ('stderr', stderr))},
                    'capture_complete': True, 'leader_reaped': True,
                    'global_tree_cleanup_proven': False,
                    'cleanup_scope': 'OWNED_LEADER_ONLY_NO_DESCENDANT_CERTIFICATION',
                    'p8_operational': 'NO-GO', 'worker': 'RUST_FIXED_FIXTURE',
                    'rust_probe_sha256': self.probe_pin, 'rust_receipt': native}
                return result, stdout, stderr
            except BaseException:
                if proc.poll() is None:
                    proc.kill()
                    proc.communicate(timeout=5)
                raise


def bind_context(source_pin, probe_pin):
    return {'schema': SCHEMA + '-binding', 'r384_sha256': source.pin(source_pin),
            'rust_probe_sha256': source.pin(probe_pin), 'request_id': RID,
            'scope': 'FIXED_LOCAL_BENIGN_ONLY', 'p8': 'NO-GO'}


def read_journal(root, context):
    # Native verifier checks the event chain, result and both artifact digests.
    source.private_directory(root)
    need((root / 'attempts.sqlite3').is_file() and
         not (root / 'attempts.sqlite3').is_symlink(), 'R385_JOURNAL_MISSING')
    pipe = BenignPipeline(root)
    row, proof = pipe.read(RID), pipe.verify(RID)
    need(row['fixture'] == 'ok' and row['state'] == 'RECORDED_LIMITED'
         and row['start_count'] == 1 and proof['artifacts_verified'] is True
         and proof['request_id'] == RID and proof['p8_operational'] == 'NO-GO',
         'R385_JOURNAL_SCOPE')
    result = row['result']
    need(result['worker'] == 'RUST_FIXED_FIXTURE'
         and result['rust_probe_sha256'] == context['rust_probe_sha256']
         and result['leader_pid'] == row['pid'] and result['leader_start_ticks'] == row['pid_start_ticks']
         and result['outcome'] == 'BENIGN_EXIT_ZERO' and result['capture_complete'] is True
         and result['leader_reaped'] is True and result['global_tree_cleanup_proven'] is False
         and result['leader_returncode'] == 0 and result['p8_operational'] == 'NO-GO',
         'R385_RESULT_SCOPE')
    path = root / 'artifacts' / (hashlib.sha256(RID.encode()).hexdigest() + '.stdout')
    raw = private_file(path, CAP)
    receipt = rust_receipt(raw)
    need(receipt == result['rust_receipt'] and receipt['child_pid'] != row['pid']
         and result['artifacts']['stdout']['sha256'] == hashlib.sha256(raw).hexdigest(),
         'R385_RECEIPT_BINDING')
    doc = {'schema': SCHEMA, 'scope': 'FIXED_LOCAL_BENIGN_ONLY',
        'context': context, 'a5_event_head_sha256': proof['event_head_sha256'],
        'a5_event_count': proof['event_count'], 'historical_start_reservations': 1,
        'supervisor_pid': row['pid'], 'rust_receipt': receipt,
        'rust_stdout_sha256': hashlib.sha256(raw).hexdigest(),
        'native_journal_verified': True, 'native_artifacts_verified': True,
        'external_binary_authority_accredited': False,
        'global_tree_cleanup_proven': False, 'historical_service_receipts_used_as_execution_inputs': False,
        'physical_protocol_executions': 0, 'operational_dispatch': False,
        'a6': 'ND', 'confirmed_rf': None, 'a9': 'NOT_PUBLISHED',
        'formal_pilots_admitted': 0, 'experimental_admitted': 0, 'p8': 'NO-GO'}
    doc['sha256'] = digest(doc)
    return doc


def execute(source_report, source_pin, workspace, probe, probe_pin, *, expected=None):
    need(os.geteuid() != 0, 'ROOT_FORBIDDEN')
    os.umask(0o077)
    workspace = source.private_directory(workspace)
    source_report = Path(source_report)
    probe = Path(probe)
    for path in (source_report, probe):
        need(not path.is_relative_to(workspace) and not workspace.is_relative_to(path.parent),
             'R385_ROOT_OVERLAP')
    validate_source(source.parse(private_file(source_report)), source_pin)
    check_binary(probe, probe_pin)
    context = bind_context(source_pin, probe_pin)
    binding_path, report_path = workspace/'binding.json', workspace/'r385-report.json'
    journal = workspace/'journal'
    if expected is not None:
        old = source.parse(private_file(report_path))
        source.sealed(old, expected)
        need(private_file(binding_path) == canonical(context), 'R385_CONTEXT_MISMATCH')
        rebuilt = read_journal(journal, context)
        need(canonical(old) == canonical(rebuilt), 'R385_REPLAY_MISMATCH')
        return rebuilt
    need(not any(workspace.iterdir()), 'R385_FRESH_WORKSPACE_REQUIRED')
    write_new(binding_path, canonical(context))
    pipe = RustFixturePipeline(journal, probe, probe_pin)
    pipe.submit(RID, 'ok', deadline_ms=3000, output_cap=CAP)
    pipe.accept(RID)
    row = pipe.execute(RID)
    need(row['state'] == 'RECORDED_LIMITED', 'R385_ATTEMPT_UNRESOLVED_NO_RETRY')
    report = read_journal(journal, context)
    write_new(report_path, canonical(report))
    return report


def main(argv=None):
    ap = argparse.ArgumentParser(description='R385 / fixed Rust benign DEV fixture')
    ap.add_argument('--source-report', required=True, type=Path)
    ap.add_argument('--source-sha256', required=True)
    ap.add_argument('--workspace', required=True, type=Path)
    ap.add_argument('--rust-probe', required=True, type=Path)
    ap.add_argument('--rust-sha256', required=True)
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument('--run', action='store_true')
    mode.add_argument('--verify-sha256')
    args = ap.parse_args(argv)
    try:
        report = execute(args.source_report, args.source_sha256, args.workspace,
                         args.rust_probe, args.rust_sha256, expected=args.verify_sha256)
        sys.stdout.buffer.write(canonical(report) + b'\n')
        return 0
    except (OSError, ValueError, RuntimeError, KeyError, TypeError) as exc:
        print('R385_STOP=' + type(exc).__name__ + ':' + str(exc)[:180], file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())

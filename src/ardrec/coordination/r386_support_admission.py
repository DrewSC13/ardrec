"""R386: source-bound fixed benign evidence, no operational A6 promotion.

Review the original bytes of R385's retained supports and a private copy
of its native journal. Never start a worker or map it to a service family.
"""
from __future__ import annotations

import argparse
import hashlib
import os
from pathlib import Path
import stat
import sys

from ardrec.analytics.exact_preview import canonical, digest
from ardrec.experiments import r382_profile_replay as source
from ardrec.experiments.reference_supports import read_file
from ardrec.coordination import r385_rust_benign as worker
from ardrec.coordination.r384_dev_cycle import write_new
from ardrec.rules.kernel import evaluate as rule_evaluate
from ardrec.state import Truth
from ardrec.stopping import ordinary_closure

SCHEMA = 'ARDREC-R386-DEV-SUPPORT-ADMISSION-v1'
DELIVERY_SCHEMA = 'ARDREC-R385-DELIVERY-v1'
DB_LIMIT = 16 * 1024 * 1024
SLUG = hashlib.sha256(worker.RID.encode()).hexdigest()
FILES = ('attempts.sqlite3', 'artifacts/' + SLUG + '.stdout',
         'artifacts/' + SLUG + '.stderr')


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def exact_fields(doc, fields, label):
    for key, value in fields.items():
        need(type(doc.get(key)) is type(value) and doc[key] == value,
             label + ':' + key)


def validate_delivery(doc, pin, report_pin):
    source.sealed(doc, pin)
    exact_fields(doc, {'schema': DELIVERY_SCHEMA, 'status': 'PASS',
        'checkpoint': 'MERGED', 'native_report_sha256': report_pin,
        'native_rust_fixture': 'PASS', 'new_python_tests': 10, 'rust_tests': 1,
        'ci': 'PASS', 'new_physical_protocol_executions': 0, 'a6': 'ND',
        'confirmed_rf': None, 'a9': 'NOT_PUBLISHED', 'formal_pilots_admitted': 0,
        'experimental_admitted': 0, 'p7': 'DRAFT_NOT_FROZEN', 'p8': 'NO-GO'},
        'R386_DELIVERY_SCOPE')
    source.pin(doc['rust_probe_sha256'])


def validate_report(doc, pin, delivery):
    source.sealed(doc, pin)
    exact_fields(doc, {'schema': worker.SCHEMA, 'scope': 'FIXED_LOCAL_BENIGN_ONLY',
        'historical_start_reservations': 1, 'native_journal_verified': True,
        'native_artifacts_verified': True, 'external_binary_authority_accredited': False,
        'global_tree_cleanup_proven': False,
        'historical_service_receipts_used_as_execution_inputs': False,
        'physical_protocol_executions': 0, 'operational_dispatch': False,
        'a6': 'ND', 'confirmed_rf': None, 'a9': 'NOT_PUBLISHED',
        'formal_pilots_admitted': 0, 'experimental_admitted': 0, 'p8': 'NO-GO'},
        'R386_REPORT_SCOPE')
    ctx = doc['context']
    need(ctx == worker.bind_context(ctx['r384_sha256'], delivery['rust_probe_sha256']),
         'R386_CONTEXT')
    source.pin(doc['a5_event_head_sha256'])
    source.pin(doc['rust_stdout_sha256'])
    need(type(doc['supervisor_pid']) is int and doc['supervisor_pid'] > 1,
         'R386_SUPERVISOR_PID')
    return ctx


def read_bytes(path, limit, *, empty=False):
    path = Path(path)
    source.private_directory(path.parent)
    need(path.resolve(strict=True) == path, 'R386_PATH')
    if not empty:
        return read_file(path, limit)
    # R385 stderr is a real empty artifact; R244's reader deliberately
    # rejects empty files. Check metadata and bytes without weakening it.
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        need(stat.S_ISREG(before.st_mode) and before.st_uid == os.geteuid()
             and before.st_nlink == 1 and not before.st_mode & 0o077
             and before.st_size <= limit, 'R386_PRIVATE_SUPPORT')
        raw = os.read(fd, limit + 1)
        after = os.fstat(fd)
        def identity(st):
            return (st.st_dev, st.st_ino, st.st_mode, st.st_uid, st.st_gid,
                    st.st_nlink, st.st_size, st.st_mtime_ns, st.st_ctime_ns)
        need(len(raw) == before.st_size and identity(before) == identity(after)
             == identity(path.stat(follow_symlinks=False)), 'R386_SUPPORT_CHANGED')
        return raw
    finally:
        os.close(fd)


def capture(journal):
    """Only a quiescent closed DB can be copied; never ignore a live WAL."""
    source.private_directory(journal)
    source.private_directory(journal / 'artifacts')
    need({p.name for p in journal.iterdir()} == {'attempts.sqlite3', 'artifacts'},
         'R386_JOURNAL_NOT_QUIESCENT')
    need({p.name for p in (journal/'artifacts').iterdir()} ==
         {SLUG+'.stdout', SLUG+'.stderr'}, 'R386_ARTIFACT_INVENTORY')
    return {name: read_bytes(journal/name, DB_LIMIT if name.endswith('.sqlite3')
            else worker.CAP, empty=name.endswith('.stderr')) for name in FILES}


def review_supports(report, stdout, stderr):
    """Evaluate only the local fixture condition, not an SSH/FTP/SMB fact."""
    need(type(stdout) is bytes and type(stderr) is bytes, 'R386_SUPPORT_TYPE')
    need(sha(stdout) == report['rust_stdout_sha256'], 'R386_STDOUT_PIN')
    need(stderr == b'', 'R386_SUPERVISOR_STDERR')
    receipt = worker.rust_receipt(stdout)
    need(receipt == report['rust_receipt'] and receipt['child_pid'] != report['supervisor_pid'],
         'R386_RECEIPT_BINDING')
    return {'condition_id': 'DEV_RUST_FIXED_FIXTURE_OUTPUT',
            'condition_truth': 'VERDADERO', 'classification': 'LOCAL_FIXTURE_MATCH',
            'supports': [{'role': 'SUPERVISOR_STDOUT', 'sha256': sha(stdout), 'bytes': len(stdout)},
                         {'role': 'SUPERVISOR_STDERR', 'sha256': sha(stderr), 'bytes': len(stderr)}],
            'child_stdout': {'sha256': sha(receipt['child_stdout'].encode('ascii')),
                             'bytes': len(receipt['child_stdout'].encode('ascii'))},
            'child_stderr': {'sha256': sha(receipt['child_stderr'].encode('ascii')),
                             'bytes': len(receipt['child_stderr'].encode('ascii'))},
            'child_streams_are_reported_in_supervisor_receipt': True,
            'independent_child_stream_capture_accredited': False,
            'family_id': None, 'operational_evidence': False}


def assemble(report, delivery_pin, original, local):
    facts = {'fixture_support_match': Truth.VERDADERO,
             'effective_service_identity': Truth.ND,
             'operational_authority': Truth.FALSO,
             'frozen_baseline': Truth.ND}
    result = rule_evaluate({'op':'Y', 'args':[{'op':'CAMPO','nombre':k} for k in facts]},
                           {k:'LOGICO' for k in facts}, facts)
    need(result is Truth.FALSO, 'R386_AUTHORITY_PROMOTED')
    closure = ordinary_closure.evaluate(facts={k:'ND' for k in ordinary_closure.FACTS},
                history=[{'event_id':'R386-LOCAL-SUPPORT', 'projection_sha256':None,
                          'risk':None, 'reset':False}], executions=None, budget=None,
                phase='PREPARADO')
    need(ordinary_closure.verify(closure) and closure['candidate_transition'] is None
         and closure['applied_transition'] is None
         and closure['window']['computable_updates'] == 0, 'R386_CLOSURE_PROMOTED')
    doc = {'schema': SCHEMA, 'scope':'FIXED_LOCAL_SUPPORT_ONLY',
           'r385_delivery_sha256': delivery_pin, 'r385_report_sha256': report['sha256'],
           'event_head_sha256': report['a5_event_head_sha256'],
           'original_journal_objects': {k: {'sha256':sha(v),'bytes':len(v)}
                                         for k,v in original.items()},
           'local_condition': local, 'native_guard_inputs': {k:v.value for k,v in facts.items()},
           'operational_guard': result.value, 'native_closure': closure,
           'local_conditions_verified':1, 'support_bytes_verified':2,
           'historical_protocol_downloads_reverified':0, 'new_worker_starts':0,
           'new_physical_protocol_executions':0, 'operational_dispatch':False,
           'technical_conditions_accredited':0, 'a6':'ND', 'confirmed_rf':None,
           'a9':'NOT_PUBLISHED', 'formal_pilots_admitted':0, 'experimental_admitted':0,
           'p7':'DRAFT_NOT_FROZEN', 'p8':'NO-GO'}
    doc['sha256'] = digest(doc)
    return doc


def run(delivery_root, delivery_pin, report_pin, workspace, *, expected=None):
    need(os.geteuid() != 0, 'ROOT_FORBIDDEN')
    os.umask(0o077)
    root = source.private_directory(delivery_root)
    workspace = source.private_directory(workspace)
    need(root != workspace and root not in workspace.parents and workspace not in root.parents,
         'R386_ROOT_OVERLAP')
    entries = source.manifest(root)
    delivery = source.document(root, entries, 'delivery-report.json')
    validate_delivery(delivery, delivery_pin, report_pin)
    report = source.document(root, entries, 'r385-report.json')
    ctx = validate_report(report, report_pin, delivery)
    probe = root/'probe/r385_benign_supervisor'
    need(entries.get('probe/r385_benign_supervisor') == delivery['rust_probe_sha256'],
         'R386_BINARY_MANIFEST')
    worker.check_binary(probe, delivery['rust_probe_sha256'])
    native = source.private_directory(root/'native-workspace')
    need(read_bytes(native/'r385-report.json', worker.LIMIT) == canonical(report)
         and read_bytes(native/'binding.json', worker.LIMIT) == canonical(ctx), 'R386_NATIVE_BINDING')
    original = capture(native/'journal')
    local = review_supports(report, original[FILES[1]], original[FILES[2]])
    copy = workspace/'journal-copy'
    target = workspace/'r386-report.json'
    if expected is None:
        need(not any(workspace.iterdir()), 'R386_FRESH_WORKSPACE_REQUIRED')
        copy.mkdir(mode=0o700); (copy/'artifacts').mkdir(mode=0o700)
        for name,raw in original.items():
            write_new(copy/name, raw)
    else:
        previous = source.parse(read_bytes(target, worker.LIMIT))
        source.sealed(previous, expected)
        source.private_directory(copy)
        source.private_directory(copy/'artifacts')
        need(all(read_bytes(copy/name, worker.CAP, empty=name.endswith('.stderr')) == original[name]
                 for name in FILES[1:]), 'R386_COPY_SUPPORT_MISMATCH')
    # Native verifier opens SQLite; use ONLY our private copy, never the source.
    rebuilt = worker.read_journal(copy, ctx)
    need(canonical(rebuilt) == canonical(report), 'R386_NATIVE_JOURNAL_REPLAY')
    need(capture(native/'journal') == original, 'R386_SOURCE_CHANGED')
    result = assemble(report, delivery_pin, original, local)
    if expected is None:
        write_new(target, canonical(result))
    else:
        need(canonical(previous) == canonical(result), 'R386_REPLAY_MISMATCH')
    return result


def main(argv=None):
    ap = argparse.ArgumentParser(description='R386 / retained fixed local evidence; no dispatch')
    ap.add_argument('--delivery', type=Path, required=True)
    ap.add_argument('--delivery-sha256', required=True)
    ap.add_argument('--report-sha256', required=True)
    ap.add_argument('--workspace', type=Path, required=True)
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument('--review', action='store_true')
    mode.add_argument('--verify-sha256')
    args = ap.parse_args(argv)
    try:
        report = run(args.delivery,args.delivery_sha256,args.report_sha256,args.workspace,
                     expected=args.verify_sha256)
        sys.stdout.buffer.write(canonical(report)+b'\n')
        return 0
    except (ValueError, OSError, RuntimeError, TypeError, KeyError) as exc:
        print('R386_STOP='+type(exc).__name__+':'+str(exc)[:180], file=sys.stderr)
        return 2

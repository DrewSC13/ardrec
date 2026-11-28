"""R390: bounded local model campaign; no service execution or operational A9.

The only worker action is SHA-256 of caller-pinned synthetic model bytes on stdin.
The three R389 physical DEV sessions are independent and never started here.
"""
from __future__ import annotations

import argparse
from copy import deepcopy
import hashlib
import os
from pathlib import Path
import re
import subprocess
import sys
import time

from ardrec.analytics.exact_preview import canonical, digest
from ardrec.benign_pipeline import BenignPipeline, _start_ticks
from ardrec.coordination import integrated_analytical_cycle as trajectory
from ardrec.coordination.r384_dev_cycle import write_new
from ardrec.coordination.r385_rust_benign import check_binary
from ardrec.coordination.r386_support_admission import read_bytes
from ardrec.evidence import evidence_revision as model
from ardrec.experiments import r382_profile_replay as native
from ardrec.experiments.reference_supports import read_file
from ardrec.rules.kernel import evaluate
from ardrec.selection.greedy_development import select_development, verify_selection
from ardrec.state import Truth

SCHEMA = 'ARDREC-R390-LOCAL-MODEL-CAMPAIGN-v1'
SCOPE = 'SYNTHETIC_LOCAL_MODEL_ONLY'
SERVICES = ('SSH_MODEL', 'FTP_MODEL', 'SMB_MODEL')
MAX_INPUT = 65536
MAX_WORKER = 4096
MAX_GENERATIONS = 8


def require(ok, code):
    if not ok:
        raise ValueError(code)


def seal(doc):
    return dict(doc, sha256=digest(doc))


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def json_file(path, limit=MAX_INPUT):
    native.private_directory(path.parent)
    require(path.resolve(strict=True) == path, 'R390_FILE_PATH')
    raw = read_file(path, limit)
    value = native.parse(raw)
    require(canonical(value) == raw, 'R390_NONCANONICAL_FILE')
    return value


def demo_input():
    """Explicit hypothetical data, unrelated to physical DEV identities."""
    units = []
    for i, sid in enumerate(SERVICES):
        cfg = digest({'scope': SCOPE, 'model_id': sid})
        initial = {'scope': model.SCOPE, 'unit_id': sid,
                   'configuration_sha256': cfg,
                   'baseline': {'exposure': 3, 'probability': 3 + i,
                                'impact': 3, 'context': [3, 3, 3]},
                   'revisions': [], 'selections': []}
        positive = {'unit_id': sid, 'configuration_sha256': cfg,
                    'condition_id': 'C01', 'revision_id': 'R01',
                    'previous_revision_id': None, 'classification': 'POSITIVO_VALIDO',
                    'dimensions': [4, 2, 4, 4],
                    'substitution': {'probability': None, 'impact': None}}
        negative = dict(positive, condition_id='C02', revision_id='R02',
                        classification='NEGATIVO_VALIDO', dimensions=[0, 0, 4, 4],
                        substitution={'probability': 2, 'impact': 2})
        units.append({'service_id': sid, 'sources': [initial,
                      dict(deepcopy(initial), revisions=[positive]),
                      dict(deepcopy(initial), revisions=[positive, negative])]})
    return {'schema': SCHEMA + '-input', 'scope': SCOPE, 'units': units}


def guard(pending, available, operational=False):
    facts = {'pending': Truth.VERDADERO if pending else Truth.FALSO,
             'model_point': Truth.VERDADERO if available else Truth.ND,
             'local_model': Truth.VERDADERO,
             'operational_authority': Truth.FALSO}
    keys = ['pending', 'model_point', 'local_model']
    if operational:
        keys.append('operational_authority')
    return evaluate({'op': 'Y', 'args': [{'op': 'CAMPO', 'nombre': k} for k in keys]},
                    {k: 'LOGICO' for k in facts}, facts)


def prepare(doc, pin):
    """Prevalidate full input, then select incrementally with native A1/A4.

    ND never supplies a zero or makes a case eligible. A blocked trajectory
    retains its unconsumed suffix for explicit review; no hidden resolution.
    """
    require(type(doc) is dict and set(doc) == {'schema', 'scope', 'units'}
            and doc['schema'] == SCHEMA + '-input' and doc['scope'] == SCOPE,
            'R390_INPUT_SCHEMA')
    require(len(canonical(doc)) <= MAX_INPUT and digest(doc) == native.pin(pin),
            'R390_INPUT_PIN')
    rows = doc['units']
    require(type(rows) is list and len(rows) == 3, 'R390_UNITS')
    sources, models, trajectories = {}, {}, {}
    for row in rows:
        require(type(row) is dict and set(row) == {'service_id', 'sources'}, 'R390_ROW')
        sid = row['service_id']
        require(sid in SERVICES and sid not in sources, 'R390_SERVICE')
        seq = row['sources']
        require(type(seq) is list and 1 <= len(seq) <= MAX_GENERATIONS, 'R390_GENERATIONS')
        require(all(type(x) is dict and x.get('unit_id') == sid for x in seq), 'R390_FOREIGN_UNIT')
        native_trace = trajectory.evaluate(seq, digest(seq))
        native_models = [model.evaluate(x) for x in seq]
        for m in native_models:
            require(model.verify(m), 'R390_MODEL_REPLAY')
        sources[sid], models[sid], trajectories[sid] = seq, native_models, native_trace
    require(set(sources) == set(SERVICES), 'R390_UNIT_SET')
    require(len({sources[s][0]['configuration_sha256'] for s in SERVICES}) == 3,
            'R390_CONFIGURATION_COLLISION')
    cursor = dict.fromkeys(SERVICES, 0)
    events = []
    while True:
        candidates = []
        for sid in SERVICES:
            index = cursor[sid]
            m = models[sid][index]
            pending = index + 1 < len(sources[sid])
            available = m['mathematical_point_available']
            g = guard(pending, available)
            require(guard(pending, available, True) is Truth.FALSO, 'R390_GATE_PROMOTED')
            # Unknown values are not candidates at all; never replace ND by 0.
            if not available:
                continue
            candidates.append({'service_id': sid, 'case_id': 'CASE_MODEL_REVIEW',
                'phase': 'PENDIENTE' if pending else 'CERRADO', 'guard': g.value,
                'applicable': pending, 'precedence': 10,
                'initial_risk': m['frozen']['initial_risk'],
                'evidence': m['analysis']['accumulated_evidence'],
                'criticality': m['frozen']['normalized_criticality']})
        selected = select_development(candidates, pin)
        require(verify_selection(selected, candidates), 'R390_SELECTION_REPLAY')
        winner = selected['selected']
        if winner is None:
            break
        sid = winner['service_id']; before = cursor[sid]; after = before + 1
        raw = canonical(sources[sid][after])
        require(0 < len(raw) <= MAX_INPUT, 'R390_PAYLOAD_SIZE')
        require(winner['priority'] == models[sid][before]['analysis']['priority'],
                'R390_PRIORITY_DISAGREEMENT')
        evt = {'ordinal': len(events) + 1, 'service_id': sid,
               'from_generation': before, 'to_generation': after,
               'selection_sha256': selected['sha256'], 'priority': winner['priority'],
               'payload_sha256': sha(raw), 'payload_bytes': len(raw),
               'before_model_sha256': models[sid][before]['sha256'],
               'after_model_sha256': models[sid][after]['sha256'],
               'previous_event_sha256': events[-1]['sha256'] if events else None}
        events.append(seal(evt)); cursor[sid] = after
    summary = []
    for sid in SERVICES:
        idx = cursor[sid]; m = models[sid][idx]; seq = sources[sid][:idx+1]
        t = trajectory.evaluate(seq, digest(seq)); last = t['generations'][-1]
        summary.append({'service_id': sid, 'generations': len(seq),
            'remaining': len(sources[sid]) - len(seq), 'initial_risk': m['frozen']['initial_risk'],
            'model_risk': m['analysis']['recalibrated_risk'],
            'model_pending': m['pending'], 'ordinary_gate': last['ordinary_gate'],
            'window': last['window'], 'trajectory_sha256': t['sha256'],
            'disposition': 'MODEL_REVIEW_BLOCKED' if len(seq) < len(sources[sid])
                           else 'MODEL_INPUT_CONSUMED'})
    return seal({'schema': SCHEMA + '-schedule', 'scope': SCOPE, 'input_sha256': pin,
                 'events': events, 'units': summary, 'operational_dispatch': False,
                 'a6': 'ND', 'confirmed_rf': None, 'a9': 'NOT_PUBLISHED', 'p8': 'NO-GO'})


def payload_for(doc, event):
    row = next(r for r in doc['units'] if r['service_id'] == event['service_id'])
    raw = canonical(row['sources'][event['to_generation']])
    require(sha(raw) == event['payload_sha256'] and len(raw) == event['payload_bytes'], 'R390_PAYLOAD_DRIFT')
    return raw


def worker_output(raw, payload):
    require(0 < len(raw) <= MAX_WORKER, 'R390_WORKER_OUTPUT_SIZE')
    doc = native.parse(raw)
    require(type(doc) is dict and set(doc) == {'schema', 'sha256', 'bytes'}
            and doc['schema'] == 'ARDREC-R390-LOCAL-DIGEST-v1'
            and doc['sha256'] == sha(payload) and type(doc['bytes']) is int
            and doc['bytes'] == len(payload), 'R390_WORKER_RECEIPT')
    return doc


class LocalModelWorker(BenignPipeline):
    """Use the native durable A5 reservation for a local byte computation only."""
    def __init__(self, root, probe, probe_pin, payload):
        self.probe, self.probe_pin, self.payload = probe, probe_pin, payload
        check_binary(probe, probe_pin)
        require(type(payload) is bytes and 0 < len(payload) <= MAX_INPUT, 'R390_PAYLOAD_SIZE')
        super().__init__(root)

    def _bounded_run(self, fixture, deadline_ms, cap, on_spawn):
        require((fixture, deadline_ms, cap) == ('ok', 3000, MAX_WORKER), 'R390_WORKER_POLICY')
        check_binary(self.probe, self.probe_pin)
        started = time.monotonic_ns()
        # Fixed executable; stdin bytes only; no network/paths/commands in the contract.
        with subprocess.Popen([str(self.probe)], cwd=self.root, env={'LC_ALL': 'C'},
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, start_new_session=True, close_fds=True) as proc:
            try:
                ticks = _start_ticks(proc.pid)
                require(type(ticks) is int and ticks > 0, 'R390_WORKER_IDENTITY')
                on_spawn(proc.pid, ticks)
                stdout, stderr = proc.communicate(self.payload, timeout=3)
                require(proc.returncode == 0 and stderr == b'', 'R390_WORKER_FAILURE')
                receipt = worker_output(stdout, self.payload)
                check_binary(self.probe, self.probe_pin)
                result = {'fixture': fixture, 'leader_pid': proc.pid,
                    'leader_start_ticks': ticks, 'leader_returncode': proc.returncode,
                    'duration_ns': time.monotonic_ns() - started, 'deadline_exceeded': False,
                    'deadline_signal_sent': False, 'pidfd_observed': False,
                    'bounded_capture': {k: {'observed_bytes': len(v), 'stored_bytes': len(v),
                        'truncated': False, 'eof_observed': True}
                        for k, v in (('stdout', stdout), ('stderr', stderr))},
                    'capture_complete': True, 'leader_reaped': True,
                    'global_tree_cleanup_proven': False,
                    'cleanup_scope': 'OWNED_LEADER_ONLY_NO_DESCENDANT_CERTIFICATION',
                    'p8_operational': 'NO-GO', 'worker': 'R390_LOCAL_MODEL_DIGEST',
                    'rust_probe_sha256': self.probe_pin, 'worker_receipt': receipt}
                return result, stdout, stderr
            except BaseException:
                if proc.poll() is None:
                    proc.kill(); proc.communicate(timeout=5)
                raise


def request_id(event):
    return 'r390.' + event['sha256'][:48]


def verified_worker(root, event, payload, probe_pin):
    native.private_directory(root)
    require((root / 'attempts.sqlite3').is_file() and not (root / 'attempts.sqlite3').is_symlink(),
            'R390_JOURNAL_MISSING')
    pipe = BenignPipeline(root); rid = request_id(event)
    record = pipe.read(rid); proof = pipe.verify(rid)
    require(record['state'] == 'RECORDED_LIMITED' and record['start_count'] == 1
            and proof['artifacts_verified'] is True and proof['p8_operational'] == 'NO-GO',
            'R390_UNRESOLVED_NO_RETRY')
    result = record['result']; slug = sha(rid.encode('ascii'))
    raw = read_bytes(root / 'artifacts' / (slug + '.stdout'), MAX_WORKER)
    stderr = read_bytes(root / 'artifacts' / (slug + '.stderr'), MAX_WORKER, empty=True)
    receipt = worker_output(raw, payload)
    require(result['worker'] == 'R390_LOCAL_MODEL_DIGEST' and result['rust_probe_sha256'] == probe_pin
            and result['worker_receipt'] == receipt and result['outcome'] == 'BENIGN_EXIT_ZERO'
            and result['capture_complete'] is True and result['leader_reaped'] is True
            and result['global_tree_cleanup_proven'] is False and stderr == b'', 'R390_JOURNAL_BINDING')
    return {'event_sha256': event['sha256'], 'request_id': rid, 'reservation_count': 1,
            'native_event_head_sha256': proof['event_head_sha256'], 'stdout_sha256': sha(raw),
            'stderr_sha256': sha(stderr), 'payload_sha256': receipt['sha256'],
            'payload_bytes': receipt['bytes'], 'scope': 'LOCAL_MODEL_BYTES_ONLY'}


def run_or_verify(doc, pin, root, probe_pin, *, probe=None, expected=None):
    native.pin(probe_pin)
    root = native.private_directory(root)
    schedule = prepare(doc, pin)
    if expected is None:
        require(probe is not None and not any(root.iterdir()), 'R390_FRESH_WORKSPACE_REQUIRED')
        require(not probe.is_relative_to(root), 'R390_PROBE_ROOT_OVERLAP')
        check_binary(probe, probe_pin)
        write_new(root / 'input.json', canonical(doc))
        write_new(root / 'schedule.json', canonical(schedule))
    else:
        native.pin(expected)
        old = json_file(root / 'report.json', 262144); native.sealed(old, expected)
        require(json_file(root / 'input.json') == doc and json_file(root / 'schedule.json', 262144) == schedule,
                'R390_REPLAY_SOURCE')
    workers = []
    for event in schedule['events']:
        ordinal = event['ordinal']; raw = payload_for(doc, event)
        part = root / ('event-%02d' % ordinal); journal = part / 'journal'
        if expected is None:
            part.mkdir(mode=0o700); write_new(part / 'payload.json', raw)
            pipeline = LocalModelWorker(journal, probe, probe_pin, raw)
            rid = request_id(event)
            pipeline.submit(rid, 'ok', deadline_ms=3000, output_cap=MAX_WORKER)
            pipeline.accept(rid); pipeline.execute(rid)
        else:
            native.private_directory(part)
            require(read_file(part / 'payload.json', MAX_INPUT) == raw, 'R390_REPLAY_PAYLOAD')
        workers.append(verified_worker(journal, event, raw, probe_pin))
        if expected is None:
            print('R390_LOCAL_EVENTS=%d/%d' % (ordinal, len(schedule['events'])), file=sys.stderr, flush=True)
    receipts = {}
    for unit in schedule['units']:
        sid = unit['service_id']; count = unit['generations']
        seq = next(r['sources'][:count] for r in doc['units'] if r['service_id'] == sid)
        path = root / ('archive-' + sid); receipt_path = root / ('receipt-' + sid + '.json')
        if expected is None:
            rec = trajectory.persist(path, seq, digest(seq)); write_new(receipt_path, canonical(rec))
        else:
            rec = json_file(receipt_path)
        require(rec['trajectory_sha256'] == unit['trajectory_sha256']
                and trajectory.verify_archive(path, rec, seq, digest(seq), rec['sha256']), 'R390_ARCHIVE_REPLAY')
        receipts[sid] = rec
    report = seal({'schema': SCHEMA, 'scope': SCOPE, 'input_sha256': pin,
                   'schedule_sha256': schedule['sha256'], 'rust_probe_sha256': probe_pin,
                   'units': schedule['units'], 'events': schedule['events'], 'workers': workers,
                   'archives': receipts, 'local_model_reservations': len(workers),
                   'physical_protocol_executions': 0, 'r389_sessions_started': 0,
                   'operational_dispatch': False, 'a6': 'ND', 'confirmed_rf': None,
                   'a9': 'NOT_PUBLISHED', 'formal_pilots_admitted': 0, 'experimental_admitted': 0,
                   'p7': 'DRAFT_NOT_FROZEN', 'p8': 'NO-GO'})
    if expected is None:
        write_new(root / 'report.json', canonical(report))
    else:
        require(canonical(old) == canonical(report), 'R390_REPLAY_MISMATCH')
    return report


def render(report):
    lines = ['ARDREC / R390 / MODELO LOCAL (NO OPERACIONAL)',
             'SERVICIO       GEN  PEND  R0       Rf MODELO     ESTADO']
    for row in report['units']:
        lines.append(f"{row['service_id']:14} {row['generations']:3} {row['remaining']:5} "
                     f"{row['initial_risk']:8} {str(row['model_risk'] or 'ND'):13} {row['disposition']}")
    lines.extend(['A1 guardas nativas | A2 magnitudes congeladas | A3 control modelo',
                  'A4 seleccion exacta | A5 reserva Rust local | A6 revision de modelo',
                  'A7 riesgo hipotetico | A8 ventana y parada no aplicada',
                  'A9 archivo analitico recuperable | A10 coordinacion local',
                  f"LOCAL_MODEL_RESERVATIONS={report['local_model_reservations']}",
                  'A6_OPERACIONAL=ND | RF_CONFIRMADO=NULL | A9=NOT_PUBLISHED | P8=NO-GO',
                  'REPORT_SHA256=' + report['sha256']])
    return '\n'.join(lines) + '\n'


def main(argv=None):
    ap = argparse.ArgumentParser(description='R390 / local synthetic analytical campaign')
    ap.add_argument('--workspace', type=Path, required=True)
    ap.add_argument('--input', type=Path, required=True)
    ap.add_argument('--input-sha256', required=True)
    ap.add_argument('--rust-sha256', required=True)
    ap.add_argument('--rust-probe', type=Path)
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument('--run-local-model', action='store_true')
    mode.add_argument('--verify-sha256')
    ap.add_argument('--texto', action='store_true')
    a = ap.parse_args(argv)
    try:
        require(os.geteuid() != 0, 'ROOT_FORBIDDEN'); os.umask(0o077)
        require(a.run_local_model == (a.rust_probe is not None), 'R390_MODE_ARGS')
        doc = json_file(a.input)
        report = run_or_verify(doc, a.input_sha256, a.workspace, a.rust_sha256,
                               probe=a.rust_probe, expected=a.verify_sha256)
        if a.texto:
            sys.stdout.write(render(report))
        else:
            sys.stdout.buffer.write(canonical(report) + b'\n')
        return 0
    except (OSError, ValueError, RuntimeError, KeyError, TypeError, StopIteration) as exc:
        code = str(exc)
        print('R390_STOP=' + (code if re.fullmatch(r'[A-Z0-9_]+', code) else type(exc).__name__), file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())

"""CP36 session coordination: native preparation, admission, reports and R36.2.
ES: sesión DEV de preparación efectiva no autorizante. EN: non-authorizing DEV session.
No VM start, network mutation, client dispatch, or A9 write is implemented here.
"""
from __future__ import annotations

import argparse
from copy import deepcopy
from datetime import datetime, timezone
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
from threading import Event, Lock, Thread
import time
import traceback
from uuid import UUID

from ardrec.coordination import d05c_prepared_view as prepared
from ardrec.coordination import d05c_native_gate as native_gate
from ardrec.coordination import d05c_scope_contract as scope
from ardrec.coordination import native_dev_event_journal as journal
from ardrec.coordination.native_dev_query import private_dir, read_private
from ardrec.experiments.r382_profile_replay import parse
from ardrec.analytics.exact_preview import canonical, digest

AGENDA = ('ssh', 'ftp', 'smb')
ROLES = (*AGENDA, 'runner')
GENERATION = '4992f66530fb'
BASE = Path('/home/cicada/Development/GitHub/ardrec-patches/DEV-CIERRE-INTEGRAL-20261206')
PINS = dict(configuration_sha256='bb770c3aa87a5139171a0381ac73f109cad4f1bfcc16687f7724d07e85c0f30b',
            catalog_sha256='522a98ffd250f307c25aac536a8d93abf535c1339a4929d7f040f9086e3051d1',
            binding_sha256='ca19bb1c78fd7554e5777cf086dc14ab59fd97290f9948782a9864ce09f57653')
VIEW = '4962113d0c3e085decfb5c8a2f29448c7ef0ac5956f2b280c552a2fc5bb6eee8'
SCOPE = '44dc1f36fbba2772a45e81427485339b1385952064e5ca424b78a004bc2bafd8'
GATE = 'a1de81533e9ea6767ebcd11dbeca318fad03619ef3c59177b17b81751cc4ba34'
POLICY = '6681dc53ab495240cfd86c03768eca677f54c57d47115355bd1ad2e5ae75a607'
REVIEW = 'f2adc2f6b5206cfb13eab6b3a17015519601a4b37b2733d00d8b001ec0f05087'
BLOCKERS = ('NO_EFFECTIVE_SCOPE_GRANT', 'NO_EFFECTIVE_RUNTIME_POLICY',
            'NO_ACCREDITED_PHYSICAL_ISOLATION', 'DENY_BOTH_INCOMPATIBLE_WITH_PROTOCOL_READ',
            'NO_EFFECTIVE_CHARACTERIZATION', 'NO_ACCREDITED_NATIVE_DURABLE_DISPATCH_ROUTE')
SCHEMA = 'ardrec-cp36-session-projection-v1'
HEX = re.compile(r'[0-9a-f]{64}\Z')


def need(ok, code):
    if not ok:
        raise ValueError(code)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def utc():
    return datetime.now(timezone.utc).isoformat()


def source_entry(root, name):
    """Read exact manifest entry; local consistency, not independent signature."""
    root = private_dir(root)
    manifest = read_private(root / 'SHA256SUMS', 2 * 1024 * 1024)
    entries = {}
    for line in manifest.decode('ascii').splitlines():
        pin, sep, path = line.partition('  ')
        need(sep and HEX.fullmatch(pin) and path not in entries and
             re.fullmatch(r'[A-Za-z0-9_.\-/]+', path) and
             not Path(path).is_absolute() and all(p not in ('.', '..') for p in path.split('/')),
             'SOURCE_MANIFEST_FORMAT')
        entries[path] = pin
    need(name in entries, 'SOURCE_MANIFEST_ENTRY:' + name)
    raw = read_private(root / name, 4 * 1024 * 1024)
    need(sha(raw) == entries[name], 'SOURCE_RAW_PIN:' + name)
    return parse(raw), sha(raw)


def sealed_entry(root, name, pin):
    doc, raw_pin = source_entry(root, name)
    need(scope.sealed(doc)['sha256'] == pin, 'SOURCE_LOGICAL_PIN:' + name)
    return doc, raw_pin


def topology(doc, gate):
    """Join prospective domains to native case identities, never by guessing names."""
    need(doc['schema'] == 'ardrec-cp36-native-topology-binding-v1' and
         doc['session'] == GENERATION and doc['run_rc'] == 0 and
         doc['scope'] == 'INACTIVE_CONTRACTS_ONLY' and
         doc['status'] == 'NATIVE_CASES_BOUND_QUARANTINE_CONTRACTS_INACTIVE', 'TOPOLOGY_SCOPE')
    need(all(doc[k] is False for k in ('operational_authority', 'dispatch_allowed',
                                      'physical_isolation_accredited', 'runtime_policy_approved')),
         'TOPOLOGY_BOUNDARY')
    pairs = doc['pairs']
    need([p['protocol'] for p in pairs] == list(AGENDA), 'TOPOLOGY_AGENDA')
    native = {s['protocol']: s['identity'] for s in gate['services']}
    roles = {}
    for row in pairs:
        p = row['protocol']
        need(row['native']['identity'] == native[p] and row['activation_allowed'] is False and
             row['observations_allowed'] == 0 and row['restoration_required'] is True and
             row['topology']['link_state'] == 'down' and row['topology']['activation_permitted'] is False and
             set(row['domains']) == {'runner', p}, 'TOPOLOGY_CASE:' + p)
        for role, d in row['domains'].items():
            uid = str(UUID(d['uuid']))
            need(uid == d['uuid'] and re.fullmatch(r'[A-Za-z0-9_.-]{1,128}', d['name']), 'DOMAIN_IDENTITY')
            identity = {'uuid': uid, 'name': d['name']}
            need(role not in roles or roles[role] == identity, 'RUNNER_IDENTITY_DRIFT')
            roles[role] = identity
    need(set(roles) == set(ROLES) and len({r['uuid'] for r in roles.values()}) == 4 and
         len({r['name'] for r in roles.values()}) == 4, 'DOMAIN_REUSE')
    return roles


class Sources:
    def __init__(self, base=BASE):
        self.inc = base / 'increments'
        self.c5 = self.inc / 'CII-DEV-0071-D05-C5-R02-RECOVERY-20261209T124804837881Z-jhzccjs0' / 'native'

    def view(self):
        view = prepared.load(self.c5, **PINS)
        need(view['sha256'] == VIEW, 'VIEW_PIN')
        return view

    def admission(self, view):
        c, cp = sealed_entry(self.inc / 'CII-DEV-0071-D05-C7-SCOPE-CONTRACT-20261209T130531916725Z-yfy9xh04', 'scope-contract.json', SCOPE)
        c10 = self.inc / 'CII-DEV-0071-D05-C10-RUNTIME-POLICY-20261209T132513909876Z-pidu4w3k'
        policy, pp = sealed_entry(c10, 'runtime-policy.json', POLICY)
        review, rp = sealed_entry(c10, 'policy-operator-review.json', REVIEW)
        need(policy['contract_sha256'] == SCOPE and review['policy_sha256'] == POLICY and
             all(x['operational_authority'] is False and x['dispatch_allowed'] is False and
                 x['granted_observations'] == 0 for x in (c, policy, review)), 'POLICY_NO_GRANT')
        state = parse(read_private(self.c5 / 'state-preview.json', 2 * 1024 * 1024))
        gate = native_gate.review(contract=c, contract_pin=SCOPE, view=view, view_pin=VIEW, state_doc=state)
        need(gate['sha256'] == GATE, 'NATIVE_GATE_PIN')
        b, bp = source_entry(self.inc / 'CII-DEV-0079-NATIVE-TOPOLOGY-ccj217_a', 'native-topology-binding.json')
        roles = topology(b, gate)
        g, gp = source_entry(self.inc / 'CII-DEV-0085-GUARDIAN-s4hi5928', 'guardian-receipt.json')
        need(g['schema'] == 'ardrec-cp36-independent-deny-v1' and g['run_rc'] == 0 and
             g['status'] == 'INDEPENDENT_DENY_TIMER_CREATION_AND_READBACK_OBSERVED' and
             g['operational_authority'] is False and g['physical_isolation_accredited'] is False and
             g['plan']['table'] == 'ardrec_cp36_q_' + GENERATION and
             g['backup']['table'] == 'ardrec_cp36_g_' + GENERATION, 'GUARDIAN_RETAINED_BOUNDARY')
        return gate, roles, {'scope_raw': cp, 'policy_raw': pp, 'review_raw': rp,
                             'topology_raw': bp, 'guardian_raw': gp,
                             'topology_guardian_pin_type': 'LOCAL_MANIFEST_NOT_INDEPENDENT_SIGNATURE'}


def readonly(args):
    """Only fixed invocations of local inventory clients; no shell or sudo."""
    result = subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, timeout=2, check=False,
                            env={**os.environ, 'LC_ALL': 'C', 'LANG': 'C'})
    need(result.returncode == 0 and len(result.stdout) <= 1024 * 1024, 'HOST_READBACK_RC:' + str(result.returncode))
    return result.stdout.decode('ascii').strip()


def observe(roles):
    states = dict.fromkeys(ROLES, 'ND')
    timers = {}
    errors = []
    vir = ['/usr/bin/virsh', '--readonly', '--connect', 'qemu:///system']
    try:
        present = {str(UUID(x)) for x in readonly(vir + ['list', '--all', '--uuid']).splitlines() if x}
        for role in ROLES:
            uid = roles[role]['uuid']
            if uid not in present:
                states[role] = 'NOT_LISTED'
                continue
            try:
                name = readonly(vir + ['domname', uid])
                need(name == roles[role]['name'], 'DOMAIN_NAME_MISMATCH')
                state = readonly(vir + ['domstate', uid])
                from ardrec.coordination.d05c_host_observation import STATES
                need(state in STATES, 'DOMAIN_STATE_UNKNOWN')
                states[role] = state
            except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
                errors.append(role + ':' + type(exc).__name__)
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        errors.append('libvirt:' + type(exc).__name__)
    for unit in ('ardrec-r353-r342-deny.timer', 'ardrec-cp36-deny-' + GENERATION + '.timer'):
        try:
            value = readonly(['/usr/bin/systemctl', 'show', '--no-pager', '--property=ActiveState', '--value', unit])
            need(value in ('active', 'inactive', 'failed', 'activating', 'deactivating', 'reloading', 'maintenance'), 'TIMER_STATE')
            timers[unit] = value
        except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
            timers[unit] = 'ND'; errors.append(unit + ':' + type(exc).__name__)
    return {'sampled_utc': utc(), 'monotonic_ns': time.monotonic_ns(), 'roles': states,
            'timers': timers, 'errors': errors, 'isolation': 'ND_NOT_TESTED',
            'denial_tables': 'RETAINED_0085_NOT_CURRENT_PACKET_PROOF'}


def write(root, name, value):
    fd = journal._directory(root)
    try:
        journal._atomic(fd, name, canonical(value), replace=False)
    finally:
        os.close(fd)
    return sha(canonical(value))


def error_info(exc):
    frame = traceback.extract_tb(exc.__traceback__)[-1]
    # No exception payload, arguments, paths, or secrets in UI/report.
    code = str(exc) if isinstance(exc, ValueError) and re.fullmatch(r'[A-Z0-9_:.\-]{1,100}', str(exc)) else type(exc).__name__
    return {'type': type(exc).__name__, 'module': Path(frame.filename).name, 'line': frame.lineno, 'code': code}


def boundary():
    return {'operational_authority': False, 'dispatch_allowed': False, 'new_vm_starts': 0,
            'new_networks_started': 0, 'a5_new_reservations': 0, 'physical_observations': 0,
            'a6': 'ND', 'confirmed_rf': None, 'a9': 'NOT_PUBLISHED', 'p8': 'NO-GO',
            'exp': 0, 'pilot': 0, 'remote_writes': 0}


def case_reports(session, view, gate, host):
    rows = {r['protocol']: r for r in gate['services']}
    out = []
    for r in view['services']:
        p = r['protocol'].lower(); g = rows[p]
        out.append({'schema': SCHEMA + '-case', 'session': session, 'protocol': p,
                    'view_sha256': view['sha256'], 'gate_sha256': gate['sha256'],
                    'formal_state': r['phase'], 'vm_state_observed': host['roles'][p],
                    'agenda_status': 'HELD_NO_AUTHORITY', 'restoration': 'NOT_APPLICABLE_NO_MUTATION',
                    'algorithms': {'A1': {'scope': 'REPLAY_PREPARATION', 'table': r['a1_table'], 'evaluations': r['a1_evaluations']},
                                   'A2': {'scope': 'DECLARED_NOT_EFFECTIVE', 'r0': r['initial_risk'], 'cn': r['normalized_criticality']},
                                   'A3': {'scope': 'NATIVE_RETAINED_REFUSAL', 'facts': g['facts'], 'decision': g['decision']},
                                   'A4': {'scope': 'NATIVE_RETAINED_REFUSAL', 'eligible_count': gate['selection']['eligible_count']},
                                   'A5': {'scope': 'NATIVE_RETAINED_REFUSAL', 'reason': gate['a5_native_refusal'], 'durable_reservation': False},
                                   'A6': {'scope': 'ND_NO_RECEIPT'}, 'A7': {'scope': 'ND_NO_ADMITTED_EVIDENCE'},
                                   'A8': {'scope': 'NO_OPERATIONAL_TRANSITION'}, 'A9': {'scope': 'NOT_PUBLISHED'},
                                   'A10': {'scope': 'SESSION_PROJECTION_NOT_OPERATIONAL_CYCLE'}}, **boundary()})
    return out


class SessionMonitor:
    """One worker, native journal, immutable per-case reports; TUI only consumes."""
    session_projection = True

    def __init__(self, root, view, sources=None, sampler=observe, period=5, replay=None):
        self.root = root; self.view = view; self.sources = sources; self.sampler = sampler
        self.period = period; self.replay = replay; self.stop = Event(); self.lock = Lock(); self.thread = None
        self.state = {'status': 'REPLAY' if replay else 'INITIALIZING', 'events': [], 'host': None,
                      'report': replay, 'error': None, 'roles': None}
        self.frame = deepcopy(self.state)
        self.updated = None

    def update(self, **fields):
        with self.lock:
            self.state.update(fields)
            if 'host' in fields: self.updated = time.monotonic()

    def refresh(self):
        with self.lock:
            self.frame = deepcopy(self.state); updated = self.updated
        if not self.replay and updated is not None and time.monotonic() - updated > 35:
            self.frame['host'] = None

    def event(self, kind, data):
        journal.append(self.root / 'journal', kind, data)
        self.update(events=journal.read_events(self.root / 'journal'))

    def work(self):
        try:
            for row in self.view['services']:
                if self.stop.is_set(): return
                self.event('RETAINED_PREPARATION', {'protocol': row['protocol'].lower(),
                           'r0': row['initial_risk'], 'cn': row['normalized_criticality'], 'source_sha256': self.view['sha256']})
            self.update(status='NATIVE_ADMISSION')
            gate, roles, pins = self.sources.admission(self.view)
            for row in gate['services']:
                self.event('REQUEST_REVIEW', {'protocol': row['protocol'], 'guard': row['decision']['combined_guard'],
                           'status': 'BLOCKED_RUNTIME_PRECONDITIONS', 'source_sha256': gate['sha256']})
            self.update(status='HOST_OBSERVATION', roles=roles)
            host = self.sampler(roles)
            self.update(host=host)
            reports = case_reports(self.root.name, self.view, gate, host)
            manifest = {'prepared.json': sha(read_private(self.root / 'prepared.json')),
                        'journal/events.json': sha(read_private(self.root / 'journal' / 'events.json'))}
            manifest['native-gate.json'] = write(self.root, 'native-gate.json', gate)
            for r in reports:
                name = r['protocol'] + '.json'; manifest[name] = write(self.root, name, r)
            result = {'schema': SCHEMA, 'session': self.root.name, 'status': 'BLOCKED_RUNTIME_PRECONDITIONS',
                      'scope': 'REPLAY_PREPARATION_AND_LIVE_LOCAL_INVENTORY', 'created_utc': utc(),
                      'view_sha256': self.view['sha256'], 'gate_sha256': gate['sha256'],
                      'source_pins': pins, 'source_roles': roles, 'initial_host_sample': host,
                      'agenda': list(AGENDA), 'blockers': list(BLOCKERS), 'manifest': manifest,
                      'historical_attempts_preserved': True, 'historical_attempts_reported_at_cp36': 3,
                      'cases': reports, 'acceptance': 'PARTIAL_NOT_PHYSICAL', **boundary()}
            result['sha256'] = digest(result)
            raw_pin = write(self.root, 'session-report.json', result)
            self.update(status='BLOCKED_RUNTIME_PRECONDITIONS', report=result, report_raw_sha256=raw_pin)
            while not self.stop.wait(self.period):
                self.update(host=self.sampler(roles))
        except Exception as exc:
            err = error_info(exc)
            self.update(status='ERROR', error=err)
            try: write(self.root, 'failure.json', {'session': self.root.name, 'error': err, **boundary()})
            except (OSError, ValueError): pass

    def start(self):
        if self.replay is not None:
            self.update(events=journal.read_events(self.root / 'journal'))
            return
        need(self.thread is None, 'SESSION_ALREADY_STARTED')
        self.thread = Thread(target=self.work, name='ardrec-cp36-session', daemon=False)
        self.thread.start()

    def close(self):
        self.stop.set()
        if self.thread is not None: self.thread.join()
        if self.replay is None and self.state['report'] is None:
            rows = journal.read_events(self.root / 'journal')
            result = {'session': self.root.name, 'status': 'INCOMPLETE_NO_REPORT',
                      'reason': self.state['status'], 'error': self.state['error'],
                      'view_sha256': self.view['sha256'], 'journal_head': rows[-1]['sha256'] if rows else journal.ZERO,
                      'event_count': len(rows), **boundary()}
            pin = write(self.root, 'session-partial.json', result)
            self.update(status='INCOMPLETE_NO_REPORT', partial_raw_sha256=pin)

    def summary(self): return self.frame['status']

    def role_status(self, role):
        h = self.frame['host']
        if self.replay: h = self.replay.get('initial_host_sample')
        return h['roles'][role].upper() if h else 'ND'

    def lines(self):
        s = self.frame
        lines = ['SESION: ' + self.root.name, 'ESTADO: ' + s['status'],
                 'Agenda: SSH -> FTP -> SMB (retenida; sin despacho)',
                 'Inventario local actual; no acredita aislamiento.',
                 'NOT_LISTED: UUID ausente del inventario; 0079 solo genero contratos inactivos.']
        if self.replay: lines[3] = 'REPLAY: inventario registrado, no muestreo actual.'
        h = self.replay.get('initial_host_sample') if self.replay else s['host']
        if h: lines += [json.dumps(h, sort_keys=True, ensure_ascii=True)]
        for e in s['events']:
            lines += [f"{e['seq']:04d} | {e['observed_utc']} | {e['kind']}", json.dumps(e['data'], sort_keys=True)]
        if s['error']: lines.append(json.dumps(s['error']))
        return lines + ['A6=ND | RF=ND | A9=NOT_PUBLISHED | P8=NO-GO']

    def report_lines(self):
        report = self.frame['report']
        if report is None: return ['REPORTE: ND / ' + self.frame['status']]
        return ['REPORTE PARCIAL / NO ACEPTACION FISICA'] + json.dumps(report, sort_keys=True, indent=2).splitlines()

    def detail_lines(self, selected, protocol, tab):
        """Project one consistent session, without modifying the frozen C5 view."""
        from ardrec.coordination.d05c_host_observation import detail
        p = protocol.lower()
        if tab == 'eventos': return self.lines()
        if tab == 'informe': return self.report_lines()
        report = self.frame['report']
        if report is None:
            return detail(self.view, selected, protocol, tab) + [
                'SESION: ' + self.root.name + ' | PROYECCION PENDIENTE']
        row = next(r for r in report['cases'] if r['protocol'] == p)
        declared = next(r for r in self.view['services'] if r['protocol'].lower() == p)
        algorithms = row['algorithms']
        a = algorithms['A' + str(selected + 1)]
        origin = 'REAPERTURA / DATOS REGISTRADOS' if self.replay is not None else 'SESION DEV / PREPARACION RETENIDA'
        common = [origin + ' / SIN DESPACHO FISICO',
                  'SESION: ' + self.root.name,
                  'VIEW_SHA256=' + self.view['sha256'],
                  'GATE_SHA256=' + report['gate_sha256'],
                  'SERVICIO: ' + p.upper(),
                  'ESTADO FORMAL: ' + row['formal_state'],
                  'ESTADO SESION: ' + report['status']]
        host = report['initial_host_sample'] if self.replay is not None else self.frame['host']
        vm = host['roles'][p] if host else 'ND'
        vm_note = ' (ausente del inventario consultado; contrato inactivo 0079)' if vm == 'NOT_LISTED' else ''
        if tab == 'algoritmo':
            if selected == 2:
                return common + [a['scope'], *[f'{k}: {v}' for k, v in a['facts'].items()],
                                 'A3=' + a['decision']['combined_guard'],
                                 'DESPACHO: NO', 'Fuente: revision nativa C9 retenida, no A3 LIVE.']
            if selected == 1:
                return common + [a['scope'], *[f'{k}: {v}' for k,v in declared['ratings_declared'].items()],
                                 'R0=' + a['r0'], 'CN=' + a['cn'], 'Valoraciones no acreditadas efectivamente.']
            return common + json.dumps(a, sort_keys=True, indent=2).splitlines()
        if tab == 'json':
            payload = {'scope': 'SESSION_PRESENTATION_ONLY', 'session': report['session'],
                       'status': report['status'], 'case': row, 'host_sample': host,
                       'host_sample_scope': 'RECORDED' if self.replay is not None else 'CURRENT_LOCAL_INVENTORY',
                       'retained_preparation': declared, 'source_view_sha256': report['view_sha256'],
                       'native_gate_sha256': report['gate_sha256']}
            return common + json.dumps(payload, sort_keys=True, indent=2).splitlines()
        if tab in ('soportes', 'archivo'):
            return common + ['PROCEDENCIA LOCAL / NO AUTORIDAD',
                             'prepared.json SHA256=' + report['manifest']['prepared.json'],
                             'native-gate.json SHA256=' + report['manifest']['native-gate.json'],
                             p + '.json SHA256=' + report['manifest'][p + '.json'],
                             'journal/events.json SHA256=' + report['manifest']['journal/events.json'],
                             'A6: sin recibo de protocolo; A9: sin publicacion.']
        if tab == 'historial':
            events = [e for e in self.frame['events'] if e['data'].get('protocol') == p]
            return common + [f"{e['seq']:04d} | {e['observed_utc']} | {e['kind']} | {e['sha256']}" for e in events] + ['Eventos de preparacion/admisión, no A5/A6.']
        if tab == 'modelo':
            return common + ['VM: ' + vm + vm_note,
                             'A3=' + algorithms['A3']['decision']['combined_guard'],
                             'A4 elegibles=' + str(algorithms['A4']['eligible_count']),
                             'A5 reserva durable: NO', 'A6=ND', 'Rf=ND', 'A9=NOT_PUBLISHED',
                             'Restauracion: ' + row['restoration']]
        if tab == 'matematica':
            return common + ['R0 declarado = (exposure + probability + impact - 3)/12',
                             'R0=' + algorithms['A2']['r0'], 'CN=' + algorithms['A2']['cn'],
                             'Rf confirmado: ND (sin evidencia admitida).']
        if tab in ('semantica','a1a2'):
            return common + ['VALORACIONES DECLARADAS / NO ACREDITADAS',
                             *[f'{k}: {v}' for k,v in declared['ratings_declared'].items()],
                             'R0=' + algorithms['A2']['r0'], 'CN=' + algorithms['A2']['cn'],
                             'A1 tabla=' + algorithms['A1']['table'],
                             *[f'{k}: {v}' for k,v in algorithms['A1']['evaluations']]]
        return common + ['Vista no definida: ' + tab]


def reopen(root, expected):
    private_dir(root)
    need(HEX.fullmatch(expected) is not None, 'REPLAY_PIN')
    raw = read_private(root / 'session-report.json', 4 * 1024 * 1024)
    need(sha(raw) == expected, 'REPLAY_RAW_PIN')
    r = parse(raw)
    need(canonical(r) == raw and r['schema'] == SCHEMA and r['session'] == root.name and
         r['sha256'] == digest({k: v for k, v in r.items() if k != 'sha256'}) and
         all(r.get(k) == v and type(r.get(k)) is type(v) for k, v in boundary().items()), 'REPLAY_SCOPE')
    need(set(r['manifest']) == {'prepared.json', 'journal/events.json', 'native-gate.json', 'ssh.json', 'ftp.json', 'smb.json'}, 'REPLAY_MANIFEST')
    for name, pin in r['manifest'].items():
        need(sha(read_private(root / name, 4 * 1024 * 1024)) == pin, 'REPLAY_ENTRY:' + name)
    events = journal.read_events(root / 'journal')
    g = parse(read_private(root / 'native-gate.json'))
    need(scope.sealed(g)['sha256'] == r['gate_sha256'] == GATE and g['dispatch_allowed'] is False,
         'REPLAY_GATE')
    need([(e['kind'], e['data']['protocol'], e['data']['source_sha256']) for e in events] ==
         [('RETAINED_PREPARATION', p, VIEW) for p in AGENDA] + [('REQUEST_REVIEW', p, GATE) for p in AGENDA],
         'REPLAY_EVENTS')
    v = parse(read_private(root / 'prepared.json'))
    need(v['sha256'] == r['view_sha256'] == VIEW and digest({k:v[k] for k in v if k != 'sha256'}) == VIEW, 'REPLAY_VIEW')
    need([c['protocol'] for c in r['cases']] == list(AGENDA) and
         all(parse(read_private(root / (c['protocol'] + '.json'))) == c for c in r['cases']), 'REPLAY_CASES')
    return v, r


def session_lock(root):
    private_dir(root)
    fd = os.open(root / 'cp36-session.lock', os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, 0o600)
    try:
        s = os.fstat(fd)
        need(stat.S_ISREG(s.st_mode) and s.st_uid == os.geteuid() and s.st_nlink == 1 and not s.st_mode & 0o077, 'SESSION_LOCK_MODE')
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return fd
    except BaseException:
        os.close(fd); raise


def materialize_prepared_store(parent, sources):
    """Persist exact C5 genesis once, after native retained admission.

    This is not a physical session, an authorized attempt, or a publication.
    A failed/interrupted creation remains on disk for explicit reconciliation.
    """
    from ardrec.persistence import DurableStore, codec
    from ardrec.state import Truth
    parent = private_dir(parent)
    lock = session_lock(parent)
    try:
        view = sources.view()
        gate, _, pins = sources.admission(view)
        need(view['sha256'] == VIEW and gate['sha256'] == GATE and
             gate['dispatch_allowed'] is False and gate['operational_authority'] is False and
             gate['granted_observations'] == 0, 'GENESIS_BOUNDARY')
        raw = read_private(sources.c5 / 'state-preview.json', 2 * 1024 * 1024)
        document = parse(raw)
        expected = view['state_preview_sha256']
        need(canonical(document) == raw and sha(raw) == expected, 'GENESIS_STATE_PIN')
        state = codec.unpack(document)
        need(codec.pack(state) == document, 'GENESIS_STATE_CODEC')
        root = parent / ('CII-DEV-0087-PREPARED-' + view['configuration_sha256'])
        root.mkdir(mode=0o700)  # exclusive: never recreate an uncertain genesis
        fd = journal._directory(parent)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        write(root, 'prepared.json', view)
        write(root, 'native-gate.json', gate)
        with DurableStore.create_prepared(root / 'store', state, expected_state_sha256=expected) as store:
            head = store.head_sha256
            need(store.state == state and store.state.authority is Truth.FALSO and
                 store.recovery_action == 'AWAITING_AUTHORITY', 'GENESIS_NATIVE_STATE')
        with DurableStore.open(root / 'store', record_id=state.confirmed.record_id,
                               configuration_sha256=state.confirmed.configuration_sha256,
                               expected_head=head) as store:
            need(store.state == state and store.head_sha256 == head and not store.state.attempts and
                 store.recovery_action == 'AWAITING_AUTHORITY', 'GENESIS_READBACK')
        result = {'schema': 'ardrec-cp36-prepared-genesis-v1', 'scope': 'STRUCTURAL_GENESIS_NOT_OPERATIONAL',
                  'view_sha256': view['sha256'], 'gate_sha256': gate['sha256'],
                  'state_preview_sha256': expected, 'source_pins': pins,
                  'native_head_sha256': head, 'generation': 0,
                  'authority': state.authority.value, 'recovery_action': 'AWAITING_AUTHORITY',
                  **boundary()}
        raw_pin = write(root, 'genesis.json', result)
        return root, raw_pin, result
    finally:
        os.close(lock)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest='mode', required=True)
    sub.add_parser('preparacion-live', help='R36.2 + coordinación local no autorizante')
    sub.add_parser('materializar-almacen', help='génesis nativo durable sin autorización ni despacho')
    n = sub.add_parser('reabrir-almacen', help='reapertura del HEAD nativo existente, sin despacho')
    n.add_argument('--root', type=Path, required=True); n.add_argument('--genesis-raw-sha256', required=True)
    n.add_argument('--native-head-sha256', required=True); n.add_argument('--texto', action='store_true')
    q = sub.add_parser('reabrir-sucesor', help='R36.2: recursos sucesores offline y genesis nativo, sin despacho')
    q.add_argument('--root', type=Path, required=True); q.add_argument('--genesis-raw-sha256', required=True)
    q.add_argument('--native-head-sha256', required=True); q.add_argument('--resources-root', type=Path, required=True)
    q.add_argument('--resources-raw-sha256', required=True); q.add_argument('--texto', action='store_true')
    from ardrec.coordination import cp36_postreceipt
    c = sub.add_parser('conciliar-retenido', help='incorporacion estructural de recibo existente; sin despacho')
    cp36_postreceipt.add_arguments(c)
    p = sub.add_parser('reabrir', help='reporte sellado, sin productores')
    p.add_argument('--root', type=Path, required=True); p.add_argument('--report-raw-sha256', required=True)
    p.add_argument('--texto', action='store_true')
    args = ap.parse_args(argv)
    os.umask(0o077)
    lock = None; monitor = None; root = None
    try:
        need(os.geteuid() != 0, 'ROOT_FORBIDDEN')
        if args.mode == 'conciliar-retenido':
            return cp36_postreceipt.execute(args)
        if args.mode == 'reabrir-sucesor':
            from ardrec.coordination.cp36_successor_view import open_projection, SuccessorMonitor
            root=args.root; lock=session_lock(root.parent)
            view, gate, native, roles, projection = open_projection(root, args.genesis_raw_sha256, args.native_head_sha256,
                                                                   args.resources_root, args.resources_raw_sha256)
            if args.texto:
                print(canonical({'native':native,'successor':projection,'host_inventory':observe(roles),
                                 'host_inventory_scope':'LOCAL_READ_ONLY_NOT_ISOLATION_PROOF'}).decode('ascii')); return 0
            monitor=SuccessorMonitor(root,view,gate,native,roles,projection)
            from ardrec.coordination.r36_readonly_dashboard import run_tui
            try: run_tui({},prepared_report=view,retained_monitor=monitor)
            finally: monitor.close()
            return 0
        if args.mode == 'reabrir-almacen':
            from ardrec.coordination.cp36_genesis_readback import readback, topology_roles, GenesisMonitor
            root=args.root; lock=session_lock(root.parent)
            view, gate, report=readback(root,args.genesis_raw_sha256,args.native_head_sha256)
            if args.texto:
                print(canonical(report).decode('ascii')); return 0
            monitor=GenesisMonitor(root,view,gate,report,topology_roles(report,gate))
            from ardrec.coordination.r36_readonly_dashboard import run_tui
            try: run_tui({},prepared_report=view,retained_monitor=monitor)
            finally: monitor.close()
            return 0
        if args.mode == 'materializar-almacen':
            root, pin, result = materialize_prepared_store(BASE / 'lab-dev', Sources())
            print('GENESIS_ROOT=' + str(root))
            print('GENESIS_REPORT_SHA256=' + pin)
            print(canonical(result).decode('ascii'))
            return 0
        if args.mode == 'reabrir':
            root = args.root; view, result = reopen(root, args.report_raw_sha256)
            if args.texto:
                print(canonical(result).decode('ascii')); return 0
            monitor = SessionMonitor(root, view, replay=result)
        else:
            parent = private_dir(BASE / 'lab-dev')
            lock = session_lock(parent)
            sources = Sources(); view = sources.view()
            root = Path(tempfile.mkdtemp(prefix='CII-DEV-0086-SESSION-', dir=parent))
            write(root, 'prepared.json', view); journal.create(root / 'journal')
            print('SESSION_ROOT=' + str(root), flush=True)
            monitor = SessionMonitor(root, view, sources)
        from ardrec.coordination.r36_readonly_dashboard import run_tui
        try:
            run_tui({}, prepared_report=view, retained_monitor=monitor)
        finally:
            monitor.close()
        monitor.refresh()
        if args.mode == 'reabrir': return 0
        if monitor.frame['report'] is not None:
            print('SESSION_REPORT_RAW_SHA256=' + monitor.frame['report_raw_sha256'])
        if 'partial_raw_sha256' in monitor.frame: print('SESSION_PARTIAL_RAW_SHA256=' + monitor.frame['partial_raw_sha256'])
        print('SESSION_STATUS=' + monitor.frame['status'])
        return 3 if monitor.frame['status'] == 'BLOCKED_RUNTIME_PRECONDITIONS' else 2
    except (OSError, ValueError, RuntimeError, KeyError, TypeError, KeyboardInterrupt) as exc:
        print('CP36_SESSION_ERROR=' + json.dumps(error_info(exc)), file=sys.stderr)
        return 2
    finally:
        if root is not None: print('SESSION_ROOT=' + str(root))
        if lock is not None: os.close(lock)

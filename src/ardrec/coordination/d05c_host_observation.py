"""Read-only local libvirt inventory; no guest access or A3 authority."""
from datetime import datetime, timezone
import os
import re
import subprocess
import time

ROLES = ('ssh', 'ftp', 'smb', 'runner')
NAMES = {p: 'ardrec-r33-dev-' + p for p in ROLES}
COMMAND = ('/usr/bin/virsh', '--readonly', '--connect', 'qemu:///system', 'list', '--all')
STATES = frozenset(('running', 'blocked', 'paused', 'in shutdown', 'shut off', 'crashed', 'pmsuspended', 'no state'))


def parse_inventory(raw):
    """Parse C-locale virsh output, never expose unrelated domain names."""
    lines = [line.strip() for line in raw.decode('utf-8', errors='strict').splitlines() if line.strip()]
    if len(lines) < 2 or lines[0].split() != ['Id', 'Name', 'State'] or not re.fullmatch('-{3,}', lines[1]):
        raise ValueError('INVENTORY_FORMAT')
    seen = {}
    for line in lines[2:]:
        fields = line.split(maxsplit=2)
        if len(fields) != 3 or not re.fullmatch(r'(?:-|[0-9]+)', fields[0]) or fields[2] not in STATES or fields[1] in seen:
            raise ValueError('INVENTORY_ROW')
        seen[fields[1]] = fields[2]
    return {p: seen.get(name, 'NOT_LISTED') for p, name in NAMES.items()}


def sample():
    stamp = datetime.now(timezone.utc).isoformat()
    status = 'ND'
    roles = dict.fromkeys(ROLES, 'ND')
    if os.geteuid() != 0:
        try:
            result = subprocess.run(COMMAND, env={**os.environ, 'LC_ALL': 'C', 'LANG': 'C'},
                                    stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                    timeout=2, check=False)
            if result.returncode == 0 and len(result.stdout) <= 1024 * 1024:
                roles = parse_inventory(result.stdout)
                status = 'OBSERVED'
        except (OSError, subprocess.TimeoutExpired, ValueError):
            pass
    return {'schema': 'ardrec-d05c-host-observation-v1', 'source': 'LOCAL_LIBVIRT_READONLY',
            'sampled_utc': stamp, 'inventory_status': status, 'historical_domains': roles,
            'isolation_verified': 'ND', 'operational_authority': False, 'dispatch_allowed': False}


class Observer:
    def __init__(self, sampler=sample, clock=time.monotonic):
        self.sampler = sampler
        self.clock = clock
        self.last = None
        self.current = None

    def refresh(self):
        now = self.clock()
        if self.last is None or now - self.last >= 5:
            self.current = self.sampler()
            self.last = self.clock()

    def role_status(self, role):
        return 'ND' if self.current is None else self.current['historical_domains'][role].upper()

    def summary(self):
        return 'ND' if self.current is None else self.current['inventory_status']

    def lines(self):
        return ['INVENTARIO LOCAL LIBVIRT | SOLO LECTURA', 'Dominios historicos R33, no identidad de VM sucesora.',
                'Muestreo UTC: ' + (self.current['sampled_utc'] if self.current else 'ND'),
                *[p.upper() + ': ' + self.role_status(p) for p in ROLES],
                'NOT_LISTED no acredita ausencia global; ND no equivale a apagada.',
                'Aislamiento y material runtime: ND. Sin evidencia de protocolo ni autoridad.']


def detail(report, selected, protocol, tab, observer=None):
    """Differentiate original panels without changing the sealed native view."""
    from ardrec.coordination.d05c_prepared_view import detail as base
    row = next(s for s in report['services'] if s['protocol'] == protocol.upper())
    common = base(report, selected, protocol, 'algoritmo')[:5]
    if tab == 'eventos':
        return common + ['EVENTOS DE PROTOCOLO: ninguno en esta preparacion',
                         'Observaciones locales no son eventos A5/A6.'] + (observer.lines() if observer else ['Muestreo local: ND'])
    if tab == 'matematica':
        return common + ['R0 declarado = (exposure + probability + impact - 3)/12',
                         'R0=' + row['initial_risk'], 'CN=' + row['normalized_criticality'],
                         'Rf confirmado: ND (sin evidencia admitida)']
    if tab == 'modelo':
        return common + ['Estado: ' + row['phase'], 'Caso: ' + row['case_id'],
                         'A3: ' + row['a3_decision']['combined_guard'], 'A4: ' + row['a4'],
                         'A9: ' + report['a9'], 'Sin generacion operacional publicada.']
    if tab == 'algoritmo':
        if selected == 0:
            return common + ['A1 tabla=' + row['a1_table'], *[f'{k}: {v}' for k, v in row['a1_evaluations']]]
        if selected == 1:
            return common + ['Valoraciones declaradas; semantica pendiente:', *[f'{k}: {v}' for k,v in row['ratings_declared'].items()], 'R0=' + row['initial_risk'], 'CN=' + row['normalized_criticality']]
        if selected == 3:
            return common + ['A4: ' + row['a4'], 'Caso declarado: ' + row['case_id'], 'Sin seleccion operacional.']
        if selected == 4:
            return common + ['A5: sin reserva ni despacho', 'Intentos en vista: ' + str(row['attempts_in_preview']), 'Techo declarado: ' + str(row['declared_attempt_ceiling'])]
        if selected >= 5:
            msg = {5:['A6: ' + row['a6'], 'Sin observaciones de protocolo.'], 6:['Rf confirmado: ND', 'R0 declarado=' + row['initial_risk']], 7:['Estado: ' + row['phase'], 'Sin transicion operacional.'], 8:['A9: ' + report['a9'], 'HEAD operacional no creado.'], 9:['A10: vista nativa de preparacion', 'P8: ' + report['p8'], 'Despacho bloqueado.']}
            return common + msg[selected]
    return base(report, selected, protocol, tab)

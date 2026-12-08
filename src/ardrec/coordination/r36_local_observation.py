"""Local process observations, never an authority, acquisition or A6 result."""
from collections import deque
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import stat
import time

from .r36_source_root import retained_root

ROLES = ('ssh', 'ftp', 'smb')
PIN = '284b9a37993d036627d4b0955667dab2032c2994f0d5ee72b428eaeabee47ff7'
SEAL = 'c2ccf0c63efcfdaef6a53e59c2e6e58f99544b54c91f22b0316d15e223edba48'
QEMU = Path('/usr/bin/qemu-system-x86_64')


def contract_status(path=None):
    try:
        if path is None:
            path = retained_root() / 'DEV-CIERRE-INTEGRAL-20261206/increments/CII-DEV-0049-NATIVE-CONTRACT-20261207T205643485842Z/prospective-native-contract.json'
        if not path.is_absolute() or '..' in path.parts:
            raise ValueError('contract_path')
        if any(p.is_symlink() for p in (path, *path.parents)):
            raise ValueError('contract_symlink')
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        try:
            s = os.fstat(fd)
            if not stat.S_ISREG(s.st_mode) or s.st_uid != os.geteuid() or s.st_nlink != 1 or s.st_mode & 0o077 or not 0 < s.st_size <= 8192:
                raise ValueError('contract_file')
            with os.fdopen(fd, 'rb', closefd=False) as f:
                raw = f.read(8193)
            if hashlib.sha256(raw).hexdigest() != PIN:
                raise ValueError('contract_pin')
        finally:
            os.close(fd)
        doc = json.loads(raw)
        if (doc.get('sha256') != SEAL or doc.get('status') != 'DRAFT_NOT_APPROVED'
            or doc.get('operational_authority_granted') is not False
            or doc.get('operational_dispatch_allowed') is not False
            or doc.get('existing_dev_attempt_budget_remaining') != 0
            or doc.get('p8') != 'NO-GO'
            or [g['id'] for g in doc['gates']] != [f'G{i:02}' for i in range(1,11)]
            or any(g['status'] != 'PENDING_PROSPECTIVE_ACCEPTANCE' for g in doc['gates'])):
            raise ValueError('contract_scope')
        return doc
    except (OSError, ValueError, TypeError, KeyError):
        return None


def role_from_argv(raw):
    # Match exact historical R391 process name; never use argv as a command.
    args = raw.rstrip(b'\0').split(b'\0')
    if args.count(b'-name') != 1:
        return None
    i = args.index(b'-name')
    if i + 1 >= len(args):
        return None
    return next((p for p in ROLES if args[i+1] == b'ardrec-r391-' + p.encode()), None)


def start_ticks(raw):
    # /proc/PID/stat: field 22, counting after the final ')' in comm.
    return int(raw.rsplit(b')',1)[1].split()[19])


def scan_proc():
    """Only own-UID QEMU process names, no sockets, commands or guest access.

    None means unavailable, not an empty inventory. Process presence does not
    establish guest power state, scope, isolation or identity of an attempt.
    """
    out = {p: set() for p in ROLES}
    try:
        expected = QEMU.stat()
        uid = os.geteuid()
        if uid == 0:
            return None
        with os.scandir('/proc') as entries:
            for entry in entries:
                if not entry.name.isascii() or not entry.name.isdecimal():
                    continue
                root = Path(entry.path)
                try:
                    if entry.stat(follow_symlinks=False).st_uid != uid:
                        continue
                    exe = (root/'exe').stat()
                    if (exe.st_dev, exe.st_ino) != (expected.st_dev, expected.st_ino):
                        continue
                    before = start_ticks((root/'stat').read_bytes())
                    with (root/'cmdline').open('rb') as f:
                        raw = f.read(16385)
                    if len(raw) > 16384:
                        continue
                    role = role_from_argv(raw)
                    after = start_ticks((root/'stat').read_bytes())
                    exe2 = (root/'exe').stat()
                    if role and before == after and (exe2.st_dev,exe2.st_ino)==(exe.st_dev,exe.st_ino):
                        out[role].add((int(entry.name), before))
                except (FileNotFoundError, ProcessLookupError):
                    continue
                except PermissionError:
                    # Partial visibility must not be presented as full absence.
                    return None
                except (OSError, ValueError, IndexError):
                    return None
        return out
    except OSError:
        return None


class Observer:
    def __init__(self, sampler=scan_proc, clock=time.monotonic):
        self.sampler = sampler
        self.clock = clock
        self.last_poll = None
        self.current = None
        self.events = deque(maxlen=128)
        self.observed_utc = 'ND'
        self.contract = contract_status()

    def refresh(self):
        now = self.clock()
        if self.last_poll is not None and now - self.last_poll < 2:
            return
        self.last_poll = now
        result = self.sampler()
        stamp = datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')
        self.observed_utc = stamp
        previous = self.current
        if result is None:
            if previous is not None:
                self.events.append(stamp + ' | PROCFS NO DISPONIBLE')
            self.current = None
            return
        if previous is None:
            self.events.append(stamp + ' | INVENTARIO PROCFS OBSERVADO')
        else:
            for p in ROLES:
                for pid, _ in sorted(result[p] - previous[p]):
                    self.events.append(f'{stamp} | {p.upper()} PID {pid} APARECIO EN MUESTREO')
                for pid, _ in sorted(previous[p] - result[p]):
                    self.events.append(f'{stamp} | {p.upper()} PID {pid} YA NO OBSERVADO')
        self.current = result

    def summary(self):
        return 'QEMU proc: ND' if self.current is None else 'QEMU proc: '+str(sum(len(x) for x in self.current.values()))

    def role_status(self, p):
        if self.current is None:
            return 'ND'
        n = len(self.current[p])
        return f'{n} PROC OBS.' if n else 'SIN COINC. UID'

    def lines(self):
        out = ['OBSERVACION LOCAL DE PROCESOS | NO ES SESION DEV LIVE',
               'Fuente: /proc | UID propio | ejecutable QEMU y nombre R391',
               'Muestreo: '+self.observed_utc,
               'No acredita VM activa, identidad, aislamiento ni ejecucion de A1-A10.', '']
        out += [p.upper()+' | '+self.role_status(p) for p in ROLES]
        out += ['', 'EVENTOS OBSERVADOS POR EL VISOR (no son recibos del coordinador)', *self.events,
                '', 'COORDINADOR PROSPECTIVO: NO CONECTADO', 'Presupuesto anterior: 0; P8: NO-GO']
        if self.contract is None:
            out += ['Contrato 0049: ND / no verificado por el visor']
        else:
            out += ['Contrato 0049: DRAFT_NOT_APPROVED | pin verificado',
                    *[g['id']+' | PENDIENTE | '+g['requirement'] for g in self.contract['gates']]]
        journal_path = os.environ.get('ARDREC_DEV_ANALYTICAL_JOURNAL')
        if journal_path:
            from ardrec.coordination.native_dev_event_journal import lines
            out += ['', *lines(Path(journal_path))]
        return out

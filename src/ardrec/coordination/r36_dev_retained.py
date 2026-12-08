"""Read-only projection of pinned DEV records for R36.2. No dispatch."""
from __future__ import annotations

import hashlib
import json
import os
import re
import stat
from pathlib import Path
from typing import Any

from .r36_readonly_dashboard import DashboardError, require
from .r36_source_root import retained_root

CAPTURE_MANIFEST_SHA = 'de7adca727645734d58d12d8ea03b84eb7a3303028b8247d3905b88cd3abc71e'
CAPTURE_SEAL = '7b3362aecb6b8a1a04b8958ec753f177480967967bdb93cd72e7223f3c0fcdbd'
REVIEW_SHA = '81415910bfc5fb5b6b0dd3b3d95dbf1bdcf6c29887aac704cd4ab391cfa1e7f8'
REVIEW_RAW = '6d610582440f00930e4df1034e9149d4bfd83f0cc5f49dbf6a1bd3d1051e6c5e'
PROTOS = ('ssh', 'ftp', 'smb')
ROLES = ('identity-before.json', 'parameters.json', 'identity-after.json', 'effective-config.bin', 'fixture-read.bin')
PINS = {
    'binding.json': 'da97b1099d35c956ce0c515b9fec9f0350978e92c8b172f34db318425897ca4d',
    'catalog.json': '9c26ec57d50afbf61c219ddc6e1aa9528a58a18cc2de4d33e0ef0dfab9605763',
    'configuration.json': 'c2a36b4e8895ac118cb4a3e54f4ec04d93b58433df1c6b7c662f4d8465bf916f',
    'rules.json': 'afa165ab6f4f6a6431b2ed0e0b8561383aae2c7888fec39ac8f07e79e90dec26',
    'initial.json': 'b0d58c8cdf90e99db49785e560fe953fa66efd814a1518076e565f021b409d11',
    'dependencies.json': 'fde63e4c79159514bbb8b4e519213ae7de7d32e139924b71dcc523a91edeaeba',
    'controls.json': 'a6ae72c0512da495dd4bb6707009c003d27cf6891e35fe7d46d9a9d8a7a07ac2',
    'integrated.json': '27fba5e18075737614c94ffb870dd8d3e52f96fa71968ea2723aca9b4143d59d',
    'declarations.json': 'ef31e4d7ed4df60e124ea93d153f6beb92bf4c7ee6025314055bac1461d9e7f7',
    'preparation-summary.json': 'bb4d34c19fa4f2dad5cf75d8898d90866d8169af2a8c164a1420f9e2bc54b38a',
    'state-preview.json': '56338dd61aac64778555b05f092fa5064351239bd9bc2664c32c489c482b5f10',
    'typed-profiles.json': '252811015b14f2a642b9473a8360b0cda0f62dc60b0c401e2b990cee2220ce73',
}
HEX = re.compile(r'[0-9a-f]{64}\Z')
IDENT = re.compile(r'[A-Za-z0-9_.:-]{1,128}\Z')
FRACTION = re.compile(r'[0-9]{1,20}(?:/[1-9][0-9]{0,19})?\Z')
LIMIT = 4 * 1024 * 1024


def digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def private_bytes(path: Path, limit: int = LIMIT) -> bytes:
    """Open without following symlinks, including every ancestor."""
    require(path.is_absolute() and '..' not in path.parts, 'unsafe_path')
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    dfd = os.open('/', flags)
    try:
        for part in path.parts[1:-1]:
            nxt = os.open(part, flags, dir_fd=dfd)
            os.close(dfd)
            dfd = nxt
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=dfd)
        try:
            s = os.fstat(fd)
            require(stat.S_ISREG(s.st_mode) and s.st_uid == os.geteuid() and
                    s.st_nlink == 1 and not (s.st_mode & 0o077) and s.st_size <= limit,
                    'private_source_type_mode_size')
            with os.fdopen(fd, 'rb', closefd=False) as f:
                raw = f.read(limit + 1)
            s2 = os.fstat(fd)
            require(len(raw) == s.st_size <= limit and
                    (s.st_mtime_ns, s.st_ctime_ns, s.st_size) == (s2.st_mtime_ns, s2.st_ctime_ns, s2.st_size),
                    'source_changed_during_read')
            return raw
        finally:
            os.close(fd)
    finally:
        os.close(dfd)


def obj(raw: bytes) -> dict:
    def pairs(items):
        out = {}
        for key, value in items:
            require(key not in out, 'duplicate_json_key')
            out[key] = value
        return out
    def invalid(_):
        raise DashboardError('nonfinite_json')
    value = json.loads(raw, object_pairs_hook=pairs, parse_constant=invalid)
    require(type(value) is dict, 'object_required')
    return value


def pinned(path: Path, pin: str) -> dict:
    raw = private_bytes(path)
    require(digest(raw) == pin, 'raw_pin_mismatch_' + path.name)
    return obj(raw)


def manifest_member(root: Path, name: str, manifest_pin: str | None = None) -> bytes:
    require(all(re.fullmatch(r'[A-Za-z0-9_.-]+', part) and part not in ('.', '..') for part in name.split('/')), 'invalid_member')
    entries = {}
    manifest = private_bytes(root / 'SHA256SUMS')
    if manifest_pin is not None:
        require(digest(manifest) == manifest_pin, 'manifest_independent_pin')
    for line in manifest.decode('ascii').splitlines():
        m = re.fullmatch(r'([0-9a-f]{64}) [ *](?:\./)?([^\r\n]+)', line)
        require(m is not None, 'manifest_format')
        h, member = m.groups()
        require(member not in entries, 'manifest_duplicate')
        entries[member] = h
    require(name in entries, 'manifest_member_missing_' + name)
    raw = private_bytes(root / name)
    require(digest(raw) == entries[name], 'manifest_member_digest_' + name)
    return raw


def identifier(value):
    require(type(value) is str and IDENT.fullmatch(value) is not None, 'invalid_identifier')
    return value


def fraction(value):
    require(type(value) is str and FRACTION.fullmatch(value) is not None, 'invalid_fraction')
    return value


# Default-deny JSON projection: known public analytical field names only.
# Unknown keys, free text, raw paths, credentials and opaque bytes are not shown.
SAFE_FIELDS = frozenset('schema protocol service_id case_id attempt_id family_id algorithm status source_kind scope state phase initial_risk normalized_criticality criticality_ordinal r0 cn et rf confirmed_rf candidate_rf conditional_rf rf_candidate rf_confirmed technical_a6 native_a5_reserved native_attempts physical_authority operational_dispatch p8 a1 a2 a3 a4 a5 a6 a7 a8 a9 a10 decision recommendation generation sha256 receipt_sha256 bytes byte_count services supports controls declared_values result report archive recovery replay evidence validity count lower upper value classification'.split())
SAFE_WORDS = frozenset('ssh ftp smb SSH FTP SMB ND PASS FAIL BLOCKED NO-GO NOT_PUBLISHED NOT_EXECUTED PREPARADO PENDIENTE ACTIVO VALIDACION ACTUALIZADO PAUSADO CERRADO DETENIDO VERDADERO FALSO TRUE FALSE READ_ONLY DEV_REAL_RETAINED DEV_MODEL DEV_PROSPECTIVE_REAL ABSTAIN ABSTENCION INCONCLUSIVE'.split())


def project(value: Any, key: str = '', depth: int = 0):
    if depth > 12:
        return '[REDACTADO: profundidad]'
    if isinstance(value, dict):
        out = {k: project(v, k, depth + 1) for k, v in value.items() if k in SAFE_FIELDS or k in PROTOS}
        if len(out) != len(value):
            out['_redacciones'] = len(value) - len(out)
        return out
    if isinstance(value, list):
        return [project(v, key, depth + 1) for v in value[:200]] + (['[TRUNCADO]'] if len(value) > 200 else [])
    if value is None or type(value) in (bool, int):
        return value
    if type(value) is str:
        if value in SAFE_WORDS or (key in {'sha256', 'receipt_sha256'} and HEX.fullmatch(value)) or (key in {'initial_risk','normalized_criticality','r0','cn','et','rf','confirmed_rf','candidate_rf','lower','upper','value'} and FRACTION.fullmatch(value)):
            return value
    return '[REDACTADO]'


def verified_native_review(runtime_raw: bytes) -> dict:
    """Bind a runtime copy to the exact independently pinned historical bytes.

    Different JSON formatting is accepted only when the exact historical raw
    digest can be reproduced or located, and the parsed typed content agrees.
    This is a presentation-only check; no trust pin is inferred from runtime.
    """
    report = obj(runtime_raw)
    require(report.get('sha256') == REVIEW_SHA, 'native_review_seal_mismatch')
    if digest(runtime_raw) == REVIEW_RAW:
        return report
    # Compare with a deterministic typed representation (not Python's bool/int equality).
    from decimal import Decimal
    def exact(raw):
        # obj() rejects duplicate keys and non-finite constants separately.
        obj(raw)
        def typed(value):
            if isinstance(value, dict):
                return ('object', tuple((k, typed(v)) for k, v in sorted(value.items())))
            if isinstance(value, list):
                return ('array', tuple(typed(v) for v in value))
            if isinstance(value, Decimal):
                return ('decimal', value.as_tuple())
            return (type(value).__name__, value)
        return typed(json.loads(raw, parse_float=Decimal))
    # Try common historical JSON encodings. Only an exact independent raw hash
    # match qualifies; no equivalence is inferred merely from the embedded seal.
    for sort in (True, False):
        for ascii_only in (True, False):
            for indent in (None, 2, 4):
                for separators in (None, (',', ':')):
                    text = json.dumps(report, sort_keys=sort, ensure_ascii=ascii_only,
                                      indent=indent, separators=separators, allow_nan=False)
                    for ending in ('', '\n', '\r\n'):
                        candidate = (text + ending).encode('utf-8')
                        if digest(candidate) == REVIEW_RAW:
                            require(exact(candidate) == exact(runtime_raw), 'native_review_content_mismatch')
                            return report
    # Search only documented families of local 0040 evidence; no arbitrary tree crawl.
    LAB = retained_root() / 'DEV-CIERRE-INTEGRAL-20261206/lab-dev'
    for parent in (LAB, LAB.parent / 'increments'):
        for root in sorted(parent.glob('CII-DEV-0040*')):
            if root.is_symlink() or not root.is_dir():
                continue
            for directory, dirs, files in os.walk(root, followlinks=False):
                current = Path(directory)
                dirs[:] = sorted(d for d in dirs if not (current / d).is_symlink()) if len(current.relative_to(root).parts) < 3 else []
                for name in sorted(files):
                    if not name.endswith(('.json', '.stdout', '.txt')):
                        continue
                    try:
                        candidate = private_bytes(current / name)
                    except (DashboardError, OSError):
                        continue
                    if digest(candidate) != REVIEW_RAW:
                        continue
                    require(exact(candidate) == exact(runtime_raw), 'native_review_content_mismatch')
                    return report
    raise DashboardError('native_review_independent_binding_unresolved')


def load_retained() -> dict:
    """Read immutable evidence, never execute Rust, a VM or a protocol."""
    PATCH_ROOT = retained_root()
    LAB = PATCH_ROOT / 'DEV-CIERRE-INTEGRAL-20261206/lab-dev'
    PREP = LAB / 'CII-DEV-0034-20261207T182611656731Z/a1a2-preparation'
    HANDOFF = LAB / 'CII-DEV-0037-INTEGRATED-HANDOFF-20261207T184611970186Z'
    SEMANTIC = LAB / 'CII-DEV-0039-R01-20261207T191235449081Z/semantic-integration.json'
    CAPTURE = PATCH_ROOT / 'R391-DEV-3ef8fb3a732cd7a5cab74bcb61ef9a5adc7440034144eb702b22fa5f6895b013'
    RUNTIME = LAB / 'CII-DEV-0052-INTEGRATED-RUNTIME-20261207T212457791542Z'
    RUNTIME_R01 = LAB / 'CII-DEV-0052-R01-20261207T213132603039Z'
    docs = {name: pinned(PREP / name, pin) for name, pin in PINS.items()}
    handoff = pinned(HANDOFF / 'integrated-handoff.json', 'b9b768a7484c7c25d757629936a56696734fe1d51bca1a5d44627516dfad54c3')
    semantic = pinned(SEMANTIC, 'be2907d8472faa1dc5b9d244c37fc6e4a308d6ba5e58d6c5fe24cf2dfecccf82')
    capture_report = obj(manifest_member(CAPTURE, 'report.json', CAPTURE_MANIFEST_SHA))
    require(capture_report.get('sha256') == CAPTURE_SEAL, 'r391_report_seal_mismatch')
    runtime = RUNTIME_R01 if (RUNTIME_R01 / 'native-review.json').is_file() and (RUNTIME_R01 / 'rust-real-data.json').is_file() else RUNTIME
    raw = manifest_member(runtime, 'native-review.json')
    report = verified_native_review(raw)
    require(handoff['native_a5_reserved'] is False and handoff['confirmed_rf'] is None and handoff['technical_a6'] == 'ND' and handoff['p8'] == 'NO-GO', 'handoff_boundary')
    archive_raw = manifest_member(RUNTIME, 'retained-dev-archive.json')
    archive = obj(archive_raw)
    rust_raw = manifest_member(runtime, 'rust-real-data.json')
    rust = obj(rust_raw)
    require(set(rust) == set(PROTOS), 'rust_protocol_set')
    rows = {}
    for row in handoff['services']:
        proto = row['protocol'].lower()
        require(proto in PROTOS and proto not in rows, 'handoff_protocol_set')
        values = row['declared_values']
        require(row['physical_authority'] is False and row['technical_a6'] == 'ND', 'handoff_service_boundary')
        supports = rust[proto]
        require(type(supports) is dict and len(supports) == 5, 'rust_support_count')
        verified = []
        for role, rec in sorted(supports.items()):
            # Role aliases must be verified against the exact support file name.
            aliases = {r: r for r in ROLES}
            aliases.update({r.rsplit('.', 1)[0]: r for r in ROLES})
            aliases.update({r.rsplit('.', 1)[0].replace('-', '_'): r for r in ROLES})
            require(role in aliases, 'rust_unknown_role')
            name = aliases[role]
            require(rec.get('schema') == 'ARDREC-R391-SUPPORT-DIGEST-v1' and type(rec.get('bytes')) is int and 0 <= rec['bytes'] <= LIMIT and type(rec.get('sha256')) is str and HEX.fullmatch(rec['sha256']), 'rust_result_schema')
            # Correlate the retained Rust output with original bytes, not with a new acquisition.
            material = manifest_member(CAPTURE, proto + '/capture/' + name, CAPTURE_MANIFEST_SHA)
            require(len(material) == rec['bytes'] and digest(material) == rec['sha256'], 'rust_original_binding')
            verified.append({'role': name, 'sha256': rec['sha256'], 'bytes': rec['bytes']})
        require({x['role'] for x in verified} == set(ROLES), 'rust_role_set')
        receipt_raw = manifest_member(CAPTURE, proto + '/capture/receipt.json', CAPTURE_MANIFEST_SHA)
        rows[proto] = {'receipt_sha256': digest(receipt_raw), 'protocol': proto, 'service_id': identifier(row['service_id']), 'case_id': identifier(row['case_id']), 'attempt_id': identifier(row['attempt_id']), 'initial_risk': fraction(values['initial_risk']), 'normalized_criticality': fraction(values['normalized_criticality']), 'technical_a6': row['technical_a6'], 'native_attempts': row['native_attempts'], 'supports': verified}
    require(set(rows) == set(PROTOS), 'handoff_missing_protocol')
    return {'rows': rows, 'report': project(report), 'report_sha256': REVIEW_SHA, 'report_raw_sha256': digest(raw), 'report_bytes': len(raw), 'semantic': project(semantic), 'docs': {k: project(v) for k, v in docs.items()}, 'handoff': project(handoff), 'rust_raw_sha256': digest(rust_raw), 'capture_seal': CAPTURE_SEAL, 'archive': project(archive), 'archive_sha256': digest(archive_raw), 'archive_bytes': len(archive_raw), 'runtime_source': runtime.name, 'handoff_utc': str(handoff['utc']) if re.fullmatch(r'[0-9TZ:.+\-]{10,40}', str(handoff['utc'])) else 'ND'}


def detail(data: dict, selected: int, proto: str, tab: str, search: str = '') -> list[str]:
    r = data['rows'][proto]
    header = [f'{proto.upper()} | DEV_REAL_RETAINED | NO ES LIVE FISICO', f'ID servicio: {r["service_id"]}', f'Caso: {r["case_id"]}', f'Intento: {r["attempt_id"]}', 'Recibo SHA256 raw: ' + r['receipt_sha256'], f'R0: {r["initial_risk"]}  CN: {r["normalized_criticality"]}', 'A6 tecnica: ND | Rf confirmado: ND | P8: NO-GO']
    if tab == 'soportes':
        lines = header + ['Rust retenido / bytes originales correlacionados:']
        for s in r['supports']:
            lines.extend([f'{s["role"]} | {s["bytes"]} bytes', s['sha256']])
    elif tab in ('json', 'semantica', 'a1a2', 'archivo'):
        val = {'json': data['report'], 'semantica': data['semantic'], 'a1a2': data['docs'], 'archivo': data['archive']}[tab]
        meta = [f'Reporte original: {data["report_bytes"]} bytes', data['report_raw_sha256']] if tab == 'json' else [f'Archivo original: {data["archive_bytes"]} bytes', data['archive_sha256']] if tab == 'archivo' else ['Fuentes raw fijadas por el maestro 0053']
        lines = header + ['JSON: proyeccion minimizada; campos privados redactados'] + meta + json.dumps(val, indent=2, ensure_ascii=True, sort_keys=True).splitlines()
    elif tab == 'historial':
        lines = header + ['0034: preparacion declarativa (pins verificados)', '0037: handoff retenido; sin reserva nativa', '0039: integracion semantica retenida', 'R391: soportes originales; no adquisicion nueva', data['runtime_source'] + ': registro Rust y revision nativa retenidos', 'Archivo: manifiesto comprobado; [k] inspector', 'Reapertura/replay: historicos 0052; no reejecutados aqui', 'LIVE: coordinador prospectivo no conectado', 'Fecha handoff: ' + data['handoff_utc'], 'Sello revision: ' + data['report_sha256']]
    else:
        stage = [
            ['A1: reglas declarativas fijadas', 'Vista de reglas: [d] A1/A2 JSON'],
            ['A2: caracterizacion declarada', 'R0 y CN proceden del handoff fijado'],
            ['A3: sin autoridad fisica para nueva sesion', 'LIVE: no habilitado'],
            ['A4: abstencion operacional; sin nuevo despacho'],
            ['A5: sin nueva reserva nativa', f'Intentos nativos en handoff: {r["native_attempts"]}'],
            ['A6: ND; integridad de bytes no equivale a evidencia tecnica', '[e] cinco soportes originales / servicio'],
            ['A7: Rf confirmado ND', 'Consultar reporte nativo [j]; no se recalcula en la TUI'],
            ['A8: continuidad operacional no acreditada', 'Consultar revision nativa [j]'],
            ['A9: publicacion operacional no acreditada', 'Archivo retenido no es publicacion A9'],
            ['A10: consulta de solo lectura', 'No arranca VM ni ejecuta protocolos'],
        ][selected]
        lines = header + stage + ['', 'Reporte nativo (sello):', data['report_sha256']]
    if search:
        hits = [i for i, line in enumerate(lines) if search.casefold() in line.casefold()]
        lines = [f'Busqueda {search!r}: {len(hits)} coincidencias'] + [f'{i+1}: {lines[i]}' for i in hits]
    return lines

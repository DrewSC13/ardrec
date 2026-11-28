"""R388: source-pinned, inline DEV observability; no operational effects."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path
import shutil

from ardrec.analytics.exact_preview import canonical, digest, rational
from ardrec.experiments import r382_profile_replay as native
from ardrec.coordination import r387_identity as identity

SCHEMA = 'ARDREC-R388-DEV-VIEW-v1'
SOURCES = ('R384', 'R386', 'R387')
FILES = ('r384-report.json', 'r386-report.json', 'r387-report.json')
SCHEMAS = ('ARDREC-R384-NATIVE-DEV-CYCLE-v1',
           'ARDREC-R386-DEV-SUPPORT-ADMISSION-v1', identity.SCHEMA)


def require(condition, code):
    if not condition:
        raise ValueError(code)


def read_r384_manifest_alias(root, entries, pin):
    """Historical R384 may manifest a JSON stdout rather than its nested copy.

    Require both the original native report with its independent seal and an
    independently manifest-listed byte-equivalent representation. No fallback
    to an unmanifested report alone, and no changes to the historical archive.
    """
    from hashlib import sha256
    from ardrec.experiments.reference_supports import read_file
    workspace = native.private_directory(root / 'native-workspace')
    path = workspace / FILES[0]
    raw = read_file(path, native.LIMIT)
    doc = native.parse(raw)
    native.sealed(doc, pin)
    require(doc.get('schema') == SCHEMAS[0], 'R388_R384_ALIAS_SCHEMA')
    encoded = canonical(doc)
    require(raw == encoded, 'R388_R384_NATIVE_NOT_CANONICAL')
    byte_pins = {sha256(encoded).hexdigest(), sha256(encoded + b'\n').hexdigest()}
    names = sorted(name for name, value in entries.items() if value in byte_pins)
    require(bool(names), 'R388_R384_MANIFEST_EQUIVALENT_MISSING')
    for name in names:
        copy = native.document(root, entries, name)
        native.sealed(copy, pin)
        require(canonical(copy) == encoded, 'R388_R384_ALIAS_MISMATCH')
    return doc


def read_r384_delivery_binding(root, entries, pin, delivery_pin):
    """R384 original delivery manifest binds the native semantic seal.

    This proves retained document integrity, not new evidence or authority.
    Both seals are supplied independently; no self-derived expected pin.
    """
    from ardrec.experiments.reference_supports import read_file
    require('delivery-report.json' in entries, 'R388_R384_DELIVERY_NOT_MANIFESTED')
    delivery = native.document(root, entries, 'delivery-report.json')
    native.sealed(delivery, delivery_pin)
    require(delivery.get('schema') == 'ARDREC-R384-DELIVERY-v1',
            'R388_R384_DELIVERY_SCHEMA')
    require(delivery.get('native_report_sha256') == native.pin(pin),
            'R388_R384_DELIVERY_LINK')
    workspace = native.private_directory(root / 'native-workspace')
    path = workspace / FILES[0]
    require(path.resolve(strict=True) == path, 'R388_R384_NATIVE_PATH')
    raw = read_file(path, native.LIMIT)
    doc = native.parse(raw)
    native.sealed(doc, pin)
    require(doc.get('schema') == SCHEMAS[0], 'R388_R384_ALIAS_SCHEMA')
    require(raw == canonical(doc), 'R388_R384_NATIVE_NOT_CANONICAL')
    return doc


def read_report(root, name, pin, *, delivery_pin=None):
    root = native.private_directory(root)
    entries = native.manifest(root)
    bound = None
    if delivery_pin is not None:
        require(name == FILES[0], 'R388_R384_DELIVERY_WRONG_SOURCE')
        bound = read_r384_delivery_binding(root, entries, pin, delivery_pin)
    choices = [p for p in (name, 'native-workspace/' + name) if p in entries]
    if not choices and bound is not None:
        return bound
    if not choices and name == FILES[0]:
        return read_r384_manifest_alias(root, entries, pin)
    require(bool(choices), 'R388_REPORT_NOT_IN_MANIFEST')
    documents = []
    for p in choices:
        doc = native.document(root, entries, p)
        native.sealed(doc, pin)
        documents.append(doc)
    require(all(canonical(d) == canonical(documents[0]) for d in documents),
            'R388_REPORT_COPIES_DIFFER')
    require(bound is None or canonical(bound) == canonical(documents[0]),
            'R388_REPORT_COPIES_DIFFER')
    return documents[0]


def number(doc, key, maximum):
    v = doc[key]
    require(type(v) is int and 0 <= v <= maximum, 'R388_COUNT_INVALID')
    return v


def project(docs, pins, support_delivery_pin):
    """Pure projection. External seals identify prior reports, not current truth."""
    require(len(docs) == len(pins) == 3, 'R388_SOURCE_SET')
    for doc, pin, schema in zip(docs, pins, SCHEMAS, strict=True):
        native.sealed(doc, pin)
        require(doc['schema'] == schema, 'R388_SCHEMA')
        require(doc['operational_dispatch'] is False and doc['a6'] == 'ND'
                and doc['confirmed_rf'] is None and doc['a9'] == 'NOT_PUBLISHED'
                and doc['p7'] == 'DRAFT_NOT_FROZEN' and doc['p8'] == 'NO-GO'
                and number(doc, 'formal_pilots_admitted', 0) == 0
                and number(doc, 'experimental_admitted', 0) == 0, 'R388_SCOPE')
    a, b, c = docs
    require(a['scope'] == 'TWO_DISTINCT_NON_OPERATIONAL_DEV_TRACKS'
            and a['historical_receipts_are_benign_inputs'] is False
            and number(a, 'native_case_attempts_from_receipts', 0) == 0
            and number(a, 'new_physical_protocol_executions', 0) == 0,
            'R388_R384_SCOPE')
    shadow = a['native_benign_shadow']
    require(a['native_benign_vertical']['rust_gate'] == 'DENY_ONLY'
            and shadow['a5_local_benign_outcome'] == 'BENIGN_EXIT_ZERO'
            and number(shadow, 'a5_local_benign_starts', 1) == 1
            and shadow['a6_classification'] == 'ND'
            and shadow['a7_confirmed_rf'] is None
            and shadow['a9_new_generation_published'] is False
            and shadow['physical_observation_attested'] is False
            and shadow['operational_dispatch'] is False, 'R388_SHADOW_SCOPE')
    hypothetical = str(rational(shadow['a7_hypothetical_rf']))
    local = b['local_condition']
    require(b['scope'] == 'FIXED_LOCAL_SUPPORT_ONLY'
            and b['operational_guard'] == 'FALSO'
            and local['classification'] == 'LOCAL_FIXTURE_MATCH'
            and local['operational_evidence'] is False and local['family_id'] is None
            and local['independent_child_stream_capture_accredited'] is False
            and number(b, 'technical_conditions_accredited', 0) == 0
            and number(b, 'new_worker_starts', 0) == 0
            and number(b, 'new_physical_protocol_executions', 0) == 0,
            'R388_R386_SCOPE')
    require(c['scope'] == 'OFFLINE_STORED_DEV_IDENTITY_ONLY'
            and c['source_r386_delivery_pin'] == native.pin(support_delivery_pin)
            and c['operational_guard'] == 'FALSO'
            and c['live_service_identity_accredited'] is False
            and number(c, 'new_lab_guest_boots', 0) == 0
            and number(c, 'new_protocol_executions', 0) == 0, 'R388_R387_SCOPE')
    require(identity.compare(c['rows']) == 'FALSO', 'R388_STORED_IDENTITY')
    # A whitelist, not a dump of input reports. No raw support or host identity.
    by_protocol = []
    for p in identity.PROTOS:
        stored = [r for r in c['rows'] if r['protocol'] == p and r['kind'] == 'INDIVIDUALIZED']
        linked = [r for r in c['rows'] if r['protocol'] == p and r['kind'] == 'FUNCTIONAL_OVERLAY']
        require(len(stored) == 2 and len(linked) == 1, 'R388_PROTOCOL_ROWS')
        by_protocol.append({'protocol': p.upper(), 'stored': len(stored),
                            'linked': len(linked), 'live_identity': 'ND',
                            'effective_parameters': 'ND'})
    require(number(c, 'individualized_identities_verified', 6) == sum(x['stored'] for x in by_protocol)
            and number(c, 'functional_overlay_identity_bindings', 3) == sum(x['linked'] for x in by_protocol),
            'R388_IDENTITY_COUNT')
    result = {'schema': SCHEMA, 'mode': 'DEV_HISTORICAL_READ_ONLY',
              'source_pins': dict(zip(SOURCES, pins, strict=True)),
              'r386_delivery_pin': support_delivery_pin,
              'historical_profiles': number(a, 'receipt_profiles', 3),
              'historical_checks': number(a, 'historical_checks', 39),
              'native_references': number(a, 'native_references_verified', 21),
              'rust_gate': 'DENY_ONLY', 'benign_history_starts': 1,
              'local_supports': number(b, 'support_bytes_verified', 2),
              'local_condition': 'LOCAL_FIXTURE_MATCH', 'protocols': by_protocol,
              'stored_configs': number(c, 'stored_configuration_matches', 9),
              'historical_image_pins': number(c, 'image_pins_verified_at_acquisition', 18),
              'hypothetical_rf': hypothetical, 'confirmed_rf': None,
              'a1': 'FALSO', 'a6': 'ND', 'a9': 'NOT_PUBLISHED',
              'p7': 'DRAFT_NOT_FROZEN', 'p8': 'NO-GO',
              'new_starts': 0, 'new_protocol_executions': 0,
              'formal_pilots_admitted': 0, 'experimental_admitted': 0,
              'tracks_joined_causally': False}
    result['sha256'] = digest(result)
    return result


def load(roots, pins, support_delivery_pin, *, r384_delivery_pin=None):
    require(len(roots) == 3 and len(set(roots)) == 3, 'R388_ROOT_SET')
    docs = [read_report(root, name, pin, delivery_pin=r384_delivery_pin if i == 0 else None)
            for i, (root, name, pin) in enumerate(zip(roots, FILES, pins, strict=True))]
    # R387 independently references R386's delivery seal, not its report seal.
    read_report(roots[1], 'delivery-report.json', support_delivery_pin)
    result = project(docs, pins, support_delivery_pin)
    if r384_delivery_pin is not None:
        result.pop('sha256')
        result['r384_delivery_pin'] = native.pin(r384_delivery_pin)
        result['sha256'] = digest(result)
    return result


def bar(n, total):
    return '[' + '#' * (n * 12 // total) + '-' * (12 - n * 12 // total) + f'] {n}/{total}'


def page(view, index, width=80):
    require(type(index) is int and 0 <= index < 4, 'R388_PAGE')
    title = ['PANORAMA / A1-A4', 'LABORATORIO / IDENTIDAD ALMACENADA',
             'A5-A6 / SOPORTES LOCALES', 'A7-A10 / ESTADO Y SALIDA'][index]
    lines = ['ARDREC | R388 | DEV HISTORICO | NO-GO', title, '-' * max(10, min(width, 72))]
    if index == 0:
        lines += ['A1 guarda operacional: ' + view['a1'], 'A2 identidad efectiva: ND',
                  'A3 despacho: NO | A4 seleccion efectiva: ND',
                  'Perfiles historicos ' + bar(view['historical_profiles'], 3),
                  'Comprobaciones historicas ' + bar(view['historical_checks'], 39),
                  'Referencias nativas ' + bar(view['native_references'], 21)]
    elif index == 1:
        for p in view['protocols']:
            lines += [p['protocol'] + ' identidad almacenada ' + bar(p['stored'], 2),
                      '  capa funcional ' + bar(p['linked'], 1),
                      '  identidad efectiva: ND | parametros efectivos: ND']
        lines += ['Configuraciones almacenadas ' + bar(view['stored_configs'], 9),
                  'Pins historicos ' + bar(view['historical_image_pins'], 18)]
    elif index == 2:
        lines += ['R384 sonda Rust historica: ' + view['rust_gate'],
                  'R386 soportes locales ' + bar(view['local_supports'], 2),
                  'Condicion local: ' + view['local_condition'],
                  'A5 nuevos inicios: 0 | A6 operacional: ND',
                  'Los recorridos no constituyen una misma sesion.']
    else:
        lines += ['A7 Rf hipotetico R384: ' + view['hypothetical_rf'],
                  'A7 Rf confirmado: ND', 'A8 nueva transicion: NO',
                  'A9: ' + view['a9'], 'P7: ' + view['p7'], 'P8: ' + view['p8'],
                  'Pilotos formales ' + bar(view['formal_pilots_admitted'], 6),
                  'Observaciones definitivas ' + bar(view['experimental_admitted'], 54),
                  'A10: vista historica; no es coordinacion operacional']
        lines += [name + ' sello: ' + view['source_pins'][name] for name in SOURCES]
    lines += ['Pagina ' + str(index + 1) + '/4 | 1-4 vista | r recargar | q salir']
    # Wrap, never truncate identifiers or content.
    import textwrap
    return '\n'.join(part for line in lines for part in textwrap.wrap(line, width=max(24, width))) + '\n'


def interactive(loader):
    require(sys.stdin.isatty() and sys.stdout.isatty(), 'R388_TTY_REQUIRED')
    selected = 0
    while True:
        view = loader()  # Every redraw reads sealed sources; no dispatch or persistence.
        width = shutil.get_terminal_size((80, 24)).columns
        rendered = page(view, selected, width)
        for i, line in enumerate(rendered.splitlines()):
            color = ('36' if i < 2 else '31' if ('NO-GO' in line or 'FALSO' in line)
                     else '90' if 'ND' in line else '32' if '[############]' in line
                     else '33' if '[' in line and ']' in line else '')
            print(('\x1b[' + color + 'm' + line + '\x1b[0m') if color else line)
        try:
            key = input('ARDREC> ').strip().lower()
        except (EOFError, KeyboardInterrupt):
            return
        if key == 'q':
            return
        if key in ('1','2','3','4'):
            selected = int(key) - 1
        elif key != 'r':
            print('Opcion invalida; no se ejecuta ninguna accion.')


def main(argv=None):
    parser = argparse.ArgumentParser(description='R388 / observabilidad DEV historica, solo lectura')
    for source in SOURCES:
        parser.add_argument('--' + source.lower(), required=True, type=Path)
        parser.add_argument('--' + source.lower() + '-sha256', required=True)
    parser.add_argument('--r384-delivery-sha256', required=True)
    parser.add_argument('--r386-delivery-sha256', required=True)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--json', action='store_true')
    mode.add_argument('--texto', action='store_true')
    mode.add_argument('--tui', action='store_true')
    args = parser.parse_args(argv)
    def loader():
        return load([getattr(args, s.lower()) for s in SOURCES],
                    [getattr(args, s.lower() + '_sha256') for s in SOURCES],
                    args.r386_delivery_sha256, r384_delivery_pin=args.r384_delivery_sha256)
    try:
        if args.tui:
            interactive(loader)
        else:
            result = loader()
            if args.json:
                sys.stdout.buffer.write(canonical(result) + b'\n')
            else:
                for i in range(4):
                    sys.stdout.write(page(result, i))
        return 0
    except KeyboardInterrupt:
        return 130
    except (ValueError, OSError, RuntimeError, TypeError, KeyError) as exc:
        # Do not print raw input, private paths, or support bytes.
        code = str(exc)
        allowed = {'R388_R384_MANIFEST_EQUIVALENT_MISSING', 'R388_R384_NATIVE_NOT_CANONICAL',
                   'R388_R384_ALIAS_SCHEMA', 'R388_R384_ALIAS_MISMATCH',
                   'R388_REPORT_NOT_IN_MANIFEST', 'SEAL_MISMATCH',
                   'DOCUMENT_HASH_MISMATCH', 'PRIVATE_FILE_REQUIRED',
                   'R388_R384_DELIVERY_NOT_MANIFESTED', 'R388_R384_DELIVERY_SCHEMA',
                   'R388_R384_DELIVERY_LINK', 'R388_R384_DELIVERY_WRONG_SOURCE',
                   'R388_R384_NATIVE_PATH', 'R388_REPORT_COPIES_DIFFER'}
        print('R388_STOP=' + (code if code in allowed else type(exc).__name__), file=sys.stderr)
        return 2

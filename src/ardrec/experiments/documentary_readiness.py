"""R420: consulta integrada de suficiencia documental / documentary readiness.
No network, dispatch, technical evidence admission or operational publication.
"""
from __future__ import annotations

import argparse
from collections import Counter
from fractions import Fraction
from pathlib import Path
import sys

from ardrec.experiments import r406_admin_inventory as inv
from ardrec.experiments import r412_static_controls as static
from ardrec.experiments import r414_reviewed_risk as risk
from ardrec.rules.kernel import evaluate, guard_allows
from ardrec.state import Truth

SCHEMA = 'ARDREC-R420-DOCUMENTARY-READINESS-v1'
DIMS = ('exposure', 'probability', 'impact')


def build(material, material_pin, read_support):
    """Bind R410 to A1 and report missing documentary prerequisites only."""
    # R414 validates the existing material contract. Empty reviews are not evidence.
    validated = risk.evaluate(material, material_pin, [], read_support)
    inv.need(validated['point_count'] == 0 and validated['review_count'] == 0
             and validated['confirmed_rf'] is None and validated['a6'] == 'ND'
             and validated['a9'] == 'NOT_PUBLISHED' and validated['p8'] == 'NO-GO',
             'VALIDATION_SCOPE')
    inv.need(material['p7'] == 'DRAFT_NOT_FROZEN'
             and material['experimental_admitted'] == 0
             and material['full_effective_configuration_attested'] == 0
             and material['main_file_material_references'] == 54,
             'MATERIAL_AUTHORITY')
    rows = []
    cache = {}
    refs = {}
    slots = {r['slot_id']: r for r in material['records']}
    for slot in inv.SLOTS:
        row = slots[slot]
        protocol, pin = row['protocol'], row['main_file_sha256']
        inv.need(row['full_effective_configuration_attested'] is False
                 and row['a9'] == 'NOT_PUBLISHED', 'UNIT_AUTHORITY')
        inv.need(refs.setdefault(pin, protocol) == protocol, 'CROSS_PROTOCOL_MATERIAL')
        source = row['material_source_slot']
        inv.need(source in slots and slots[source]['protocol'] == protocol
                 and slots[source]['main_file_sha256'] == pin, 'MATERIAL_SOURCE_BINDING')
        if pin not in cache:
            raw = read_support(pin)
            inv.need(type(raw) is bytes and inv.sha(raw) == pin, 'MATERIAL_BYTES_MISMATCH')
            result = static.evaluate_main(protocol, raw)
            inv.need(result['main_file_sha256'] == pin
                     and result['a1_effective_controls'] == 'ND'
                     and result['effective_configuration_attested'] is False
                     and result['probability_ordinal'] is None
                     and result['impact_ordinal'] is None, 'A1_SCOPE')
            cache[pin] = result
        result = cache[pin]
        missing = [d for d in DIMS if row['ratings'][d] is None]
        lo, hi = (Fraction(row[k]) for k in ('r0_domain_lower', 'r0_domain_upper'))
        inv.need(0 <= lo <= hi <= 1, 'DOMAIN_BOUNDS')
        if not missing:
            inv.need(lo == hi == Fraction(row['r0_candidate']), 'CANDIDATE_DOMAIN')
        # Document sufficiency only: no family applicability or scheduling.
        env = {'ordinals_complete': Truth.FALSO if missing else Truth.VERDADERO,
               'effective_configuration': Truth.ND,
               'baseline_frozen': Truth.FALSO}
        fields = [{'op': 'CAMPO', 'nombre': name} for name in env]
        truth = evaluate({'op': 'Y', 'args': fields},
                         {name: 'LOGICO' for name in env}, env)
        inv.need(not guard_allows(truth), 'DOCUMENTARY_GATE_PROMOTION')
        rows.append({'slot_id': slot, 'protocol': protocol,
                     'main_file_sha256': pin,
                     'a1_declarations': result['a1_all_declarations'],
                     'a1_effective_controls': 'ND',
                     'missing_ordinals': missing,
                     'r0_candidate': row['r0_candidate'],
                     'cn_candidate': row['cn_candidate'],
                     'r0_domain_lower': str(lo), 'r0_domain_upper': str(hi),
                     'documentary_readiness': truth.name,
                     'baseline_closed': False})
    inv.need(len(cache) == material['unique_main_file_materials']
             and sum(r['r0_candidate'] is not None for r in rows) == material['r0_candidates'],
             'MATERIAL_COUNTER_MISMATCH')
    return inv.seal({'schema': SCHEMA, 'scope': 'READ_ONLY_DOCUMENTARY_READINESS',
                     'material_sha256': material_pin,
                     'validation_sha256': validated['sha256'],
                     'unique_main_files': len(cache), 'rows': rows,
                     'baseline_closed': 0, 'confirmed_rf': None,
                     'experimental_admitted': 0, 'operational_authority': False,
                     'executable_agenda': None, 'a6': 'ND', 'a9': 'NOT_PUBLISHED',
                     'p7': 'DRAFT_NOT_FROZEN', 'p8': 'NO-GO'})


def load(root, manifest_pin, transaction_pin):
    """Use external pins, canonical R410 transaction and content-addressed bytes."""
    idx = inv.index_only(root, manifest_pin)
    tx = inv.pinned_doc(root, 'transaction.json', idx, transaction_pin)
    inv.need(tx['schema'] == 'ARDREC-R410-MATERIAL-I2-v1-export'
             and tx['scope'] == 'MAIN_FILE_MATERIAL_ONLY_NOT_FULL_EFFECTIVE_CONFIGURATION'
             and tx['p8'] == 'NO-GO', 'TRANSACTION_SCOPE')
    matrix = inv.bound_bytes(root, idx, 'matriz-candidata.csv')
    inv.need(inv.sha(matrix) == tx['candidate_matrix_sha256'], 'MATRIX_PIN')
    material = inv.pinned_doc(root, 'material-report.json', idx, tx['material_report_sha256'])
    native = inv.pinned_doc(root, 'native-review.json', idx, tx['native_report_sha256'])
    inv.need(native['matrix_sha256'] == tx['candidate_matrix_sha256']
             and native['scope'] == 'PROSPECTIVE_DOCUMENTARY_ONLY'
             and native['planned_slots'] == 54 and native['baseline_closed'] == 0
             and native['experimental_admitted'] == 0 and native['operational_dispatch'] is False
             and native['mathematical_previews'] == material['r0_candidates']
             and native['technical_ordinals_present'] == material['review_count']
             and not native['missing_supports'] and native['a6'] == 'ND'
             and native['a9'] == 'NOT_PUBLISHED' and native['p8'] == 'NO-GO',
             'NATIVE_REVIEW_BINDING')
    def support(pin):
        return inv.bound_bytes(root, idx, 'soportes/' + pin + '.bin')
    return build(material, tx['material_report_sha256'], support)


def render(doc):
    inv.verify_seal(doc, doc['sha256'])
    lines = ['ARDREC / R420 / SUFICIENCIA DOCUMENTAL',
             'PROTO UNIDADES R0_CAND ND_EXP ND_PRO ND_IMP A1_DECL_V/F/ND']
    for protocol in inv.PROTOS:
        rows = [r for r in doc['rows'] if r['protocol'] == protocol]
        counts = Counter(r['a1_declarations'] for r in rows)
        nd = [sum(d in r['missing_ordinals'] for r in rows) for d in DIMS]
        lines.append(f"{protocol:5} {len(rows):8} {sum(r['r0_candidate'] is not None for r in rows):7} "
                     f"{nd[0]:6} {nd[1]:6} {nd[2]:6} "
                     + '/'.join(str(counts[k]) for k in ('VERDADERO', 'FALSO', 'ND')))
    lines += [f"UNITS={len(doc['rows'])}/54", f"UNIQUE_MAIN_FILES={doc['unique_main_files']}",
              f"REPORT_SHA256={doc['sha256']}",
              'BASELINES_CLOSED=0/54 | A6=ND | A9=NOT_PUBLISHED | P8=NO-GO',
              'OPERATIONAL_AUTHORITY=NO | EXECUTABLE_AGENDA=NULL']
    return '\n'.join(lines) + '\n'


def main(argv=None):
    parser = argparse.ArgumentParser(prog='python -m ardrec suficiencia',
                                     description='Consulta documental offline / Offline readiness')
    parser.add_argument('--material', required=True, type=Path)
    parser.add_argument('--manifest-sha256', required=True)
    parser.add_argument('--transaction-sha256', required=True)
    args = parser.parse_args(argv)
    try:
        doc = load(args.material, args.manifest_sha256, args.transaction_sha256)
        sys.stdout.write(render(doc))
    except (OSError, ValueError, KeyError, TypeError, ArithmeticError) as exc:
        # Avoid printing paths, raw configuration or private values.
        print('R420_STOP=' + type(exc).__name__, file=sys.stderr)
        return 2
    return 0

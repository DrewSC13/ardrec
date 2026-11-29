"""Read-only reconciliation of retained documentary inputs; no operational authority."""
from __future__ import annotations

import argparse
from pathlib import Path
import sys

from ardrec.experiments import documentary_readiness as ready
from ardrec.experiments import r406_admin_inventory as inv
from ardrec.experiments import r415_documentary_session as durable
from ardrec.experiments import r416_documentary_dashboard as dashboard

SCHEMA = 'ARDREC-R421-DOCUMENTARY-RECONCILIATION-v1'


def load_bundle(root, manifest_pin, transaction_pin, directory, session_pin):
    readiness = ready.load(root, manifest_pin, transaction_pin)
    index = inv.index_only(root, manifest_pin)
    tx = inv.pinned_doc(root, 'transaction.json', index, transaction_pin)
    material = inv.pinned_doc(root, 'material-report.json', index,
                              tx['material_report_sha256'])
    excluded = set()
    for name, digest in index.items():
        if name.startswith('soportes/'):
            inv.need(name == 'soportes/' + digest + '.bin', 'SUPPORT_NAME_BINDING')
            inv.bound_bytes(root, index, name)
            excluded.add(digest)
    with durable.Session(directory, material, material['sha256'],
                         excluded=None, read_only=True) as store:
        session = store.status(session_pin)
    return readiness, reconcile(readiness, readiness['sha256'], material, session,
                                session_pin, excluded)


def load(root, manifest_pin, transaction_pin, directory, session_pin):
    return load_bundle(root, manifest_pin, transaction_pin, directory, session_pin)[1]


def reconcile(readiness, readiness_pin, material, session, session_pin, excluded):
    """Join actual replayed session with R420; never infer provenance from a seal."""
    inv.verify_seal(readiness, readiness_pin)
    inv.verify_seal(material, readiness['material_sha256'])
    inv.verify_seal(session, session_pin)
    inv.need(readiness['schema'] == ready.SCHEMA
             and readiness['scope'] == 'READ_ONLY_DOCUMENTARY_READINESS'
             and readiness['a6'] == 'ND' and readiness['a9'] == 'NOT_PUBLISHED'
             and readiness['p8'] == 'NO-GO' and readiness['confirmed_rf'] is None
             and readiness['baseline_closed'] == 0
             and readiness['operational_authority'] is False
             and readiness['executable_agenda'] is None, 'READINESS_SCOPE')
    inv.need(session['schema'] == durable.SCHEMA
             and session['material_sha256'] == material['sha256'], 'SESSION_BINDING')
    inv.need(type(excluded) in (set, frozenset) and all(
        type(h) is str and inv.HEX.fullmatch(h) for h in excluded), 'EXCLUSION_DOMAIN')
    report = session['report']
    inv.verify_seal(report, report['sha256'])
    inv.need(report['review_count'] == len(session['reviews'])
             and report['review_input_sha256'] == inv.sha(inv.canonical(session['reviews']))
             and report['reviewer_independence_attested'] is False
             and report['weights_frozen'] is False, 'REVIEW_SCOPE')
    used = {h for review in session['reviews'] for h in review['support_sha256']}
    main = {row['main_file_sha256'] for row in material['records']}
    inv.need(main <= excluded and not (used & excluded), 'BASELINE_SUPPORT_REUSE')
    inv.need(report['support_bytes_verified'] == len(used), 'SUPPORT_COUNTER')
    # A projection of verified R420 bindings, not a historical R412 artifact.
    bindings = inv.seal({'schema': SCHEMA + '-binding-projection',
                         'readiness_sha256': readiness_pin,
                         'unit_bindings': [{k: row[k] for k in
                             ('slot_id', 'protocol', 'main_file_sha256')}
                             for row in readiness['rows']]})
    view = dashboard.build(session, session_pin, material, bindings)
    by = {r['slot_id']: r for r in readiness['rows']}
    inv.need(len(by) == len(readiness['rows']) == 54, 'READINESS_UNIT_SET')
    rows = []
    for item in view['rows']:
        r = by[item['slot_id']]
        inv.need(r['r0_candidate'] == item['r0_candidate']
                 and r['cn_candidate'] == item['cn_candidate']
                 and r['a1_effective_controls'] == 'ND'
                 and r['baseline_closed'] is False, 'RISK_BINDING')
        rows.append({**item, 'a1_declarations': r['a1_declarations'],
                     'missing_ordinals': r['missing_ordinals'],
                     'documentary_readiness': r['documentary_readiness'],
                     'provenance': 'NOT_ACCREDITED'})
    return inv.seal({'schema': SCHEMA, 'scope': 'READ_ONLY_DOCUMENTARY_REPLAY',
                     'readiness_sha256': readiness_pin, 'material_sha256': material['sha256'],
                     'session_sha256': session_pin, 'dashboard_sha256': view['sha256'],
                     'generation': session['generation'], 'review_count': len(session['reviews']),
                     'baseline_supports_excluded': len(excluded),
                     'review_supports_integrity_verified': len(used),
                     'review_provenance_accredited': False,
                     'closure': view['closure'], 'rows': rows,
                     'baseline_closed': 0, 'confirmed_rf': None, 'a6': 'ND',
                     'a9': 'NOT_PUBLISHED', 'p8': 'NO-GO'})


def render(doc):
    inv.verify_seal(doc, doc['sha256'])
    lines = ['ARDREC / R421 / RECONCILIACION DOCUMENTAL',
             f"UNITS={len(doc['rows'])}/54", f"SESSION_GENERATION={doc['generation']}",
             f"REVIEWS={doc['review_count']}",
             f"BASELINE_SUPPORTS_EXCLUDED={doc['baseline_supports_excluded']}",
             f"REVIEW_SUPPORTS_INTEGRITY_VERIFIED={doc['review_supports_integrity_verified']}",
             'REVIEW_PROVENANCE_ACCREDITED=NO',
             f"RF_DOCUMENTARY_POINTS={sum(r['rf_documentary_candidate'] is not None for r in doc['rows'])}",
             f"A8_COMPUTABLE_UPDATES={doc['closure']['window']['computable_updates']}",
             'A8=' + ' '.join(f'{k}:{v}' for k,v in doc['closure']['criteria'].items()),
             'A6=ND | RF_CONFIRMED=NULL | A9=NOT_PUBLISHED | P8=NO-GO',
             f"READINESS_SHA256={doc['readiness_sha256']}",
             f"SESSION_HEAD_SHA256={doc['session_sha256']}",
             f"REPORT_SHA256={doc['sha256']}"]
    return '\n'.join(lines) + '\n'


def main(argv=None):
    p = argparse.ArgumentParser(prog='python -m ardrec reconciliacion')
    p.add_argument('--material', required=True, type=Path)
    p.add_argument('--manifest-sha256', required=True)
    p.add_argument('--transaction-sha256', required=True)
    p.add_argument('--session', required=True, type=Path)
    p.add_argument('--session-sha256', required=True)
    args = p.parse_args(argv)
    try:
        doc = load(args.material, args.manifest_sha256, args.transaction_sha256,
                   args.session, args.session_sha256)
        sys.stdout.write(render(doc))
    except (OSError, ValueError, KeyError, TypeError, ArithmeticError, durable.sqlite3.Error) as exc:
        print('R421_STOP=' + type(exc).__name__, file=sys.stderr)
        return 2
    return 0

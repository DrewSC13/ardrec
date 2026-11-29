"""R408: export real I1-bound prospective I2 revisions without rewriting history.
A main-file hash is not an attestation of complete effective configuration.
"""
from __future__ import annotations
import argparse
import fcntl
import os
import tempfile
from collections import Counter
from pathlib import Path
from ardrec.experiments import r406_admin_inventory as inv
from ardrec.experiments import r407_study_console as console

SCHEMA = 'ARDREC-R408-I1-I2-RECONCILIATION-v1'


def need(ok, code):
    if not ok:
        raise ValueError(code)


def project(inventory, matrix, reviews, compute, forbidden):
    """Return a candidate copy, explicit bindings and retained review bytes."""
    inv.verify_seal(inventory, inventory['sha256'])
    need(inventory['schema']==inv.SCHEMA and inventory['p8']=='NO-GO' and inventory['baseline_closed']==0, 'INVENTORY_SCOPE')
    report = console.build(inventory, matrix, reviews, compute, forbidden)
    need([r['slot_id'] for r in inventory['rows']] == inv.SLOTS and
         [r['slot_id'] for r in matrix] == inv.SLOTS, 'UNIT_SCOPE')
    by = {(r['slot_id'], r['dimension']): r for r in reviews}
    rows, bindings, supports = [], [], {}
    for a, b, c in zip(inventory['rows'], matrix, report['rows'], strict=True):
        need(a['protocol'] == b['protocol'] and a['candidate_family'] == b['candidate_family'], 'DESIGN_DRIFT')
        need(a['administrative_service_observed'] is True and a['shutdown_verified'] is True and
             a['effective_experimental_identity_admitted'] is False and a['a6'] == 'ND', 'ADMIN_BOUNDARY')
        old, original, observed = b['configuration_sha256'], a['original_configuration_sha256'], a['observed_configuration_file_sha256']
        need(all(type(v) is str and inv.HEX.fullmatch(v) for v in (original, observed, a['source_receipt_file_sha256'])), 'PIN_INVALID')
        need(old == '' or inv.HEX.fullmatch(old) is not None, 'OLD_PIN_INVALID')
        status = 'UNRECORDED' if not old else 'MATCH' if old == observed else 'DIFFERENT'
        row = dict(b)
        # Keep the observed main-file pin only in bindings. The native matrix field
        # references material in R395; it must not acquire an unmaterialized pin.
        row['configuration_sha256'] = old if status == 'MATCH' else ''
        # A changed/unknown binding cannot carry forward configuration-dependent approvals.
        invalidated = {}
        if status != 'MATCH':
            for field in ('scope_authorization_sha256','preregistration_sha256','static_estimate','static_support_sha256'):
                if row.get(field):
                    invalidated[field] = row[field]
                    row[field] = ''
        review_pins = {}
        for d in console.DIMENSIONS:
            fields = tuple(d + '_' + k for k in ('ordinal', 'support_sha256', 'justification'))
            need(all(not b[k] for k in fields), 'HISTORICAL_TECHNICAL_FIELDS_PRESENT')
            record = by.get((a['slot_id'], d))
            if record is None:
                continue
            raw = console.verify_review(record, inventory, a)
            pin = record['support_sha256']
            need(pin not in forbidden, 'FORBIDDEN_SUPPORT')
            need(pin not in supports or supports[pin] == raw, 'SUPPORT_COLLISION')
            supports[pin] = raw
            for k, v in zip(fields, (str(record['ordinal']), pin, record['justification']), strict=True):
                row[k] = v
            review_pins[d] = record['sha256']
        rows.append(row)
        bindings.append({'slot_id': a['slot_id'], 'protocol': a['protocol'],
                         'historical_configuration_sha256': old or None,
                         'original_main_file_sha256': original,
                         'observed_main_file_sha256': observed,
                         'historical_comparison': status,
                         'candidate_matrix_configuration_sha256': row['configuration_sha256'] or None,
                         'invalidated_candidate_fields': invalidated,
                         'configuration_kind': a['configuration_kind'],
                         'source_receipt_file_sha256': a['source_receipt_file_sha256'],
                         'review_record_sha256': review_pins,
                         'r0_candidate': c['r0_candidate'], 'cn_candidate': c['cn_candidate'],
                         'full_effective_configuration_attested': False,
                         'baseline_closed': False})
    result = inv.seal({'schema': SCHEMA, 'scope': 'PROSPECTIVE_MAIN_FILE_BOUND_CANDIDATE_ONLY',
                       'inventory_sha256': inventory['sha256'], 'console_sha256': report['sha256'],
                       'counts': dict(Counter(b['historical_comparison'] for b in bindings)),
                       'bindings': bindings, 'review_count': len(reviews),
                       'r0_candidates': report['r0_candidates'], 'baseline_closed': 0,
                       'experimental_admitted': 0, 'a6': 'ND', 'confirmed_rf': None,
                       'a9': 'NOT_PUBLISHED', 'p7': 'DRAFT_NOT_FROZEN', 'p8': 'NO-GO'})
    return rows, result, supports


def export(args):
    from ardrec.experiments import r395_baseline_batch as native
    from ardrec.experiments import matrix_batch as batch
    inventory, matrix, compute, forbidden = console.load(args)
    si = inv.index_only(args.study_root, args.study_manifest)
    source = inv.bound_bytes(args.study_root, si, 'matriz-candidata.csv')
    need(native.sha(source) == args.matrix_pin, 'SOURCE_MATRIX_PIN')
    ri = inv.index_only(args.registry_root, args.registry_manifest)
    registry = inv.pinned_doc(args.registry_root, 'registry.json', ri, args.registry_report)
    inv.private_dir(args.review_root)
    inv.private_dir(args.output_parent)
    need(all(not args.output_parent.is_relative_to(p) for p in (args.study_root,args.inventory_root,args.registry_root,args.review_root)), 'OUTPUT_OVERLAP')
    fd = os.open(args.review_root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        reviews = console.read_records(args.review_root)
        rows, binding, new_supports = project(inventory, matrix, reviews, compute, forbidden)
        candidate = native.encode(rows, batch.FIELDS)
        candidate_pin = native.sha(candidate)
        def material(pin):
            if pin in new_supports:
                return new_supports[pin]
            return inv.bound_bytes(args.study_root, si, 'soportes/' + pin + '.bin')
        native_report, queue, retained = native.evaluate(candidate, candidate_pin, registry, args.registry_report, material)
        need(not native_report['missing_supports'] and native_report['baseline_closed'] == 0 and
             native_report['technical_ordinals_present'] == len(reviews) and
             native_report['mathematical_previews'] == binding['r0_candidates'], 'NATIVE_RECONCILIATION')
        need(project(inventory, matrix, console.read_records(args.review_root), compute, forbidden) == (rows,binding,new_supports), 'REPLAY_DRIFT')
        need(inv.bound_bytes(args.study_root, si, 'matriz-candidata.csv') == source, 'SOURCE_DRIFT')
        root = Path(tempfile.mkdtemp(prefix='R408-CANDIDATE-', dir=args.output_parent))
        from ardrec.coordination.r384_dev_cycle import write_new
        support_root = root/'soportes'; support_root.mkdir(mode=0o700)
        for pin, raw in sorted(retained.items()):
            write_new(support_root/(pin+'.bin'), raw)
        write_new(root/'matriz-candidata.csv', candidate)
        write_new(root/'bindings.json', inv.canonical(binding))
        write_new(root/'native-review.json', native.dev.canonical(native_report))
        write_new(root/'pendientes.csv', native.encode(queue,native.QUEUE_FIELDS))
        receipt=inv.seal({'schema':SCHEMA+'-export','source_matrix_sha256':args.matrix_pin,
                          'candidate_matrix_sha256':candidate_pin,'binding_sha256':binding['sha256'],
                          'native_report_sha256':native_report['sha256'],
                          'scope':'CANDIDATE_ONLY_NOT_EFFECTIVE_CONFIGURATION', 'p8':'NO-GO'})
        write_new(root/'transaction.json', inv.canonical(receipt))
        write_new(root/'README.txt', b'CANDIDATO PROSPECTIVO. La huella observada del archivo principal consta en bindings.json. configuration_sha256 no adquiere huellas sin material; conserva solo las historicas coincidentes. No usar como configuracion efectiva, linea base congelada ni evidencia A6. Matriz historica intacta.\n')
        manifest=''.join(f'{inv.sha(p.read_bytes())}  {p.relative_to(root)}\n' for p in sorted(root.rglob('*')) if p.is_file()).encode('ascii')
        write_new(root/'SHA256SUMS', manifest)
        index=inv.index_only(root,inv.sha(manifest))
        for name in index: inv.bound_bytes(root,index,name)
        print('CANDIDATE_ROOT='+str(root))
        for status in ('UNRECORDED','MATCH','DIFFERENT'):
            print('HISTORICAL_'+status+'='+str(binding['counts'].get(status,0)))
        print('MAIN_FILE_BINDINGS=54/54')
        print('MATRIX_CONFIGURATION_REFERENCES='+str(sum(bool(row['configuration_sha256']) for row in rows))+'/54')
        print('NATIVE_SUPPORTS_VERIFIED='+str(native_report['verified_supports'])+'/'+str(native_report['support_references']))
        print('REVIEWS_EXPORTED='+str(binding['review_count'])+'/162')
        print('R0_CANDIDATES='+str(binding['r0_candidates'])+'/54')
        print('CANDIDATE_MATRIX_SHA256='+candidate_pin)
        print('TRANSACTION_SHA256='+receipt['sha256'])
        print('CANDIDATE_MANIFEST_SHA256='+inv.sha(manifest))
        print('FULL_EFFECTIVE_CONFIGURATION_ATTESTED=0/54\nBASELINES_CLOSED=0/54\nA6=ND\nP8=NO-GO')
        return 0
    finally:
        os.close(fd)


def main(argv=None):
    os.umask(0o077); need(os.geteuid()!=0,'ROOT_FORBIDDEN')
    p=argparse.ArgumentParser(description='R408 exportacion prospectiva I1-I2')
    for k in ('inventory-root','study-root','registry-root','review-root','output-parent'):
        p.add_argument('--'+k,type=Path,required=True)
    for k in ('inventory-manifest','inventory-report','study-manifest','matrix-pin','registry-manifest','registry-report'):
        p.add_argument('--'+k,required=True)
    return export(p.parse_args(argv))

if __name__=='__main__':
    try:raise SystemExit(main())
    except (ValueError,OSError,KeyError,TypeError) as e:
        print('R408_STOP='+str(e)[:200]);raise SystemExit(2)

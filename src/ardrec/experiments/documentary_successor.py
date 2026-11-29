"""Prospective baseline succession using native documentary replay only.
No network, dispatch, technical evidence admission or operational publication.
"""
from __future__ import annotations
import argparse
import fcntl
import os
from pathlib import Path
import sys

from ardrec.experiments import documentary_readiness as ready
from ardrec.experiments import documentary_cycle as cycle
from ardrec.experiments import r406_admin_inventory as inv
from ardrec.experiments import r407_study_console as console
from ardrec.experiments import r408_reconciliation as binding
from ardrec.experiments import r410_material_i2 as materializer
from ardrec.experiments import r395_baseline_batch as native
from ardrec.experiments import matrix_batch as matrix_schema
from ardrec.experiments import r415_documentary_session as session
from ardrec.experiments import r417_prospective_successor as successor

SCHEMA = 'ARDREC-R423-NATIVE-PROSPECTIVE-SUCCESSION-v1'


def read_candidate(root, manifest_pin, transaction_pin):
    readiness = ready.load(root, manifest_pin, transaction_pin)
    index = inv.index_only(root, manifest_pin)
    tx = inv.pinned_doc(root, 'transaction.json', index, transaction_pin)
    material = inv.pinned_doc(root, 'material-report.json', index, tx['material_report_sha256'])
    raw = inv.bound_bytes(root, index, 'matriz-candidata.csv')
    rows = native.read_matrix(raw, tx['candidate_matrix_sha256'])
    review = inv.pinned_doc(root, 'native-review.json', index, tx['native_report_sha256'])
    supports = {}
    for name, h in index.items():
        if name.startswith('soportes/'):
            inv.need(name == 'soportes/'+h+'.bin', 'SUPPORT_NAME')
            supports[h] = inv.bound_bytes(root, index, name)
    inv.need(readiness['material_sha256'] == material['sha256'], 'MATERIAL_BINDING')
    return material, rows, raw, review, supports


def reconstruct(inventory, matrix, records, compute, forbidden, materials, old_material, old_rows):
    """Reconstruct predecessor from its exact existing ratings; reject rewritten reviews."""
    expected = {(r['slot_id'], d) for r in old_rows for d in console.DIMENSIONS if r[d+'_ordinal']}
    previous = [r for r in records if (r['slot_id'], r['dimension']) in expected]
    inv.need(len(previous) == len(expected), 'PREVIOUS_REVIEW_MISSING')
    old_projection, old_report, _ = materializer.build(inventory, matrix, previous, compute, forbidden, materials)
    inv.need(old_report == old_material and old_projection == old_rows, 'PREDECESSOR_REPLAY_MISMATCH')
    old_bind = binding.project(inventory, matrix, previous, compute, forbidden)[1]
    new_rows, new_report, new_supports = materializer.build(inventory, matrix, records, compute, forbidden, materials)
    new_bind = binding.project(inventory, matrix, records, compute, forbidden)[1]
    plan = successor.check(old_report, old_report['sha256'], new_report, new_report['sha256'],
                           reconciliations=(old_bind, new_bind))
    return plan, new_rows, new_report, new_supports, (old_bind, new_bind)


def prepare(args):
    old, old_rows, old_raw, old_native, old_supports = read_candidate(args.material, args.manifest_sha256, args.transaction_sha256)
    inventory, matrix, compute, forbidden = console.load(args)
    materials = {h: old_supports[h] for h in materializer.representatives(inventory)}
    inv.private_dir(args.review_root)
    fd = os.open(args.review_root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
        reviews = console.read_records(args.review_root)
        plan, rows, report, supports, binds = reconstruct(inventory, matrix, reviews, compute, forbidden, materials, old, old_rows)
        # New technical ordinals cannot be justified only by old baseline material.
        old_keys = {(r['slot_id'], d) for r in old_rows for d in console.DIMENSIONS if r[d+'_ordinal']}
        inv.need(all(r['support_sha256'] not in old_supports for r in reviews
                     if (r['slot_id'], r['dimension']) not in old_keys), 'OLD_BASELINE_SUPPORT_REUSE')
        ri = inv.index_only(args.registry_root, args.registry_manifest)
        registry = inv.pinned_doc(args.registry_root, 'registry.json', ri, args.registry_report)
        si = inv.index_only(args.study_root, args.study_manifest)
        def source(h):
            if h in supports:
                return supports[h]
            return inv.bound_bytes(args.study_root, si, 'soportes/'+h+'.bin')
        prior, _, retained_prior = native.evaluate(old_raw, native.sha(old_raw), registry, args.registry_report, old_supports.__getitem__)
        inv.need(prior == old_native and retained_prior == old_supports, 'PREDECESSOR_NATIVE_REPLAY')
        raw = native.encode(rows, matrix_schema.FIELDS)
        nr, _, retained = native.evaluate(raw, native.sha(raw), registry, args.registry_report, source)
        inv.need(not nr['missing_supports'] and nr['baseline_closed'] == 0 and nr['experimental_admitted'] == 0
                 and nr['technical_ordinals_present'] == report['review_count']
                 and nr['mathematical_previews'] == report['r0_candidates'], 'NATIVE_CANDIDATE_SCOPE')
        inv.need(console.read_records(args.review_root) == reviews, 'REVIEW_LEDGER_CHANGED')
        with session.Session(args.session, old, old['sha256'], excluded=None, read_only=True) as store:
            current = store.status(args.session_sha256)
            inv.need(current['generation'] == 0 and not current['reviews'], 'OBSERVATIONS_ALREADY_RECORDED')
            exclusions = store.excluded | frozenset(forbidden) | frozenset(old_supports) | frozenset(retained)
        out = inv.seal({'schema':SCHEMA,'scope':'PROSPECTIVE_DOCUMENTARY_ONLY',
                        'previous_session_sha256':args.session_sha256,'previous_material_sha256':old['sha256'],
                        'candidate_material_sha256':report['sha256'],'native_review_sha256':nr['sha256'],
                        'matrix_sha256':native.sha(raw),'successor_plan_sha256':plan['sha256'],
                        'reviews':report['review_count'],'new_ratings':len(plan['new_ratings']),
                        'r0_candidates':report['r0_candidates'],'status':plan['status'],
                        'exclusions_sha256':inv.sha(inv.canonical(sorted(exclusions))),
                        'baseline_closed':0,'confirmed_rf':None,'a6':'ND','a9':'NOT_PUBLISHED','p7':'DRAFT_NOT_FROZEN','p8':'NO-GO'})
        return out, old, report, binds, materials, exclusions
    finally:
        os.close(fd)


def publish(args, prepared):
    """Explicit documentary successor, only with a complete native candidate.
    Failure leaves a private, incomplete artifact; never overwrites sources.
    """
    out, old, report, binds, materials, exclusions = prepared
    inv.need(args.expected_plan_sha256 == out['sha256'] and out['status']=='CANDIDATE_CHANGE'
             and out['reviews']==162 and out['r0_candidates']==54, 'COMPLETE_EXPECTED_PLAN_REQUIRED')
    dst = args.publish_root
    inv.private_dir(dst.parent)
    inv.need(dst.is_absolute() and dst.resolve() == dst and not dst.exists() and not dst.is_symlink()
             and not dst.is_relative_to(Path.cwd()), 'NEW_DESTINATION_REQUIRED')
    for path in (args.material,args.session,args.inventory_root,args.study_root,args.registry_root,args.review_root):
        inv.need(not dst.is_relative_to(path) and not path.is_relative_to(dst), 'DESTINATION_OVERLAP')
    dst.mkdir(mode=0o700, exist_ok=False)
    candidate = dst/'candidate'; candidate.mkdir(mode=0o700)
    produced = materializer.export(args, materials, candidate)
    inv.need(produced == report, 'EXPORT_PLAN_DRIFT')
    manifest_pin = inv.sha(inv.read(candidate/'SHA256SUMS'))
    index = inv.index_only(candidate, manifest_pin)
    tx = inv.bound_doc(candidate,index,'transaction.json')
    verified, _, raw, native_review, retained = read_candidate(candidate,manifest_pin,tx['sha256'])
    inv.need(verified == report and native.sha(raw)==out['matrix_sha256']
             and native_review['sha256']==out['native_review_sha256'] and set(retained)<=exclusions, 'EXPORT_REPLAY_MISMATCH')
    new_session = dst/'session'; new_session.mkdir(mode=0o700)
    with session.Session(args.session, old, old['sha256'], excluded=None, read_only=True) as store:
        receipt = successor.migrate(store,args.session_sha256,report,report['sha256'],new_session,
                                    additional_exclusions=exclusions,reconciliations=binds)
    result = cycle.load(candidate,manifest_pin,tx['sha256'],new_session,receipt['new_session_sha256'])
    inv.need(len(result['rows'])==54 and not any(result['missing_ordinals'].values())
             and result['reviews']==0 and result['confirmed_rf'] is None and result['p8']=='NO-GO', 'SUCCESSOR_CYCLE_SCOPE')
    print('SUCCESSOR_MATERIAL_MANIFEST='+manifest_pin)
    print('SUCCESSOR_TRANSACTION_SHA256='+tx['sha256'])
    print('SUCCESSOR_SESSION_SHA256='+receipt['new_session_sha256'])
    print('SUCCESSOR_CYCLE_SHA256='+result['sha256'])
    print('SUCCESSOR_ROOT='+str(dst))


def main(argv=None):
    p=argparse.ArgumentParser(prog='python -m ardrec documental-sucesion',allow_abbrev=False)
    for k in ('material','session','inventory-root','study-root','registry-root','review-root'):
        p.add_argument('--'+k,type=Path,required=True)
    for k in ('manifest-sha256','transaction-sha256','session-sha256','inventory-manifest','inventory-report','study-manifest','matrix-pin','registry-manifest','registry-report'):
        p.add_argument('--'+k,required=True)
    p.add_argument('--publish-root',type=Path);p.add_argument('--expected-plan-sha256')
    args=p.parse_args(argv)
    if (args.publish_root is None)!=(args.expected_plan_sha256 is None):p.error('Publication requires destination and expected plan')
    try:
        inv.need(os.geteuid()!=0,'ROOT_FORBIDDEN')
        prepared=prepare(args); out=prepared[0]
        print('ARDREC / R423 / SUCESION PROSPECTIVA NATIVA')
        print('REVIEWS='+str(out['reviews'])+'/162')
        print('NEW_RATINGS='+str(out['new_ratings']))
        print('R0_CANDIDATES='+str(out['r0_candidates'])+'/54')
        print('PLAN_SHA256='+out['sha256'])
        print('STATUS='+out['status'])
        if args.publish_root:publish(args,prepared)
        else:print('NEW_SESSION=NOT_CREATED')
        print('BASELINES_CLOSED=0 | A6=ND | A9=NOT_PUBLISHED | P8=NO-GO')
        return 0
    except (OSError,ValueError,KeyError,TypeError,ArithmeticError,session.sqlite3.Error) as exc:
        print('R423_STOP='+type(exc).__name__,file=sys.stderr);return 2

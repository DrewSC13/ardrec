"""Batch intake of explicitly reviewed baseline ratings, never automatic inference."""
from __future__ import annotations
import argparse
import csv
import fcntl
import io
import os
import sqlite3
from pathlib import Path
from types import SimpleNamespace
import sys

from ardrec.experiments import r406_admin_inventory as inv
from ardrec.experiments import r407_study_console as console
from ardrec.experiments import documentary_successor as successor
from ardrec.coordination.r384_dev_cycle import write_new

FIELDS = ('slot_id','dimension','configuration_sha256','ordinal','support_sha256','reviewer_reference','justification')
INPUT_FIELDS = FIELDS[3:]
MAX_INPUT = 2 * 1024 * 1024


def encode(rows):
    buf = io.StringIO(newline='')
    writer = csv.DictWriter(buf, fieldnames=FIELDS, lineterminator='\n')
    writer.writeheader(); writer.writerows(rows)
    return buf.getvalue().encode('utf-8')


def template(inventory, records):
    by = {(r['slot_id'], r['dimension']) for r in records}
    inv.need(len(by)==len(records), 'DUPLICATE_REVIEW')
    return [dict(slot_id=r['slot_id'], dimension=d, configuration_sha256=r['observed_configuration_file_sha256'],
                 ordinal='',support_sha256='',reviewer_reference='',justification='')
            for r in inventory['rows'] for d in console.DIMENSIONS if (r['slot_id'],d) not in by]


def parse_input(raw, expected):
    inv.need(type(raw) is bytes and 0<len(raw)<=MAX_INPUT, 'INPUT_SIZE')
    text=raw.decode('utf-8-sig','strict')
    inv.need('\x00' not in text, 'INPUT_CONTROL')
    rows=list(csv.reader(io.StringIO(text,newline=''),strict=True))
    inv.need(bool(rows) and tuple(rows[0])==FIELDS and len(rows)==len(expected)+1
             and all(len(r)==len(FIELDS) for r in rows[1:]), 'INPUT_SCHEMA_OR_COVERAGE')
    output=[]
    for row, target in zip(rows[1:],expected,strict=True):
        item=dict(zip(FIELDS,row,strict=True))
        inv.need(all(item[k]==target[k] for k in FIELDS[:3]),'INPUT_IDENTITY_OR_ORDER')
        vals=[item[k] for k in INPUT_FIELDS]
        if not any(vals): continue
        inv.need(all(v.strip() for v in vals),'PARTIAL_REVIEW')
        inv.need(item['ordinal'] in ('1','2','3','4','5'),'ORDINAL_INVALID')
        inv.need(inv.HEX.fullmatch(item['support_sha256']) is not None,'SUPPORT_PIN_INVALID')
        output.append(item)
    return output


def reviews_from_input(inventory, expected, raw, read_support, forbidden):
    rows={r['slot_id']:r for r in inventory['rows']}; output=[]; cache={}; total=0
    for item in parse_input(raw,expected):
        h=item['support_sha256']; inv.need(h not in forbidden,'FORBIDDEN_SUPPORT')
        if h not in cache:
            data=read_support(h)
            inv.need(type(data) is bytes and 0<len(data)<=console.MAX_SUPPORT and inv.sha(data)==h,'SUPPORT_INTEGRITY')
            total+=len(data); inv.need(total<=64*console.MAX_SUPPORT,'TOTAL_SUPPORT_LIMIT'); cache[h]=data
        output.append(console.make_review(inventory,rows[item['slot_id']],item['dimension'],int(item['ordinal']),
                       item['justification'],item['reviewer_reference'],cache[h]))
    return output


def context(args):
    # Existing native preflight must accept the source ledger and old session.
    out=successor.prepare(args)[0]
    inventory,matrix,compute,forbidden=console.load(args)
    records=console.read_records(args.review_root)
    report=console.build(inventory,matrix,records,compute,forbidden)
    inv.need(report['review_count']==out['reviews'],'LEDGER_DRIFT')
    old=successor.read_candidate(args.material,args.manifest_sha256,args.transaction_sha256)
    return out,inventory,matrix,compute,forbidden,records,set(old[4])


def new_destination(args,dst):
    inv.private_dir(dst.parent)
    inv.need(dst.is_absolute() and dst.resolve()==dst and not dst.exists() and not dst.is_symlink()
             and not dst.is_relative_to(Path.cwd()),'NEW_PRIVATE_DESTINATION')
    for p in (args.material,args.session,args.inventory_root,args.study_root,args.registry_root,args.review_root):
        inv.need(not dst.is_relative_to(p) and not p.is_relative_to(dst),'DESTINATION_OVERLAP')


def run(args):
    inv.need(os.geteuid()!=0,'ROOT_FORBIDDEN')
    inv.private_dir(args.review_root)
    fd=os.open(args.review_root,os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd,fcntl.LOCK_SH | fcntl.LOCK_NB)
        return _run_locked(args)
    finally:
        os.close(fd)


def _run_locked(args):
    initial,inventory,matrix,compute,forbidden,records,old_supports=context(args)
    expected=template(inventory,records); raw=encode(expected); template_pin=inv.sha(raw)
    if args.template_root is not None:
        dst=args.template_root; new_destination(args,dst)
        dst.mkdir(mode=0o700)
        write_new(dst/'valoraciones.csv',raw)
        write_new(dst/'receipt.json',inv.canonical(inv.seal({'schema':'ARDREC-R424-TEMPLATE-v1','scope':'CANDIDATE_INPUT_ONLY',
                   'inventory_sha256':inventory['sha256'],'plan_sha256':initial['sha256'],
                   'ledger_sha256':inv.sha(inv.canonical(records)),'template_sha256':template_pin,'missing':len(expected),'p8':'NO-GO'})))
        print('TEMPLATE_ROOT='+str(dst)); print('TEMPLATE_SHA256='+template_pin)
        print('MISSING_RATINGS='+str(len(expected)));print('RATINGS_IMPORTED=0');return
    inv.need(args.expected_template_sha256==template_pin,'TEMPLATE_STALE')
    inv.private_dir(args.supports)
    data=inv.read(args.input,MAX_INPUT)
    inv.need(inv.sha(data)==args.input_sha256,'INPUT_PIN')
    incoming=reviews_from_input(inventory,expected,data,lambda h:inv.read(args.supports/(h+'.bin'),console.MAX_SUPPORT),forbidden|old_supports)
    inv.need(bool(incoming),'NO_NEW_RATINGS')
    merged=records+incoming
    preview=console.build(inventory,matrix,merged,compute,forbidden)
    # Copy-on-write: preserve original ledger; no session creation, no P7/P8 changes.
    dst=args.import_root;new_destination(args,dst)
    for p in (args.input,args.supports):
        inv.need(not dst.is_relative_to(p) and not p.is_relative_to(dst),'DESTINATION_OVERLAP')
    dst.mkdir(mode=0o700); ledger=dst/'reviews';ledger.mkdir(mode=0o700)
    for r in merged:console.write_record(ledger,r)
    replay=console.read_records(ledger)
    inv.need(sorted(replay,key=lambda r:(r['slot_id'],r['dimension']))==sorted(merged,key=lambda r:(r['slot_id'],r['dimension'])),'LEDGER_REPLAY')
    newer=SimpleNamespace(**vars(args));newer.review_root=ledger
    plan=successor.prepare(newer)[0]
    inv.need(plan['reviews']==preview['review_count'] and plan['r0_candidates']==preview['r0_candidates']
             and plan['status']=='CANDIDATE_CHANGE','SUCCESSOR_REPLAY')
    final,*_=context(args)
    inv.need(final==initial and console.read_records(args.review_root)==records and inv.read(args.input,MAX_INPUT)==data,'SOURCE_DRIFT')
    receipt=inv.seal({'schema':'ARDREC-R424-BATCH-v1','scope':'REVIEW_ASSERTIONS_ONLY','inventory_sha256':inventory['sha256'],
                     'old_plan_sha256':initial['sha256'],'new_plan_sha256':plan['sha256'],'input_sha256':args.input_sha256,
                     'template_sha256':template_pin,'old_ledger_sha256':inv.sha(inv.canonical(records)),
                     'new_ledger_sha256':inv.sha(inv.canonical(replay)),'imported':len(incoming),'reviews':plan['reviews'],
                     'r0_candidates':plan['r0_candidates'],'reviewer_independence_verified':False,
                     'baseline_closed':0,'a6':'ND','a9':'NOT_PUBLISHED','p8':'NO-GO'})
    write_new(dst/'receipt.json',inv.canonical(receipt))
    print('REVIEW_ROOT='+str(ledger));print('RATINGS_IMPORTED='+str(len(incoming)));print('REVIEWS='+str(plan['reviews'])+'/162')
    print('R0_CANDIDATES='+str(plan['r0_candidates'])+'/54');print('PLAN_SHA256='+plan['sha256']);print('RECEIPT_SHA256='+receipt['sha256'])


def main(argv=None):
    p=argparse.ArgumentParser(prog='python -m ardrec documental-lote',allow_abbrev=False)
    for k in ('material','session','inventory-root','study-root','registry-root','review-root'):
        p.add_argument('--'+k,type=Path,required=True)
    for k in ('manifest-sha256','transaction-sha256','session-sha256','inventory-manifest','inventory-report','study-manifest','matrix-pin','registry-manifest','registry-report'):
        p.add_argument('--'+k,required=True)
    mode=p.add_mutually_exclusive_group(required=True);mode.add_argument('--template-root',type=Path);mode.add_argument('--import-root',type=Path)
    p.add_argument('--input',type=Path);p.add_argument('--input-sha256');p.add_argument('--expected-template-sha256');p.add_argument('--supports',type=Path)
    a=p.parse_args(argv); extra=(a.input,a.input_sha256,a.expected_template_sha256,a.supports)
    if a.template_root and any(v is not None for v in extra) or a.import_root and not all(v is not None for v in extra):p.error('Invalid mode arguments')
    try:
        run(a);print('BASELINES_CLOSED=0 | A6=ND | A9=NOT_PUBLISHED | P8=NO-GO');return 0
    except (OSError,ValueError,KeyError,TypeError,ArithmeticError,csv.Error,sqlite3.Error) as e:
        print('R424_STOP='+type(e).__name__,file=sys.stderr);return 2

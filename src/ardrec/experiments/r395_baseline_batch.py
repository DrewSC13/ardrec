"""R395: copy-on-write bulk preparation of definitive I1/I2 data.

Reuses R336's matrix parser and R199's exact arithmetic. Neither material
integrity nor an ordinal calculation authenticates a fact or freezes P7.
No network, execution, operational state mutation, or experimental admission.
"""
from __future__ import annotations

import argparse
from collections import Counter
import csv
import hashlib
import io
import os
from pathlib import Path
import re
import sys

from ardrec.coordination import r394_dev_registry as dev
from ardrec.coordination.r384_dev_cycle import write_new
from ardrec.experiments import matrix_batch as batch
from ardrec.experiments import initial_assessment as initial
from ardrec.experiments.r382_profile_replay import parse

SCHEMA = 'ARDREC-R395-PROSPECTIVE-MATRIX-TRANSACTION-v1'
PROTOS = ('SSH', 'FTP', 'SMB')
TECHNICAL = ('exposure', 'probability', 'impact')
CONTEXT = ('operational_importance', 'data_sensitivity', 'dependencies')
CHANGE_FIELDS = ('slot_id', 'field', 'value')
QUEUE_FIELDS = ('slot_id','protocol','candidate_family','field','category')
MAX_UPDATES = 1512
MAX_SUPPORT_BYTES = 64 * 1024 * 1024


def need(ok, code):
    if not ok:
        raise ValueError(code)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def encode(rows, fields):
    output=io.StringIO(newline='')
    writer=csv.DictWriter(output, fieldnames=fields, lineterminator='\n')
    writer.writeheader();writer.writerows(rows)
    return output.getvalue().encode('utf-8')


def read_matrix(raw, pin):
    dev.pin(pin)
    need(sha(raw)==pin,'R395_MATRIX_PIN')
    rows=batch.parse_matrix(raw)
    expected=[(f'{p}-{i:02}',p) for p in PROTOS for i in range(1,19)]
    need([(r['slot_id'],r['protocol']) for r in rows]==expected,'R395_SLOT_INVENTORY')
    need(tuple(initial.DIMENSIONS)==TECHNICAL+CONTEXT and len(batch.EDITABLE)==28,'R395_NATIVE_SCHEMA_DRIFT')
    return rows


def dev_supports(registry, pin):
    dev.sealed(registry,pin);dev.boundary(registry)
    need(registry['schema']==dev.SCHEMA and registry['scope']=='RETAINED_DEV_EVIDENCE_AND_MODEL_SEPARATE'
         and registry['operational_dispatch'] is False and registry['readiness']['experimental_observations_admitted']==0
         and registry['readiness']['paired_observations_available']==0 and len(registry['supports'])==15,'R395_DEV_SCOPE')
    return {dev.pin(row['sha256']) for row in registry['supports']}


def parse_changes(raw):
    need(type(raw) is bytes and 0<len(raw)<=batch.MAX_MATRIX,'R395_CHANGE_SIZE')
    text=raw.decode('utf-8','strict')
    need('\r' not in text and '\x00' not in text,'R395_CHANGE_CONTROL')
    records=list(csv.reader(io.StringIO(text,newline=''),strict=True))
    need(1<=len(records)<=MAX_UPDATES+1 and tuple(records[0])==CHANGE_FIELDS and all(len(x)==3 for x in records[1:]),'R395_CHANGE_SCHEMA')
    changes=[dict(zip(CHANGE_FIELDS,x)) for x in records[1:]]
    need(encode(changes,CHANGE_FIELDS)==raw,'R395_NONCANONICAL_CHANGES')
    return changes


def merge(source_raw, source_pin, changes_raw):
    rows=read_matrix(source_raw,source_pin)
    by_slot={r['slot_id']:r for r in rows};seen=set()
    changes=parse_changes(changes_raw)
    for change in changes:
        slot,field,value=(change[k] for k in CHANGE_FIELDS)
        key=(slot,field)
        need(slot in by_slot and field in batch.EDITABLE,'R395_CHANGE_OUT_OF_SCOPE')
        need(key not in seen,'R395_DUPLICATE_CHANGE');seen.add(key)
        need(not by_slot[slot][field] and bool(value.strip()),'R395_EXISTING_OR_EMPTY_FIELD')
        # Native parser will enforce ordinals, hash pins and CSV safety.
        by_slot[slot][field]=value
    result=encode(rows,batch.FIELDS)
    read_matrix(result,sha(result))
    return result,changes


def category(field):
    if any(field.startswith(d+'_') for d in TECHNICAL): return 'TECHNICAL_RATING'
    if any(field.startswith(d+'_') for d in CONTEXT): return 'CONTEXT_RATING'
    if field in ('chosen_family','case_id','scenario_id','service_instance_id','variation_reason'): return 'I1_IDENTITY'
    return 'I2_SOURCE_OR_PREREGISTRATION'


def evaluate(raw, pin, registry, registry_pin, read_support):
    rows=read_matrix(raw,pin);forbidden=dev_supports(registry,registry_pin)
    refs=sorted({r[k] for r in rows for k in batch.SUPPORTS if r[k]})
    need(not (set(refs)&forbidden),'R395_DEV_SUPPORT_REUSE')
    retained={};missing=[];total=0
    for ref in refs:
        dev.pin(ref)
        try: data=read_support(ref)
        except FileNotFoundError:missing.append(ref);continue
        need(type(data) is bytes and 0<len(data)<=batch.i2.MAX_SUPPORT_BYTES and sha(data)==ref,'R395_SUPPORT_INTEGRITY')
        total+=len(data);need(total<=MAX_SUPPORT_BYTES,'R395_TOTAL_SUPPORT_LIMIT');retained[ref]=data
    queue=[];summary=[];counts=Counter();technical_complete=0;context_complete=0
    for row in rows:
        absent=[k for k in batch.EDITABLE if not row[k]]
        unavailable=sorted({row[k] for k in batch.SUPPORTS if row[k] in missing})
        for field in absent:
            group=category(field);counts[group]+=1
            queue.append(dict(slot_id=row['slot_id'],protocol=row['protocol'],candidate_family=row['candidate_family'],field=field,category=group))
        technical_complete+=sum(bool(row[d+'_ordinal']) for d in TECHNICAL)
        context_complete+=sum(bool(row[d+'_ordinal']) for d in CONTEXT)
        complete=all(row[d+'_'+k] for d in initial.DIMENSIONS for k in ('ordinal','support_sha256','justification'))
        # Mathematical preview only, even when all six source bytes exist.
        ratings_verified=complete and all(row[d+'_support_sha256'] in retained for d in initial.DIMENSIONS)
        result=None
        if ratings_verified:
            result=initial.compute(*(int(row[d+'_ordinal']) for d in TECHNICAL),[int(row[d+'_ordinal']) for d in CONTEXT])
        summary.append({'slot_id':row['slot_id'],'protocol':row['protocol'],'candidate_family':row['candidate_family'],
                        'missing_fields':absent,'missing_supports':unavailable,'ratings_calculation':result,
                        'status':'DOCUMENTARY_FIELDS_COMPLETE_UNVERIFIED' if not absent and not unavailable else 'PENDING',
                        'baseline_closed':False,'a6':'ND','confirmed_rf':None})
    report=dev.seal({'schema':SCHEMA,'scope':'PROSPECTIVE_DOCUMENTARY_ONLY','matrix_sha256':pin,'dev_registry_sha256':registry_pin,
        'planned_slots':54,'editable_fields':54*len(batch.EDITABLE),'completed_fields':54*len(batch.EDITABLE)-len(queue),
        'missing_fields':len(queue),'pending_by_category':dict(sorted(counts.items())),
        'technical_ordinals_present':technical_complete,'context_ordinals_present':context_complete,
        'support_references':len(refs),'verified_supports':len(retained),'missing_supports':missing,'verified_support_bytes':total,
        'documentary_rows_complete':sum(r['status']=='DOCUMENTARY_FIELDS_COMPLETE_UNVERIFIED' for r in summary),
        'mathematical_previews':sum(r['ratings_calculation'] is not None for r in summary),
        'records':summary,'baseline_closed':0,'formal_pilots_admitted':0,'experimental_admitted':0,
        'paired_observations':0,'operational_dispatch':False,'a6':'ND','confirmed_rf':None,'a9':'NOT_PUBLISHED','p7':'DRAFT_NOT_FROZEN','p8':'NO-GO'})
    return report,queue,retained


def render(report):
    lines=['ARDREC / R395 / PREPARACION PROSPECTIVA I1-I2',
           'SLOTS='+str(report['planned_slots']),
           f"FIELDS={report['completed_fields']}/{report['editable_fields']}",
           f"SUPPORTS={report['verified_supports']}/{report['support_references']}",
           f"TECHNICAL_ORDINALS={report['technical_ordinals_present']}/162",
           f"CONTEXT_ORDINALS={report['context_ordinals_present']}/162",
           'NATIVE_R0_PREVIEWS='+str(report['mathematical_previews'])]
    lines.extend(f'MISSING_{k}={v}' for k,v in report['pending_by_category'].items())
    lines+=['BASELINES_CLOSED=0 | EXPERIMENTAL_ADMITTED=0 | P8=NO-GO','REPORT_SHA256='+report['sha256']]
    return '\n'.join(lines)+'\n'


def run(args):
    from ardrec.experiments.r382_profile_replay import private_directory
    folder=private_directory(args.output)
    need(not any(folder.iterdir()),'R395_OUTPUT_NOT_EMPTY')
    source=private_directory(args.matrix.parent);support=private_directory(args.supports)
    roots=[source,support,args.registry.parent]
    if args.new_supports is not None: roots.append(private_directory(args.new_supports))
    need(all(not folder.is_relative_to(p) and not p.is_relative_to(folder) for p in roots),'R395_OUTPUT_OVERLAP')
    source_raw=batch.i2.read_private(args.matrix,batch.MAX_MATRIX)
    read_matrix(source_raw,args.sha256)
    registry_raw=batch.i2.read_private(args.registry,1048576);registry=parse(registry_raw)
    need(registry_raw==dev.canonical(registry),'R395_REGISTRY_CANONICAL')
    matrix=source_raw;change_raw=None;changes=[]
    if args.changes is not None:
        change_raw=batch.i2.read_private(args.changes,batch.MAX_MATRIX)
        need(sha(change_raw)==dev.pin(args.changes_sha256),'R395_CHANGE_PIN')
        matrix,changes=merge(source_raw,args.sha256,change_raw)
    else:
        need(args.changes_sha256 is None and args.new_supports is None,'R395_EXTRA_ARGS')
    def material(ref):
        # Immutable original bytes have precedence. No arbitrary pathname.
        try:return batch.i2.read_private(support/(ref+'.bin'),batch.i2.MAX_SUPPORT_BYTES)
        except FileNotFoundError:
            if args.new_supports is None:raise
            return batch.i2.read_private(args.new_supports/(ref+'.bin'),batch.i2.MAX_SUPPORT_BYTES)
    report,queue,retained=evaluate(matrix,sha(matrix),registry,args.registry_sha256,material)
    # New fields may be staged only if all their referenced bytes are present.
    need(not changes or not report['missing_supports'],'R395_INCOMPLETE_MATERIAL_IMPORT')
    need(sha(source_raw)==args.sha256 and batch.i2.read_private(args.matrix,batch.MAX_MATRIX)==source_raw and
         batch.i2.read_private(args.registry,1048576)==registry_raw,'R395_SOURCE_CHANGED')
    need(change_raw is None or batch.i2.read_private(args.changes,batch.MAX_MATRIX)==change_raw,'R395_CHANGES_CHANGED')
    # Repeat pure calculation and check each source again before writing anything.
    second,queue2,retained2=evaluate(matrix,sha(matrix),registry,args.registry_sha256,material)
    need(dev.canonical(report)==dev.canonical(second) and queue==queue2 and retained==retained2,'R395_REPLAY_MISMATCH')
    content=folder/'soportes';content.mkdir(mode=0o700)
    for ref,data in sorted(retained.items()):write_new(content/(ref+'.bin'),data)
    write_new(folder/'matriz-candidata.csv',matrix)
    write_new(folder/'pendientes.csv',encode(queue,QUEUE_FIELDS))
    write_new(folder/'cambios-plantilla.csv',encode([],CHANGE_FIELDS))
    write_new(folder/'review-report.json',dev.canonical(report))
    if change_raw is not None:write_new(folder/'cambios-aplicados.csv',change_raw)
    transaction=dev.seal({'schema':SCHEMA+'-receipt','source_matrix_sha256':args.sha256,'candidate_matrix_sha256':sha(matrix),
        'changes_sha256':None if change_raw is None else sha(change_raw),'changes_count':len(changes),'report_sha256':report['sha256'],
        'dev_registry_sha256':args.registry_sha256,'new_operational_effects':0,'p7':'DRAFT_NOT_FROZEN','p8':'NO-GO'})
    write_new(folder/'transaction.json',dev.canonical(transaction))
    # Verify the copied content; no original files are rewritten.
    for ref,data in retained.items():need(batch.i2.read_private(content/(ref+'.bin'),batch.i2.MAX_SUPPORT_BYTES)==data,'R395_COPY_VERIFY')
    need(batch.i2.read_private(folder/'matriz-candidata.csv',batch.MAX_MATRIX)==matrix,'R395_MATRIX_COPY_VERIFY')
    manifest=''.join(f'{sha(p.read_bytes())}  {p.relative_to(folder)}\n' for p in sorted(folder.rglob('*')) if p.is_file()).encode('ascii')
    write_new(folder/'SHA256SUMS',manifest)
    sys.stdout.write(render(report));print('TRANSACTION_SHA256='+transaction['sha256']);print('WORKSPACE='+str(folder))


def main(argv=None):
    os.umask(0o077)
    parser=argparse.ArgumentParser(description='R395: importacion prospectiva por lotes sin modificar fuente')
    for name in ('matrix','supports','registry','output'):parser.add_argument('--'+name,type=Path,required=True)
    for name in ('sha256','registry-sha256'):parser.add_argument('--'+name,required=True)
    parser.add_argument('--changes',type=Path);parser.add_argument('--changes-sha256');parser.add_argument('--new-supports',type=Path)
    args=parser.parse_args(argv)
    try:
        need((args.changes is None)==(args.changes_sha256 is None),'R395_CHANGE_ARGUMENTS')
        run(args);return 0
    except (ValueError,OSError,TypeError,KeyError,UnicodeError,csv.Error) as exc:
        code=str(exc);print('R395_STOP='+ (code if re.fullmatch('[A-Z][A-Z0-9_]{1,100}',code) else type(exc).__name__),file=sys.stderr);return 2

if __name__=='__main__':raise SystemExit(main())

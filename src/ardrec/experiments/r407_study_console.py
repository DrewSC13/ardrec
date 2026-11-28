"""R407: operator console for real I1 sources and prospective I2 reviews.
No guest execution, operational authorization, A6 admission or A9 publication.
"""
from __future__ import annotations
import argparse
import base64
import fcntl
import os
import re
import stat
import tempfile
from pathlib import Path
from ardrec.experiments import r406_admin_inventory as inv

SCHEMA='ARDREC-R407-REVIEW-v1'
DIMENSIONS=('exposure','probability','impact')
CONTEXT=('operational_importance','data_sensitivity','dependencies')
MAX_SUPPORT=1048576

def need(ok,code):
    if not ok:raise ValueError(code)

def validate_sources(inventory, matrix, native_report):
    inv.verify_seal(inventory,inventory['sha256'])
    need(inventory['schema']==inv.SCHEMA and inventory['p8']=='NO-GO' and inventory['baseline_closed']==0,'I1_SCOPE')
    need([r['slot_id'] for r in inventory['rows']]==inv.SLOTS and [r['slot_id'] for r in matrix]==inv.SLOTS,'SLOT_SCOPE')
    need(native_report['planned_slots']==54 and native_report['context_ordinals_present']==162 and native_report['technical_ordinals_present']==0 and native_report['baseline_closed']==0 and not native_report['missing_supports'],'I2_SOURCE_SCOPE')
    for a,b in zip(inventory['rows'],matrix,strict=True):
        need(a['protocol']==b['protocol'] and a['administrative_service_observed'] is True and a['shutdown_verified'] is True and a['effective_experimental_identity_admitted'] is False and a['a6']=='ND','ADMIN_SCOPE')
        need(all(type(a[k]) is str and inv.HEX.fullmatch(a[k]) for k in ('observed_configuration_file_sha256','original_configuration_sha256','source_receipt_file_sha256')),'I1_PINS')
        need(all(b[d+'_ordinal'] in ('1','2','3','4','5') and b[d+'_support_sha256'] and b[d+'_justification'] for d in CONTEXT),'CONTEXT_MISSING')
    return True

def make_review(inventory,row,dim,ordinal,why,reviewer,raw):
    need(dim in DIMENSIONS and type(ordinal) is int and 1<=ordinal<=5,'ORDINAL_INVALID')
    need(type(why) is str and 10<=len(why.strip())<=1500 and type(reviewer) is str and 2<=len(reviewer.strip())<=120 and all(ord(c)>=32 and ord(c)!=127 for c in why+reviewer),'REVIEW_TEXT_INVALID')
    need(type(raw) is bytes and 0<len(raw)<=MAX_SUPPORT,'SUPPORT_SIZE')
    pin=inv.sha(raw)
    need(pin not in {r['source_receipt_file_sha256'] for r in inventory['rows']},'ADMIN_RECEIPT_NOT_REVIEW_SUPPORT')
    need(row in inventory['rows'],'UNIT_NOT_BOUND')
    return inv.seal({'schema':SCHEMA,'inventory_sha256':inventory['sha256'],'slot_id':row['slot_id'],'protocol':row['protocol'],'configuration_sha256':row['observed_configuration_file_sha256'],'dimension':dim,'ordinal':ordinal,'justification':why,'reviewer_reference':reviewer,'support_sha256':pin,'support_base64':base64.b64encode(raw).decode('ascii'),'reviewer_independence_verified':False,'baseline_closed':False,'p8':'NO-GO'})

def verify_review(doc,inventory,row):
    inv.verify_seal(doc,doc['sha256'])
    raw=base64.b64decode(doc['support_base64'],validate=True)
    need(doc==make_review(inventory,row,doc['dimension'],doc['ordinal'],doc['justification'],doc['reviewer_reference'],raw),'REVIEW_BINDING')
    return raw

def build(inventory,matrix,records,compute,forbidden):
    need(len(records)<=162,'REVIEW_COUNT_LIMIT')
    by={r['slot_id']:r for r in inventory['rows']}; reviews={}; total=0
    for doc in records:
        row=by[doc['slot_id']];total+=len(verify_review(doc,inventory,row));need(total<=64*MAX_SUPPORT,'TOTAL_SUPPORT_LIMIT')
        need(doc['support_sha256'] not in forbidden,'SUPPORT_DEV_OR_ADMIN_RECEIPT')
        key=(doc['slot_id'],doc['dimension']);need(key not in reviews,'DUPLICATE_REVIEW');reviews[key]=doc
    out=[]
    for a,b in zip(inventory['rows'],matrix,strict=True):
        uid=a['slot_id'];context=[int(b[d+'_ordinal']) for d in CONTEXT];cn=compute(1,1,1,context)['normalized_criticality']
        need(cn==a['candidate_normalized_criticality'],'CONTEXT_DRIFT')
        values={d:reviews[(uid,d)]['ordinal'] if (uid,d) in reviews else None for d in DIMENSIONS}
        risk=compute(*(values[d] for d in DIMENSIONS),context)['initial_risk'] if all(v is not None for v in values.values()) else None
        out.append({'slot_id':uid,'protocol':a['protocol'],'family':a['candidate_family'],'variant':a['variant_draft'],'version':a['package_version'],'configuration_kind':a['configuration_kind'],'configuration_sha256':a['observed_configuration_file_sha256'],'matrix_configuration_matches':b['configuration_sha256']==a['observed_configuration_file_sha256'],'ratings':values,'context':context,'cn_candidate':cn,'r0_candidate':risk,'r0_confirmed':None,'a6':'ND','rf':None,'a9':'NOT_PUBLISHED'})
    return inv.seal({'schema':'ARDREC-R407-CONSOLE-v1','inventory_sha256':inventory['sha256'],'rows':out,'review_count':len(reviews),'r0_candidates':sum(r['r0_candidate'] is not None for r in out),'configuration_mismatches':sum(not r['matrix_configuration_matches'] for r in out),'baseline_closed':0,'experimental_admitted':0,'p7':'DRAFT_NOT_FROZEN','p8':'NO-GO'})

def render(report,protocol=None,slot=None,color=False):
    green='\033[32m' if color else '';yellow='\033[33m' if color else '';reset='\033[0m' if color else ''
    lines=['ARDREC / CONSOLA I1-I2 / FUENTES REALES','UNIDAD  FAMILIA   EXP PRO IMP  CN     R0 CAND.    CONFIG MATRIZ']
    for r in report['rows']:
        if protocol and r['protocol']!=protocol or slot and r['slot_id']!=slot:continue
        v=['ND' if r['ratings'][d] is None else str(r['ratings'][d]) for d in DIMENSIONS]; risk=r['r0_candidate'] or 'ND';cfg='MATCH' if r['matrix_configuration_matches'] else 'REVIEW'
        lines.append(f"{r['slot_id']:7} {r['family']:9} {v[0]:3} {v[1]:3} {v[2]:3} {r['cn_candidate']:6} {risk:11} {green if cfg=='MATCH' else yellow}{cfg}{reset}")
        if slot:lines.extend([f"VERSION={r['version']}",f"CONFIG_SHA256={r['configuration_sha256']}",f"CONFIG_KIND={r['configuration_kind']}",f"VARIANT={r['variant']}"])
    lines.extend([f"REVIEWS={report['review_count']}/162 R0_CANDIDATES={report['r0_candidates']}/54",'MATRIX_CONFIGURATION_MISMATCHES='+str(report['configuration_mismatches']),'R0_CONFIRMED=0 | A6=ND | RF=NULL | A9=NOT_PUBLISHED | P8=NO-GO'])
    return '\n'.join(lines)+'\n'

def read_records(root):
    inv.private_dir(root);out=[]
    for p in sorted(root.iterdir()):
        need(re.fullmatch(r'(SSH|FTP|SMB)-(0[1-9]|1[0-8])\.(exposure|probability|impact)\.json',p.name) is not None,'UNKNOWN_REVIEW_FILE')
        raw=inv.read(p,2*MAX_SUPPORT);d=inv.parse(raw);need(raw==inv.canonical(d) and p.name==d['slot_id']+'.'+d['dimension']+'.json','REVIEW_FILE_BINDING');out.append(d)
    return out

def write_record(root,doc):
    inv.private_dir(root);p=root/(doc['slot_id']+'.'+doc['dimension']+'.json');need(not p.exists() and not p.is_symlink(),'REVIEW_ALREADY_RECORDED')
    # Exclusive publish, no replacement; interrupted staging is outside the ledger.
    fd,tmp=tempfile.mkstemp(prefix='.r407-staging-',dir=root.parent)
    try:
        with os.fdopen(fd,'wb') as f:f.write(inv.canonical(doc));f.flush();os.fsync(f.fileno())
        os.link(tmp,p,follow_symlinks=False)
    finally:os.unlink(tmp)
    fd=os.open(root,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)
    need(inv.read(p,2*MAX_SUPPORT)==inv.canonical(doc),'REVIEW_WRITE_VERIFY')

def load(args):
    from ardrec.experiments import r395_baseline_batch as native
    from ardrec.experiments.initial_assessment import compute
    ii=inv.index_only(args.inventory_root,args.inventory_manifest); inventory=inv.pinned_doc(args.inventory_root,'inventory.json',ii,args.inventory_report)
    si=inv.index_only(args.study_root,args.study_manifest);raw=inv.bound_bytes(args.study_root,si,'matriz-candidata.csv');matrix=native.read_matrix(raw,args.matrix_pin)
    ri=inv.index_only(args.registry_root,args.registry_manifest);registry=inv.pinned_doc(args.registry_root,'registry.json',ri,args.registry_report)
    nr,_,_=native.evaluate(raw,args.matrix_pin,registry,args.registry_report,lambda pin:inv.bound_bytes(args.study_root,si,'soportes/'+pin+'.bin'))
    validate_sources(inventory,matrix,nr)
    # Prohibit DEV material and original administrative receipts as sole rating support.
    forbidden=native.dev_supports(registry,args.registry_report)|{r['source_receipt_file_sha256'] for r in inventory['rows']}
    return inventory,matrix,compute,forbidden

def main(argv=None):
    import sys
    os.umask(0o077);need(os.geteuid()!=0,'ROOT_FORBIDDEN')
    p=argparse.ArgumentParser(description='ARDREC consola nativa de revision I1-I2',allow_abbrev=False)
    for k in ('inventory-root','study-root','registry-root','review-root'):p.add_argument('--'+k,type=Path,required=True)
    for k in ('inventory-manifest','inventory-report','study-manifest','matrix-pin','registry-manifest','registry-report'):p.add_argument('--'+k,required=True)
    p.add_argument('--protocol',choices=inv.PROTOS);p.add_argument('--slot',choices=inv.SLOTS);p.add_argument('--review',choices=DIMENSIONS);p.add_argument('--ordinal',type=int);p.add_argument('--support',type=Path);p.add_argument('--reason');p.add_argument('--reviewer');p.add_argument('--configuration-sha256');p.add_argument('--confirm-review',action='store_true')
    a=p.parse_args(argv);inventory,matrix,compute,forbidden=load(a)
    inv.private_dir(a.review_root)
    lock=os.open(a.review_root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        records=read_records(a.review_root);before=build(inventory,matrix,records,compute,forbidden)
        if a.review:
            need(a.slot and a.ordinal is not None and a.support and a.reason and a.reviewer and a.confirm_review and not a.protocol,'EXPLICIT_REVIEW_REQUIRED')
            row=next(r for r in inventory['rows'] if r['slot_id']==a.slot)
            need(a.configuration_sha256==row['observed_configuration_file_sha256'],'REVIEW_CONFIGURATION_PIN_REQUIRED')
            doc=make_review(inventory,row,a.review,a.ordinal,a.reason,a.reviewer,inv.read(a.support,MAX_SUPPORT));after=build(inventory,matrix,records+[doc],compute,forbidden)
            write_record(a.review_root,doc);need(build(inventory,matrix,read_records(a.review_root),compute,forbidden)==after,'REVIEW_REPLAY');before=after
            print('REVIEW_SHA256='+doc['sha256'])
        else:need(not any((a.ordinal is not None,a.support,a.reason,a.reviewer,a.configuration_sha256,a.confirm_review)),'UNEXPECTED_REVIEW_ARGUMENT')
        print(render(before,a.protocol,a.slot,sys.stdout.isatty()),end='');return 0
    finally:os.close(lock)

if __name__=='__main__':
    try:raise SystemExit(main())
    except (ValueError,OSError,KeyError,TypeError) as e:print('R407_STOP='+str(e)[:200]);raise SystemExit(2)

"""R410: materialize observed main-file references, preserving scope and history.
The content-addressed files are real retained main configuration bytes, not a
complete effective configuration or technical evidence admission.
"""
from collections import Counter
from fractions import Fraction
from ardrec.experiments import r406_admin_inventory as inv
from ardrec.experiments import r407_study_console as console
from ardrec.experiments import r408_reconciliation as reconcile

SCHEMA='ARDREC-R410-MATERIAL-I2-v1'

def need(ok,code):
    if not ok: raise ValueError(code)

def representatives(inventory):
    inv.verify_seal(inventory,inventory['sha256'])
    need(inventory['schema']==inv.SCHEMA and inventory['p8']=='NO-GO' and inventory['baseline_closed']==0 and [r['slot_id'] for r in inventory['rows']]==inv.SLOTS,'INVENTORY_SCOPE')
    reps={}
    for r in inventory['rows']:
        pin=r['observed_configuration_file_sha256']
        need(type(pin) is str and inv.HEX.fullmatch(pin) and r['administrative_service_observed'] is True and r['shutdown_verified'] is True and r['effective_experimental_identity_admitted'] is False and r['a6']=='ND','OBSERVED_SCOPE')
        reps.setdefault(pin,r)
    return reps

def build(inventory,matrix,reviews,compute,forbidden,materials):
    reps=representatives(inventory)
    need(set(materials)==set(reps),'MATERIAL_COVERAGE')
    for pin,raw in materials.items():
        need(type(raw) is bytes and 0<len(raw)<=console.MAX_SUPPORT and inv.sha(raw)==pin and pin not in forbidden,'MAIN_FILE_MATERIAL_INVALID')
    rows,binding,supports=reconcile.project(inventory,matrix,reviews,compute,forbidden)
    calculated=console.build(inventory,matrix,reviews,compute,forbidden)
    records=[]
    for row,b,c in zip(rows,binding['bindings'],calculated['rows'],strict=True):
        pin=b['observed_main_file_sha256'];raw=materials[pin]
        need(not row['configuration_sha256'] or row['configuration_sha256']==pin,'REFERENCE_DRIFT')
        need(pin not in supports or supports[pin]==raw,'SUPPORT_COLLISION');supports[pin]=raw
        row['configuration_sha256']=pin
        vals=[c['ratings'][d] for d in console.DIMENSIONS]
        lo=Fraction(compute(*(v if v is not None else 1 for v in vals),c['context'])['initial_risk'])
        hi=Fraction(compute(*(v if v is not None else 5 for v in vals),c['context'])['initial_risk'])
        need(0<=lo<=hi<=1,'RISK_BOUNDS_INVALID')
        point=c['r0_candidate'];need(point is None or lo==hi==Fraction(point),'POINT_DRIFT')
        records.append({'slot_id':row['slot_id'],'protocol':row['protocol'],'main_file_sha256':pin,'material_source_slot':reps[pin]['slot_id'],'configuration_scope':'OBSERVED_MAIN_FILE_ONLY','historical_comparison':b['historical_comparison'],'ratings':c['ratings'],'cn_candidate':c['cn_candidate'],'r0_candidate':point,'r0_domain_lower':str(lo),'r0_domain_upper':str(hi),'full_effective_configuration_attested':False,'baseline_closed':False,'a6':'ND','confirmed_rf':None,'a9':'NOT_PUBLISHED'})
    report=inv.seal({'schema':SCHEMA,'inventory_sha256':inventory['sha256'],'reconciliation_sha256':binding['sha256'],'records':records,'main_file_material_references':len(records),'unique_main_file_materials':len(reps),'review_count':len(reviews),'r0_candidates':calculated['r0_candidates'],'full_effective_configuration_attested':0,'baseline_closed':0,'experimental_admitted':0,'a6':'ND','confirmed_rf':None,'a9':'NOT_PUBLISHED','p7':'DRAFT_NOT_FROZEN','p8':'NO-GO'})
    return rows,report,supports

def render(report):
    lines=['ARDREC / R410 / MATERIAL REAL Y R0 CANDIDATO','PROTO   UNIDADES  MATERIAL    EXP PRO IMP   R0 (DOMINIO)']
    for p in inv.PROTOS:
        rs=[r for r in report['records'] if r['protocol']==p]; counts=Counter(tuple(r['ratings'][d] for d in console.DIMENSIONS) for r in rs)
        for values,n in counts.items():
            matching=[r for r in rs if tuple(r['ratings'][d] for d in console.DIMENSIONS)==values];domains=sorted({(r['r0_domain_lower'],r['r0_domain_upper']) for r in matching});labels=' '.join('ND' if v is None else str(v) for v in values)
            lines.append(f'{p:7} {n:8}  {n:2}/{n:<2}       {labels:12} '+','.join('['+a+','+b+']' for a,b in domains))
    lines += [f"MAIN_FILE_REFERENCES={report['main_file_material_references']}/54",f"UNIQUE_MAIN_FILES={report['unique_main_file_materials']}",f"REVIEWS={report['review_count']}/162",f"R0_CANDIDATES={report['r0_candidates']}/54",'FULL_EFFECTIVE_CONFIGURATION_ATTESTED=0/54','BASELINES_CLOSED=0/54 | A6=ND | RF=NULL | A9=NOT_PUBLISHED | P8=NO-GO']
    return '\n'.join(lines)+'\n'

def export(args, materials, destination):
    """Export a new private revision from current R407 reviewed inputs."""
    import fcntl,os
    from ardrec.experiments import r395_baseline_batch as native
    from ardrec.experiments import matrix_batch as batch
    from ardrec.coordination.r384_dev_cycle import write_new
    inventory,matrix,compute,forbidden=console.load(args)
    si=inv.index_only(args.study_root,args.study_manifest)
    ri=inv.index_only(args.registry_root,args.registry_manifest)
    registry=inv.pinned_doc(args.registry_root,'registry.json',ri,args.registry_report)
    inv.private_dir(destination);need(not any(destination.iterdir()),'OUTPUT_NOT_EMPTY')
    inv.private_dir(args.review_root)
    fd=os.open(args.review_root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        reviews=console.read_records(args.review_root)
        rows,report,supports=build(inventory,matrix,reviews,compute,forbidden,materials)
        raw=native.encode(rows,batch.FIELDS);pin=native.sha(raw)
        def material(ref):
            return supports[ref] if ref in supports else inv.bound_bytes(args.study_root,si,'soportes/'+ref+'.bin')
        result,queue,retained=native.evaluate(raw,pin,registry,args.registry_report,material)
        need(not result['missing_supports'] and result['baseline_closed']==0 and result['technical_ordinals_present']==len(reviews) and result['mathematical_previews']==report['r0_candidates'],'NATIVE_EXPORT_MISMATCH')
        need(build(inventory,matrix,console.read_records(args.review_root),compute,forbidden,materials)==(rows,report,supports),'REPLAY_DRIFT')
        for r in rows:need(r['configuration_sha256'] in retained,'CONFIG_MATERIAL_MISSING')
        d=destination/'soportes';d.mkdir(mode=0o700)
        for ref,data in sorted(retained.items()):write_new(d/(ref+'.bin'),data)
        write_new(destination/'matriz-candidata.csv',raw)
        write_new(destination/'material-report.json',inv.canonical(report))
        write_new(destination/'native-review.json',native.dev.canonical(result))
        write_new(destination/'pendientes.csv',native.encode(queue,native.QUEUE_FIELDS))
        tx=inv.seal({'schema':SCHEMA+'-export','candidate_matrix_sha256':pin,'material_report_sha256':report['sha256'],'native_report_sha256':result['sha256'],'scope':'MAIN_FILE_MATERIAL_ONLY_NOT_FULL_EFFECTIVE_CONFIGURATION','p8':'NO-GO'})
        write_new(destination/'transaction.json',inv.canonical(tx))
        write_new(destination/'README.txt',b'Configuration_sha256 references actual observed main-file bytes only. Not full effective configuration. No baseline closure, A6 admission, A9 or P8 authority.\n')
        manifest=''.join(f'{inv.sha(p.read_bytes())}  {p.relative_to(destination)}\n' for p in sorted(destination.rglob('*')) if p.is_file()).encode('ascii')
        write_new(destination/'SHA256SUMS',manifest)
        index=inv.index_only(destination,inv.sha(manifest))
        for n in index:inv.bound_bytes(destination,index,n)
        print(render(report),end='');print('MATRIX_SHA256='+pin+'\nTRANSACTION_SHA256='+tx['sha256']+'\nCANDIDATE_MANIFEST_SHA256='+inv.sha(manifest));return report
    finally:os.close(fd)

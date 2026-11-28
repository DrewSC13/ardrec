"""Read-only I1 inventory of actual isolated administrative observations.
No service execution, network access, risk admission or operational publication.
"""
from __future__ import annotations
import csv, hashlib, io, json, os, re, stat
from pathlib import Path
from collections import Counter
SCHEMA400='ARDREC-R400-ISOLATED-SERVICE-STATE-v1'
SCHEMA_R02='ARDREC-R400-R02-SUCCESSOR-v1'
SCHEMA401='ARDREC-R401-PROTOCOL-ISOLATED-OBSERVATION-v1'
HEX=re.compile(r'[0-9a-f]{64}\Z')
PROTOS=('SSH','FTP','SMB')
SLOTS=[f'{p}-{i:02d}' for p in PROTOS for i in range(1,19)]
FIELDS=('machine_id_sha256','hostname_sha256','stored_config_sha256')
MASKS=('ssh.service','sshd.service','ssh.socket','vsftpd.service','smbd.service','nmbd.service','samba.service','samba-ad-dc.service','winbind.service')
PRIMARY={'SSH':'ssh.service','FTP':'vsftpd.service','SMB':'smbd.service'}
PACKAGE={'SSH':'openssh-server','FTP':'vsftpd','SMB':'samba'}
CONFIG={'SSH':'/etc/ssh/sshd_config','FTP':'/etc/vsftpd.conf','SMB':'/etc/samba/smb.conf'}
EXECUTABLE={'SSH':'/usr/sbin/sshd','FTP':'/usr/sbin/vsftpd','SMB':'/usr/sbin/smbd'}
TECH=('exposure','probability','impact')
CONTEXT=('operational_importance','data_sensitivity','dependencies')
SCHEMA = "ARDREC-R406-ADMINISTRATIVE-I1-v1"

def need(condition, code):
    if not condition:
        raise ValueError(code)

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def canonical(doc):
    return json.dumps(doc, sort_keys=True, separators=(',', ':'), ensure_ascii=True, allow_nan=False).encode('ascii')

def parse(raw):
    def unique(pairs):
        out = {}
        for key, value in pairs:
            need(key not in out, 'DUPLICATE_JSON_KEY')
            out[key] = value
        return out
    return json.loads(raw, object_pairs_hook=unique, parse_constant=lambda _: (_ for _ in ()).throw(ValueError('NONFINITE_JSON')))

def private_dir(path):
    info = path.lstat()
    need(path.resolve(strict=True) == path and stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700, 'PRIVATE_DIRECTORY_INVALID')

def read(path, limit=4 * 1024 * 1024, private=True, *, allow_empty_log=False):
    need(path.resolve(strict=True) == path, 'SOURCE_PATH_INVALID')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, 'rb') as handle:
        a = os.fstat(handle.fileno())
        need(stat.S_ISREG(a.st_mode) and a.st_nlink == 1, 'SOURCE_FILE_TYPE_OR_LINK_INVALID')
        need(0 <= a.st_size <= limit, 'SOURCE_FILE_SIZE_INVALID')
        need(a.st_size > 0 or (allow_empty_log and path.suffix in ('.stdout', '.stderr')), 'SOURCE_FILE_EMPTY')
        if private:
            need(a.st_uid == os.geteuid() and not a.st_mode & 0o077, 'SOURCE_FILE_NOT_PRIVATE')
        raw = handle.read(limit + 1)
        b = os.fstat(handle.fileno())
        need(len(raw) == a.st_size and metadata(a) == metadata(b) == metadata(path.lstat()), 'SOURCE_FILE_CHANGED')
    return raw

def metadata(st):
    return (st.st_dev, st.st_ino, st.st_mode, st.st_uid, st.st_gid, st.st_size, st.st_mtime_ns, st.st_ctime_ns, st.st_nlink)

def verify_seal(doc, pin):
    need(type(doc) is dict and doc.get('sha256') == pin and HEX.fullmatch(pin) is not None
         and sha(canonical({k:v for k,v in doc.items() if k!='sha256'})) == pin, 'SEALED_DOCUMENT_MISMATCH')

def seal(doc):
    need('sha256' not in doc,'ALREADY_SEALED');return {**doc,'sha256':sha(canonical(doc))}

def index_only(root,pin):
    private_dir(root);raw=read(root/'SHA256SUMS');need(sha(raw)==pin,'MANIFEST_PIN')
    entries={}
    for line in raw.decode('ascii').splitlines():
        m=re.fullmatch(r'([0-9a-f]{64})  ([A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*)',line)
        need(m is not None,'MANIFEST_FORMAT');h,n=m.groups()
        need(n not in entries and n!='SHA256SUMS' and not {'.','..'}&set(Path(n).parts),'MANIFEST_PATH');entries[n]=h
    return entries

def pinned_doc(root,name,entries,pin):
    raw=read(root/name);need(entries.get(name)==sha(raw),'DOCUMENT_BYTE_PIN:'+name)
    doc=parse(raw);need(raw==canonical(doc),'DOCUMENT_CANONICAL:'+name);verify_seal(doc,pin);return doc

def bound_bytes(root, index, relative):
    raw=read(root/relative);need(index.get(relative)==sha(raw),'R399_FILE_PIN:'+relative);return raw

def bound_doc(root,index,relative):
    raw=bound_bytes(root,index,relative);d=parse(raw);need(raw==canonical(d),'R399_DOCUMENT_CANONICAL:'+relative);return d

def no_nic400(inv):
    def walk(rows):
        for x in rows:
            yield x;yield from walk(x.get('pci_bridge',{}).get('devices',[]))
    need(type(inv) is list,'PCI_INVENTORY');devices=[x for bus in inv for x in walk(bus.get('devices',[]))]
    return bool(devices) and all(type(x['class_info']['class']) is int and x['class_info']['class']>>8!=2 for x in devices)

def orderly400(events):
    return any(x.get('event')=='SHUTDOWN' and x.get('data',{}).get('guest') is True and x.get('data',{}).get('reason')=='guest-shutdown' for x in events)

def state_shape(s):
    return type(s) is dict and set(s)=={'LoadState','ActiveState','SubState','MainPID'} and type(s['MainPID']) is int and s['MainPID']>=0 and all(type(s[k]) is str and 0<len(s[k])<=64 for k in ('LoadState','ActiveState','SubState'))

def verify_cleanup(d):
    need(type(d) is dict and set(d)=={'primary_error','stop_command','stop_states','stop_verification','remask','masked_states','masked_inactive','remask_or_verify_error'},'R02_DIAGNOSTIC_SHAPE')
    need(d['primary_error'] is None and d['remask_or_verify_error'] is None and all(d[k]=='PASS' for k in ('stop_command','stop_verification','remask','masked_inactive')),'R02_CLEANUP_NOT_VERIFIED')
    states=d['stop_states'];need(type(states) is list and 1<=len(states)<=41 and all(state_shape(s) for s in states),'R02_STOP_STATES')
    need(states[-1]['ActiveState']=='inactive' and states[-1]['MainPID']==0,'R02_STOP_FINAL')
    need(not any(s['ActiveState']=='inactive' and s['MainPID']==0 for s in states[:-1]),'R02_STOP_TRACE_ORDER')
    masked=d['masked_states'];need(type(masked) is dict and set(masked)==set(MASKS) and all(state_shape(s) and s['ActiveState']=='inactive' and s['LoadState']=='masked' and s['MainPID']==0 for s in masked.values()),'R02_MASKED_STATES')
    return True

def legacy_validate400(doc,row):
    verify_seal(doc,doc['sha256']);need(doc['schema']==SCHEMA400+'-guest' and doc['binding']==binding400(row,doc['binding']['r399_report_sha256']),'R400_RECEIPT_BINDING');need(doc['status']=='PASS' and doc['error'] is None,'R400_GUEST_FAIL:'+str(doc.get('error'))[:180])
    f=doc['facts'];need(f['identity']==row['identity'] and HEX.fullmatch(f['boot_id_sha256']) is not None and f['boot_id_sha256']!=row['prior_boot_id_sha256'] and f['interfaces']==['lo'] and f['configuration_main_file_preserved'] is True and f['protocol_clients_started']==0,'R400_FACTS')
    h=f['hosts'];need(set(h)=={'before_sha256','after_sha256','loopback_alias_matches'} and h['loopback_alias_matches'] is True and all(HEX.fullmatch(h[k]) for k in ('before_sha256','after_sha256')),'R400_HOSTS')
    keys=f['public_keys'];need(set(keys)==set(row['old_public_keys']),'R400_KEY_ROLES')
    for k,v in keys.items():
        need(set(v)=={'prior_file_sha256','public_key_blob_sha256','new_file_sha256'} and all(HEX.fullmatch(x) for x in v.values()) and v['prior_file_sha256']==row['old_public_keys'][k] and v['new_file_sha256']!=v['prior_file_sha256'],'R400_KEY_BINDING')
    s=f['service'];need(s['unit']==PRIMARY[row['protocol']] and type(s['main_pid']) is int and s['main_pid']>1 and Path(s['executable']).name==Path(EXECUTABLE[row['protocol']]).name and s['active_state']=='active' and type(s['listeners']) is list and 0<len(s['listeners'])<=64,'R400_SERVICE')
    for l in s['listeners']:need(set(l)=={'family','port','scope'} and l['family'] in ('tcp','tcp6') and type(l['port']) is int and 1<=l['port']<=65535 and l['scope'] in ('LOOPBACK','WILDCARD'),'R400_LISTENER')
    v=f['validator'];method={'SSH':'SSHD_DEFAULT_EXPANSION','FTP':'DAEMON_START_ONLY','SMB':'TESTPARM_EXPANSION'}[row['protocol']];need(v['method']==method and ((v['output_sha256'] is None) if row['protocol']=='FTP' else HEX.fullmatch(v['output_sha256']) is not None),'R400_VALIDATOR')
    need(f['cleanup']=={'all_services_masked_inactive':True},'R400_CLEANUP');return f

def check_shutdown(root,idx,uid):
    p='units/'+uid+'/'
    ev=bound_bytes(root,idx,p+'qmp-events.json')
    need(orderly400(parse(ev)) and no_nic400(bound_doc(root,idx,p+'pci-inventory.json')) and bound_doc(root,idx,p+'execution-status.json')=={'process_alive':False,'exit_code':0,'forced_stop':False},'SHUTDOWN_OR_ISOLATION:'+uid)
    return sha(ev)

def binding400(row, r399_report):
    p=row['protocol'];return {'slot_id':row['slot_id'],'protocol':p,'hostname':row['hostname'],'identity':row['identity'],'candidate_sha256':row['candidate_sha256'],'r399_report_sha256':r399_report,'prior_row_sha256':row['prior_row_sha256'],'prior_boot_id_sha256':row['prior_boot_id_sha256'],'old_public_keys':row['old_public_keys'],'package':PACKAGE[p],'package_version':row['package_version'],'config':CONFIG[p],'primary':PRIMARY[p],'executable':EXECUTABLE[p]}

def corrected_paths(protocol):
    need(protocol in ('FTP','SMB'),'PROTOCOL_FORBIDDEN')
    name='vsftpd.conf' if protocol=='FTP' else 'smb.conf'
    unit='vsftpd.service' if protocol=='FTP' else 'smbd.service'
    return '/etc/ardrec-r404/'+name, '/etc/systemd/system/'+unit+'.d/90-ardrec-r404.conf'

def corrected_dropin(protocol):
    path,_=corrected_paths(protocol)
    command='/usr/sbin/vsftpd '+path if protocol=='FTP' else '/usr/sbin/smbd --foreground --no-process-group --configfile='+path
    # Type=exec is not a readiness oracle; actual listener and PID are mandatory.
    return ('[Service]\nType=exec\nExecStart=\nExecStart='+command+'\nRestart=no\nKillMode=control-group\n').encode('ascii')


REPAIR_SCHEMAS={'FTP':'ARDREC-R404-LOOPBACK-SERVICE-REPAIR-v1','SMB':'ARDREC-R405-SMB-LOCAL-UNIT-v1'}

def repair_facts(doc, record, r399_report, schema):
    verify_seal(doc,doc['sha256'])
    p=record['protocol']
    need(p in REPAIR_SCHEMAS and schema==REPAIR_SCHEMAS[p],'REPAIR_SCHEMA')
    need(doc['schema']==schema+'-guest' and doc['binding']==binding400(record,r399_report) and doc['status']=='PASS' and doc['error'] is None and doc['startup_diagnostics']=={},'REPAIR_RECEIPT')
    verify_cleanup(doc['cleanup_diagnostics'])
    f=legacy_validate400(seal({'schema':SCHEMA400+'-guest','binding':doc['binding'],'status':'PASS','facts':doc['facts'],'error':None}),record)
    need(all(x['scope']=='LOOPBACK' for x in f['service']['listeners']),'REPAIR_LOCAL_SCOPE')
    r=doc['revision']; conf,drop=corrected_paths(p)
    need(set(r)=={'original_sha256','corrected_sha256','dropin_sha256','changed_declarations','config_path','dropin_path','scope'} and r['original_sha256']==record['identity']['stored_config_sha256'] and r['config_path']==conf and r['dropin_path']==drop and r['scope']=='LOOPBACK_ONLY_REVISED_CONFIGURATION','REVISION_BINDING')
    need(all(type(r[k]) is str and HEX.fullmatch(r[k]) for k in ('original_sha256','corrected_sha256','dropin_sha256')) and r['dropin_sha256']==sha(corrected_dropin(p)) and r['changed_declarations']==(['listen_address'] if p=='FTP' else ['interfaces','bind interfaces only']),'REVISION_POLICY')
    if p=='SMB':
        v=doc['dependency_revision'];need(set(v)=={'vendor_path','vendor_sha256','local_sha256','removed','effective_checked'} and v['vendor_path'] in ('/lib/systemd/system/smbd.service','/usr/lib/systemd/system/smbd.service') and v['removed']==['After','Wants'] and v['effective_checked'] is True and all(type(v[k]) is str and HEX.fullmatch(v[k]) for k in ('vendor_sha256','local_sha256')),'SMB_UNIT_REVISION')
    return f


def replay_repair(root, manifest_pin, report_pin, app_pin, protocol, head, tree, review_pin, r399_pin):
    idx=index_only(root,manifest_pin);schema=REPAIR_SCHEMAS[protocol]
    need(sha(bound_bytes(root,idx,'applicator.py'))==app_pin and bound_bytes(root,idx,'result.rc')==b'0\n','REPAIR_APP_OR_RC')
    report=pinned_doc(root,'service-repair-report.json',idx,report_pin)
    need(report['schema']==schema and report['protocol']==protocol and report['status']=='PASS_REVISED_LOCAL_SERVICE_OBSERVATION' and report['source_head']==head and report['source_tree']==tree and report['review_sha256']==review_pin and report['source_preserved'] is True and report['all_started_shutdowns_verified'] is True and report['original_configuration_preserved_in_successful_rows'] is True,'REPAIR_CAMPAIGN')
    need(report['local_service_observations']==report['new_guest_resumes_recorded']==report['planned_units']==18 and len(report['rows'])==18 and all(report[k]==0 for k in ('technical_ordinals_created','baselines_closed','experimental_admitted','protocol_clients_started')) and report['a6']=='ND' and report['confirmed_rf'] is None and report['a9']=='NOT_PUBLISHED' and report['p8']=='NO-GO','REPAIR_BOUNDARIES')
    plan=bound_doc(root,idx,'plan.json');verify_seal(plan,plan['sha256'])
    ids=[f'{protocol}-{i:02d}' for i in range(1,19)]
    need(plan['schema']==schema+'-plan' and plan['protocol']==protocol and plan['review_sha256']==review_pin and plan['p8']=='NO-GO' and [x['slot_id'] for x in plan['records']]==ids and [x['slot_id'] for x in report['rows']]==ids,'REPAIR_PLAN')
    out=[]
    for record,row in zip(plan['records'],report['rows'],strict=True):
        uid=record['slot_id']; pre='units/'+uid+'/'
        need(record['protocol']==protocol,'REPAIR_PLAN_PROTOCOL')
        raw=bound_bytes(root,idx,pre+'guest-receipt.json');doc=parse(raw);need(raw==canonical(doc),'RECEIPT_CANONICAL')
        facts=repair_facts(doc,record,r399_pin,schema);ev=check_shutdown(root,idx,uid)
        overlay=idx.get(pre+'service-observation.qcow2');need(type(overlay) is str and HEX.fullmatch(overlay),'OVERLAY_MANIFEST_REFERENCE')
        body={'schema':schema+'-row','slot_id':uid,'protocol':protocol,'candidate_sha256':record['candidate_sha256'],'prior_row_sha256':record['prior_row_sha256'],'guest_receipt_sha256':doc['sha256'],'guest_receipt_file_sha256':sha(raw),'qmp_events_sha256':ev,'facts':facts,'revision':doc['revision'],'cleanup_diagnostics':doc['cleanup_diagnostics'],'shutdown_verified':True,'corrected_overlay_sha256':overlay,'technical_ordinal_created':False,'experimental_admitted':False,'a6':'ND','baseline_closed':False,'p8':'NO-GO'}
        if protocol=='SMB':body['dependency_revision']=doc['dependency_revision']
        need(row==seal(body) and row==bound_doc(root,idx,pre+'row.json'),'REPAIR_ROW_REPLAY:'+uid)
        out.append(project(record,row,report_pin,manifest_pin))
    return out


def project(record,row,report_pin,manifest_pin):
    f=row['facts'];p=row['protocol'];rev=row.get('revision');s=f['service']
    need(row['slot_id']==record['slot_id'] and p==record['protocol'],'PROJECT_BINDING')
    return {'slot_id':row['slot_id'],'protocol':p,'candidate_sha256':row['candidate_sha256'],'machine_id_sha256':f['identity']['machine_id_sha256'],'hostname_sha256':f['identity']['hostname_sha256'],'boot_id_sha256':f['boot_id_sha256'],'package_version':record['package_version'],'service_unit':s['unit'],'administrative_service_observed':True,'listener_count':len(s['listeners']),'listener_scope':sorted({x['scope'] for x in s['listeners']}),'original_configuration_sha256':f['identity']['stored_config_sha256'],'observed_configuration_file_sha256':rev['corrected_sha256'] if rev else f['identity']['stored_config_sha256'],'configuration_kind':'REVISED_LOOPBACK_FILE' if rev else 'ORIGINAL_MAIN_FILE','configuration_validation_sha256':f['validator']['output_sha256'],'dependency_revision_sha256':row.get('dependency_revision',{}).get('local_sha256'),'source_row_sha256':row['sha256'],'source_receipt_file_sha256':row['guest_receipt_file_sha256'],'source_report_sha256':report_pin,'source_manifest_sha256':manifest_pin,'source_overlay_manifest_sha256':row.get('corrected_overlay_sha256'),'shutdown_verified':True,'scope':'ADMINISTRATIVE_ISOLATED_OBSERVATION','effective_experimental_identity_admitted':False}


def build_inventory(observations, baseline, design):
    need([r['slot_id'] for r in observations]==SLOTS and [r['slot_id'] for r in baseline['records']]==SLOTS and [r['slot_id'] for r in design['units']]==SLOTS,'INVENTORY_SCOPE')
    need(all(len({r[k] for r in observations})==54 for k in ('boot_id_sha256','machine_id_sha256','hostname_sha256','source_receipt_file_sha256')),'INVENTORY_IDENTITY_COLLISION')
    rows=[]
    for o,b,d in zip(observations,baseline['records'],design['units'],strict=True):
        need(o['protocol']==b['protocol']==d['protocol'] and o['candidate_sha256']==d['candidate_disk_sha256'] and o['original_configuration_sha256']==d['configuration_sha256'],'DESIGN_BINDING:'+o['slot_id'])
        need(o['administrative_service_observed'] is True and o['shutdown_verified'] is True and o['effective_experimental_identity_admitted'] is False,'ADMIN_BOUNDARY')
        need(b['r0_confirmed'] is None and b['baseline_closed'] is False and b['technical_ratings_admitted'] is False,'BASELINE_BOUNDARY')
        if o['protocol']=='SSH':need(b['administrative_observation']['receipt_file_sha256']==o['source_receipt_file_sha256'],'SSH_RETAINED_BINDING')
        rows.append({**o,'design_cell_id':d['design_cell_id'],'candidate_family':d['catalog_family'],'variant_draft':d['variant_draft'],'candidate_normalized_criticality':b['candidate_normalized_criticality'],'r0_confirmed':None,'baseline_closed':False,'a6':'ND','confirmed_rf':None,'a9':'NOT_PUBLISHED'})
    return seal({'schema':SCHEMA,'scope':'I1_ADMINISTRATIVE_SOURCE_INVENTORY_NOT_EXPERIMENTAL_ADMISSION','rows':rows,'counts':dict(Counter(r['protocol'] for r in rows)),'baseline_source_sha256':baseline['sha256'],'design_source_sha256':design['sha256'],'technical_ordinal_created':0,'baseline_closed':0,'experimental_admitted':0,'a6':'ND','confirmed_rf':None,'a9':'NOT_PUBLISHED','p7':'DRAFT_NOT_FROZEN','p8':'NO-GO'})


def render(report):
    lines=['ARDREC / I1 / INVENTARIO ADMINISTRATIVO VERIFICADO','UNIDAD  SERVICIO       VERSION                         CONFIGURACION         ESTADO']
    for r in report['rows']:
        lines.append(f"{r['slot_id']:7} {r['service_unit']:14} {r['package_version']:31} {r['configuration_kind']:24} PASS")
    lines+=['TOTAL='+str(len(report['rows'])),'BASELINES_CLOSED=0 | A6=ND | RF=NULL | A9=NOT_PUBLISHED | P8=NO-GO']
    return '\n'.join(lines)+'\n'


def export_csv(report):
    out=io.StringIO(newline=''); cols=tuple(report['rows'][0]); w=csv.DictWriter(out,fieldnames=cols,lineterminator='\n');w.writeheader()
    for row in report['rows']:
        w.writerow({k:json.dumps(v,ensure_ascii=True,separators=(',',':')) if isinstance(v,(list,dict)) else v for k,v in row.items()})
    return out.getvalue().encode('utf-8')


def main(argv=None):
    import argparse
    parser=argparse.ArgumentParser(description='Inventario I1 administrativo, solo lectura')
    parser.add_argument('--root',type=Path,required=True)
    parser.add_argument('--manifest',required=True);parser.add_argument('--report',required=True)
    parser.add_argument('--csv',action='store_true');a=parser.parse_args(argv)
    idx=index_only(a.root,a.manifest);report=pinned_doc(a.root,'inventory.json',idx,a.report)
    need(report['schema']==SCHEMA and report['p8']=='NO-GO' and report['a6']=='ND','INVENTORY_BOUNDARY')
    if a.csv:
        import sys
        sys.stdout.buffer.write(export_csv(report))
    else:print(render(report),end='')
    return 0

if __name__=='__main__':
    raise SystemExit(main())

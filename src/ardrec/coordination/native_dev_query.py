"""A10 query of a pinned retained native DEV snapshot; no service dispatch.
The native recovery engine runs on an isolated byte-exact private copy only.
No live freshness, operational authorization or technical evidence is inferred.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
from tempfile import TemporaryDirectory

from ardrec.analytics.exact_preview import canonical, digest
from ardrec.experiments.r382_profile_replay import parse
from ardrec.initialization.rule_preflight import preflight_rule_configuration
from ardrec.initialization.initial_preview import prepare_initial_preview
from ardrec.initialization.dependency_preview import prepare_dependency_preview
from ardrec.initialization.control_preview import prepare_control_preview
from ardrec.coordination import native_analytical_consumers as consumers, native_receipt_material as receipts
from ardrec.evidence import native_evidence_provenance as provenance
from ardrec.persistence import DurableStore
from ardrec.persistence.analytical_archive import AnalyticalArchive

SCHEMA='ardrec-al06-retained-native-query-1'
DIRS=('native-store','native-archive','rust-material-and-journal/supports','rust-material-and-journal/parameters')
PINS=('head_sha256','snapshot_sha256','source_sha256','provenance_sha256','receipt_material_sha256','consumer_sha256')
MAX_FILES=4096
MAX_FILE=16*1024*1024
MAX_TOTAL=128*1024*1024

def need(ok,code):
    if not ok: raise ValueError(code)

def private_dir(path):
    p=Path(path); info=p.lstat()
    need(p.is_absolute() and p.resolve(strict=True)==p and stat.S_ISDIR(info.st_mode)
         and info.st_uid==os.geteuid() and not info.st_mode&0o077,'A10_PRIVATE_DIRECTORY')
    return p

def identity(st):
    return (st.st_dev,st.st_ino,st.st_mode,st.st_uid,st.st_nlink,st.st_size,st.st_mtime_ns,st.st_ctime_ns)

def read_private(path,limit=MAX_FILE):
    private_dir(path.parent)
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
    try:
        a=os.fstat(fd)
        need(stat.S_ISREG(a.st_mode) and a.st_uid==os.geteuid() and a.st_nlink==1
             and not a.st_mode&0o077 and a.st_size<=limit,'A10_PRIVATE_FILE')
        with os.fdopen(fd,'rb',closefd=False) as h: raw=h.read(limit+1)
        need(len(raw)==a.st_size and identity(a)==identity(os.fstat(fd))==identity(path.lstat()),'A10_FILE_DRIFT')
        return raw
    finally: os.close(fd)

def scan(root, dest=None):
    """Bounded exact content inventory, optionally copied to a new private root."""
    private_dir(root); files={}; total=0
    for name in DIRS:
        src=private_dir(root/name)
        if dest is not None: (dest/name).mkdir(mode=0o700,parents=True,exist_ok=True)
        stack=[src]
        while stack:
            folder=stack.pop(); private_dir(folder)
            for p in sorted(folder.iterdir()):
                relative=p.relative_to(root).as_posix(); st=p.lstat()
                need(re.fullmatch(r'[A-Za-z0-9_.\-/]+',relative) is not None,'A10_PATH')
                if stat.S_ISDIR(st.st_mode):
                    private_dir(p); stack.append(p)
                    if dest is not None: (dest/relative).mkdir(mode=0o700)
                    continue
                raw=read_private(p); total+=len(raw)
                need(len(files)<MAX_FILES and total<=MAX_TOTAL,'A10_INVENTORY_LIMIT')
                files[relative]=hashlib.sha256(raw).hexdigest()
                if dest is not None:
                    with (dest/relative).open('xb') as h: h.write(raw)
                    (dest/relative).chmod(0o600)
    return files

def source_documents(sources):
    return {**{k:parse(sources[k].source) for k in ('rules','initial','dependencies','controls')},
            **{k:sources[k] for k in ('binding','expected_binding_sha256','catalog','expected_catalog_sha256')}}

def rebuild(d):
    need(type(d) is dict and set(d)=={'rules','initial','dependencies','controls','binding','expected_binding_sha256','catalog','expected_catalog_sha256'},'A10_SOURCE_FIELDS')
    r=preflight_rule_configuration(d['rules']); i=prepare_initial_preview(r,d['initial'])
    dp=prepare_dependency_preview(r,i,d['dependencies']); c=prepare_control_preview(r,i,dp,d['controls'])
    return {**d,'rules':r,'initial':i,'dependencies':dp,'controls':c}

def pin(value):
    need(type(value) is str and re.fullmatch('[0-9a-f]{64}',value) is not None,'A10_PIN'); return value

def query(root,bundle_path,expected,*,include_analysis=False):
    need(os.geteuid()!=0,'A10_ROOT_FORBIDDEN')
    root=private_dir(root); bundle_path=Path(bundle_path)
    raw=read_private(bundle_path,2*1024*1024)
    need(hashlib.sha256(raw).hexdigest()==pin(expected),'A10_BUNDLE_PIN')
    b=parse(raw)
    need(type(b) is dict and set(b)=={'schema','scope','sources','pins','files'} and b['schema']==SCHEMA+'-input'
         and b['scope']=='RETAINED_DEV_SNAPSHOT_ONLY' and canonical(b)==raw,'A10_BUNDLE_SCHEMA')
    need(type(b['pins']) is dict and set(b['pins'])==set(PINS),'A10_PINS')
    for v in b['pins'].values(): pin(v)
    need(type(b['files']) is dict and 0<len(b['files'])<=MAX_FILES,'A10_FILES')
    for v in b['files'].values(): pin(v)
    sources=rebuild(b['sources']); pins=b['pins']; cat=sources['catalog']
    # Only private scratch copies are opened by the recovery engine; never the original.
    old_umask=os.umask(0o077)
    try:
        with TemporaryDirectory(prefix='ardrec-a10-read-') as temporary:
            clone=Path(temporary).resolve(); need(scan(root,clone)==b['files'],'A10_ORIGINAL_INVENTORY')
            kw={'catalog':cat,'expected_catalog_sha256':sources['expected_catalog_sha256'],
                'expected_head':pins['head_sha256'],'archive_path':clone/'native-archive',
                'expected_snapshot':pins['snapshot_sha256'],'semantic_sources':sources,
                'expected_semantic_source_sha256':pins['source_sha256']}
            store_path=clone/'native-store'
            with AnalyticalArchive(kw['archive_path']) as archive:
                with DurableStore.open(store_path,record_id=cat['record_id'],configuration_sha256=cat['configuration_sha256'],
                    expected_head=kw['expected_head'],analytical_archive=archive,semantic_sources=sources,
                    expected_semantic_source_sha256=pins['source_sha256']) as s:
                    need(s.recovery_action=='NONE','A10_RECOVERY_REQUIRES_REVIEW')
                    v=consumers.consume(s,expected_head=pins['head_sha256'],expected_snapshot=pins['snapshot_sha256'],expected_source=pins['source_sha256'])
                    analysis = {}
                    if include_analysis:
                        from ardrec.analytical_references import decode
                        from ardrec.coordination import native_risk_integration as risk
                        for item in s.analytical_snapshot.references.object_bytes:
                            obj = decode(item)
                            if obj['role'] != 'characterization':
                                continue
                            sid = obj['service_scenario_id']
                            need(sid not in analysis, 'A10_ANALYSIS_DUPLICATE')
                            ordinal, frozen = risk.baseline(obj['payload'])
                            analysis[sid] = {'frozen': frozen,
                                'conditional_envelope': risk.envelope(ordinal),
                                'rf_candidate': None, 'confirmed_rf': None,
                                'technical_truth_accredited': False}
                        need(set(analysis)=={u['service_scenario_id'] for u in v['services']},
                             'A10_ANALYSIS_SCOPE')
            p=provenance.build(store_path,**kw)
            m=receipts.build(store_path,provenance_kwargs=kw,support_root=clone/DIRS[2],parameter_root=clone/DIRS[3])
            need(v['sha256']==pins['consumer_sha256'] and p['sha256']==pins['provenance_sha256'] and m['sha256']==pins['receipt_material_sha256'],'A10_REPORT_PINS')
            need(all(v[k]==p[k]==m[k] for k in ('record_id','execution_id','configuration_sha256','generation','head_sha256'))
                 and v['snapshot_sha256']==p['snapshot_sha256'] and v['current_state_sha256']==p['state_sha256']
                 and m['provenance_sha256']==p['sha256'],'A10_IDENTITY')
            need(not v['dispatch_allowed'] and not m['operational_dispatch'] and m['a6']=='ND' and m['confirmed_rf'] is None,'A10_BOUNDARY')
            need(scan(clone)==b['files'] and scan(root)==b['files'] and read_private(bundle_path,2*1024*1024)==raw,'A10_QUERY_DRIFT')
            units=[]
            for u in v['services']:
                projection=u['published_projection']
                units.append({k:u[k] for k in ('service_scenario_id','confirmed_phase','candidate_phase','role_pins','incorporated_case_executions','incorporated_receipt_count','cases','control_status','objective_status','evidence_conditions','closure','a6','confirmed_rf','dispatch_allowed')} | {
                    'declared_r0':projection['frozen']['initial_risk'],'declared_criticality':projection['frozen']['normalized_criticality'],
                    'published_analysis':projection['analysis'],'rf_candidate':None})
            attempts=[{k:a.get(k) for k in ('attempt_id','service_scenario_id','condition_id','derived_case_id','protocol','request_sha256','report_sha256','reconciled_result_sha256','incorporation_generation','documentary_link_verified')} for a in p['attempts']]
            report={'schema':SCHEMA,'scope':'RETAINED_DEV_SNAPSHOT_ONLY','input_sha256':expected,
                    **{k:v[k] for k in ('record_id','execution_id','configuration_sha256','generation','head_sha256','snapshot_sha256','source_sha256','current_state_sha256','pending_attempts','unpublished_candidate')},
                    'consumer_sha256':v['sha256'],'provenance_sha256':p['sha256'],'receipt_material_sha256':m['sha256'],
                    'services':units,'attempts':attempts,'content_bound_supports':m['content_bound_supports'],
                    'content_bound_parameter_pairs':m['content_bound_parameter_pairs'],
                    'a6':'ND','confirmed_rf':None,'operational_dispatch':False,'physical_observations':0,'p8':'NO-GO',
                    'recovery_action':'NONE','original_content_unchanged':True,'live_freshness_accredited':False}
            if include_analysis:
                report['schema']=SCHEMA+'-analysis'
                report['analysis_scope']='CONDITIONAL_MATHEMATICAL_ENVELOPE_ONLY'
                for u in units:
                    u['conditional_analysis']=analysis[u['service_scenario_id']]
            report['sha256']=digest(report);return report
    finally: os.umask(old_umask)

def render(report):
    lines=['ARDREC / A10 / CONSULTA NATIVA DEV RETENIDA','MODO=REPLAY_NO_FRESCO',f"GENERACION={report['generation']}",f"HEAD={report['head_sha256']}",f"SNAPSHOT={report['snapshot_sha256']}",f"CONFIG={report['configuration_sha256']}"]
    for u in report['services']:
        lines.append('SERVICIO='+json.dumps(u['service_scenario_id'],ensure_ascii=True)+' ESTADO='+u['confirmed_phase']+' CANDIDATO='+u['candidate_phase'])
        for key in ('declared_r0','declared_criticality','published_analysis','cases','control_status','objective_status','evidence_conditions','closure','role_pins'):
            lines.append('  '+key.upper()+'='+json.dumps(u[key],ensure_ascii=True,sort_keys=True,separators=(',',':')))
        if 'conditional_analysis' in u:
            lines.append('  ENVOLVENTE_CONDICIONAL_NO_ESTIMACION='+json.dumps(
                u['conditional_analysis']['conditional_envelope']['rf_interval'],separators=(',',':')))
        lines.append(f"  EJECUCIONES={u['incorporated_case_executions']} RECIBOS={u['incorporated_receipt_count']} A6=ND RF_CONFIRMADO=ND")
    for a in report['attempts']: lines.append('INTENTO='+json.dumps(a,ensure_ascii=True,sort_keys=True,separators=(',',':')))
    lines.extend([f"SOPORTES={report['content_bound_supports']} PARAMETROS={report['content_bound_parameter_pairs']}",'A6=ND RF_CONFIRMADO=ND P8=NO-GO DESPACHO=NO','FRESCURA_FISICA=NO ACREDITADA',f"REPORT_SHA256={report['sha256']}"])
    return '\n'.join(lines)+'\n'

def run_tui(report):
    """Line-oriented consultation of the already verified retained snapshot."""
    print('ARDREC / A10 / TUI NATIVA DEV RETENIDA')
    print(f"GENERACION={report['generation']} HEAD={report['head_sha256']} P8=NO-GO")
    while True:
        print('Servicios: '+', '.join(f"{i+1}={u['service_scenario_id']}" for i,u in enumerate(report['services']))+' | a=intentos | r=resumen | q=salir',flush=True)
        try: key=input('A10> ').strip()
        except EOFError: return
        if key=='q': return
        if key=='r': print(render(report),end='');continue
        if key=='a': rows=report['attempts']
        elif key.isascii() and key.isdigit() and len(key)<=4 and 1<=int(key)<=len(report['services']): rows=[report['services'][int(key)-1]]
        else: print('CONSULTA_NO_RECONOCIDA');continue
        for row in rows: print(json.dumps(row,ensure_ascii=True,sort_keys=True,separators=(',',':')))


def export_query(root,bundle_path,expected,destination):
    """Persist the verified analysis in a separate private file, never overwrite.

    An interrupted/failed export is preserved and must not be retried in place.
    This is an A10 report, not an A9 generation or an execution permission.
    """
    root=private_dir(root); destination=Path(destination)
    parent=private_dir(destination.parent)
    need(destination.is_absolute() and destination == parent/destination.name
         and destination.name not in ('','.','..')
         and not destination.is_relative_to(root)
         and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\.json',destination.name) is not None,
         'A10_EXPORT_PATH')
    need(not destination.exists() and not destination.is_symlink(),'A10_EXPORT_EXISTS')
    report=query(root,bundle_path,expected,include_analysis=True)
    raw=canonical(report)
    need(0<len(raw)<=MAX_FILE,'A10_EXPORT_SIZE')
    fd=os.open(destination,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    with os.fdopen(fd,'wb') as out:
        out.write(raw);out.flush();os.fsync(out.fileno())
    fd=os.open(parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try: os.fsync(fd)
    finally: os.close(fd)
    need(read_private(destination)==raw,'A10_EXPORT_VERIFY')
    return report


def main(argv=None):
    ap=argparse.ArgumentParser(description='A10 / consulta de copia nativa DEV fijada; no despacho')
    ap.add_argument('--root',type=Path,required=True);ap.add_argument('--bundle',type=Path,required=True);ap.add_argument('--sha256',required=True)
    mode=ap.add_mutually_exclusive_group(required=True);mode.add_argument('--json',action='store_true');mode.add_argument('--texto',action='store_true');mode.add_argument('--tui',action='store_true')
    mode.add_argument('--exportar',type=Path,help='archivo JSON nuevo en directorio privado separado')
    ap.add_argument('--analisis',action='store_true',help='envolvente matematica condicional, nunca Rf confirmado')
    a=ap.parse_args(argv)
    try:
        if a.exportar is not None:
            r=export_query(a.root,a.bundle,a.sha256,a.exportar)
            print('A10_EXPORT_SHA256='+hashlib.sha256(canonical(r)).hexdigest())
            print('A10_EXPORT_REPORT_SHA256='+r['sha256'])
            return 0
        r=query(a.root,a.bundle,a.sha256,include_analysis=a.analisis)
        if a.json: sys.stdout.buffer.write(canonical(r)+b'\n')
        elif a.tui: run_tui(r)
        else: sys.stdout.write(render(r))
        return 0
    except (ValueError,OSError,RuntimeError,KeyError,TypeError) as exc:
        code=str(exc);print('A10_QUERY_STOP='+ (code if re.fullmatch('[A-Za-z0-9_:-]{1,100}',code) else type(exc).__name__),file=sys.stderr);return 2

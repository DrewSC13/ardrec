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

def resolve_preparation_copies(plan, plan_pin, copies, stored_pin):
    """Reconcile already manifest-verified historical JSON copies, not authority.

    Only the canonical representation may be supplied to the strict A10 reader.
    The caller retains original raw-byte hashes and never overwrites sources.
    """
    from ardrec.experiments import r382_profile_replay as native
    from ardrec.coordination import native_dev_binding as binding, r387_identity
    native.sealed(plan, plan_pin)
    need(plan['r387_sha256'] == pin(stored_pin), 'A10_STORED_PLAN_PIN')
    need(type(copies) in (list, tuple) and 0 < len(copies) <= 64, 'A10_STORED_COPY_COUNT')
    normalized = set()
    for raw in copies:
        need(type(raw) is bytes and 0 < len(raw) <= 2*1024*1024, 'A10_STORED_COPY_SIZE')
        doc = parse(raw)
        need(type(doc) is dict and doc.get('schema') == r387_identity.SCHEMA, 'A10_STORED_COPY_SCHEMA')
        native.sealed(doc, stored_pin)
        normalized.add(canonical(doc))
    need(len(normalized) == 1, 'A10_STORED_SEMANTIC_AMBIGUITY')
    stored = parse(next(iter(normalized)))
    context = (plan, plan_pin, stored, stored_pin)
    binding.prepare(*context)
    return context


def read_plan_context(plan_path, plan_pin, stored_path, stored_pin):
    """Read two independently pinned, private canonical preparation documents."""
    from ardrec.coordination import native_dev_binding as binding
    need(os.geteuid()!=0,'A10_ROOT_FORBIDDEN')
    docs=[]
    for path in (plan_path, stored_path):
        raw=read_private(Path(path),2*1024*1024)
        doc=parse(raw)
        need(canonical(doc)==raw,'A10_PLAN_NONCANONICAL')
        docs.append(doc)
    context=(docs[0],pin(plan_pin),docs[1],pin(stored_pin))
    binding.prepare(*context)
    return context


def preparation(context):
    """The existing R389/A1 guard, not another authority or execution path."""
    from ardrec.coordination import native_dev_binding as binding
    need(os.geteuid()!=0,'A10_ROOT_FORBIDDEN')
    prepared=binding.prepare(*context)
    report={'schema':SCHEMA+'-preparation', 'scope':'OFFLINE_PREPARATION_ONLY',
            'binding':prepared, 'native_a5_reserved':False,
            'physical_observations':0, 'live_freshness_accredited':False,
            'operational_dispatch':False, 'a6':'ND', 'confirmed_rf':None, 'p8':'NO-GO'}
    report['sha256']=digest(report)
    return report


def correlate_plan(report, context):
    """Link IDs in an already verified retained query; never certify physical origin.

    An unmatched planned session is explicitly separate from an observed native
    attempt. A matching ID is not a replacement for review_incorporated.
    """
    prep=preparation(context)
    units={u['service_scenario_id']:u for u in report['services']}
    attempts={a['attempt_id']:a for a in report['attempts']}
    need(len(units)==len(report['services']) and len(attempts)==len(report['attempts']),
         'A10_PLAN_DUPLICATE_NATIVE_ID')
    rows=[]
    for row in prep['binding']['bindings']:
        sid=row['native_service_id']; aid=row['attempt_id']; attempt=attempts.get(aid)
        if attempt is not None:
            need(sid in units and attempt['service_scenario_id']==sid
                 and attempt['protocol']==row['protocol']
                 and attempt['derived_case_id'].startswith(row['family_id']+'-'),
                 'A10_PLAN_ATTEMPT_CONTEXT')
        rows.append({'protocol':row['protocol'],'native_service_id':sid,
                     'planned_attempt_id':aid,'native_service_present':sid in units,
                     'retained_attempt_id_match':attempt is not None,
                     'documentary_link_reported':attempt is not None and attempt['documentary_link_verified'] is True,
                     'request_sha256':attempt['request_sha256'] if attempt is not None else None,
                     'incorporation_generation':attempt['incorporation_generation'] if attempt is not None else None,
                     'physical_authority':False,'technical_truth_accredited':False})
    return {'scope':'IDENTIFIER_CORRELATION_ONLY_NOT_R389_RECEIPT_REVIEW',
            'preparation_sha256':prep['sha256'], 'binding_sha256':prep['binding']['sha256'],
            'plan_sha256':context[1], 'stored_sha256':context[3],
            'native_generation':report['generation'], 'native_head_sha256':report['head_sha256'],
            'rows':rows, 'native_a5_reservation_accredited':False,
            'physical_freshness_accredited':False, 'operational_dispatch':False}


def decision_review(report, expected):
    """Explain abstention from a pinned native consumer, not authorize A5.

    The seal establishes content consistency only. The caller obtains this
    report by native replay; a detached report is not a physical attestation.
    No ranking is computed for unknown inputs or ineligible cases.
    """
    from ardrec.state import Truth
    from ardrec.rules.kernel import evaluate
    need(type(report) is dict and report.get('schema')==consumers.SCHEMA
         and report.get('sha256')==pin(expected)
         and digest({k:v for k,v in report.items() if k!='sha256'})==expected,
         'A10_DECISION_CONSUMER_PIN')
    need(report['native_semantics_verified'] is True
         and report['operational_authority'] is False
         and report['dispatch_allowed'] is False
         and report['technical_truth_accredited'] is False
         and report['p8']=='NO-GO','A10_DECISION_SCOPE')
    rows=[]; seen=set()
    for unit in report['services']:
        sid=unit['service_scenario_id']
        for case in unit['cases']:
            key=(sid,case['case_id'])
            need(key not in seen,'A10_DECISION_DUPLICATE'); seen.add(key)
            need(case['technical_eligibility']=='ND' and case['dispatch_allowed'] is False,
                 'A10_DECISION_CASE_SCOPE')
            blockers=list(case['structural_blockers'])
            facts={'structural_readiness': Truth.FALSO if blockers else Truth.VERDADERO,
                   'technical_eligibility':Truth.ND,
                   'operational_authority':Truth.FALSO}
            guard=evaluate({'op':'Y','args':[{'op':'CAMPO','nombre':k} for k in facts]},
                           {k:'LOGICO' for k in facts},facts)
            need(guard is Truth.FALSO,'A10_DECISION_GUARD')
            rows.append({'service_scenario_id':sid,'case_id':case['case_id'],
                         'confirmed_phase':unit['confirmed_phase'],'candidate_phase':unit['candidate_phase'],
                         'required_cases':list(case['required_cases']),
                         'control_references':list(case['control_references']),
                         'remaining_declared_starts':case['remaining_declared_starts'],
                         'structural_blockers':blockers,'facts':{k:v.value for k,v in facts.items()},
                         'a3_guard':guard.value,'a4_eligible':False,'priority':None,
                         'priority_status':'NOT_EVALUATED_INELIGIBLE','a5_new_reservation':False})
    out={'schema':SCHEMA+'-decision-1','scope':'RETAINED_NATIVE_ABSTENTION_ONLY',
         **{k:report[k] for k in ('record_id','execution_id','configuration_sha256','generation',
                                    'head_sha256','snapshot_sha256','source_sha256','current_state_sha256')},
         'consumer_sha256':expected,'rows':rows,'eligible_count':0,'selected':None,
         'a4_status':'ABSTAINED_NO_ELIGIBLE_CASE','pending_attempts':list(report['pending_attempts']),
         'unpublished_candidate':report['unpublished_candidate'],'a5_new_reservation':False,
         'operational_dispatch':False,'a6':'ND','confirmed_rf':None,'p8':'NO-GO'}
    out['sha256']=digest(out);return out


MODEL_CONTEXT=('record_id','execution_id','configuration_sha256','generation',
               'head_sha256','snapshot_sha256','source_sha256','current_state_sha256')
MODEL_SCHEMA=SCHEMA+'-hypothesis-input-1'


def read_hypotheses(path, expected):
    raw=read_private(Path(path),2*1024*1024)
    need(hashlib.sha256(raw).hexdigest()==pin(expected),'A10_HYPOTHESIS_PIN')
    doc=parse(raw)
    need(canonical(doc)==raw,'A10_HYPOTHESIS_NONCANONICAL')
    return doc,expected


def evaluate_hypotheses(consumer, characterizations, model_input):
    """Explicit mathematical assumptions against the verified snapshot only.

    Reuse A7; never treat a hypothetical revision as a receipt or A6 admission.
    The caller supplies the locked native consumer and characterization objects.
    No numerical publication, A8 transition or execution authorization occurs.
    """
    from ardrec.coordination import native_risk_integration as risk
    from fractions import Fraction
    doc,expected=model_input
    need(type(doc) is dict and digest(doc)==pin(expected),'A10_HYPOTHESIS_PIN')
    need(set(doc)=={'schema','scope','consumer_sha256','models',*MODEL_CONTEXT}
         and doc['schema']==MODEL_SCHEMA and doc['scope']=='MATHEMATICAL_HYPOTHESIS_ONLY',
         'A10_HYPOTHESIS_SCHEMA')
    need(all(doc[k]==consumer[k] for k in MODEL_CONTEXT)
         and doc['consumer_sha256']==consumer['sha256'],'A10_HYPOTHESIS_CONTEXT')
    need(consumer['native_semantics_verified'] is True and consumer['operational_authority'] is False
         and consumer['dispatch_allowed'] is False and consumer['technical_truth_accredited'] is False
         and consumer['p8']=='NO-GO','A10_HYPOTHESIS_BOUNDARY')
    models=doc['models']; units={u['service_scenario_id']:u for u in consumer['services']}
    need(type(models) is dict and 0<len(models)<=len(units) and set(models)<=set(units)
         and set(characterizations)==set(units),'A10_HYPOTHESIS_SERVICE_SCOPE')
    rows=[]
    for sid in sorted(models):
        unit=units[sid]; conditions=[c['condition_id'] for c in unit['evidence_conditions']]
        need(conditions and len(conditions)==len(set(conditions)),'A10_HYPOTHESIS_CONDITIONS')
        b,_=risk.baseline(characterizations[sid]);model=risk.hypothesis(b,sid,consumer['configuration_sha256'],conditions,models[sid])
        point=model['analysis']['recalibrated_risk']
        lo,hi=map(Fraction,risk.envelope(b)['rf_interval'])
        need(point is None or lo<=Fraction(point)<=hi,'A10_HYPOTHESIS_INTERVAL')
        need(model['confirmed_rf'] is None and model['a6']=='ND' and not model['operational_authority']
             and unit['closure']['candidate_transition'] is None and unit['closure']['applied_transition'] is None,
             'A10_HYPOTHESIS_PROMOTION')
        rows.append({'service_scenario_id':sid,'model':model,'rf_counterfactual':point,
                     'confirmed_rf':None,'a6':'ND','closure':unit['closure'],'role_pins':unit['role_pins']})
    result={'schema':SCHEMA+'-hypothesis-review-1','scope':'MATHEMATICAL_HYPOTHESIS_ONLY',
            **{k:consumer[k] for k in MODEL_CONTEXT},'consumer_sha256':consumer['sha256'],
            'hypotheses_sha256':expected,'services':rows,'a6':'ND','confirmed_rf':None,
            'technical_truth_accredited':False,'physical_freshness_accredited':False,
            'operational_dispatch':False,'published_generation':None,'p8':'NO-GO'}
    result['sha256']=digest(result);return result


def query(root,bundle_path,expected,*,include_analysis=False,prepared=None,include_decision=False,model_input=None):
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
                    analysis = {}; hypothesis_report=None; characterizations={}
                    if include_analysis or model_input is not None:
                        from ardrec.analytical_references import decode
                        from ardrec.coordination import native_risk_integration as risk
                        for item in s.analytical_snapshot.references.object_bytes:
                            obj = decode(item)
                            if obj['role'] != 'characterization':
                                continue
                            sid = obj['service_scenario_id']
                            need(sid not in analysis, 'A10_ANALYSIS_DUPLICATE')
                            characterizations[sid]=obj['payload']
                            ordinal, frozen = risk.baseline(obj['payload'])
                            analysis[sid] = {'frozen': frozen,
                                'conditional_envelope': risk.envelope(ordinal),
                                'rf_candidate': None, 'confirmed_rf': None,
                                'technical_truth_accredited': False}
                        need(set(analysis)=={u['service_scenario_id'] for u in v['services']},
                             'A10_ANALYSIS_SCOPE')
                        if model_input is not None:
                            hypothesis_report=evaluate_hypotheses(v,characterizations,model_input)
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
            if prepared is not None:
                report['schema']+='-prepared'
                report['preparation']=correlate_plan(report,prepared)
            if include_decision:
                report['schema']+='-decision'
                report['decision_review']=decision_review(v,pins['consumer_sha256'])
            if model_input is not None:
                report['schema']+='-hypothesis'
                report['hypothesis_review']=hypothesis_report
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
    if 'preparation' in report:
        lines.append('PREPARACION='+json.dumps(report['preparation'],ensure_ascii=True,sort_keys=True,separators=(',',':')))
    if 'decision_review' in report:
        lines.append('DECISION='+json.dumps(report['decision_review'],ensure_ascii=True,sort_keys=True,separators=(',',':')))
    if 'hypothesis_review' in report:
        lines.append('HIPOTESIS='+json.dumps(report['hypothesis_review'],ensure_ascii=True,sort_keys=True,separators=(',',':')))
    for a in report['attempts']: lines.append('INTENTO='+json.dumps(a,ensure_ascii=True,sort_keys=True,separators=(',',':')))
    lines.extend([f"SOPORTES={report['content_bound_supports']} PARAMETROS={report['content_bound_parameter_pairs']}",'A6=ND RF_CONFIRMADO=ND P8=NO-GO DESPACHO=NO','FRESCURA_FISICA=NO ACREDITADA',f"REPORT_SHA256={report['sha256']}"])
    return '\n'.join(lines)+'\n'

def run_tui(report):
    """Line-oriented consultation of the already verified retained snapshot."""
    print('ARDREC / A10 / TUI NATIVA DEV RETENIDA')
    print(f"GENERACION={report['generation']} HEAD={report['head_sha256']} P8=NO-GO")
    while True:
        print('Servicios: '+', '.join(f"{i+1}={u['service_scenario_id']}" for i,u in enumerate(report['services']))+' | a=intentos | r=resumen'+(' | p=preparacion' if 'preparation' in report else '')+(' | d=decision' if 'decision_review' in report else '')+(' | h=hipotesis' if 'hypothesis_review' in report else '')+' | q=salir',flush=True)
        try: key=input('A10> ').strip()
        except EOFError: return
        if key=='q': return
        if key=='r': print(render(report),end='');continue
        if key=='p' and 'preparation' in report: rows=report['preparation']['rows']
        elif key=='d' and 'decision_review' in report: rows=report['decision_review']['rows']
        elif key=='h' and 'hypothesis_review' in report: rows=report['hypothesis_review']['services']
        elif key=='a': rows=report['attempts']
        elif key.isascii() and key.isdigit() and len(key)<=4 and 1<=int(key)<=len(report['services']): rows=[report['services'][int(key)-1]]
        else: print('CONSULTA_NO_RECONOCIDA');continue
        for row in rows: print(json.dumps(row,ensure_ascii=True,sort_keys=True,separators=(',',':')))


def export_query(root,bundle_path,expected,destination,*,prepared=None,include_decision=False,model_input=None):
    """Persist the verified analysis in a separate private file, never overwrite.

    An interrupted/failed export preserves pending material; never retry in place.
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
    report=query(root,bundle_path,expected,include_analysis=True,prepared=prepared,include_decision=include_decision,model_input=model_input)
    raw=canonical(report)
    need(0<len(raw)<=MAX_FILE,'A10_EXPORT_SIZE')
    # Stage complete bytes on the same filesystem, before exposing the final name.
    # On error retain the private pending directory. Never retry in place.
    from tempfile import mkdtemp
    pending=Path(mkdtemp(prefix='.ardrec-a10-pending-',dir=parent))
    partial=pending/'report.json'
    fd=os.open(partial,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    with os.fdopen(fd,'wb') as out:
        out.write(raw);out.flush();os.fsync(out.fileno())
    need(read_private(partial)==raw,'A10_EXPORT_STAGE_VERIFY')
    def sync_dir(path):
        fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
        try: os.fsync(fd)
        finally: os.close(fd)
    sync_dir(pending)
    sync_dir(parent)
    # link is exclusive: it cannot replace an existing destination. A crash
    # after link and before unlink leaves both names; the strict reader rejects
    # that two-link state. It requires review, never automatic retry.
    os.link(partial,destination,follow_symlinks=False)
    sync_dir(parent)
    partial.unlink()
    sync_dir(pending)
    pending.rmdir()
    sync_dir(parent)
    need(read_private(destination)==raw,'A10_EXPORT_VERIFY')
    return report


def main(argv=None):
    ap=argparse.ArgumentParser(description='A10 / consulta de copia nativa DEV fijada; no despacho')
    ap.add_argument('--root',type=Path);ap.add_argument('--bundle',type=Path);ap.add_argument('--sha256')
    ap.add_argument('--plan',type=Path);ap.add_argument('--plan-pin');ap.add_argument('--stored',type=Path);ap.add_argument('--stored-pin')
    mode=ap.add_mutually_exclusive_group(required=True);mode.add_argument('--json',action='store_true');mode.add_argument('--texto',action='store_true');mode.add_argument('--tui',action='store_true')
    mode.add_argument('--exportar',type=Path,help='archivo JSON nuevo en directorio privado separado')
    mode.add_argument('--preparacion',action='store_true',help='preparacion documental, sin reserva ni despacho')
    ap.add_argument('--analisis',action='store_true',help='envolvente matematica condicional, nunca Rf confirmado')
    ap.add_argument('--decision',action='store_true',help='abstencion A3-A5 retenida, sin reserva ni despacho')
    ap.add_argument('--hipotesis',type=Path);ap.add_argument('--hipotesis-sha256')
    a=ap.parse_args(argv)
    try:
        args=(a.plan,a.plan_pin,a.stored,a.stored_pin)
        need(all(x is not None for x in args) or all(x is None for x in args),'A10_PLAN_ARGUMENTS')
        prepared=read_plan_context(*args) if args[0] is not None else None
        need((a.hipotesis is None)==(a.hipotesis_sha256 is None),'A10_HYPOTHESIS_ARGUMENTS')
        model_input=read_hypotheses(a.hipotesis,a.hipotesis_sha256) if a.hipotesis is not None else None
        if a.preparacion:
            need(prepared is not None and all(x is None for x in (a.root,a.bundle,a.sha256)) and not a.analisis and not a.decision and model_input is None,'A10_PREPARATION_ARGUMENTS')
            print(canonical(preparation(prepared)).decode('utf-8'));return 0
        need(all(x is not None for x in (a.root,a.bundle,a.sha256)),'A10_QUERY_ARGUMENTS')
        if a.exportar is not None:
            r=export_query(a.root,a.bundle,a.sha256,a.exportar,prepared=prepared,include_decision=a.decision,model_input=model_input)
            print('A10_EXPORT_SHA256='+hashlib.sha256(canonical(r)).hexdigest())
            print('A10_EXPORT_REPORT_SHA256='+r['sha256'])
            return 0
        r=query(a.root,a.bundle,a.sha256,include_analysis=a.analisis,prepared=prepared,include_decision=a.decision,model_input=model_input)
        if a.json: sys.stdout.buffer.write(canonical(r)+b'\n')
        elif a.tui: run_tui(r)
        else: sys.stdout.write(render(r))
        return 0
    except (ValueError,OSError,RuntimeError,KeyError,TypeError) as exc:
        code=str(exc);print('A10_QUERY_STOP='+ (code if re.fullmatch('[A-Za-z0-9_:-]{1,100}',code) else type(exc).__name__),file=sys.stderr);return 2

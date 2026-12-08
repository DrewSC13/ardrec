"""R36.2 native A10 MODEL and prospective A3 panels.

Fixed, independently pinned reports from 0060-R01/R02 and 0062/R01.
No external applicator execution, tests, network, VM, reservation or publication.
The panel cannot provide facts to the operational engine.
"""
from __future__ import annotations
import hashlib
from fractions import Fraction
import json
import re
from pathlib import Path

from . import prospective_dev_a3 as a3
from .r36_dev_retained import private_bytes, project

from .r36_source_root import retained_root

R01 = 'CII-DEV-0060-R01-INTEGRATED-MODEL-20261208T014305067288Z'
R02 = 'CII-DEV-0060-R02-BOUND-20261208T014644386383Z'
S01 = '53963b2e29b9ba2039298c09d772f2d6de525a88476ebc921b5c7745c207e89f'
S02 = '509ababcd9320b0be08239c4ec075f6c00060212bfe94af61069390c6fe9f868'
KINDS = ('ssh','ftp','smb','bound')
NATIVE_PINS = dict(zip(KINDS,(
    'f5b95fa5b5c54e295b4930a9c593e9e2bce5b580dff97ecf20f9725e219eea60',
    'd601bb51dff6dd93d7231977efff2bee902cf9489022dfffcc9872ece3e81f8c',
    '439346eb48b7978b44bfb40202e18814cf95537261d80335c21a774643dc6777',
    '6aa303b742712e5aa5ce80d6c2a374f022a0e98551af0a644963e77c0ee8bc52'),strict=True))
LIMIT=64*1024*1024


def read(path):
    return private_bytes(path,LIMIT)


def need(ok,code):
    if not ok: raise ValueError(code)


def sha(raw): return hashlib.sha256(raw).hexdigest()


def canonical(doc): return json.dumps(doc,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode('ascii')


def unique(pairs):
    d={}
    for k,v in pairs:
        need(k not in d,'duplicate_json_key');d[k]=v
    return d


def parse(raw):
    d=json.loads(raw,object_pairs_hook=unique)
    need(type(d) is dict and canonical(d)==raw,'noncanonical_document')
    return d


def load_manifest(root,summary_pin):
    raw=read(root/'SHA256SUMS'); rows={}; contents={}
    for line in raw.decode('ascii').splitlines():
        m=re.fullmatch(r'([0-9a-f]{64})  ([A-Za-z0-9_.-]+)',line)
        need(m is not None,'manifest_format'); pin,name=m.groups()
        need(name not in ('.','..','SHA256SUMS') and name not in rows,'manifest_member')
        body=read(root/name);need(sha(body)==pin,'manifest_digest:'+name)
        rows[name]=pin;contents[name]=body
    need(set(rows)=={p.name for p in root.iterdir()}-{'SHA256SUMS'},'manifest_inventory')
    need(rows.get('summary.json')==summary_pin,'summary_pin')
    return rows,contents,sha(raw)


def boundary(d):
    need(d['scope']=='RETAINED_DEV_SNAPSHOT_ONLY' and d['operational_dispatch'] is False and d['live_freshness_accredited'] is False and d['original_content_unchanged'] is True and type(d['physical_observations']) is int and d['physical_observations']==0 and d['a6']=='ND' and d['confirmed_rf'] is None and d['p8']=='NO-GO','model_report_boundary')
    need(d['sha256']==sha(canonical({k:v for k,v in d.items() if k!='sha256'})),'native_report_seal')
    need(type(d['services']) is list and bool(d['services']),'empty_services')
    return d


def load_reports(r1,r2,*,s01=S01,s02=S02):
    rows1,files1,m1=load_manifest(r1,s01); rows2,files2,m2=load_manifest(r2,s02)
    a,b=parse(files1['summary.json']),parse(files2['summary.json'])
    need(a['scope']=='DEV_MODEL_AND_DECLARED_PREVIEW_ONLY' and b['scope']=='DEV_MODEL_SYNTHETIC_FIXTURE_ONLY','summary_scope')
    need(a['a1_a2']=='PASS_DECLARED_NATIVE_PREVIEW' and a['repository_source_drift'] is False and b['repository_source_drift'] is False and b['integrated_model']=='PASS_4_OF_4' and b['bound_status']=='PASS_MODEL' and b['rust_build_rc']==b['bound_rc']==0,'summary_status')
    need(b['r01_summary_sha256']==s01 and b['r01_manifest_sha256']==m1,'prior_chain')
    need(b['retained_model_verticals']=={p:'PASS_MODEL' for p in KINDS[:3]},'retained_status')
    statuses={x['vertical']:x['status'] for x in a['model_verticals']}
    need(statuses=={'ssh':'PASS_MODEL','ftp':'PASS_MODEL','smb':'PASS_MODEL','bound':'FAIL_MODEL'},'r01_status')
    for d in (a,b):
        need(d['physical_observations']==0 and d['real_native_reservations']==0 and d['technical_a6']=='ND' and d['confirmed_rf'] is None and d['operational_a9']=='NOT_PUBLISHED' and d['operational_authority']=='NOT_ISSUED' and d['p8']=='NO-GO','summary_boundary')
    out={}
    for k in KINDS:
        rows,files=(rows2,files2) if k=='bound' else (rows1,files1)
        result=parse(files[k+'-model-result.json'])
        need(result['scope']=='DEV_MODEL_SYNTHETIC_FIXTURE_ONLY' and result['status']=='PASS' and result['tests_run']==1 and result['physical_observations']==0 and result['real_a5_reservations']==0 and result['confirmed_rf'] is None and result['p8']=='NO-GO','result_boundary:'+k)
        pins=result['query_report_pins'];need(type(pins) is list and 0<len(pins)<=100,'report_count')
        names=[f'{k}-a10-model-{i}.json' for i in range(1,len(pins)+1)]
        need(set(names)=={n for n in files if re.fullmatch(re.escape(k)+r'-a10-model-[0-9]+\.json',n)},'report_inventory')
        out[k]=[]
        for n,pin in zip(names,pins,strict=True):
            need(rows[n]==pin,'report_pin:'+n); wrapper=parse(files[n])
            need(wrapper['scope']=='DEV_MODEL_SYNTHETIC_FIXTURE_ONLY' and wrapper['physical_observations']==0 and wrapper['test']==result['test'],'wrapper_scope')
            d=boundary(wrapper['native_report']);out[k].append((pin,d,len(files[n])))
    return out,(m1,m2)



def _scalar(v):
    # Strict public presentation, no arbitrary source strings, argv, paths or secrets.
    if v is None or type(v) is bool or type(v) is int:
        return v
    if type(v) is str and (re.fullmatch(r'[0-9a-f]{64}',v) or
          re.fullmatch(r'[0-9]{1,20}(?:/[1-9][0-9]{0,19})?',v) or v in {
          'ND','VERDADERO','FALSO','PREPARADO','PENDIENTE','ACTIVO','VALIDACION',
          'ACTUALIZADO','PAUSADO','CERRADO','DETENIDO','NO-GO','NONE','PASS','BLOCKED'}):
        return v
    return '[REDACTADO]'


def _risk_scalar(value):
    """Render only a bounded, exact numeric value from a known risk field."""
    if type(value) is int:
        text = str(value)
    elif type(value) is str:
        text = value
    else:
        return '[REDACTADO]'
    if not re.fullmatch(r'[0-9]{1,128}(?:/[1-9][0-9]{0,127}|\.[0-9]{1,128})?', text):
        return '[REDACTADO]'
    q = Fraction(text)
    return str(q) if 0 <= q <= 1 else '[REDACTADO]'


def _model_projection(doc):
    cycle=doc['analytical_cycle']
    by_id={r['service_scenario_id']:r for r in cycle['services']}
    need(len(by_id)==len(cycle['services'])==len(doc['services'])==2,'cycle_inventory')
    need(set(by_id)=={r['service_scenario_id'] for r in doc['services']},'cycle_binding')
    need(cycle['scope']=='RETAINED_READ_ONLY_NOT_OPERATIONAL_ACCEPTANCE' and
         cycle['operational_dispatch'] is False and cycle['a5_new_reservation'] is False and
         cycle['a9_new_publication'] is False and cycle['technical_truth_accredited'] is False and
         cycle['confirmed_rf'] is None and cycle['p8']=='NO-GO' and
         cycle['a4']['selected'] is None and cycle['a4']['eligible_count']==0, 'cycle_boundary')
    need(cycle['sha256']==sha(canonical({k:v for k,v in cycle.items() if k!='sha256'})),'cycle_seal')
    services=[]
    for i,unit in enumerate(doc['services'],1):
        r=by_id[unit['service_scenario_id']]
        need(r['a3_dispatch_allowed'] is False and r['a7_confirmed_rf'] is None and unit['confirmed_rf'] is None and unit['dispatch_allowed'] is False,'service_boundary')
        envelope=unit['conditional_analysis']['conditional_envelope']['rf_interval'] if 'conditional_analysis' in unit else None
        services.append({'indice_servicio_modelo':i,
            'A1':{'status':_scalar(r['a1']['status']),
                  'rule_source_sha256':_scalar(r['a1']['rule_source_sha256']),
                  'rule_truths':[_scalar(v) for _,v in sorted(r['a1']['evaluations'].items())],
                  'unbound_field_count':len(r['a1']['unbound_fields']),
                  'control_count':len(r['a1']['controls'])},
            'A2':{'r0':_risk_scalar(unit['declared_r0']),'cn':_risk_scalar(unit['declared_criticality']),
                  'characterization_sha256':_scalar(r['a2_characterization_sha256'])},
            'A3':{'dispatch_allowed':r['a3_dispatch_allowed']},
            'A5':{'incorporated_case_executions':_scalar(r['a5_incorporated_case_executions'])},
            'A6':{'technical_a6':_scalar(unit['a6']),'attempt_count':len(r['a6_attempts'])},
            'A7':{'rf_candidate':_scalar(r['a7_rf_candidate']),'confirmed_rf':None,
                  'conditional_envelope_only':[_scalar(x) for x in envelope] if type(envelope) is list else None,
                  'dev_candidate_analysis':project(r.get('a7_dev_candidate_analysis'))},
            'A8':{'confirmed_phase':_scalar(unit['confirmed_phase']),'candidate_phase':_scalar(unit['candidate_phase']),
                  'closure_sha256':_scalar(r['a8_closure_sha256'])},
            'A9':{'projection_sha256':_scalar(r['a9_projection_sha256']),'new_publication':False}})
    return {'generation_model_only':_scalar(doc['generation']),'native_report_sha256':doc['sha256'],
            'cycle_sha256':cycle['sha256'],'A4':{'selected':None,'eligible_count':0},'services':services,
            'A10':{'scope':'MODELO_RETENIDO_NO_LIVE','recovery_action':_scalar(doc['recovery_action']),
                   'supports':_scalar(doc['content_bound_supports']),
                   'parameter_pairs':_scalar(doc['content_bound_parameter_pairs'])},'p8':'NO-GO'}


# Optional sections correspond to the original native query() output flags.
# Absence is not a negative technical result and never supplies an A3 fact.
ABSENT = 'NOT_PRESENT_IN_SOURCE'
NATIVE_SCHEMA = 'ardrec-al06-retained-native-query-1'


def _check_schema(doc):
    suffix = ''
    has_analysis = 'analysis_scope' in doc
    need(type(doc['services']) is list and len(doc['services']) == 2, 'native_service_inventory')
    need(all(('conditional_analysis' in u) == has_analysis for u in doc['services']), 'native_analysis_inventory')
    if has_analysis:
        need(doc['analysis_scope'] == 'CONDITIONAL_MATHEMATICAL_ENVELOPE_ONLY', 'native_analysis_scope')
        suffix += '-analysis'
    for field, part in (('analytical_history','-history'),('preparation','-prepared'),
                        ('decision_review','-decision'),('hypothesis_review','-hypothesis'),
                        ('analytical_cycle','-cycle'),('bound_assessment','-bound')):
        if field in doc:
            suffix += part
    need(doc['schema'] == NATIVE_SCHEMA + suffix, 'native_schema_sections')
    need('bound_assessment' not in doc or 'analytical_cycle' in doc, 'bound_requires_cycle')
    need('analytical_cycle' not in doc or (has_analysis and 'analytical_history' in doc and 'decision_review' in doc), 'cycle_requires_sections')
    return has_analysis


def _retained_projection(doc):
    """Only facts actually serialized in a non-cycle native A10 report."""
    has_analysis = _check_schema(doc)
    need('analytical_cycle' not in doc, 'retained_projection_mode')
    units = doc['services']
    ids = {u['service_scenario_id'] for u in units}
    need(len(ids)==len(units)==2 and type(doc['attempts']) is list, 'retained_inventory')
    need(all(a['service_scenario_id'] in ids for a in doc['attempts']), 'retained_attempt_scope')
    services=[]
    for i,unit in enumerate(units,1):
        need(unit['dispatch_allowed'] is False and unit['a6']=='ND' and unit['confirmed_rf'] is None and unit['rf_candidate'] is None, 'retained_service_boundary')
        analysis = unit['conditional_analysis'] if has_analysis else None
        interval = ABSENT
        if has_analysis:
            need(analysis['technical_truth_accredited'] is False and analysis['rf_candidate'] is None and analysis['confirmed_rf'] is None, 'retained_analysis_boundary')
            envelope=analysis['conditional_envelope']['rf_interval']
            need(type(envelope) is list and len(envelope)==2, 'retained_interval')
            interval=[_scalar(v) for v in envelope]
        need(type(unit['incorporated_case_executions']) is int and unit['incorporated_case_executions']>=0 and type(unit['incorporated_receipt_count']) is int and unit['incorporated_receipt_count']>=0,'retained_counts')
        services.append({'indice_servicio_modelo':i,
            'A1':{'cycle_rule_replay':ABSENT},
            'A2':{'r0':_risk_scalar(unit['declared_r0']),'cn':_risk_scalar(unit['declared_criticality']),
                  'characterization_sha256':_scalar(unit['role_pins']['characterization'])},
            'A3':{'dispatch_allowed':unit['dispatch_allowed']},
            'A5':{'incorporated_case_executions':unit['incorporated_case_executions'],
                  'incorporated_receipt_count':unit['incorporated_receipt_count']},
            'A6':{'technical_a6':_scalar(unit['a6']), 'retained_attempt_count':sum(a['service_scenario_id']==unit['service_scenario_id'] for a in doc['attempts'])},
            'A7':{'rf_candidate':_scalar(unit['rf_candidate']),'confirmed_rf':unit['confirmed_rf'],
                  'conditional_envelope_only':interval,'dev_candidate_analysis':ABSENT},
            'A8':{'confirmed_phase':_scalar(unit['confirmed_phase']),'candidate_phase':_scalar(unit['candidate_phase']),
                  'closure_sha256':_scalar(unit['closure']['sha256'])},
            'A9':{'cycle_projection_sha256':ABSENT,'operational_publication_accredited':False}})
    return {'generation_model_only':_scalar(doc['generation']),'native_report_sha256':doc['sha256'],
            'native_schema':doc['schema'],'cycle_sha256':ABSENT,'cycle_status':ABSENT,
            'A4':{'cycle_selection':ABSENT},'services':services,
            'A10':{'scope':'MODELO_RETENIDO_NO_LIVE','recovery_action':_scalar(doc['recovery_action']),
                   'supports':_scalar(doc['content_bound_supports']),
                   'parameter_pairs':_scalar(doc['content_bound_parameter_pairs']),
                   'optional_sections_present':[k for k in ('analysis_scope','analytical_history','preparation','decision_review','hypothesis_review') if k in doc]},'p8':'NO-GO'}


def _verified_projection(doc, native):
    # Reuse exactly the native presentation rule from 0061A. Neither branch
    # calls a producer, computes new technical evidence, or changes a source.
    boundary(doc)
    need(native.SCHEMA==NATIVE_SCHEMA,'native_schema_version')
    need(native.digest({k:v for k,v in doc.items() if k!='sha256'})==doc['sha256'],'native_digest')
    _check_schema(doc)
    if 'analytical_cycle' in doc:
        native._tui_cycle(doc)
        out=_model_projection(doc)
        out.update(native_schema=doc['schema'],cycle_status='VERIFIED_RETAINED_CYCLE')
        return out
    return _retained_projection(doc)


class ModelReadError(ValueError):
    """Safe, fixed stage and source label, no raw private exception messages."""


def _error_label(stage, kind, exc):
    import traceback
    frames=traceback.extract_tb(exc.__traceback__)
    # Only source-code identifiers/line numbers, never source data or exception text.
    allowed={'r36_dev_integrated.py','native_dev_query.py','r36_dev_retained.py'}
    where=[f'{Path(f.filename).name}:{f.name}:{f.lineno}' for f in frames if Path(f.filename).name in allowed]
    return ':'.join((stage,kind,type(exc).__name__,*where[-3:]))


def load_models():
    try:
        inc = retained_root() / 'DEV-CIERRE-INTEGRAL-20261206/increments'
        reports,_=load_reports(inc/R01,inc/R02)
    except (OSError,ValueError,KeyError,TypeError,RuntimeError,ImportError,AttributeError) as exc:
        raise ModelReadError(_error_label('MANIFEST_OR_WRAPPER','ALL',exc)) from exc
    output=[]
    for kind in KINDS:
        stage='FIXED_REPORT_PIN'
        try:
            items=reports[kind]
            need(len(items)==1,'fixed_model_inventory')
            wrapper_pin,doc,wrapper_bytes=items[0]
            need(doc['sha256']==NATIVE_PINS[kind] and type(doc['generation']) is int and doc['generation']==2,'fixed_model_report_pin')
            stage='NATIVE_PROJECTION'
            from . import native_dev_query as native
            data=_verified_projection(doc,native)
            output.append({'kind':kind,'wrapper_raw_sha256':wrapper_pin,'wrapper_bytes':wrapper_bytes,'data':data})
        except (OSError,ValueError,KeyError,TypeError,RuntimeError,ImportError,AttributeError) as exc:
            raise ModelReadError(_error_label(stage,kind,exc)) from exc
    return output


def load():
    """Independent panels: a missing source cannot conceal another valid source."""
    out={}
    for key,loader in (('a3',a3.load),('models',load_models)):
        try:
            out[key]=loader()
        except (OSError,ValueError,KeyError,TypeError,RuntimeError,ImportError,AttributeError) as exc:
            out[key+'_error']=str(exc) if type(exc) is ModelReadError else type(exc).__name__
    return out


def model_documents(data):
    return [(r['kind'].upper()+'-A10-MODELO',r) for r in data.get('integrated',{}).get('models',[])]


def lines(data, proto, tab, document):
    integrated=data.get('integrated',{})
    if tab=='modelo':
        docs=model_documents(data)
        if not docs:
            return ['BLOQUEO: modelos nativos no disponibles/verificados',integrated.get('models_error','ND'), 'No se usan datos sustitutos.']
        i=document%len(docs); name,entry=docs[i]
        return [f'MODELO {i+1}/{len(docs)} | {name} | NO LIVE FISICO',
                'Wrapper SHA256 raw: '+entry['wrapper_raw_sha256'],
                'Bytes wrapper: '+str(entry['wrapper_bytes']),
                'Copia verificada al abrir; generacion MODELO, no A9 operacional.',
                '[ / ] vertical | / buscar | f/F coincidencias | v pantalla','',
                *json.dumps(entry['data'],ensure_ascii=True,sort_keys=True,indent=2).splitlines()]
    report=integrated.get('a3')
    if report is None:
        return ['BLOQUEO: fuente A3 no disponible/verificada',integrated.get('a3_error','ND'),
                'A3 operacional no acreditado | presupuesto no concedido | P8 NO-GO']
    r=next(x for x in report['services'] if x['protocol']==proto)
    return [proto.upper()+' | A3 PROSPECTIVO DECLARADO | NO LIVE',
            'GUARDA A3: '+r['decision']['combined_guard']+' | DESPACHO BLOQUEADO',
            'Origen: corte 0062/R01 fijado, firma de especificacion previamente verificada.',
            'Sin permiso operacional ni identidad de solicitud efectiva.',
            'Sello consumidor: '+report['sha256'], 'Caso fuente: '+r['source_case_sha256'],
            'Review raw: '+report['source_pins']['review'], '',
            *[f'{k}: {r["facts"][k]}' for k in a3.FACTS], '',
            'A4: sin seleccion operacional acreditada | A5: 0 reservas nuevas',
            'A6: ND | Rf confirmado: ND | A9: NOT_PUBLISHED | P8: NO-GO',
            'El visor no habilita operaciones. [u] modelos A10; [s] servicio.']

"""R394: source-bound DEV evidence registry and readiness export.

No dispatch, network, guest execution, evidence promotion or operational A9.
The immutable journal records the four historical attempts, not four samples.
"""
from __future__ import annotations
import csv
import hashlib
import io
import json
import re
from copy import deepcopy

SCHEMA = 'ARDREC-R394-DEV-REGISTRY-v1'
PROTOS = ('ssh', 'ftp', 'smb')
ROLES = ('identity-before.json', 'parameters.json', 'identity-after.json', 'effective-config.bin', 'fixture-read.bin')


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def canonical(doc):
    return json.dumps(doc, sort_keys=True, separators=(',', ':'), ensure_ascii=True, allow_nan=False).encode('ascii')


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def pin(value):
    need(type(value) is str and re.fullmatch('[a-f0-9]{64}', value) is not None, 'R394_PIN')
    return value


def seal(doc):
    need('sha256' not in doc, 'R394_EXISTING_SEAL')
    return dict(doc, sha256=digest(canonical(doc)))


def sealed(doc, expected):
    need(type(doc) is dict and doc.get('sha256') == pin(expected) and
         digest(canonical({k:v for k,v in doc.items() if k != 'sha256'})) == expected, 'R394_SEAL')


def boundary(doc):
    need(doc['a6']=='ND' and doc['confirmed_rf'] is None and doc['a9']=='NOT_PUBLISHED' and doc['p8']=='NO-GO', 'R394_BOUNDARY')


def build(successor, successor_pin, semantic, semantic_pin, partial, partial_pin, model, model_pin, materials):
    """Inputs are outputs of the native source replay; recheck pins and joins.

    materials maps protocol to (capture receipt, original bytes by role).
    No inferred ordinal baseline or risk is introduced.
    """
    for doc, expected, schema in ((successor,successor_pin,'ARDREC-R393-DEV-SMB-SUCCESSOR-v1'),
        (semantic,semantic_pin,'ARDREC-R392-RETAINED-DEV-SEMANTICS-v1'),
        (model,model_pin,'ARDREC-R390-LOCAL-MODEL-CAMPAIGN-v1')):
        sealed(doc,expected);boundary(doc);need(doc['schema']==schema and doc['operational_dispatch'] is False,'R394_SOURCE_SCOPE')
    sealed(partial,partial_pin);boundary(partial)
    need(semantic['partial_sha256']==partial_pin and semantic['model_sha256']==model_pin and
         successor['prior_semantic_sha256']==semantic_pin and successor['prior_partial_sha256']==partial_pin and
         successor['prior_plan_sha256']==partial['plan_sha256'] and partial['model_report_sha256']==model_pin,'R394_SOURCE_JOIN')
    need(successor['scope']=='SEPARATE_OWN_VM_DEV_ATTEMPTS_ONLY' and successor['distinct_successful_protocols']==3 and
         successor['successful_supports']==15 and successor['historical_failed_attempts']==1 and
         successor['native_a5_reservations']==0 and successor['formal_pilots_admitted']==0 and successor['experimental_admitted']==0 and
         model['scope']=='SYNTHETIC_LOCAL_MODEL_ONLY' and model['physical_protocol_executions']==0 and
         partial['status']=='PARTIAL_CLOSED_NO_RETRY','R394_SCOPE')
    reviews=successor['successful_reviews'];previous=partial['sessions'];sem=semantic['sessions']
    need([r['protocol'] for r in reviews]==list(PROTOS) and [r['protocol'] for r in previous]==list(PROTOS) and
         [r['protocol'] for r in sem]==list(PROTOS) and set(materials)==set(PROTOS),'R394_INVENTORY')
    need(previous[0]['review']==reviews[0] and previous[1]['review']==reviews[1] and
         previous[2]==successor['failed_attempt_retained'] and previous[2]['status']=='FAILED_CAPTURE_NO_RETRY' and
         previous[2]['supports_verified']==0 and previous[2]['shutdown_record']=='PASS','R394_ATTEMPT_HISTORY')
    need(len({pin(r['boot_id_sha256']) for r in reviews})==3,'R394_BOOT_REUSE')
    models={r['service_id']:r for r in model['units']}
    need(len(model['units'])==3 and set(models)=={p.upper()+'_MODEL' for p in PROTOS},'R394_MODEL_INVENTORY')
    rows=[];support_rows=[];ids=set();reservation_pins=set();events=[]
    def append(kind,payload):
        event=seal({'ordinal':len(events)+1,'kind':kind,'previous_sha256':events[-1]['sha256'] if events else None,'payload':deepcopy(payload)})
        events.append(event)
    append('SOURCE_BINDING',{'successor_sha256':successor_pin,'semantic_sha256':semantic_pin,'partial_sha256':partial_pin,'model_sha256':model_pin})
    for p,r,s in zip(PROTOS,reviews,sem,strict=True):
        sealed(r,r['sha256']);boundary(r)
        need(r['schema']=='ARDREC-R391-DEV-CAPTURE-v1-review' and r['supports_verified']==5 and r['rust_supports_verified']==5 and
             r['dev_fixture_condition']=='VERDADERO' and r['operational_guard']=='FALSO' and r['independent_effective_parameter_attestation'] is False,'R394_REVIEW')
        receipt,raws=materials[p];sealed(receipt,r['capture_receipt_sha256'])
        need(receipt['schema']=='ARDREC-R389-DEV-SESSION-v1-receipt' and receipt['protocol']==p and receipt['unit_id']==r['unit_id'] and
             receipt['outcome']=='READ_REPORTED_COMPLETE' and receipt['cleanup']=='REPORTED_COMPLETE' and
             receipt['campaign_sha256']==(successor['successor_plan_sha256'] if p=='smb' else successor['prior_plan_sha256']), 'R394_RECEIPT_BINDING')
        need(set(raws)==set(receipt['supports'])==set(ROLES),'R394_SUPPORT_INVENTORY')
        for field in ('session_id','attempt_id'):
            value=receipt[field];need(type(value) is str and re.fullmatch('[a-f0-9]{32}',value) is not None and value not in ids,'R394_ID_REUSE');ids.add(value)
        rp=pin(r['reservation_sha256']);need(rp not in reservation_pins,'R394_RESERVATION_REUSE');reservation_pins.add(rp)
        policy=successor['smb_declared_policy'] if p=='smb' else s['declared_policy']
        need(policy['declared_policy_guard']=='VERDADERO' and len(policy['checks'])==(8 if p=='smb' else 6) and set(policy['checks'].values())=={'VERDADERO'},'R394_DECLARATIONS')
        if p!='smb':need(s['source_sha256']==r['sha256'] and s['config_sha256']==receipt['supports']['effective-config.bin']['sha256'],'R394_SEMANTIC_BINDING')
        if p=='smb':
            append('FAILED_ATTEMPT_RETAINED',{'protocol':'smb','source_sha256':digest(canonical(previous[2])),'supports_verified':0,'status':'FAILED_CAPTURE_NO_RETRY'})
        for role in ROLES:
            raw=raws[role];need(type(raw) is bytes and 0<len(raw)<=65536,'R394_SUPPORT_SIZE')
            h=digest(raw);need(receipt['supports'][role]=={'sha256':h,'bytes':len(raw)},'R394_SUPPORT_HASH')
            support_rows.append({'protocol':p,'unit_id':r['unit_id'],'session_id':receipt['session_id'],'attempt_id':receipt['attempt_id'],'role':role,'sha256':h,'bytes':len(raw),'capture_receipt_sha256':receipt['sha256'],'review_sha256':r['sha256']})
        need(len({x['sha256'] for x in support_rows[-5:]})==5,'R394_SUPPORT_REUSE')
        m=models[p.upper()+'_MODEL'];need(type(m['generations']) is int and m['generations']==3,'R394_MODEL_GENERATIONS')
        row={'protocol':p,'unit_id':r['unit_id'],'session_id':receipt['session_id'],'attempt_id':receipt['attempt_id'],'status':'DEV_READ_ONLY_VERIFIED',
             'review_sha256':r['sha256'],'reservation_sha256':rp,'guest_receipt_sha256':pin(r['guest_receipt_sha256']),
             'supports_verified':5,'support_bytes':sum(x['bytes'] for x in support_rows[-5:]),'guest_checks':r['checks'],
             'declared_checks':deepcopy(policy['checks']),'condition':'OWN_SYNTHETIC_RESOURCE_MATCH','effective_runtime_independently_attested':False,
             'actual_baseline':None,'actual_criticality':None,'technical_evidence_contribution':None,'confirmed_rf':None,
             'model_only':{'service_id':m['service_id'],'r0':m['initial_risk'],'rf':m['model_risk'],'generations':m['generations']},
             'a6':'ND','a9':'NOT_PUBLISHED','admitted_to_experiment':False}
        rows.append(row);append('DEV_REVIEW_REGISTERED',{'row':row,'support_inventory_sha256':digest(canonical(support_rows[-5:]))})
    readiness={'technical_dev_protocols':3,'original_supports':15,'declarations_true':sum(len(x['declared_checks']) for x in rows),
        'historical_attempts':4,'historical_failed_attempts':1,'independent_runtime_policy_attestations':0,
        'native_a5_reservations':0,'operational_a6_accredited':0,'actual_baselines_closed':0,'confirmed_rf_count':0,
        'formal_pilots_admitted':0,'experimental_observations_admitted':0,'paired_observations_available':0,
        'inference_ready':False,'blocking_reasons':['NO_NATIVE_CASE_BOUND_A5','NO_OPERATIONAL_A6','NO_FROZEN_ACTUAL_BASELINE','NO_INDEPENDENT_REFERENCE','NO_ADMITTED_EXPERIMENTAL_PAIRS']}
    append('READINESS_REVIEW',readiness)
    return seal({'schema':SCHEMA,'scope':'RETAINED_DEV_EVIDENCE_AND_MODEL_SEPARATE','source_pins':events[0]['payload'],
        'sessions':rows,'supports':support_rows,'failed_attempt':deepcopy(previous[2]),'events':events,'event_head_sha256':events[-1]['sha256'],
        'readiness':readiness,'operational_dispatch':False,'a6':'ND','confirmed_rf':None,'a9':'NOT_PUBLISHED','p7':'DRAFT_NOT_FROZEN','p8':'NO-GO'})


def verify(report, expected_pin, *sources):
    sealed(report,expected_pin)
    need(canonical(report)==canonical(build(*sources)),'R394_REPLAY_MISMATCH')
    return True


def csv_bytes(report):
    """Only controlled identifiers and numeric fields, no raw support or credentials."""
    out=io.StringIO(newline='');fields=('protocol','unit_id','session_id','attempt_id','role','sha256','bytes','capture_receipt_sha256','review_sha256')
    writer=csv.DictWriter(out,fieldnames=fields,lineterminator='\n');writer.writeheader()
    for row in report['supports']:
        need(all(not isinstance(row[k],str) or re.fullmatch('[A-Za-z0-9_.-]+',row[k]) is not None for k in fields),'R394_CSV_FIELD')
        writer.writerow(row)
    return out.getvalue().encode('ascii')


def render(report):
    lines=['ARDREC / R394 / REGISTRO DEV Y PREPARACION EXPERIMENTAL','PROTO  SOPORTES   DECLARACIONES   R0 MODELO  RF MODELO   A6 REAL']
    for r in report['sessions']:
        lines.append(f"{r['protocol'].upper():5}  {r['supports_verified']}/5        {len(r['declared_checks']):2}/{len(r['declared_checks']):2}             {r['model_only']['r0']:8}   {r['model_only']['rf']:8}    ND")
    lines+=['SMB_OLD_ATTEMPT=FAILED_RETAINED','DEV_ATTEMPTS=4; VERIFIED=3; SUPPORTS=15','DECLARATIONS=20/20','EXPERIMENTAL_PAIRS=0; INFERENCE=NOT_READY','A6=ND | RF_CONFIRMADO=NULL | A9=NOT_PUBLISHED | P8=NO-GO','REPORT_SHA256='+report['sha256']]
    return '\n'.join(lines)+'\n'


def main(argv=None):
    """Read a previously sealed registry, not a new source replay."""
    import argparse
    from pathlib import Path
    from ardrec.experiments.reference_supports import read_file
    from ardrec.experiments.r382_profile_replay import parse
    parser=argparse.ArgumentParser(description='R394: read-only sealed DEV registry')
    parser.add_argument('--report',type=Path,required=True)
    parser.add_argument('--sha256',required=True)
    parser.add_argument('--json',action='store_true')
    args=parser.parse_args(argv)
    raw=read_file(args.report,1024*1024);report=parse(raw)
    sealed(report,args.sha256);boundary(report)
    need(report['schema']==SCHEMA and raw==canonical(report),'R394_REGISTRY_FORMAT')
    previous=None
    for ordinal,event in enumerate(report['events'],1):
        sealed(event,event['sha256']);need(event['ordinal']==ordinal and event['previous_sha256']==previous,'R394_EVENT_CHAIN');previous=event['sha256']
    need(previous==report['event_head_sha256'],'R394_EVENT_HEAD')
    print(raw.decode('ascii') if args.json else render(report),end='\n' if args.json else '')
    return 0


if __name__=='__main__':
    raise SystemExit(main())

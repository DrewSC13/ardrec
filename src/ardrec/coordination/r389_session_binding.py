"""R389: prospective DEV session binding, not a dispatcher or A6 accreditation."""
from __future__ import annotations

import argparse
import hashlib
from pathlib import Path
import re
import secrets
import sys

from ardrec.analytics.exact_preview import canonical, digest
from ardrec.coordination import r387_identity as identity
from ardrec.coordination.r388_dev_view import read_report
from ardrec.coordination.r384_dev_cycle import write_new
from ardrec.experiments import r382_profile_replay as native
from ardrec.experiments.reference_supports import read_file
from ardrec.rules.kernel import evaluate
from ardrec.state import Truth

SCHEMA = 'ARDREC-R389-DEV-SESSION-v1'
SCOPE = 'PROSPECTIVE_PRIVATE_DEV_READ_ONLY'
ROLES = ('identity-before.json', 'parameters.json', 'identity-after.json', 'effective-config.bin', 'fixture-read.bin')
IDS = ('machine_id_sha256', 'hostname_sha256', 'stored_configuration_sha256')
LIMIT = 65536
SUPPORT_LIMIT = 65536


def need(ok, code):
    if not ok:
        raise ValueError(code)


def fields(doc, expected):
    need(type(doc) is dict and set(doc) == set(expected), 'R389_FIELDS')


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def seal(doc):
    return {**doc, 'sha256': digest(doc)}


def token(value):
    need(type(value) is str and re.fullmatch('[0-9a-f]{32}', value) is not None
         and value != '0'*32, 'R389_TOKEN')
    return value


def stored_rows(report, pin):
    native.sealed(report, pin)
    need(report['schema'] == identity.SCHEMA and report['scope'] == 'OFFLINE_STORED_DEV_IDENTITY_ONLY'
         and report['live_service_identity_accredited'] is False
         and report['operational_dispatch'] is False and report['a6'] == 'ND'
         and report['confirmed_rf'] is None and report['a9'] == 'NOT_PUBLISHED'
         and report['p8'] == 'NO-GO', 'R389_SOURCE_SCOPE')
    need(identity.compare(report['rows']) == 'FALSO', 'R389_SOURCE_GUARD')
    rows = []
    for p in identity.PROTOS:
        row = next(x for x in report['rows'] if x['id'] == identity.unit(p, 1))
        need(row['kind'] == 'INDIVIDUALIZED' and row['protocol'] == p, 'R389_UNIT')
        fields(row['identity'], IDS)
        for x in row['identity'].values(): native.pin(x)
        chain = row['chain_image_sha256']
        need(type(chain) is list and len(chain) == 3, 'R389_CHAIN')
        for x in chain: native.pin(x)
        rows.append({'unit_id': row['id'], 'protocol': p, 'expected_stored_identity': row['identity'],
                     'individualized_chain_sha256': chain})
    return rows


def fixture_bytes(unit_id, session_id):
    return ("ARDREC-R389-DEV-FIXTURE:" + unit_id + ":" + session_id + "\n").encode("ascii")


def build_plan(report, pin, campaign_id, session_ids, attempt_ids):
    token(campaign_id)
    need(type(session_ids) is list and type(attempt_ids) is list and
         len(session_ids) == len(attempt_ids) == 3, 'R389_SESSION_SET')
    tokens = [campaign_id, *session_ids, *attempt_ids]
    for x in tokens: token(x)
    need(len(set(tokens)) == 7, 'R389_DUPLICATE_TOKEN')
    return seal({'schema': SCHEMA+'-plan', 'scope': SCOPE, 'campaign_id': campaign_id,
        'r387_sha256': pin, 'sessions': [dict(row, session_id=s, attempt_id=a,
            expected_resource_sha256=sha(fixture_bytes(row['unit_id'],s)))
            for row,s,a in zip(stored_rows(report,pin), session_ids,attempt_ids,strict=True)],
        'status':'PREPARED_NOT_STARTED', 'native_a5_reserved':False,
        'p8':'NO-GO'})


def verify_plan(plan, pin, stored, stored_pin):
    native.sealed(plan, pin)
    rows = plan['sessions']
    need(type(rows) is list and len(rows)==3, 'R389_SESSION_SET')
    rebuilt = build_plan(stored,stored_pin,plan['campaign_id'],
                         [x['session_id'] for x in rows],[x['attempt_id'] for x in rows])
    need(canonical(rebuilt)==canonical(plan), 'R389_PLAN_REPLAY')
    return plan


def private_json(root, name):
    raw = read_file(root/name,LIMIT)
    doc = native.parse(raw)
    need(raw == canonical(doc), 'R389_NONCANONICAL')
    return doc


def binding(row, plan):
    return {'campaign_sha256':plan['sha256'], 'session_id':row['session_id'],
            'attempt_id':row['attempt_id'], 'unit_id':row['unit_id'], 'protocol':row['protocol']}


def equal_binding(doc, bound):
    need(all(doc.get(k)==v for k,v in bound.items()), 'R389_BINDING_DRIFT')


def review(plan, plan_pin, stored, stored_pin, protocol, receipt, receipt_pin, supports):
    """Pure material admission. Caller-supplied pins do not attest physical origin."""
    verify_plan(plan,plan_pin,stored,stored_pin)
    need(protocol in identity.PROTOS, 'R389_PROTOCOL')
    row = next(x for x in plan['sessions'] if x['protocol']==protocol)
    bound = binding(row,plan)
    native.sealed(receipt,receipt_pin)
    fields(receipt, {'schema','scope','sha256','supports','outcome','cleanup',*bound})
    need(receipt['schema']==SCHEMA+'-receipt' and receipt['scope']==SCOPE,'R389_RECEIPT_SCOPE')
    equal_binding(receipt,bound)
    need(receipt['outcome']=='READ_REPORTED_COMPLETE' and receipt['cleanup']=='REPORTED_COMPLETE',
         'R389_UNRESOLVED_CAPTURE')
    fields(receipt['supports'],ROLES)
    fields(supports,ROLES)
    hashes=[]; sizes=[]; parsed={}
    for name in ROLES:
        raw=supports[name]; meta=receipt['supports'][name]
        fields(meta,{'sha256','bytes'})
        need(type(raw) is bytes and 0<len(raw)<=SUPPORT_LIMIT and
             type(meta['bytes']) is int and meta['bytes']==len(raw) and
             native.pin(meta['sha256'])==sha(raw),'R389_SUPPORT_PIN')
        hashes.append(meta['sha256']); sizes.append(len(raw))
        if name.endswith('.json'):
            doc=native.parse(raw)
            need(raw==canonical(doc),'R389_NONCANONICAL')
            parsed[name]=doc
    need(len(set(hashes))==len(ROLES),'R389_DUPLICATE_SUPPORT_BYTES')
    for name,phase in (('identity-before.json','BEFORE'),('identity-after.json','AFTER')):
        doc=parsed[name]
        fields(doc,{'schema','phase','boot_id_sha256','observed_identity',*bound})
        equal_binding(doc,bound)
        need(doc['schema']==SCHEMA+'-identity' and doc['phase']==phase,'R389_IDENTITY_PHASE')
        native.pin(doc['boot_id_sha256'])
        need(doc['observed_identity']==row['expected_stored_identity'],'R389_IDENTITY_DRIFT')
    before=parsed['identity-before.json']; after=parsed['identity-after.json']
    need(before['boot_id_sha256']==after['boot_id_sha256'],'R389_BOOT_DRIFT')
    params=parsed['parameters.json']
    fields(params,{'schema','mode','peer_scope','effective_config_sha256','resource_sha256','boot_id_sha256',*bound})
    equal_binding(params,bound)
    need(params['schema']==SCHEMA+'-parameters' and params['mode']=='READ_ONLY_FIXTURE'
         and params['peer_scope']=='LOOPBACK','R389_PARAMETER_SCOPE')
    need(native.pin(params['effective_config_sha256'])==sha(supports['effective-config.bin']),
         'R389_EFFECTIVE_CONFIG_DRIFT')
    need(params['boot_id_sha256']==before['boot_id_sha256'],'R389_PARAMETER_BOOT_DRIFT')
    need(native.pin(params['resource_sha256'])==sha(supports['fixture-read.bin'])
         ==row['expected_resource_sha256'], 'R389_RESOURCE_DRIFT')
    facts={'material_binding':Truth.VERDADERO,'effective_origin':Truth.ND,
           'operational_authority':Truth.FALSO,'baseline_closed':Truth.ND}
    guard=evaluate({'op':'Y','args':[{'op':'CAMPO','nombre':k} for k in facts]},
                   {k:'LOGICO' for k in facts},facts)
    need(guard is Truth.FALSO,'R389_GUARD')
    return seal({'schema':SCHEMA+'-review','scope':SCOPE,**bound,'receipt_sha256':receipt_pin,
        'support_sha256':hashes,'support_bytes':sizes,'documentary_identity_match':True,
        'documentary_same_boot_match':True,'documentary_parameters_match':True,
        'physical_origin_accredited':False,'effective_parameters_accredited':False,
        'native_a5_reserved':False,'a1_operational_guard':guard.value,'a6':'ND',
        'confirmed_rf':None,'a9':'NOT_PUBLISHED','p8':'NO-GO'})


def main(argv=None):
    parser=argparse.ArgumentParser(description='R389 / prospective session binding; never dispatches')
    parser.add_argument('--r387',type=Path,required=True)
    parser.add_argument('--r387-sha256',required=True)
    parser.add_argument('--workspace',type=Path,required=True)
    mode=parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--prepare',action='store_true')
    mode.add_argument('--verify-plan-sha256')
    mode.add_argument('--review-plan-sha256')
    parser.add_argument('--capture',type=Path)
    parser.add_argument('--receipt-sha256')
    parser.add_argument('--protocol',choices=identity.PROTOS)
    args=parser.parse_args(argv)
    try:
        root=native.private_directory(args.workspace)
        stored=read_report(args.r387,'r387-report.json',args.r387_sha256)
        need(not root.is_relative_to(args.r387) and not args.r387.is_relative_to(root),'R389_ROOT_OVERLAP')
        if args.prepare:
            need(not any(root.iterdir()),'R389_WORKSPACE_NOT_FRESH')
            need(args.capture is None and args.receipt_sha256 is None and args.protocol is None,'R389_EXTRA_ARGS')
            plan=build_plan(stored,args.r387_sha256,secrets.token_hex(16),
                [secrets.token_hex(16) for _ in range(3)],[secrets.token_hex(16) for _ in range(3)])
            write_new(root/'campaign-plan.json',canonical(plan)); result=plan
        else:
            plan=private_json(root,'campaign-plan.json')
            if args.verify_plan_sha256:
                need(args.capture is None and args.receipt_sha256 is None and args.protocol is None,'R389_EXTRA_ARGS')
                result=verify_plan(plan,args.verify_plan_sha256,stored,args.r387_sha256)
            else:
                need(all(x is not None for x in (args.capture,args.receipt_sha256,args.protocol)),'R389_REVIEW_ARGS')
                capture=native.private_directory(args.capture)
                need(not capture.is_relative_to(args.r387) and not args.r387.is_relative_to(capture)
                     and not capture.is_relative_to(root) and not root.is_relative_to(capture),'R389_ROOT_OVERLAP')
                need({x.name for x in capture.iterdir()}=={'receipt.json',*ROLES},'R389_CAPTURE_INVENTORY')
                receipt=private_json(capture,'receipt.json')
                supports={name:read_file(capture/name,SUPPORT_LIMIT) for name in ROLES}
                result=review(plan,args.review_plan_sha256,stored,args.r387_sha256,args.protocol,receipt,args.receipt_sha256,supports)
        sys.stdout.buffer.write(canonical(result)+b'\n'); return 0
    except (ValueError,OSError,RuntimeError,KeyError,TypeError,StopIteration) as exc:
        code=str(exc)
        print('R389_STOP='+(code if re.fullmatch('[A-Z0-9_]+',code) else type(exc).__name__),file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

"""R392: semantic review of retained DEV configuration bytes and fixture evidence.

A declared policy is not an independently attested runtime policy. No target
selection, dispatch, operational evidence admission or risk publication.
"""
from __future__ import annotations

import argparse
import ast
import builtins
import re
import symtable
import sys
from pathlib import Path

from ardrec.analytics.exact_preview import canonical, digest
from ardrec.coordination import r391_dev_capture as capture
from ardrec.coordination import r391_partial_recovery as partial_recovery
from ardrec.experiments import r382_profile_replay as native
from ardrec.experiments.reference_supports import read_file
from ardrec.rules.kernel import evaluate
from ardrec.state import Truth
from ardrec.stopping.development_stop import preview_stop, verify_stop

SCHEMA = 'ARDREC-R392-RETAINED-DEV-SEMANTICS-v1'
POLICY = {
    'ssh': {'passwordauthentication': 'no', 'kbdinteractiveauthentication': 'no',
            'permitrootlogin': 'no', 'pubkeyauthentication': 'yes',
            'listenaddress': '127.0.0.1', 'forcecommand': 'internal-sftp -R -d /data'},
    'ftp': {'anonymous_enable': 'NO', 'write_enable': 'NO',
            'force_local_logins_ssl': 'YES', 'force_local_data_ssl': 'YES',
            'listen_address': '127.0.0.1', 'port_enable': 'NO'},
}


def need(ok, code):
    if not ok:
        raise ValueError(code)


def declared_policy(proto, raw):
    """Exact declaration checks, not a general daemon configuration parser."""
    need(proto in POLICY, 'R392_PROTOCOL')
    need(type(raw) is bytes and 0 < len(raw) <= capture.LIMIT, 'R392_CONFIG_SIZE')
    expected = POLICY[proto]
    values = {}
    unsupported = False
    try:
        lines = raw.decode('ascii').splitlines()
    except UnicodeDecodeError:
        lines = []
        unsupported = True
    if any(b < 32 and b not in (9, 10, 13) or b == 127 for b in raw):
        unsupported = True
    for line in lines:
        line = line.strip()
        if not line or line.startswith('#'):
            continue
        # A deliberately conservative subset: no interpolation, quoting,
        # inline comments, conditional blocks, or includes are interpreted.
        if any(x in line for x in ('#', '"', "'", '\\')):
            unsupported = True
            continue
        parts = line.split(None, 1) if proto == 'ssh' else line.split('=', 1)
        if len(parts) != 2:
            unsupported = True
            continue
        key, value = (part.strip() for part in parts)
        if proto == 'ssh':
            key = key.lower()
        if key.lower() in ('include', 'match', 'user_config_dir') or not key or not value:
            unsupported = True
            continue
        values.setdefault(key, []).append(value)
    facts = {}
    for key, target in expected.items():
        seen = values.get(key, [])
        if unsupported or len(seen) != 1:
            state = Truth.ND
        else:
            state = Truth.VERDADERO if seen[0] == target else Truth.FALSO
        facts[key] = state
    return {'checks': {k: v.value for k,v in facts.items()},
            'unsupported_syntax': unsupported,
            'declared_policy_guard': conjunction(facts).value}


def conjunction(facts):
    need(type(facts) is dict and facts and all(isinstance(v,Truth) for v in facts.values()), 'R392_FACTS')
    rule = {'op':'Y','args':[{'op':'CAMPO','nombre':k} for k in facts]}
    return evaluate(rule, {k:'LOGICO' for k in facts}, facts)


def name_error(guest, runner_bytes):
    """Return only a source identifier, never the raw exception or logs."""
    need(type(runner_bytes) is bytes and 0 < len(runner_bytes) <= capture.MAX_LOG,'R392_RUNNER_SIZE')
    source = runner_bytes.decode('utf-8')
    tree = ast.parse(source)
    names = {n.id for n in ast.walk(tree) if isinstance(n,ast.Name) and isinstance(n.ctx,ast.Load)}
    candidates = set()
    for failure in guest.get('failures',[]):
        if not isinstance(failure,str) or not failure.startswith('NameError:'):
            continue
        m = re.fullmatch(r"NameError:\s*name '([A-Za-z_][A-Za-z0-9_]{0,63})' is not defined",failure)
        if m and m.group(1) in names:
            candidates.add(m.group(1))
    if len(candidates)!=1:
        return {'identifier':None,'static_status':'NOT_ESTABLISHED'}
    identifier = next(iter(candidates))
    table = symtable.symtable(source,'retained-guest','exec')
    declared = {s.get_name() for s in table.get_symbols() if s.is_assigned() or s.is_imported() or s.is_namespace()}
    status = 'MODULE_BINDING_PRESENT' if identifier in declared or identifier in vars(builtins) else 'MODULE_BINDING_NOT_FOUND'
    return {'identifier':identifier,'static_status':status}


def build(partial, partial_pin, model, model_pin, config_inputs, diagnosis):
    native.sealed(partial,partial_pin);native.sealed(model,model_pin)
    need(partial['schema']==partial_recovery.SCHEMA and partial['status']=='PARTIAL_CLOSED_NO_RETRY'
         and partial['model_report_sha256']==model_pin and partial['dev_sessions_verified']==2
         and partial['supports_verified']==10 and partial['guest_shutdown_records_verified']==3,
         'R392_PARTIAL_SCOPE')
    for doc in (partial,model):
        need(doc['operational_dispatch'] is False and doc['a6']=='ND' and doc['confirmed_rf'] is None
             and doc['a9']=='NOT_PUBLISHED' and doc['p8']=='NO-GO','R392_SOURCE_SCOPE')
    need(model['schema']=='ARDREC-R390-LOCAL-MODEL-CAMPAIGN-v1' and model['scope']=='SYNTHETIC_LOCAL_MODEL_ONLY', 'R392_MODEL_SCOPE')
    need(set(config_inputs)=={'ssh','ftp'},'R392_CONFIG_SET')
    need([row['protocol'] for row in partial['sessions']]==['ssh','ftp','smb'],'R392_PROTOCOL_SET')
    models={row['service_id']:row for row in model['units']}
    need(set(models)=={'SSH_MODEL','FTP_MODEL','SMB_MODEL'},'R392_MODEL_SET')
    rows=[]
    for row in partial['sessions']:
        p=row['protocol']; m=models[p.upper()+'_MODEL']
        if p in POLICY:
            need(row['status']=='DEV_READ_ONLY_VERIFIED' and row['shutdown_record']=='PASS','R392_SUCCESS_SCOPE')
            reviewed=row['review'];native.sealed(reviewed,reviewed['sha256'])
            need(reviewed['protocol']==p and reviewed['dev_fixture_condition']=='VERDADERO'
                and reviewed['supports_verified']==5 and reviewed['operational_guard']=='FALSO'
                and reviewed['a6']=='ND' and reviewed['confirmed_rf'] is None,'R392_REVIEW_SCOPE')
            raw,receipt=config_inputs[p]
            native.sealed(receipt,reviewed['capture_receipt_sha256'])
            need(receipt['protocol']==p and receipt['unit_id']==row['unit_id'] and receipt['campaign_sha256']==partial['plan_sha256'], 'R392_RECEIPT_BINDING')
            info=receipt['supports']['effective-config.bin']
            need(info=={'sha256':capture.sha(raw),'bytes':len(raw)},'R392_CONFIG_PIN')
            policy=declared_policy(p,raw)
            fixture=Truth.VERDADERO
            source_pin=reviewed['sha256']
            cfg_pin=info['sha256']
            support_count=5
        else:
            need(row['status']=='FAILED_CAPTURE_NO_RETRY' and row['shutdown_record']=='PASS' and row['supports_verified']==0,'R392_FAILED_SCOPE')
            policy={'checks':{},'unsupported_syntax':None,'declared_policy_guard':'ND'}
            fixture=Truth.ND; source_pin=row['guest_receipt_internal_seal'] if 'guest_receipt_internal_seal' in row else row['receipt_internal_seal']
            native.pin(source_pin);cfg_pin=None;support_count=0
        dev=conjunction({'fixture':fixture,'policy':Truth(policy['declared_policy_guard'])})
        op=conjunction({'dev':dev,'effective_runtime':Truth.ND,'operational_authority':Truth.FALSO})
        need(op is Truth.FALSO,'R392_GATE')
        stop=preview_stop(a6_classification='ND',accredited=False,vm_checked=False,
                          operational_dispatch=False,source_sha256=source_pin)
        verify_stop(stop)
        rows.append({'protocol':p,'unit_id':row['unit_id'],'source_status':row['status'],
            'source_sha256':source_pin,'config_sha256':cfg_pin,'supports_verified':support_count,
            'fixture_condition':fixture.value,'declared_policy':policy,
            'dev_semantic_condition':dev.value,'effective_runtime_policy_attested':False,
            'operational_guard':op.value,'a6':'ND','confirmed_rf':None,
            'actual_risk_inputs_available':False,'a8_preview':stop,
            'model_only':{'service_id':m['service_id'],'initial_risk':m['initial_risk'],
                          'risk':m['model_risk'],'generations':m['generations']}})
    checks=[v for row in rows for v in row['declared_policy']['checks'].values()]
    return capture.seal({'schema':SCHEMA,'scope':'RETAINED_DEV_DECLARATIONS_ONLY',
        'partial_sha256':partial_pin,'model_sha256':model_pin,'sessions':rows,
        'declaration_checks':{v.value:checks.count(v.value) for v in Truth},
        'retained_supports':10,'dev_sessions_verified':2,'smb_diagnosis':diagnosis,
        'physical_origin_independently_attested':False,'native_a5_reservations':0,
        'new_guest_boots':0,'new_protocol_executions':0,'operational_dispatch':False,
        'a6':'ND','confirmed_rf':None,'a9':'NOT_PUBLISHED','formal_pilots_admitted':0,
        'experimental_admitted':0,'p8':'NO-GO'})


def from_campaign(campaign, partial, partial_pin, model, model_pin):
    campaign=native.private_directory(campaign)
    native.sealed(partial,partial_pin)
    config_inputs={}
    for p in POLICY:
        folder=native.private_directory(campaign/p/'capture')
        config_inputs[p]=(read_file(folder/'effective-config.bin',capture.LIMIT),capture.read_json(folder/'receipt.json'))
    smb=native.private_directory(campaign/'smb')
    failed=partial['sessions'][2]
    receipt_bytes=read_file(smb/'guest-receipt.json',capture.MAX_LOG)
    need(capture.sha(receipt_bytes)==failed['guest_receipt_file_sha256'],'R392_SMB_RECEIPT_PIN')
    guest=native.parse(receipt_bytes)
    native.sealed(guest,failed['receipt_internal_seal'])
    runner=read_file(smb/'guest-runner.py',capture.MAX_LOG)
    diagnosis=name_error(guest,runner)
    # This file was not independently pinned by the failed review. Label
    # the observed digest, do not claim authenticated historical origin.
    diagnosis['runner_observed_sha256']=capture.sha(runner)
    diagnosis['runner_externally_pinned']=False
    return build(partial,partial_pin,model,model_pin,config_inputs,diagnosis)


def render(report):
    lines=['ARDREC / R392 / REVISION SEMANTICA DEV (NO OPERACIONAL)',
           'PROTO  SOPORTES  FIXTURE     DECLARACION  SEMANTICA  RF_MODELO']
    for row in report['sessions']:
        lines.append(f"{row['protocol'].upper():5}  {row['supports_verified']:>2}/5      {row['fixture_condition']:11} {row['declared_policy']['declared_policy_guard']:11} {row['dev_semantic_condition']:10} {row['model_only']['risk']}")
    for state,count in report['declaration_checks'].items():
        lines.append('DECLARATION_'+state+'='+str(count))
    lines += ['SMB_NAMEERROR_IDENTIFIER='+str(report['smb_diagnosis']['identifier'] or 'ND'),
              'SMB_NAMEERROR_STATIC='+report['smb_diagnosis']['static_status'],
              'MODEL_RISK_NOT_PHYSICAL=true','A6=ND | RF_CONFIRMADO=NULL | A9=NOT_PUBLISHED | P8=NO-GO',
              'REPORT_SHA256='+report['sha256']]
    return '\n'.join(lines)+'\n'


def main(argv=None):
    ap=argparse.ArgumentParser(description='Review pinned R391 retained DEV evidence; no effects')
    for name in ('campaign','partial','model'):
        ap.add_argument('--'+name, type=Path, required=True)
    for name in ('partial','model'):
        ap.add_argument('--'+name+'-sha256',required=True)
    ap.add_argument('--texto',action='store_true')
    args=ap.parse_args(argv)
    try:
        report=from_campaign(args.campaign,capture.read_json(args.partial),args.partial_sha256,
                             capture.read_json(args.model),args.model_sha256)
        if args.texto: sys.stdout.write(render(report))
        else: sys.stdout.buffer.write(canonical(report))
        return 0
    except (OSError,ValueError,RuntimeError,KeyError,TypeError,IndexError) as exc:
        code=str(exc);print('R392_STOP='+(code if re.fullmatch('[A-Z0-9_]+',code) else type(exc).__name__),file=sys.stderr)
        return 2

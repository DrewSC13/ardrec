"""R393: a distinct, explicitly authorized SMB DEV validation; never P8.

Retains the failed attempt and the two original successful sessions. Uses the
existing fixed R391 producer and R389 contracts, not an operational dispatcher.
"""
from __future__ import annotations

import builtins
import os
import re
from pathlib import Path
import secrets
import shutil
import symtable
import sys

from ardrec.analytics.exact_preview import canonical
from ardrec.coordination import r391_dev_capture as capture
from ardrec.coordination import r389_session_binding as session
from ardrec.coordination import r392_dev_review as semantic
from ardrec.experiments import r382_profile_replay as native
from ardrec.experiments.reference_supports import read_file
from ardrec.coordination.r384_dev_cycle import write_new
from ardrec.state import Truth

SCHEMA = 'ARDREC-R393-DEV-SMB-SUCCESSOR-v1'
AUTH = 'AUTORIZO_R393_NUEVA_SESION_SMB_DEV_LOOPBACK_SIN_RED'
need = capture.need


def assert_source(previous, prior_pin, old_plan, stored, stored_pin):
    native.sealed(previous, prior_pin)
    session.verify_plan(old_plan, old_plan['sha256'], stored, stored_pin)
    need(previous['schema'] == semantic.SCHEMA and previous['scope'] == 'RETAINED_DEV_DECLARATIONS_ONLY'
         and previous['dev_sessions_verified'] == 2 and previous['retained_supports'] == 10
         and previous['smb_diagnosis']['identifier'] == 'socket'
         and previous['smb_diagnosis']['static_status'] == 'MODULE_BINDING_NOT_FOUND'
         and previous['operational_dispatch'] is False and previous['a6'] == 'ND'
         and previous['confirmed_rf'] is None and previous['a9'] == 'NOT_PUBLISHED'
         and previous['p8'] == 'NO-GO', 'R393_PRIOR_SCOPE')
    need([r['protocol'] for r in previous['sessions']] == ['ssh', 'ftp', 'smb']
         and [r['dev_semantic_condition'] for r in previous['sessions']] == ['VERDADERO','VERDADERO','ND'],
         'R393_PRIOR_SESSION_SET')


def successor_plan(old_plan, stored, stored_pin):
    tokens = [secrets.token_hex(16) for _ in range(7)]
    plan = session.build_plan(stored, stored_pin, tokens[0], tokens[1:4], tokens[4:7])
    verify_successor(old_plan, plan, stored, stored_pin)
    return plan


def verify_successor(old, new, stored, stored_pin):
    session.verify_plan(old, old['sha256'], stored, stored_pin)
    session.verify_plan(new, new['sha256'], stored, stored_pin)
    def tokens(doc):
        return {doc['campaign_id'], *(r[k] for r in doc['sessions'] for k in ('session_id','attempt_id'))}
    need(not tokens(old) & tokens(new) and old['sha256'] != new['sha256'], 'R393_REUSED_TOKEN')
    for before, after in zip(old['sessions'], new['sessions'], strict=True):
        need(all(before[k] == after[k] for k in ('protocol','unit_id','expected_stored_identity','individualized_chain_sha256'))
             and before['expected_resource_sha256'] != after['expected_resource_sha256'], 'R393_SUCCESSOR_IDENTITY')
    return new


def check_hook(source):
    text = source.decode('utf-8')
    compile(text, 'guest-runner.py', 'exec')
    table = symtable.symtable(text, 'guest-runner.py', 'exec')
    declared = {s.get_name() for s in table.get_symbols() if s.is_assigned() or s.is_imported() or s.is_namespace()}
    need('_r391_socket' in declared, 'R393_SOCKET_ALIAS_MISSING')
    def walk(t):
        for child in t.get_children():
            yield child
            yield from walk(child)
    unresolved = {s.get_name() for child in walk(table) for s in child.get_symbols()
                  if s.is_global() and s.is_referenced() and s.get_name() not in declared and s.get_name() not in vars(builtins)}
    need('socket' not in unresolved and '_r391_socket' not in unresolved, 'R393_SOCKET_UNBOUND')
    return capture.sha(source)


SMB_POLICY = {
    'global_min_protocol': ('global','server min protocol','smb3_00'),
    'global_signing': ('global','server signing','mandatory'),
    'global_encryption': ('global','server smb encrypt','required'),
    'global_interfaces': ('global','interfaces','127.0.0.1'),
    'global_bind_only': ('global','bind interfaces only','yes'),
    'share_read_only': ('read-only','read only','yes'),
    'share_guest_denied': ('read-only','guest ok','no'),
    'share_encryption': ('read-only','server smb encrypt','required'),
}


def smb_policy(raw):
    need(type(raw) is bytes and 0 < len(raw) <= capture.LIMIT, 'R393_CONFIG_SIZE')
    unsupported = False
    try:
        lines = raw.decode('ascii').splitlines()
    except UnicodeDecodeError:
        lines=[]; unsupported=True
    if any(b < 32 and b not in (9,10,13) or b==127 for b in raw): unsupported=True
    section=None; sections=set(); values={}
    for line in lines:
        line=line.strip()
        if not line or line.startswith(('#',';')): continue
        if re.fullmatch(r'\[[A-Za-z0-9_-]+\]',line):
            section=line[1:-1].lower()
            if section in sections or section not in ('global','read-only'): unsupported=True
            sections.add(section); continue
        if section is None or '=' not in line or any(c in line for c in ('#',';','"',"'",chr(92))):
            unsupported=True; continue
        key,value=(' '.join(x.strip().lower().split()) for x in line.split('=',1))
        if key in ('include','config file','copy') or not key or not value: unsupported=True
        values.setdefault((section,key),[]).append(value)
    facts={}
    for name,(sec,key,wanted) in SMB_POLICY.items():
        observed=values.get((sec,key),[])
        facts[name]=Truth.ND if unsupported or len(observed)!=1 else Truth.VERDADERO if observed[0]==wanted else Truth.FALSO
    return {'checks':{k:v.value for k,v in facts.items()},'unsupported_syntax':unsupported,
        'declared_policy_guard':semantic.conjunction(facts).value,'runtime_policy_independently_attested':False}


def aggregate(previous, prior_pin, partial, partial_pin, old_plan, new_plan, stored, stored_pin, review, receipt, config, preservation, probe_pin):
    assert_source(previous, prior_pin, old_plan, stored, stored_pin)
    native.sealed(partial, partial_pin)
    need(previous['partial_sha256'] == partial_pin and partial['plan_sha256'] == old_plan['sha256']
         and partial['status'] == 'PARTIAL_CLOSED_NO_RETRY' and partial['supports_verified'] == 10,
         'R393_PARTIAL_SOURCE')
    verify_successor(old_plan, new_plan, stored, stored_pin)
    native.sealed(review, review['sha256']); native.sealed(preservation, preservation['sha256']);native.pin(probe_pin)
    row = new_plan['sessions'][2]
    need(row['protocol'] == 'smb' and review['protocol'] == 'smb' and review['unit_id'] == row['unit_id']
         and review['schema'] == capture.SCHEMA+'-review' and review['dev_fixture_condition'] == 'VERDADERO'
         and review['operational_guard'] == 'FALSO' and review['supports_verified'] == 5 and review['rust_supports_verified'] == 5
         and review['a6'] == 'ND' and review['confirmed_rf'] is None and review['a9'] == 'NOT_PUBLISHED'
         and review['p8'] == 'NO-GO', 'R393_SMB_REVIEW')
    native.sealed(receipt, review['capture_receipt_sha256'])
    session.equal_binding(receipt,session.binding(row,new_plan))
    need(receipt['schema']==session.SCHEMA+'-receipt' and receipt['supports']['effective-config.bin']==
         {'sha256':capture.sha(config),'bytes':len(config)},'R393_CONFIG_BINDING')
    policy=smb_policy(config)
    need(policy['declared_policy_guard']=='VERDADERO','R393_SMB_DECLARATION_NOT_TRUE')
    need(preservation == capture.seal({'schema':SCHEMA+'-source-preservation','plan_sha256':new_plan['sha256'],
          'images':9,'pins_unchanged':True}), 'R393_PRESERVATION')
    successful = partial['sessions'][:2]
    need([r['protocol'] for r in successful] == ['ssh','ftp'] and all(r['status']=='DEV_READ_ONLY_VERIFIED' for r in successful)
         and partial['sessions'][2]['status']=='FAILED_CAPTURE_NO_RETRY', 'R393_ATTEMPT_HISTORY')
    boots = [r['review']['boot_id_sha256'] for r in successful]+[review['boot_id_sha256']]
    need(len({native.pin(x) for x in boots})==3,'R393_CROSS_SESSION_BOOT')
    return capture.seal({'schema':SCHEMA,'scope':'SEPARATE_OWN_VM_DEV_ATTEMPTS_ONLY',
        'prior_semantic_sha256':prior_pin,'prior_partial_sha256':partial_pin,'prior_plan_sha256':old_plan['sha256'],
        'successor_plan_sha256':new_plan['sha256'],'source_preservation_sha256':preservation['sha256'],
        'rust_probe_sha256':probe_pin,'successful_reviews':[r['review'] for r in successful]+[review],
        'failed_attempt_retained':partial['sessions'][2], 'distinct_successful_protocols':3,
        'successful_supports':15,'smb_declared_policy':policy,'historical_failed_attempts':1,'successful_guest_shutdown_records':3,
        'new_guest_boots':1,'new_protocol_executions':1,'new_rust_support_verifications':5,
        'native_a5_reservations':0,'operational_dispatch':False,'a6':'ND','confirmed_rf':None,
        'a9':'NOT_PUBLISHED','formal_pilots_admitted':0,'experimental_admitted':0,'p8':'NO-GO'})


def execute(root, previous, prior_pin, partial, partial_pin, old_plan, stored, stored_pin, probe, probe_pin, authorization):
    need(authorization == AUTH,'R393_EXPLICIT_NEW_AUTHORIZATION_REQUIRED')
    root = native.private_directory(root)
    assert_source(previous, prior_pin, old_plan, stored, stored_pin)
    native.sealed(partial, partial_pin)
    need(previous['partial_sha256']==partial_pin and partial['plan_sha256']==old_plan['sha256'],'R393_PARTIAL_SOURCE')
    workspace = root/('R393-SMB-SUCCESSOR-'+old_plan['sha256'])
    need(not workspace.exists() and not workspace.is_symlink(),'R393_ALREADY_RESERVED_NO_RETRY')
    need(os.geteuid()!=0 and (os.environ.get('DISPLAY') or os.environ.get('WAYLAND_DISPLAY')),'R393_HOST_SCOPE')
    for p in ('/usr/bin/guestfish','/usr/bin/qemu-img','/usr/bin/qemu-system-x86_64'):
        need(os.access(p,os.X_OK),'R393_TOOL_MISSING')
    need(shutil.disk_usage(root).free>=5*1024**3,'R393_DISK_SPACE')
    capture.check_binary(probe,probe_pin)
    plan=successor_plan(old_plan,stored,stored_pin); row=plan['sessions'][2]
    folder, pin, _, _=capture.TEMPLATES['smb']
    template=capture.template_literal(read_file(native.private_directory(root/folder)/'applicator.py',capture.MAX_LOG),pin)
    guest=capture.build_guest(template,'smb',row,plan); guest_pin=check_hook(guest)
    images=capture.inventory(root,plan); before=capture.check_images(images)
    workspace.mkdir(mode=0o700,exist_ok=False)
    fd=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try: os.fsync(fd)
    finally: os.close(fd)
    print('SUCCESSOR_WORKSPACE='+str(workspace),file=sys.stderr,flush=True)
    capture.save(workspace/'campaign-plan.json',plan)
    capture.save(workspace/'authorization.json',capture.seal({'schema':SCHEMA+'-authorization','authorization':AUTH,
        'prior_plan_sha256':old_plan['sha256'],'plan_sha256':plan['sha256'],'protocol':'smb',
        'guest_runner_sha256':guest_pin,'state':'RESERVED_NO_RETRY','p8':'NO-GO'}))
    part=workspace/'smb';part.mkdir(mode=0o700)
    try:
        disk=capture.prepare_disk(part,capture.chains(root,plan)['smb'][0],guest,'smb')
        print('SMB_NEW_OVERLAY=PREPARED',file=sys.stderr,flush=True)
        need(all(capture.identity.metadata(p)==before[p] for p in images),'R393_PREBOOT_SOURCE_DRIFT')
        capture.boot(part,disk,row,plan)
        capture.command(['/usr/bin/qemu-img','check',disk],folder=part)
        review=capture.read_capture(part,plan,stored,stored_pin,probe,probe_pin)
    finally:
        capture.check_images(images,before)
        preservation=capture.seal({'schema':SCHEMA+'-source-preservation','plan_sha256':plan['sha256'],'images':9,'pins_unchanged':True})
        capture.save(workspace/'sources-preserved.json',preservation)
    rebuilt=capture.read_capture(part,plan,stored,stored_pin,None,probe_pin,existing=True)
    need(canonical(rebuilt)==canonical(review),'R393_REVIEW_REPLAY')
    report=aggregate(previous,prior_pin,partial,partial_pin,old_plan,plan,stored,stored_pin,review,capture.read_json(part/'capture/receipt.json'),read_file(part/'capture/effective-config.bin',capture.LIMIT),preservation,probe_pin)
    capture.save(workspace/'report.json',report)
    manifest=capture.make_manifest(workspace);write_new(workspace/'SHA256SUMS',manifest)
    capture.verify_manifest(workspace,capture.sha(manifest))
    return report,capture.sha(manifest)



def replay(root, previous, prior_pin, partial, partial_pin, old_plan, stored, stored_pin, probe_pin, report_pin, manifest_pin):
    root=native.private_directory(root)
    workspace=native.private_directory(root/('R393-SMB-SUCCESSOR-'+old_plan['sha256']))
    capture.verify_manifest(workspace,manifest_pin)
    plan=capture.read_json(workspace/'campaign-plan.json')
    verify_successor(old_plan,plan,stored,stored_pin)
    part=native.private_directory(workspace/'smb')
    runner=read_file(part/'guest-runner.py',capture.MAX_LOG)
    auth=capture.read_json(workspace/'authorization.json')
    need(auth==capture.seal({'schema':SCHEMA+'-authorization','authorization':AUTH,
        'prior_plan_sha256':old_plan['sha256'],'plan_sha256':plan['sha256'],'protocol':'smb',
        'guest_runner_sha256':check_hook(runner),'state':'RESERVED_NO_RETRY','p8':'NO-GO'}),'R393_AUTHORIZATION_REPLAY')
    review=capture.read_capture(part,plan,stored,stored_pin,None,probe_pin,existing=True)
    receipt=capture.read_json(part/'capture/receipt.json')
    config=read_file(part/'capture/effective-config.bin',capture.LIMIT)
    result=aggregate(previous,prior_pin,partial,partial_pin,old_plan,plan,stored,stored_pin,review,receipt,config,
                     capture.read_json(workspace/'sources-preserved.json'),probe_pin)
    old=capture.read_json(workspace/'report.json');native.sealed(old,report_pin)
    need(canonical(old)==canonical(result),'R393_REPORT_REPLAY')
    return result


def render(report):
    lines=['ARDREC / R393 / DEV READ ONLY (NO OPERACIONAL)','PROTO  CHECKS  SOPORTES  ESTADO']
    for row in report['successful_reviews']:
        lines.append(f"{row['protocol'].upper():5}  {row['checks']:>2}      {row['supports_verified']}/5       DEV_VERIFIED")
    return '\n'.join(lines+['SMB_OLD_ATTEMPT=FAILED_RETAINED','SMB_DECLARED_POLICY='+report['smb_declared_policy']['declared_policy_guard'],
        'NATIVE_A5_RESERVATIONS=0','A6=ND | RF_CONFIRMADO=NULL | A9=NOT_PUBLISHED | P8=NO-GO','REPORT_SHA256='+report['sha256']])+'\n'

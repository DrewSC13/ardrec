"""R387: offline, source-bound DEV identity and configuration observations.

Only pinned historical disks; no laboratory boot, service start, credentials,
network probes or admission. Stored identity is not live service attestation.
"""
from __future__ import annotations

import argparse
import hashlib
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

from ardrec.analytics.exact_preview import canonical, digest
from ardrec.experiments import r382_profile_replay as source
from ardrec.experiments.reference_supports import read_file
from ardrec.coordination.r384_dev_cycle import write_new
from ardrec.rules.kernel import evaluate as rule_evaluate
from ardrec.state import Truth

SCHEMA = 'ARDREC-R387-DEV-STORED-IDENTITY-v1'
PROTOS = ('ssh', 'ftp', 'smb')
CONFIG = {'ssh': '/etc/ssh/sshd_config', 'ftp': '/etc/vsftpd.conf',
          'smb': '/etc/samba/smb.conf'}
LIMIT = 262144


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def unit(proto, n):
    return f'PILOT-{proto.upper()}-R370-{n:02d}'


def child(root, name, prefix):
    need(type(name) is str and re.fullmatch(r'[A-Za-z0-9_-]+', name) is not None
         and name.startswith(prefix), 'R387_DIRECTORY_NAME')
    return source.private_directory(root / name)


def pinned_document(root, name):
    return source.document(root, source.manifest(root), name)


def inputs(root, spec, spec_pin):
    need(digest(spec) == source.pin(spec_pin), 'R387_SPEC_PIN')
    need(set(spec) == {'schema', 'r381', 'r381_pin', 'r382', 'r382_pin', 'r370',
                       'r372', 'r372_file_pin', 'individualized_pins', 'configuration_pins',
                       'r386_delivery_pin'}, 'R387_SPEC_SCHEMA')
    need(spec['schema'] == SCHEMA + '-source', 'R387_SPEC_VERSION')
    source.pin(spec['r386_delivery_pin'])
    r381 = child(root, spec['r381'], 'R381-FUNCTIONAL-')
    old = pinned_document(r381, 'r381-report.json')
    need(old.get('report_sha256') == source.pin(spec['r381_pin']) and
         digest({k: v for k, v in old.items() if k != 'report_sha256'}) == spec['r381_pin']
         and old['result'] == 'FAIL' and old['P8'] == 'NO-GO'
         and old['source_images_preserved'] is True
         and old['source_images_before'] == old['source_images_after'], 'R387_R381_SOURCE')
    r382 = child(root, spec['r382'], 'R382-DEV-CONSOLIDATED-')
    consolidated = pinned_document(r382, 'r382-report.json')
    profiles = source.validate_source(consolidated, spec['r382_pin'])
    r370 = child(root, spec['r370'], 'R370-C3-')
    r372 = child(root, spec['r372'], 'R372-')
    need(sha(read_file(r372/'r372-report.json', LIMIT)) == source.pin(spec['r372_file_pin']),
         'R387_R372_REPORT_PIN')
    known = old['source_images_before']
    need(type(known) is dict and len(known) == 18, 'R387_SOURCE_IMAGE_SET')
    expected_units = {unit(p,n) for p in PROTOS for n in (1,2)}
    need(set(spec['individualized_pins']) == expected_units and
         set(spec['configuration_pins']) == set(PROTOS), 'R387_EXPECTED_INVENTORY')
    inventory, plan = {}, []
    for p in PROTOS:
        config_pin = source.pin(spec['configuration_pins'][p])
        for n in (1,2):
            uid = unit(p,n)
            chain = [r372/'pilots'/uid/'individualized.qcow2',
                     r370/'pilots'/uid/'working.qcow2', r370/'bases'/(p+'-base.qcow2')]
            for path in chain:
                inventory[path] = source.pin(known[str(path)])
            need(inventory[chain[0]] == source.pin(spec['individualized_pins'][uid]),
                 'R387_INDIVIDUALIZED_PIN')
            plan.append({'id':uid, 'protocol':p, 'kind':'INDIVIDUALIZED',
                         'paths':chain, 'config_pin':config_pin, 'receipt_seal':None})
            if n == 1:
                profile = profiles[p]
                original = Path(profile['source_expedient'])
                need(original.parent == root, 'R387_PROFILE_PATH')
                original = child(root, original.name, 'R381-E-SMB-' if p=='smb' else 'R381-D-')
                entries = source.manifest(original)
                report_name = 'r381e-report.json' if p=='smb' else 'r381d-report.json'
                report = source.document(original, entries, report_name)
                receipt = source.document(original, entries, p+'/receipt.json')
                source.review_profile(profile, receipt, report)
                overlay = original/p/'functional.qcow2'
                inventory[overlay] = source.pin(profile['overlay_sha256'])
                need(entries.get(p+'/functional.qcow2') == inventory[overlay], 'R387_OVERLAY_MANIFEST')
                plan.append({'id':uid+'-FUNCTIONAL', 'protocol':p, 'kind':'FUNCTIONAL_OVERLAY',
                             'paths':[overlay,*chain], 'config_pin':config_pin,
                             'receipt_seal':profile['receipt_seal']})
    need(len(inventory)==18 and len(plan)==9, 'R387_PLAN_INVENTORY')
    return inventory, plan


def metadata(path):
    s = path.lstat()
    need(path.resolve(strict=True)==path and stat.S_ISREG(s.st_mode)
         and s.st_uid==os.geteuid() and s.st_nlink==1
         and stat.S_IMODE(s.st_mode) in (0o400,0o600), 'R387_IMAGE_METADATA')
    return (s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns,s.st_mode)


def file_sha(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f,'sha256').hexdigest()


def check_chain(raw, paths):
    rows = source.parse(raw)
    need(type(rows) is list and len(rows)==len(paths), 'R387_CHAIN_LENGTH')
    need(all(r['format']=='qcow2' and Path(r['filename']).resolve()==p for r,p in zip(rows,paths)),
         'R387_CHAIN_PATH')
    need(len({r['virtual-size'] for r in rows})==1 and
         all(type(r['virtual-size']) is int and r['virtual-size']>0 for r in rows), 'R387_CHAIN_SIZE')
    for i,r in enumerate(rows):
        need(not r.get('encrypted',False) and not r.get('data-file') and
             not r.get('format-specific',{}).get('data',{}).get('data-file'), 'R387_EXTERNAL_DATA')
        if i+1<len(rows):
            need(Path(r['full-backing-filename']).resolve()==paths[i+1], 'R387_BACKING_PATH')
        else:
            need('backing-filename' not in r, 'R387_BASE_BACKING')
    return rows[0]['virtual-size']


def parse_identity(raw, expected):
    need(type(raw) is bytes and 0<len(raw)<=4096, 'R387_IDENTITY_SIZE')
    lines = [s.strip() for s in raw.decode('ascii').splitlines() if s.strip()]
    need(len(lines)==3, 'R387_IDENTITY_FIELDS')
    mid, host, config = lines
    need(re.fullmatch(r'[0-9a-f]{32}',mid) is not None and mid!='0'*32, 'R387_MACHINE_ID')
    need(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9.-]{0,252}',host) is not None, 'R387_HOSTNAME')
    need(config==source.pin(expected), 'R387_CONFIG_DRIFT')
    return {'machine_id_sha256':sha(mid.encode('ascii')), 'hostname_sha256':sha(host.encode('ascii')),
            'stored_configuration_sha256':config}


def compare(rows):
    expected = {unit(p,n) for p in PROTOS for n in (1,2)}
    initial = {r['id']:r for r in rows if r['kind']=='INDIVIDUALIZED'}
    overlays = {r['id']:r for r in rows if r['kind']=='FUNCTIONAL_OVERLAY'}
    need(len(rows)==9 and set(initial)==expected and
         set(overlays)=={unit(p,1)+'-FUNCTIONAL' for p in PROTOS}, 'R387_ROW_SET')
    for field in ('machine_id_sha256','hostname_sha256'):
        need(len({r['identity'][field] for r in initial.values()})==6, 'R387_IDENTITY_COLLISION:'+field)
    for key,r in overlays.items():
        base=initial[key.removesuffix('-FUNCTIONAL')]
        need(r['protocol']==base['protocol'] and r['identity']==base['identity'] and
             r['virtual_size']==base['virtual_size'], 'R387_OVERLAY_IDENTITY_DRIFT')
        source.pin(r['receipt_seal'])
    facts={'stored_identity_bound':Truth.VERDADERO, 'live_service_identity':Truth.ND,
           'operational_authority':Truth.FALSO, 'baseline_closed':Truth.ND}
    guard=rule_evaluate({'op':'Y','args':[{'op':'CAMPO','nombre':k} for k in facts]},
                        {k:'LOGICO' for k in facts},facts)
    need(guard is Truth.FALSO, 'R387_GUARD_PROMOTED')
    return guard.value


def command(args, limit, diagnostic):
    p=subprocess.run(list(map(str,args)),stdin=subprocess.DEVNULL,capture_output=True,
                     env={'PATH':'/usr/bin:/bin:/usr/sbin:/sbin','LIBGUESTFS_BACKEND':'direct',
                          'HOME':str(Path.home()),'LC_ALL':'C','LANG':'C'},timeout=240,check=False)
    if p.returncode!=0 or not 0<len(p.stdout)<=limit:
        # Raw diagnostics are private, bounded and never printed.
        if p.stderr:
            write_new(diagnostic,p.stderr[:16384])
    need(p.returncode==0 and 0<len(p.stdout)<=limit,
         'R387_INSPECTION_FAILED:'+Path(args[0]).name+':'+str(p.returncode)+
         ':stderr_sha256='+sha(p.stderr)+':stderr_bytes='+str(len(p.stderr)))
    return p.stdout


def collect(root, spec, spec_pin, workspace, expected=None):
    need(os.geteuid()!=0,'ROOT_FORBIDDEN')
    os.umask(0o077)
    root=source.private_directory(root); workspace=source.private_directory(workspace)
    need(workspace.name=='native-workspace' and workspace.parent.parent==root
         and workspace.parent.name.startswith('R387-DELIVERY-'), 'R387_WORKSPACE_SCOPE')
    source.private_directory(workspace.parent)
    inventory,plan=inputs(root,spec,spec_pin)
    report_path=workspace/'r387-report.json'
    previous=None
    if expected is None:
        need(not any(workspace.iterdir()),'R387_FRESH_WORKSPACE_REQUIRED')
        before={p:metadata(p) for p in inventory}
        for i,(p,pin) in enumerate(inventory.items(),1):
            need(file_sha(p)==pin and metadata(p)==before[p],'R387_IMAGE_PIN')
            print(f'R387_IMAGE_PINS={i}/18',file=sys.stderr,flush=True)
    else:
        previous=source.parse(read_file(report_path,LIMIT));source.sealed(previous,expected)
        need(previous['schema']==SCHEMA and previous['spec_sha256']==spec_pin,'R387_REPLAY_SOURCE')
        # Replay retained captures, not disk reads or new guestfish appliances.
    rows=[]
    for i,item in enumerate(plan,1):
        ident=item['id']; paths=item['paths']; proto=item['protocol']
        chain_path=workspace/(ident+'.chain.json'); identity_path=workspace/(ident+'.identity.txt')
        if previous is None:
            raw_chain=command(['/usr/bin/qemu-img','info','--backing-chain','--output=json',paths[0]],LIMIT,workspace/(ident+'.chain-error.log'))
            check_chain(raw_chain,paths);write_new(chain_path,raw_chain)
            raw_identity=command(['/usr/bin/guestfish','--ro','--format=qcow2','-a',paths[0],'-i',
                      'cat','/etc/machine-id',':','cat','/etc/hostname',':','checksum','sha256',CONFIG[proto]],4096,workspace/(ident+'.identity-error.log'))
            write_new(identity_path,raw_identity)
        else:
            raw_chain=read_file(chain_path,LIMIT);raw_identity=read_file(identity_path,4096)
        row={'id':ident,'protocol':proto,'kind':item['kind'],'receipt_seal':item['receipt_seal'],
             'chain_image_sha256':[inventory[p] for p in paths],
             'virtual_size':check_chain(raw_chain,paths),'identity':parse_identity(raw_identity,item['config_pin']),
             'chain_capture_sha256':sha(raw_chain),'identity_capture_sha256':sha(raw_identity)}
        rows.append(row)
        if previous is None:
            print(f'R387_CAPTURE={i}/9 {ident}',file=sys.stderr,flush=True)
    guard=compare(rows)
    if previous is None:
        need(all(metadata(p)==before[p] for p in inventory),'R387_IMAGE_METADATA_CHANGED')
    report={'schema':SCHEMA,'scope':'OFFLINE_STORED_DEV_IDENTITY_ONLY','spec_sha256':spec_pin,
            'source_r381_pin':spec['r381_pin'],'source_r382_pin':spec['r382_pin'],
            'source_r386_delivery_pin':spec['r386_delivery_pin'],'rows':rows,
            'image_pins_verified_at_acquisition':18,'image_metadata_unchanged_at_acquisition':True,
            'individualized_identities_verified':6,'functional_overlay_identity_bindings':3,
            'stored_configuration_matches':9,'operational_guard':guard,
            'live_service_identity_accredited':False,'new_lab_guest_boots':0,
            'new_protocol_executions':0,'operational_dispatch':False,'a6':'ND','confirmed_rf':None,
            'a9':'NOT_PUBLISHED','formal_pilots_admitted':0,'experimental_admitted':0,
            'p7':'DRAFT_NOT_FROZEN','p8':'NO-GO'}
    report['sha256']=digest(report)
    if previous is not None:
        need(canonical(previous)==canonical(report),'R387_REPLAY_MISMATCH')
    else:
        write_new(report_path,canonical(report))
    return report


def main(argv=None):
    ap=argparse.ArgumentParser(description='R387 / offline stored DEV identity, no guest boot')
    ap.add_argument('--root',required=True,type=Path)
    ap.add_argument('--spec',required=True,type=Path)
    ap.add_argument('--spec-sha256',required=True)
    ap.add_argument('--workspace',required=True,type=Path)
    mode=ap.add_mutually_exclusive_group(required=True)
    mode.add_argument('--collect',action='store_true')
    mode.add_argument('--verify-sha256')
    args=ap.parse_args(argv)
    try:
        doc=source.parse(read_file(args.spec,LIMIT))
        result=collect(args.root,doc,args.spec_sha256,args.workspace,args.verify_sha256)
        sys.stdout.buffer.write(canonical(result)+b'\n');return 0
    except (ValueError,OSError,RuntimeError,TypeError,KeyError,subprocess.SubprocessError) as exc:
        print('R387_STOP='+type(exc).__name__+':'+str(exc)[:180],file=sys.stderr);return 2


if __name__=='__main__':
    raise SystemExit(main())

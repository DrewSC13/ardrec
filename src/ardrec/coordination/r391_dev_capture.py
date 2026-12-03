"""R391: prospective, fixed own-VM DEV read-only acquisition, no P8 dispatch.

Historical producer literals are independently pinned and parsed, never imported
or executed on the host. Only newly created overlays may be modified. The
result is a DEV capture, not operational family evidence or confirmed risk.
"""
from __future__ import annotations
import argparse
import ast
import hashlib
import os
from pathlib import Path
import re
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import time

from ardrec.analytics.exact_preview import canonical, digest
from ardrec.coordination import r389_session_binding as session
from ardrec.coordination import r387_identity as identity
from ardrec.coordination.r388_dev_view import read_report
from ardrec.coordination.r384_dev_cycle import write_new
from ardrec.coordination.r385_rust_benign import check_binary
from ardrec.experiments import r382_profile_replay as native
from ardrec.experiments.reference_supports import read_file
from ardrec.rules.kernel import evaluate
from ardrec.state import Truth

SCHEMA = 'ARDREC-R391-DEV-CAPTURE-v1'
AUTH = 'AUTORIZO_R389_INTEGRACION_TECNICA_DEV_LOOPBACK_SIN_RED'
PROTOCOLS = ('ssh', 'ftp', 'smb')
BASE_ROOT = 'R370-C3-azgaLJIT'
IND_ROOT = 'R372-ITa3rwsr'
TEMPLATES = {
    'ssh': ('R381-D-v71rya8q', '72bf7e1e2527e9f9e08b155e02c47baf99545ae0ec7a455ede39dd4258996003', 'ARDREC R381D SSH SFTP READ ONLY FIXTURE\n', 'r381d'),
    'ftp': ('R381-D-v71rya8q', '72bf7e1e2527e9f9e08b155e02c47baf99545ae0ec7a455ede39dd4258996003', 'ARDREC R381D FTPS READ ONLY FIXTURE\n', 'r381d'),
    'smb': ('R381-E-SMB-0dp1_b_6', 'e7a7dbf77d7a1f22e403a5f5db20583badea241509ff81a9f552db596654c07d', 'ARDREC R381E SMB READ ONLY FIXTURE\n', 'r381e'),
}
MASKS = ('ssh.service', 'ssh.socket', 'vsftpd.service', 'smbd.service', 'nmbd.service')
SYS = '/etc/systemd/system/'
RUNNER = SYS + 'ardrec-r391-runner.py'
UNIT = 'ardrec-r391-runner.service'
TIMER = 'ardrec-r391-runner.timer'
LINK = SYS + 'timers.target.wants/' + TIMER
CAPTURE = '/var/lib/ardrec/r391-session'
LIMIT = 65536
MAX_LOG = 262144


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def seal(body):
    return dict(body, sha256=digest(body))


def read_json(path, limit=MAX_LOG, *, exact=True):
    native.private_directory(path.parent)
    need(path.resolve(strict=True) == path, 'R391_PATH')
    raw = read_file(path, limit)
    doc = native.parse(raw)
    need(not exact or raw == canonical(doc), 'R391_NONCANONICAL')
    return doc


def save(path, doc):
    write_new(path, canonical(doc))


def template_literal(raw, pin):
    need(type(raw) is bytes and 0 < len(raw) <= MAX_LOG and sha(raw) == native.pin(pin), 'R391_TEMPLATE_PIN')
    tree = ast.parse(raw)
    matches = [n.value for n in tree.body if isinstance(n, ast.Assign) and len(n.targets) == 1
               and isinstance(n.targets[0], ast.Name) and n.targets[0].id == 'GUEST']
    need(len(matches) == 1 and isinstance(matches[0], ast.Constant) and type(matches[0].value) is str,
         'R391_TEMPLATE_LITERAL')
    return matches[0].value


# Fixed code injected into the guest only. It never accepts a command, path or
# target from outside the fixed producer. The host validates its source first.
GUEST_HOOKS = "\n# Hook dependencies are explicit and do not depend on the historical producer.\nimport hashlib as _r391_hashlib\nimport json as _r391_json\nimport os as _r391_os\nimport socket as _r391_socket\nfrom pathlib import Path as _r391_Path\n\ndef _r391_need(ok, reason):\n    if not ok:\n        raise RuntimeError(reason)\n\n_R391_ROOT = _r391_Path('/var/lib/ardrec/r391-session')\n_R391_CONFIG = {'ssh':'/etc/ssh/sshd_config','ftp':'/etc/vsftpd.conf','smb':'/etc/samba/smb.conf'}\n_R391_BEFORE = None\n_R391_CONFIG_BYTES = None\n_R391_CAPTURE = None\n\ndef r391_bytes(path):\n    with _r391_Path(path).open('rb') as handle:\n        raw = handle.read(65537)\n    _r391_need(0 < len(raw) <= 65536, 'R391_GUEST_SUPPORT_SIZE')\n    return raw\n\ndef r391_sha(raw):\n    return _r391_hashlib.sha256(raw).hexdigest()\n\ndef r391_json(doc):\n    return _r391_json.dumps(doc, sort_keys=True, separators=(',', ':'), ensure_ascii=True, allow_nan=False).encode('ascii')\n\ndef r391_write(name, raw):\n    _r391_need(name in ('identity-before.json','parameters.json','identity-after.json','effective-config.bin','fixture-read.bin'), 'R391_GUEST_ROLE')\n    with (_R391_ROOT/name).open('xb') as handle:\n        handle.write(raw); handle.flush(); _r391_os.fsync(handle.fileno())\n\ndef r391_identity(phase):\n    host = _r391_Path('/etc/hostname').read_text(encoding='ascii').strip()\n    _r391_need(_r391_socket.gethostname() == host, 'R391_EFFECTIVE_HOSTNAME_DRIFT')\n    observed = {'machine_id_sha256': r391_sha(_r391_Path('/etc/machine-id').read_text(encoding='ascii').strip().encode('ascii')),\n        'hostname_sha256':r391_sha(host.encode('ascii')),\n        'stored_configuration_sha256':r391_sha(r391_bytes(_R391_CONFIG[PROTO]))}\n    _r391_need(observed == _R391_EXPECTED, 'R391_EFFECTIVE_IDENTITY_DRIFT')\n    boot = r391_sha(_r391_Path('/proc/sys/kernel/random/boot_id').read_text(encoding='ascii').strip().encode('ascii'))\n    return dict(_R391_BINDING, schema='ARDREC-R389-DEV-SESSION-v1-identity', phase=phase,\n                observed_identity=observed, boot_id_sha256=boot)\n\ndef r391_before():\n    global _R391_BEFORE\n    _r391_need(PROTO == _R391_BINDING['protocol'] and not _R391_ROOT.exists(), 'R391_GUEST_SCOPE')\n    _R391_ROOT.mkdir(mode=0o700, parents=True, exist_ok=False)\n    _R391_BEFORE = r391_identity('BEFORE')\n    r391_write('identity-before.json', r391_json(_R391_BEFORE))\n\ndef r391_config(conf):\n    global _R391_CONFIG_BYTES\n    _r391_need(_R391_BEFORE is not None and _R391_CONFIG_BYTES is None, 'R391_GUEST_CAPTURE_ORDER')\n    _R391_CONFIG_BYTES = r391_bytes(conf)\n\ndef r391_after(conf, downloaded):\n    global _R391_CAPTURE\n    _r391_need(_R391_BEFORE is not None and _R391_CONFIG_BYTES is not None, 'R391_GUEST_CAPTURE_ORDER')\n    actual = r391_bytes(downloaded)\n    _r391_need(actual == _R391_RESOURCE.encode('ascii'), 'R391_GUEST_FIXTURE_DRIFT')\n    _r391_need(r391_bytes(conf) == _R391_CONFIG_BYTES, 'R391_GUEST_CONFIG_DRIFT')\n    after = r391_identity('AFTER')\n    _r391_need(after['boot_id_sha256'] == _R391_BEFORE['boot_id_sha256'], 'R391_GUEST_BOOT_DRIFT')\n    params = dict(_R391_BINDING, schema='ARDREC-R389-DEV-SESSION-v1-parameters', mode='READ_ONLY_FIXTURE', peer_scope='LOOPBACK',\n                  effective_config_sha256=r391_sha(_R391_CONFIG_BYTES), resource_sha256=r391_sha(actual), boot_id_sha256=after['boot_id_sha256'])\n    for name, raw in (('effective-config.bin',_R391_CONFIG_BYTES),('fixture-read.bin',actual),\n                      ('parameters.json',r391_json(params)),('identity-after.json',r391_json(after))):\n        r391_write(name,raw)\n    _R391_CAPTURE = dict(_R391_BINDING, resource_sha256=r391_sha(actual), boot_id_sha256=after['boot_id_sha256'])\n"


def build_guest(template, proto, row, plan):
    need(proto in PROTOCOLS and row['protocol'] == proto, 'R391_PROTOCOL')
    tree = ast.parse(template)
    funcs = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == proto + '_test']
    need(len(funcs) == 1, 'R391_PRODUCER_FUNCTION')
    target = funcs[0]
    fixture = [n for n in ast.walk(target) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
               and isinstance(n.func.value, ast.Name) and n.func.value.id == 'fixture' and n.func.attr == 'write_text']
    need(len(fixture) == 1 and fixture[0].args and isinstance(fixture[0].args[0], ast.Constant)
         and fixture[0].args[0].value == TEMPLATES[proto][2], 'R391_FIXTURE_ANCHOR')
    fixture[0].args[0] = ast.Name(id='_R391_RESOURCE', ctx=ast.Load())
    starts = [i for i, n in enumerate(target.body) if isinstance(n, ast.Assign) and isinstance(n.value, ast.Call)
              and isinstance(n.value.func, ast.Name) and n.value.func.id == 'start_process'
              and any(isinstance(x, ast.Name) and x.id == 'proc' for x in n.targets)]
    need(len(starts) == 1, 'R391_START_ANCHOR')
    target.body.insert(starts[0], ast.parse('r391_config(conf)').body[0])
    target.body.insert(0, ast.parse('r391_before()').body[0])
    target.body.extend(ast.parse("r391_after(conf, work / 'downloaded.txt')").body)
    mains = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == 'main']
    need(len(mains)==1,'R391_RECEIPT_MAIN')
    receipts=[n.value for n in ast.walk(mains[0]) if isinstance(n,ast.Assign) and isinstance(n.value,ast.Dict) and any(isinstance(t,ast.Name) and t.id=='receipt' for t in n.targets)]
    need(len(receipts)==1 and not any(isinstance(k,ast.Constant) and k.value=='r391_capture' for k in receipts[0].keys),'R391_RECEIPT_ANCHOR')
    receipts[0].keys.append(ast.Constant('r391_capture'));receipts[0].values.append(ast.Name(id='_R391_CAPTURE',ctx=ast.Load()))
    guard = [i for i,n in enumerate(tree.body) if isinstance(n, ast.If) and ast.unparse(n.test) == "__name__ == '__main__'"]
    need(len(guard) == 1 and guard[0] == len(tree.body)-1, 'R391_MAIN_ANCHOR')
    idx = guard[0]
    declarations = ast.parse('_R391_BINDING = '+repr(session.binding(row,plan))+'\n_R391_EXPECTED = '+repr(row['expected_stored_identity'])+'\n_R391_RESOURCE = '+repr(session.fixture_bytes(row['unit_id'],row['session_id']).decode('ascii'))+'\n').body
    tree.body[idx:idx] = declarations + ast.parse(GUEST_HOOKS).body
    tree.body[-1].body.insert(0, ast.parse("need(PROTO == _R391_BINDING['protocol'], 'R391_GUEST_PROTOCOL')").body[0])
    ast.fix_missing_locations(tree)
    source = ast.unparse(tree) + '\n'
    compile(source, '<r391-guest>', 'exec')
    return source.encode('utf-8')


def chains(root, plan):
    result = {}
    for row in plan['sessions']:
        p = row['protocol']; unit = row['unit_id']
        need(p in PROTOCOLS and unit == identity.unit(p,1), 'R391_UNIT')
        result[p] = ([root/IND_ROOT/'pilots'/unit/'individualized.qcow2',
                      root/BASE_ROOT/'pilots'/unit/'working.qcow2', root/BASE_ROOT/'bases'/(p+'-base.qcow2')],
                     row['individualized_chain_sha256'])
    need(set(result) == set(PROTOCOLS), 'R391_CHAIN_SET')
    return result


def inventory(root, plan):
    result = {}
    for paths,pins in chains(root,plan).values():
        for path,pin in zip(paths,pins,strict=True):
            need(path not in result, 'R391_IMAGE_COLLISION')
            native.pin(pin); result[path] = pin
    need(len(result)==9,'R391_IMAGE_SET')
    return result


def check_images(images, previous=None):
    current = {}
    for p,pin in images.items():
        parent=p.parent.lstat()
        need(p.parent.resolve(strict=True)==p.parent and stat.S_ISDIR(parent.st_mode) and parent.st_uid==os.geteuid() and not parent.st_mode&0o022,'R391_IMAGE_PARENT')
        before = identity.metadata(p)
        need(identity.file_sha(p)==pin and identity.metadata(p)==before, 'R391_IMAGE_PIN')
        if previous is not None:
            need(before==previous[p], 'R391_IMAGE_METADATA_DRIFT')
        current[p]=before
    return current


def command(args, *, timeout=240, limit=MAX_LOG, folder):
    env = {'PATH':'/usr/bin:/bin:/usr/sbin:/sbin','HOME':str(Path.home()),'LIBGUESTFS_BACKEND':'direct','LC_ALL':'C','LANG':'C'}
    p = subprocess.run(list(map(str,args)), env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout, check=False)
    if p.returncode != 0 or len(p.stdout)>limit:
        name = 'command-failure-' + str(time.monotonic_ns()) + '.log'
        write_new(folder/name,p.stderr[:MAX_LOG])
    need(p.returncode==0 and len(p.stdout)<=limit,'R391_COMMAND_FAILED:'+Path(args[0]).name+':'+str(p.returncode))
    return p.stdout


def gf(disk, ops, folder, *, write=False):
    need(disk==folder/'session.qcow2' and disk.resolve(strict=True)==disk and folder.name in PROTOCOLS, 'R391_OVERLAY_SCOPE')
    args=['/usr/bin/guestfish','--rw' if write else '--ro','--format=qcow2','-a',disk,'-i']
    for i,op in enumerate(ops):
        if i: args.append(':')
        args.extend(op)
    return command(args,folder=folder)


def prepare_disk(folder, paths, guest, proto):
    disk=folder/'session.qcow2'
    need(not disk.exists(),'R391_OVERLAY_EXISTS')
    identity.check_chain(command(['/usr/bin/qemu-img','info','--backing-chain','--output=json',paths[0]],folder=folder),paths)
    command(['/usr/bin/qemu-img','create','-f','qcow2','-F','qcow2','-b',paths[0],disk],folder=folder)
    disk.chmod(0o600)
    identity.check_chain(command(['/usr/bin/qemu-img','info','--backing-chain','--output=json',disk],folder=folder),[disk,*paths])
    command(['/usr/bin/qemu-img','check',disk],folder=folder)
    service=('[Unit]\nDescription=ARDREC R391 fixed read-only DEV capture\nAfter=systemd-user-sessions.service\n'
             '[Service]\nType=oneshot\nEnvironment=ARDREC_PROTOCOL='+proto+'\nExecStart=/usr/bin/python3 '+RUNNER+'\n'
             'TimeoutStartSec=360\nStandardOutput=journal+console\nStandardError=journal+console\n').encode('ascii')
    timer=('[Unit]\nDescription=ARDREC R391 isolated single-boot timer\n[Timer]\nOnBootSec=60s\nAccuracySec=1s\nUnit='+UNIT+'\n[Install]\nWantedBy=timers.target\n').encode('ascii')
    parts=[('guest-runner.py',RUNNER,guest,'0700'),('runner.service',SYS+UNIT,service,'0644'),('runner.timer',SYS+TIMER,timer,'0644')]
    old=TEMPLATES[proto][3]
    targets=[RUNNER,SYS+UNIT,SYS+TIMER,LINK,CAPTURE,'/var/lib/ardrec/'+old,
             SYS+'timers.target.wants/ardrec-r380c-observe.timer',SYS+'timers.target.wants/ardrec-r374-observe.timer',
             SYS+'timers.target.wants/ardrec-r381d-runner.timer',SYS+'timers.target.wants/ardrec-r381e-runner.timer']
    flags=gf(disk,[[op,t] for t in targets for op in ('exists','is-symlink')],folder).decode().splitlines()
    need(flags==['false']*len(targets)*2,'R391_GUEST_PATH_COLLISION')
    ops=[]
    for name,target,raw,mode in parts:
        path=folder/name;write_new(path,raw)
        ops.extend([['upload',path,target],['chown','0','0',target],['chmod',mode,target]])
    ops.extend([['mkdir-p',SYS+'timers.target.wants'],['ln-s','../'+TIMER,LINK]])
    ops.extend([['ln-sf','/dev/null',SYS+m] for m in MASKS]);ops.append(['sync'])
    gf(disk,ops,folder,write=True)
    observed=gf(disk,[['checksum','sha256',t] for _,t,_,_ in parts]+[['readlink',LINK]]+[['readlink',SYS+m] for m in MASKS],folder).decode().splitlines()
    need(observed==[sha(raw) for _,_,raw,_ in parts]+['../'+TIMER]+['/dev/null']*len(MASKS),'R391_PREPARATION_READBACK')
    command(['/usr/bin/qemu-img','check',disk],folder=folder)
    return disk


def pci_items(buses):
    def walk(rows):
        for row in rows:
            yield row
            yield from walk(row.get('pci_bridge',{}).get('devices',[]))
    for bus in buses:
        yield from walk(bus.get('devices',[]))


def no_nic(inv):
    devices=list(pci_items(inv))
    return bool(devices) and all(type(x['class_info']['class']) is int and x['class_info']['class']>>8!=2 for x in devices)


def headless_arguments(folder, disk, row, endpoint):
    # Pure fixed command construction; never starts QEMU.
    need(row['protocol'] in PROTOCOLS and folder.name == row['protocol'], 'R391_HEADLESS_PROTOCOL')
    need(all(isinstance(p, Path) and p.is_absolute() and '..' not in p.parts
             and re.fullmatch(r'/[A-Za-z0-9_./-]+', str(p)) is not None
             for p in (folder,disk,endpoint))
         and disk == folder/'session.qcow2' and endpoint.name == 'qmp.sock'
         and endpoint.parent.parent == Path('/tmp')
         and endpoint.parent.name.startswith('ardrec-r391-'), 'R391_HEADLESS_PATH')
    args=['/usr/bin/qemu-system-x86_64','-no-user-config','-nodefaults','-name','ardrec-r391-'+row['protocol'],
          '-machine','q35,accel=kvm:tcg','-m','1536','-smp','2','-nic','none','-device','VGA','-display','none',
          '-serial','file:'+str(folder/'serial.log'),'-parallel','none','-monitor','none','-qmp',f'unix:{endpoint},server=on,wait=off',
          '-drive',f'file={disk},format=qcow2,if=virtio','-boot','order=c','-no-reboot','-S']
    return args


def headless_environment():
    # Do not inherit display, graphical bus, dynamic linker or arbitrary PATH.
    return {'PATH':'/usr/bin:/bin:/usr/sbin:/sbin','HOME':str(Path.home()),'LC_ALL':'C','LANG':'C'}


def boot(folder, disk, row, plan):
    # O_EXCL before any VM process is started. No retry on a prior reservation.
    save(folder/'reservation.json',seal({'schema':SCHEMA+'-reservation',**session.binding(row,plan),
        'overlay_sha256':identity.file_sha(disk),'state':'START_INTENT','p8':'NO-GO','native_a5':False}))
    proc=None; events=[]; mon=Path(tempfile.mkdtemp(prefix='ardrec-r391-',dir='/tmp'));endpoint=mon/'qmp.sock'
    args=headless_arguments(folder,disk,row,endpoint)
    save(folder/'launch-plan.json',{'argv':args,'scope':'FIXED_OWN_VM_NO_NIC','p8':'NO-GO'})
    env=headless_environment()
    try:
        with (folder/'qemu.log').open('xb') as log:
            proc=subprocess.Popen(args,env=env,stdin=subprocess.DEVNULL,stdout=log,stderr=log,close_fds=True)
            save(folder/'process.json',{'pid':proc.pid})
            with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as sock:
                deadline=time.monotonic()+15;sock.settimeout(2)
                while True:
                    need(proc.poll() is None,'R391_QEMU_EARLY_EXIT')
                    try: sock.connect(str(endpoint));break
                    except (FileNotFoundError,ConnectionRefusedError):
                        need(time.monotonic()<deadline,'R391_QMP_CONNECT');time.sleep(.2)
                sock.settimeout(10)
                with sock.makefile('rwb') as stream:
                    def read():
                        line=stream.readline(1048577);need(0<len(line)<=1048576,'R391_QMP_FRAME')
                        doc=native.parse(line)
                        if 'event' in doc:
                            need(len(events)<2048,'R391_QMP_EVENT_LIMIT');events.append(doc)
                        return doc
                    def request(name):
                        stream.write(canonical({'execute':name,'id':name})+b'\r\n');stream.flush()
                        for _ in range(128):
                            doc=read()
                            if doc.get('id')==name:
                                need('return' in doc,'R391_QMP_COMMAND');return doc['return']
                        raise ValueError('R391_QMP_RESPONSE_LIMIT')
                    need('QMP' in read(),'R391_QMP_GREETING');request('qmp_capabilities')
                    need(request('query-status')['running'] is False,'R391_NOT_PAUSED')
                    inv=request('query-pci');save(folder/'pci-inventory.json',inv);need(no_nic(inv),'R391_NIC_PRESENT')
                    request('cont');print('R391_GUEST_STARTED='+row['protocol'].upper(),file=sys.stderr,flush=True)
                    deadline=time.monotonic()+480
                    while not any(x.get('event')=='SHUTDOWN' for x in events):
                        remaining=deadline-time.monotonic();need(remaining>0,'R391_GUEST_TIMEOUT');sock.settimeout(remaining);read()
            need(proc.wait(timeout=60)==0 and orderly(events),'R391_ORDERLY_SHUTDOWN')
    finally:
        alive=proc is not None and proc.poll() is None
        # Only the owned Popen process is stopped on an exceptional path. Never
        # signal a PID recovered from disk, and never label this clean shutdown.
        forced=False
        if alive:
            forced=True;proc.terminate()
            try: proc.wait(timeout=10)
            except subprocess.TimeoutExpired: proc.kill();proc.wait(timeout=10)
        save(folder/'qmp-events.json',events)
        save(folder/'execution-status.json',{'process_alive':proc is not None and proc.poll() is None,
             'exit_code':None if proc is None else proc.returncode,'forced_stop':forced})
        if endpoint.is_socket(): endpoint.unlink()
        mon.rmdir()


def orderly(events):
    return any(x.get('event')=='SHUTDOWN' and x.get('data',{}).get('guest') is True and x.get('data',{}).get('reason')=='guest-shutdown' for x in events)


def validate_guest(receipt, proto, bound=None, resource_pin=None):
    native.sealed(receipt, receipt.get('sha256'))  # internal consistency only; outer capture pin is independent on replay
    schema='ARDREC-R381E-GUEST-RECEIPT-v1' if proto=='smb' else 'ARDREC-R381D-GUEST-RECEIPT-v1'
    need(receipt.get('schema')==schema and receipt.get('protocol')==proto and receipt.get('status')=='PASS'
         and receipt.get('failures')==[] and receipt.get('services_stopped') is True
         and receipt.get('network_interfaces_expected')==['lo'] and receipt.get('credential_values_printed_by_runner') is False,
         'R391_GUEST_RECEIPT_SCOPE')
    tests=receipt.get('tests');need(type(tests) is list and 0<len(tests)<=64,'R391_GUEST_TESTS')
    need(all(type(t) is dict and type(t.get('name')) is str and t.get('passed') is True for t in tests),'R391_GUEST_CHECK_FAILED')
    names={t['name'] for t in tests}
    need(len(names)==len(tests) and native.REQUIRED[proto]<=names,'R391_GUEST_REQUIRED_CHECKS')
    if bound is not None:
        capture=receipt.get('r391_capture')
        need(type(capture) is dict and set(capture)==set(bound)|{'resource_sha256','boot_id_sha256'},'R391_GUEST_CAPTURE_BINDING')
        session.equal_binding(capture,bound)
        need(capture['resource_sha256']==resource_pin,'R391_GUEST_RESOURCE_BINDING')
        native.pin(capture['boot_id_sha256'])
    return len(names)


def rust_review(probe, pin, supports):
    check_binary(probe,pin)
    rows={}
    for name in session.ROLES:
        raw=supports[name]
        p=subprocess.run([str(probe)],input=raw,capture_output=True,timeout=5,env={'LC_ALL':'C'},check=False)
        need(p.returncode==0 and p.stderr==b'' and 0<len(p.stdout)<=4096,'R391_RUST_VERIFICATION')
        doc=native.parse(p.stdout)
        need(doc=={'schema':'ARDREC-R391-SUPPORT-DIGEST-v1','sha256':sha(raw),'bytes':len(raw)},'R391_RUST_MISMATCH')
        rows[name]=doc
    check_binary(probe,pin)
    return rows


def read_capture(folder, plan, stored, stored_pin, probe, probe_pin, *, existing=False):
    proto=folder.name;row=next(x for x in plan['sessions'] if x['protocol']==proto)
    disk=folder/'session.qcow2';capture=folder/'capture'
    if not existing:
        capture.mkdir(mode=0o700)
        guest_receipt=gf(disk,[['download','/var/lib/ardrec/'+TEMPLATES[proto][3]+'/receipt.json','-']],folder)
        write_new(folder/'guest-receipt.json',guest_receipt)
        # Preserve and reject a failed guest receipt before extracting absent supports.
        validate_guest(read_json(folder/'guest-receipt.json',exact=False),proto,
                       session.binding(row,plan),row['expected_resource_sha256'])
        for name in session.ROLES:
            raw=gf(disk,[['download',CAPTURE+'/'+name,'-']],folder)
            need(0<len(raw)<=LIMIT,'R391_CAPTURE_SIZE');write_new(capture/name,raw)
    native.private_directory(capture)
    need({p.name for p in capture.iterdir()}==set(session.ROLES)|({'receipt.json'} if existing else set()),'R391_CAPTURE_INVENTORY')
    guest=read_json(folder/'guest-receipt.json',exact=False);checks=validate_guest(guest,proto,session.binding(row,plan),row['expected_resource_sha256'])
    qmp=read_json(folder/'qmp-events.json');status=read_json(folder/'execution-status.json')
    need(orderly(qmp) and status=={'process_alive':False,'exit_code':0,'forced_stop':False}
         and no_nic(read_json(folder/'pci-inventory.json')),'R391_HOST_CLEANUP')
    reservation=read_json(folder/'reservation.json');native.sealed(reservation,reservation['sha256'])
    need(reservation['schema']==SCHEMA+'-reservation' and reservation['state']=='START_INTENT'
         and reservation['native_a5'] is False and reservation['p8']=='NO-GO','R391_RESERVATION_SCOPE')
    session.equal_binding(reservation,session.binding(row,plan))
    supports={name:read_file(capture/name,LIMIT) for name in session.ROLES}
    receipt=seal(dict(session.binding(row,plan),schema=session.SCHEMA+'-receipt',scope=session.SCOPE,
        outcome='READ_REPORTED_COMPLETE',cleanup='REPORTED_COMPLETE',
        supports={name:{'sha256':sha(raw),'bytes':len(raw)} for name,raw in supports.items()}))
    if existing:
        need(read_json(capture/'receipt.json')==receipt,'R391_RECEIPT_REPLAY')
        rust=read_json(folder/'rust-supports.json')
        need(set(rust)==set(session.ROLES) and all(rust[k]=={'schema':'ARDREC-R391-SUPPORT-DIGEST-v1','sha256':sha(v),'bytes':len(v)} for k,v in supports.items()),'R391_RUST_REPLAY')
    else:
        rust=rust_review(probe,probe_pin,supports);save(folder/'rust-supports.json',rust);save(capture/'receipt.json',receipt)
    reviewed=session.review(plan,plan['sha256'],stored,stored_pin,proto,receipt,receipt['sha256'],supports)
    boot_pin=native.parse(supports['identity-before.json'])['boot_id_sha256']
    need(boot_pin==guest['r391_capture']['boot_id_sha256'],'R391_GUEST_BOOT_BINDING')
    facts={'material_binding':Truth.VERDADERO,'own_fixture_match':Truth.VERDADERO,'owned_guest_shutdown':Truth.VERDADERO,
           'operational_authority':Truth.FALSO}
    def gate(keys):
        return evaluate({'op':'Y','args':[{'op':'CAMPO','nombre':k} for k in keys]},{k:'LOGICO' for k in facts},facts)
    dev=gate(['material_binding','own_fixture_match','owned_guest_shutdown']);op=gate(list(facts))
    need(dev is Truth.VERDADERO and op is Truth.FALSO,'R391_GUARD')
    result=seal({'schema':SCHEMA+'-review','protocol':proto,'unit_id':row['unit_id'],
        'reservation_sha256':reservation['sha256'],'guest_receipt_sha256':guest['sha256'],'boot_id_sha256':boot_pin,
        'capture_receipt_sha256':receipt['sha256'],'material_review_sha256':reviewed['sha256'],
        'host_capture_sha256':{name:sha(read_file(folder/name,MAX_LOG)) for name in ('guest-receipt.json','qmp-events.json','pci-inventory.json','execution-status.json','launch-plan.json','process.json','guest-runner.py','runner.service','runner.timer')},
        'checks':checks,'supports_verified':5,'rust_supports_verified':5,
        'dev_fixture_condition':dev.value,'operational_guard':op.value,
        'config_support_kind':'EXACT_CONFIG_BYTES_PASSED_TO_TEST_DAEMON',
        'independent_effective_parameter_attestation':False,'a6':'ND','confirmed_rf':None,'a9':'NOT_PUBLISHED','p8':'NO-GO'})
    if existing: need(read_json(folder/'review.json')==result,'R391_REVIEW_REPLAY')
    else: save(folder/'review.json',result)
    return result


def report(plan, model, rows, probe_pin, preserved):
    need([x['protocol'] for x in rows]==list(PROTOCOLS),'R391_REVIEW_SET')
    need(len({native.pin(x['boot_id_sha256']) for x in rows})==3,'R391_CROSS_SESSION_BOOT_COLLISION')
    for row in rows: native.sealed(row,row['sha256'])
    native.sealed(preserved,preserved['sha256'])
    need(preserved==seal({'schema':SCHEMA+'-source-preservation','plan_sha256':plan['sha256'],'images':9,'pins_unchanged':True}),'R391_PRESERVATION_SCOPE')
    need(all(x['dev_fixture_condition']=='VERDADERO' and x['operational_guard']=='FALSO' and x['a6']=='ND' and x['confirmed_rf'] is None for x in rows),'R391_REVIEW_SCOPE')
    return seal({'schema':SCHEMA,'scope':'FIXED_OWN_VM_DEV_READ_ONLY','plan_sha256':plan['sha256'],
        'model_report_sha256':model['sha256'],'model_scope':'SYNTHETIC_LOCAL_MODEL_ONLY','model_is_physical_evidence':False,
        'rust_probe_sha256':probe_pin,'sessions':rows,'technical_dev_reservations':3,'native_a5_reservations':0,
        'guest_boots_with_orderly_shutdown':3,'dev_read_only_sessions_verified':3,'supports_verified':15,'rust_supports_verified':15,
        'source_images_preserved':9,'source_preservation_sha256':preserved['sha256'],'operational_dispatch':False,'a6':'ND','confirmed_rf':None,'a9':'NOT_PUBLISHED',
        'formal_pilots_admitted':0,'experimental_admitted':0,'p7':'DRAFT_NOT_FROZEN','p8':'NO-GO'})


def render(doc, model=None):
    lines=['ARDREC / R391 / DEV PROSPECTIVO (NO OPERACIONAL)','PROTO  SOPORTES  RUST  CHECKS  CONDICION DEV']
    for row in doc['sessions']:
        lines.append(f"{row['protocol'].upper():5}  {row['supports_verified']}/5       {row['rust_supports_verified']}/5   {row['checks']:2}     {row['dev_fixture_condition']}")
    if model is not None:
        lines.extend(['','R390 MODELO MATEMATICO INDEPENDIENTE (NO EVIDENCIA FISICA)','SERVICIO       GEN   R0       Rf MODELO'])
        for u in model['units']:
            lines.append(f"{u['service_id']:14} {u['generations']:3}   {u['initial_risk']:8} {str(u['model_risk'] or 'ND')}")
    return '\n'.join(lines+['DEV_READ_ONLY_SESSIONS=3/3','SOURCE_IMAGES_PRESERVED=9/9','NATIVE_A5_RESERVATIONS=0','A6=ND | RF_CONFIRMADO=NULL | A9=NOT_PUBLISHED | P8=NO-GO','REPORT_SHA256='+doc['sha256']])+'\n'


def load_inputs(root, plan_root, stored_root, model_path, plan_pin, stored_pin, model_pin):
    plan=read_json(plan_root/'campaign-plan.json');stored=read_report(stored_root,'r387-report.json',stored_pin)
    session.verify_plan(plan,plan_pin,stored,stored_pin)
    model=read_json(model_path);native.sealed(model,model_pin)
    need(model['schema']=='ARDREC-R390-LOCAL-MODEL-CAMPAIGN-v1' and model['scope']=='SYNTHETIC_LOCAL_MODEL_ONLY'
         and model['local_model_reservations']==6 and model['physical_protocol_executions']==0 and model['r389_sessions_started']==0
         and model['a6']=='ND' and model['confirmed_rf'] is None and model['a9']=='NOT_PUBLISHED' and model['p8']=='NO-GO','R391_MODEL_SCOPE')
    need(all(p.is_relative_to(root) for p in (plan_root,stored_root,model_path)), 'R391_INPUT_ROOT')
    return plan,stored,model


def make_manifest(workspace):
    native.private_directory(workspace)
    lines=[]
    for path in sorted(workspace.rglob('*')):
        info=path.lstat()
        need(not path.is_symlink() and path.resolve(strict=True)==path and path.is_relative_to(workspace)
             and info.st_uid==os.geteuid() and not info.st_mode & 0o077, 'R391_MANIFEST_METADATA')
        if stat.S_ISDIR(info.st_mode):
            continue
        need(stat.S_ISREG(info.st_mode) and info.st_nlink==1,'R391_MANIFEST_FILE')
        name=path.relative_to(workspace).as_posix()
        if name=='SHA256SUMS': continue
        need(re.fullmatch(r'[A-Za-z0-9_./-]+',name) is not None,'R391_MANIFEST_NAME')
        before=(info.st_dev,info.st_ino,info.st_size,info.st_mtime_ns,info.st_ctime_ns)
        pin=identity.file_sha(path); after=path.lstat()
        need(before==(after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns),'R391_MANIFEST_FILE_CHANGED')
        lines.append(pin+'  '+name+'\n')
        need(len(lines)<=512,'R391_MANIFEST_LIMIT')
    return ''.join(lines).encode('ascii')


def verify_manifest(workspace,pin):
    raw=read_file(workspace/'SHA256SUMS',MAX_LOG)
    need(sha(raw)==native.pin(pin),'R391_MANIFEST_PIN')
    need(make_manifest(workspace)==raw,'R391_MANIFEST_REPLAY')


def execute(root, plan, stored, stored_pin, model, probe, probe_pin, *, expected=None, manifest_pin=None, authorization=None):
    need((expected is None and authorization == AUTH) or (expected is not None and authorization is None), 'R391_AUTHORIZATION_SCOPE')
    need(os.geteuid()!=0,'ROOT_FORBIDDEN');root=native.private_directory(root)
    session.verify_plan(plan,plan['sha256'],stored,stored_pin)
    # Deterministic directory prevents a second start of the same campaign.
    workspace=root/('R391-DEV-'+plan['sha256'])
    if expected is not None:
        native.private_directory(workspace)
        verify_manifest(workspace,manifest_pin)
        old=read_json(workspace/'report.json');native.sealed(old,expected)
        # Replay original capture bytes only. Never re-enter QEMU or Rust.
        rows=[read_capture(native.private_directory(workspace/p),plan,stored,stored_pin,None,probe_pin,existing=True) for p in PROTOCOLS]
        rebuilt=report(plan,model,rows,probe_pin,read_json(workspace/'sources-preserved.json'))
        need(canonical(old)==canonical(rebuilt),'R391_REPORT_REPLAY')
        return rebuilt
    need(not workspace.exists(),'R391_CAMPAIGN_ALREADY_RESERVED_NO_RETRY')
    for path in ('/usr/bin/guestfish','/usr/bin/qemu-img','/usr/bin/qemu-system-x86_64'):
        need(os.access(path,os.X_OK),'R391_TOOL_MISSING')
    need(shutil.disk_usage(root).free>=5*1024**3,'R391_DISK_SPACE')
    check_binary(probe,probe_pin)
    guests={}
    for row in plan['sessions']:
        proto=row['protocol'];folder,pin,_,_=TEMPLATES[proto]
        src=native.private_directory(root/folder)/'applicator.py'
        guests[proto]=build_guest(template_literal(read_file(src,MAX_LOG),pin),proto,row,plan)
    images=inventory(root,plan);before=check_images(images)
    # Every source and all three guest transformations validated before reservation.
    workspace.mkdir(mode=0o700,exist_ok=False)
    fd=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW);
    try: os.fsync(fd)
    finally: os.close(fd)
    save(workspace/'campaign-reservation.json',seal({'schema':SCHEMA+'-campaign-reservation','plan_sha256':plan['sha256'],'state':'RESERVED_NO_RETRY','p8':'NO-GO'}))
    print('CAMPAIGN_ROOT='+str(workspace),file=sys.stderr,flush=True)
    rows=[]
    try:
        plans=chains(root,plan); disks={}
        for row in plan['sessions']:
            proto=row['protocol'];part=workspace/proto;part.mkdir(mode=0o700)
            disks[proto]=prepare_disk(part,plans[proto][0],guests[proto],proto)
            print('R391_OVERLAY_PREPARED='+proto.upper(),file=sys.stderr,flush=True)
        for row in plan['sessions']:
            proto=row['protocol'];part=workspace/proto;disk=disks[proto]
            need(all(identity.metadata(p)==before[p] for p in plans[proto][0]),'R391_PREBOOT_SOURCE_DRIFT')
            boot(part,disk,row,plan)
            command(['/usr/bin/qemu-img','check',disk],folder=part)
            rows.append(read_capture(part,plan,stored,stored_pin,probe,probe_pin))
            print(f'R391_DEV_READ_ONLY={len(rows)}/3 {proto.upper()} PASS',file=sys.stderr,flush=True)
    finally:
        check_images(images,before)
        save(workspace/'sources-preserved.json',seal({'schema':SCHEMA+'-source-preservation','plan_sha256':plan['sha256'],'images':9,'pins_unchanged':True}))
    doc=report(plan,model,rows,probe_pin,read_json(workspace/'sources-preserved.json'));save(workspace/'report.json',doc)
    manifest=make_manifest(workspace);write_new(workspace/'SHA256SUMS',manifest)
    print('R391_CAMPAIGN_MANIFEST_SHA256='+sha(manifest),file=sys.stderr,flush=True)
    return doc


def main(argv=None):
    p=argparse.ArgumentParser(description='R391 fixed own-VM read-only DEV campaign')
    for key in ('root','plan-root','stored-root','model-report'):
        p.add_argument('--'+key,type=Path,required=True)
    for key in ('plan-sha256','stored-sha256','model-sha256','rust-sha256'):
        p.add_argument('--'+key,required=True)
    mode=p.add_mutually_exclusive_group(required=True);mode.add_argument('--authorize');mode.add_argument('--verify-sha256')
    p.add_argument('--rust-probe',type=Path);p.add_argument('--campaign-manifest-sha256');p.add_argument('--texto',action='store_true')
    a=p.parse_args(argv)
    try:
        os.umask(0o077)
        need((a.authorize==AUTH and a.rust_probe is not None and a.campaign_manifest_sha256 is None) or (a.verify_sha256 is not None and a.rust_probe is None and a.campaign_manifest_sha256 is not None),'R391_AUTHORIZATION_SCOPE')
        root=native.private_directory(a.root)
        plan,stored,model=load_inputs(root,a.plan_root,a.stored_root,a.model_report,a.plan_sha256,a.stored_sha256,a.model_sha256)
        doc=execute(root,plan,stored,a.stored_sha256,model,a.rust_probe,a.rust_sha256,expected=a.verify_sha256,manifest_pin=a.campaign_manifest_sha256,authorization=a.authorize)
        if a.texto: sys.stdout.write(render(doc,model))
        else: sys.stdout.buffer.write(canonical(doc)+b'\n')
        return 0
    except (ValueError,OSError,RuntimeError,KeyError,TypeError,StopIteration,subprocess.SubprocessError) as exc:
        code=str(exc);print('R391_STOP='+ (code if re.fullmatch(r'[A-Z0-9_]+(?::[A-Za-z0-9_.-]+:[0-9]+)?',code) else type(exc).__name__),file=sys.stderr,flush=True)
        return 2


if __name__=='__main__':
    raise SystemExit(main())

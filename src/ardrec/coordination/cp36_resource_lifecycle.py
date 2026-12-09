"""DEV resource ownership and recovery, without a protocol dispatch path.

ES: ciclo de vida local de un dominio transitorio SIN NIC. No es A5/A9.
EN: bounded local lifecycle of a transient NO-NIC domain. No authority grant.
The offline adapter is deliberately not wired to a physical observation CLI.
Its resource receipt cannot be used to approve A3 or attribute a service read.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from threading import Event
from uuid import UUID
import json
import os
import re
import stat
import subprocess
import time
import xml.etree.ElementTree as ET

from ardrec.coordination import native_dev_event_journal as journal
from ardrec.coordination.native_dev_query import private_dir, read_private

SCHEMA = 'ardrec-cp36-offline-resource-v1'
ROLES = ('runner', 'ssh', 'ftp', 'smb')
IMAGE_ROOT = Path('/var/lib/libvirt/images/ardrec-cii-0071-c01-eea1602057')
HEX = re.compile(r'[0-9a-f]{64}\Z')
NAME = re.compile(r'ardrec-cp36-runtime-[0-9a-f]{12}-(runner|ssh|ftp|smb)\Z')
EVENTS = {
    'INTENT': {'PAUSED', 'CLOSED', 'ABSENT', 'UNCERTAIN'},
    'PAUSED': {'RUNNING', 'CLOSED', 'UNCERTAIN'},
    'RUNNING': {'QGA_READY', 'CLOSED', 'UNCERTAIN'},
    'QGA_READY': {'CLOSED', 'UNCERTAIN'},
    'CLOSED': {'RETIRED', 'UNCERTAIN'},
    'UNCERTAIN': {'CLOSED', 'ABSENT', 'UNCERTAIN'},
    'ABSENT': set(), 'RETIRED': set(),
}


def need(ok, code):
    if not ok:
        raise ValueError('CP36_RESOURCE_' + code)


def pin(value):
    need(type(value) is str and HEX.fullmatch(value) is not None, 'PIN')
    return value


def sha(raw):
    return journal.sha(raw)


def xml_tree(raw):
    need(type(raw) is bytes and 0 < len(raw) <= 2 * 1024 * 1024 and
         b'<!DOCTYPE' not in raw.upper() and b'<!ENTITY' not in raw.upper(), 'XML_BYTES')
    root = ET.fromstring(raw)
    need(root.tag == 'domain' and root.get('type') == 'kvm' and
         not any('}' in e.tag for e in root.iter()), 'XML_DOMAIN')
    return root


@dataclass(frozen=True)
class DomainContract:
    """A *disposable* offline instance, never a historical or prospective target."""
    role: str
    session: str
    name: str
    uuid: str
    overlay: Path
    overlay_before_sha256: str
    baseline: Path
    baseline_sha256: str
    backing_pins: tuple
    kernel: Path
    kernel_sha256: str
    initrd: Path
    initrd_sha256: str
    xml_sha256: str
    disk_target: str
    disk_bus: str
    cmdline: str

    def __post_init__(self):
        need(self.role in ROLES and re.fullmatch(r'[0-9a-f]{12}', self.session) is not None, 'ROLE')
        need(self.name == f'ardrec-cp36-runtime-{self.session}-{self.role}' and NAME.fullmatch(self.name), 'NAME')
        need(str(UUID(self.uuid)) == self.uuid, 'UUID')
        need(self.overlay == IMAGE_ROOT / ('cp36-dev-runtime-' + self.session) / (self.role + '.qcow2'), 'OVERLAY_PATH')
        # 0078 must remain immutable. Only an independently materialized child
        # of this exact baseline is eligible; no arbitrary filesystem targets.
        need(self.baseline == IMAGE_ROOT / 'cp36-dev-prospective-0078-4992f66530fb' / (self.role + '.qcow2'), 'BASELINE_PATH')
        boot = IMAGE_ROOT / 'cp36-dev-boot-0078-4992f66530fb'
        need(self.kernel == boot / (self.role + '-kernel') and self.initrd == boot / (self.role + '-initrd'), 'BOOT_PATH')
        need(type(self.backing_pins) is tuple and 0 < len(self.backing_pins) <= 16, 'BACKING_PINS')
        seen={self.baseline,self.overlay}
        for path, expected in self.backing_pins:
            need(type(path) is type(self.baseline) and path.is_absolute() and IMAGE_ROOT in path.parents and path not in seen and '..' not in path.parts, 'BACKING_PATH')
            seen.add(path); pin(expected)
        for p in (self.overlay_before_sha256, self.baseline_sha256, self.kernel_sha256,
                  self.initrd_sha256, self.xml_sha256): pin(p)
        need(re.fullmatch(r'[a-z][a-z0-9]{1,8}', self.disk_target) is not None and
             self.disk_bus in ('virtio','scsi','sata','ide'), 'DISK_TARGET')
        need(type(self.cmdline) is str and 0 < len(self.cmdline) < 4096, 'CMDLINE')

    def identity(self):
        return {'role': self.role, 'session': self.session, 'name': self.name, 'uuid': self.uuid,
                'overlay': str(self.overlay), 'overlay_before_sha256': self.overlay_before_sha256,
                'baseline': str(self.baseline), 'baseline_sha256': self.baseline_sha256,
                'backing_pins': [[str(p),h] for p,h in self.backing_pins],
                'kernel': str(self.kernel), 'kernel_sha256': self.kernel_sha256,
                'initrd': str(self.initrd), 'initrd_sha256': self.initrd_sha256,
                'xml_sha256': self.xml_sha256, 'disk_target': self.disk_target,
                'disk_bus': self.disk_bus, 'cmdline_sha256': sha(self.cmdline.encode('utf-8'))}


def validate_xml(raw, spec, *, source):
    """Validate candidate bytes and effective paused/cleanup identity."""
    if source: need(sha(raw) == spec.xml_sha256, 'XML_PIN')
    root = xml_tree(raw)
    need(root.findtext('name') == spec.name and root.findtext('uuid') == spec.uuid, 'XML_IDENTITY')
    # Deny all network devices (including hostdev and qemu commandline extensions).
    need(len(root.findall('devices')) == 1 and not root.findall('.//interface'), 'XML_NIC')
    devices = root.find('devices')
    if source:
        need(all(x.tag in {'name','uuid','memory','currentMemory','vcpu','os','features','cpu','clock','on_poweroff','on_reboot','on_crash','pm','devices'} for x in root), 'XML_SOURCE_ELEMENT')
        need(all(x.tag in {'emulator','disk','controller','serial','channel','memballoon'} for x in devices), 'XML_SOURCE_DEVICE')
    allowed = {'emulator','disk','controller','serial','console','channel','memballoon','input','rng','panic','audio'}
    need(all(x.tag in allowed for x in devices), 'XML_DEVICE')
    need(not root.findall('.//filesystem') and not root.findall('.//hostdev') and
         not root.findall('.//redirdev') and not root.findall('.//graphics'), 'XML_EXTERNAL_DEVICE')
    for audio in devices.findall('audio'):
        need(audio.get('type') == 'none' and set(audio.attrib) <= {'id','type'} and not len(audio), 'XML_AUDIO')
    ds = devices.findall('disk')
    need(len(ds) == 1 and ds[0].get('type') == 'file' and ds[0].get('device') == 'disk', 'XML_DISK')
    disk = ds[0]; s = disk.find('source'); t = disk.find('target')
    need(s is not None and s.get('file') == str(spec.overlay) and t is not None and
         t.get('dev') == spec.disk_target and t.get('bus') == spec.disk_bus and
         disk.find('readonly') is None and disk.find('shareable') is None and
         disk.find('encryption') is None, 'XML_DISK_BINDING')
    ch = devices.findall('channel')
    need(len(ch) == 1 and ch[0].get('type') == 'unix' and ch[0].find('target') is not None and
         ch[0].find('target').get('name') == 'org.qemu.guest_agent.0', 'XML_QGA')
    need(root.findtext('os/kernel') == str(spec.kernel) and root.findtext('os/initrd') == str(spec.initrd) and
         root.findtext('os/cmdline') == spec.cmdline and root.find('os/loader') is None and
         root.find('os/nvram') is None, 'XML_BOOT')
    need(all(root.findtext(x) == 'destroy' for x in ('on_poweroff','on_reboot','on_crash')), 'XML_LIFECYCLE')
    return root


def event_detail(phase, detail, spec):
    need(type(detail) is dict,'DETAIL')
    if phase=='INTENT': need(detail=={'xml_sha256':spec.xml_sha256,'scope':'OFFLINE_NO_NIC'},'DETAIL_INTENT')
    elif phase=='PAUSED': need(set(detail)=={'effective_xml_sha256'},'DETAIL_PAUSED'); pin(detail['effective_xml_sha256'])
    elif phase=='RUNNING': need(not detail,'DETAIL_RUNNING')
    elif phase=='QGA_READY': need(set(detail)=={'protocol_observation'} and detail['protocol_observation'] is False,'DETAIL_QGA')
    elif phase=='CLOSED': need(set(detail)=={'graceful','recovered'} and type(detail['graceful']) is bool and detail['recovered'] is True,'DETAIL_CLOSED')
    elif phase=='RETIRED':
        need(set(detail)=={'baseline_content_preserved','clone_retained','clone_sha256','graceful'} and detail['baseline_content_preserved'] is True and detail['clone_retained'] is True and type(detail['graceful']) is bool,'DETAIL_RETIRED'); pin(detail['clone_sha256'])
    elif phase=='ABSENT':
        need(set(detail)=={'no_retry','clone_retained','clone_sha256'} and detail['no_retry'] is True and detail['clone_retained'] is True,'DETAIL_ABSENT'); pin(detail['clone_sha256'])
    elif phase=='UNCERTAIN': need(set(detail)=={'cleanup_verified'} and detail['cleanup_verified'] is False,'DETAIL_UNCERTAIN')
    else: raise ValueError('CP36_RESOURCE_DETAIL_PHASE')


class ResourceJournal:
    """Append-only lifecycle receipts, linked to native HEAD; no analytical state.

    A session owner must hold the existing CP36 lab-dev exclusive lock for the
    complete operation. The journal never serves as a permission to dispatch.
    """
    def __init__(self, root, spec, head):
        self.root = private_dir(Path(root)); self.spec = spec; self.head = pin(head)
        self.context = sha(journal.canonical({'contract':spec.identity(),'native_head_sha256':head}))

    def rows(self):
        names = sorted(x.name for x in self.root.iterdir() if x.name.startswith('resource-'))
        out = []; previous = journal.ZERO; phase = None
        for index,name in enumerate(names,1):
            need(index <= 32 and name == f'resource-{index:04d}.json', 'JOURNAL_SEQUENCE')
            raw = read_private(self.root/name, 65536); row = journal.parse(raw)
            need(set(row) == {'schema','context_sha256','sequence','previous_sha256','phase','utc','detail','sha256'} and
                 row['schema'] == SCHEMA and row['context_sha256'] == self.context and row['sequence'] == index and
                 row['previous_sha256'] == previous and type(row['detail']) is dict and
                 row['sha256'] == sha(journal.canonical({k:v for k,v in row.items() if k!='sha256'})), 'JOURNAL_CHAIN')
            stamp=datetime.fromisoformat(row['utc']); need(stamp.utcoffset() is not None and stamp.utcoffset().total_seconds()==0,'JOURNAL_TIME')
            need(row['phase'] in ({'INTENT'} if phase is None else EVENTS[phase]), 'JOURNAL_TRANSITION')
            event_detail(row['phase'],row['detail'],self.spec)
            previous=row['sha256']; phase=row['phase']; out.append(row)
        return out

    def append(self, phase, detail):
        rows=self.rows(); previous=rows[-1]['sha256'] if rows else journal.ZERO
        need(phase in ({'INTENT'} if not rows else EVENTS[rows[-1]['phase']]) and len(rows)<32, 'TRANSITION')
        event_detail(phase,detail,self.spec)
        body={'schema':SCHEMA,'context_sha256':self.context,'sequence':len(rows)+1,
              'previous_sha256':previous,'phase':phase,'utc':datetime.now(timezone.utc).isoformat(),'detail':detail}
        body['sha256']=sha(journal.canonical(body)); raw=journal.canonical(body)
        need(len(raw)<=65536,'EVENT_SIZE')
        fd=journal._directory(self.root)
        try: journal._atomic(fd,f"resource-{body['sequence']:04d}.json",raw,replace=False)
        finally: os.close(fd)
        return body


class LibvirtOffline:
    """Fixed local virsh/qemu-img commands; no shell, network, or guest exec.

    Requires a previously provisioned disposable overlay. No automatic sudo
    escalation or installation. The only sudo uses are the existing read-only
    libvirt-qemu utilities from the 0078 storage contract.
    """
    def __init__(self, spec): self.spec=spec

    def _call(self, args, timeout=15):
        p=subprocess.run(args,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                         timeout=timeout,check=False,env={'PATH':'/usr/bin:/bin','LC_ALL':'C','LANG':'C'})
        need(p.returncode==0 and len(p.stdout)<=4*1024*1024,'COMMAND')
        return p.stdout

    def _vir(self,*args,ro=False,timeout=15):
        return self._call(['/usr/bin/virsh',*(['--readonly'] if ro else []),'--connect','qemu:///system',*map(str,args)],timeout)

    def _qread(self,*args,timeout=180):
        need(args[0] in ('/usr/bin/sha256sum','/usr/bin/qemu-img'),'QEMU_TOOL')
        return self._call(['/usr/bin/sudo','-n','-u','libvirt-qemu','--',*map(str,args)],timeout)

    def image_hash(self,path):
        need(path.resolve(strict=True)==path and stat.S_ISREG(path.lstat().st_mode),'IMAGE_PATH')
        st=path.stat(); out=self._qread('/usr/bin/sha256sum','--',path).decode('ascii')
        after=path.stat(); sig=lambda x:(x.st_dev,x.st_ino,x.st_size,x.st_mtime_ns,x.st_ctime_ns,x.st_uid,x.st_gid,x.st_mode)
        need(sig(st)==sig(after) and out==out[:64]+'  '+str(path)+'\n','IMAGE_DRIFT')
        return pin(out[:64])

    def chain(self):
        s=self.spec
        chain=json.loads(self._qread('/usr/bin/qemu-img','info','--output=json','--backing-chain',s.overlay))
        need(type(chain) is list and len(chain)>=2 and chain[0]['filename']==str(s.overlay) and
             chain[0].get('format')=='qcow2' and chain[0].get('backing-filename')==str(s.baseline) and
             chain[0].get('full-backing-filename',str(s.baseline))==str(s.baseline) and
             chain[1]['filename']==str(s.baseline) and
             [r['filename'] for r in chain[2:]]==[str(p) for p,h in s.backing_pins],'LAYER_CHAIN')

    def protected(self):
        s=self.spec
        need(self.image_hash(s.baseline)==s.baseline_sha256 and self.image_hash(s.kernel)==s.kernel_sha256 and
             self.image_hash(s.initrd)==s.initrd_sha256 and
             all(self.image_hash(p)==h for p,h in s.backing_pins),'PROTECTED_CHANGED')
        self.chain()

    def preflight(self):
        s=self.spec
        need(os.geteuid()!=0,'ROOT_FORBIDDEN')
        need(s.overlay.resolve(strict=True)==s.overlay and s.baseline.resolve(strict=True)==s.baseline,'LAYER_PATH')
        need(s.overlay.stat().st_uid==64055 and s.overlay.stat().st_gid==64055 and
             stat.S_IMODE(s.overlay.stat().st_mode)==0o600,'LAYER_METADATA')
        self.protected(); need(self.image_hash(s.overlay)==s.overlay_before_sha256,'LAYER_DRIFT')
        self._qread('/usr/bin/qemu-img','check','-f','qcow2',s.overlay)
        self._qread('/usr/bin/qemu-img','compare','-f','qcow2','-F','qcow2',s.overlay,s.baseline,timeout=300)
        for unit in ('ardrec-r353-r342-deny.timer','ardrec-cp36-deny-4992f66530fb.timer'):
            need(self._call(['/usr/bin/systemctl','show','--no-pager','--property=ActiveState','--value',unit]).strip()==b'active','GUARDIAN')
        # All historical/other ARDREC domains must be inactive; no adoption.
        active=self._vir('list','--name',ro=True).decode('ascii').splitlines()
        need(not any(n.startswith('ardrec-') for n in active),'CONCURRENT_DOMAIN')
        need(not self.present(),'DOMAIN_EXISTS')

    def present(self):
        s=self.spec
        ids=set(self._vir('list','--all','--uuid',ro=True).decode('ascii').splitlines())
        names=set(self._vir('list','--all','--name',ro=True).decode('ascii').splitlines())
        need((s.uuid in ids)==(s.name in names),'INVENTORY_IDENTITY')
        if s.uuid not in ids: return False
        need(self._vir('domname',s.uuid,ro=True).decode('ascii').strip()==s.name,'DOMAIN_NAME')
        return True

    def effective(self):
        info=self._vir('dominfo',self.spec.uuid,ro=True).decode('ascii').splitlines()
        need(any(re.fullmatch(r'Persistent:\s+no', x) for x in info),'PERSISTENT_DOMAIN')
        raw=self._vir('dumpxml',self.spec.uuid,ro=True); validate_xml(raw,self.spec,source=False)
        return sha(raw)

    def state(self): return self._vir('domstate',self.spec.uuid,ro=True).decode('ascii').strip()
    def create(self,path):
        validate_xml(read_private(path,2*1024*1024),self.spec,source=True)
        self._vir('create','--paused','--validate',path,timeout=45)
    def resume(self): self._vir('resume',self.spec.uuid)
    def ping(self):
        try: return json.loads(self._vir('qemu-agent-command',self.spec.uuid,'{"execute":"guest-ping"}','--timeout','5',timeout=8))=={'return':{}}
        except (OSError,ValueError,subprocess.TimeoutExpired): return False
    def shutdown(self): self._vir('shutdown',self.spec.uuid,'--mode','agent')
    def destroy(self): self._vir('destroy',self.spec.uuid,timeout=15)


class OfflineLifecycle:
    """Execute/reconcile one owned disposable offline VM. No network activation.

    Only the caller holding the lab lock may construct/run this object. A prior
    intent is never retried; recovery may only close an exactly matching VM.
    """
    def __init__(self, log, backend, stop=None, *, clock=time.monotonic, sleep=time.sleep):
        self.log=log; self.backend=backend; self.stop=stop or Event(); self.clock=clock; self.sleep=sleep
        if type(backend) is LibvirtOffline:
            from ardrec.coordination.cp36_session import BASE
            need(log.root.parent==BASE/'lab-dev' and backend.spec==log.spec,'RUNTIME_OWNER')

    def wait(self,predicate,seconds,*,cancel=True):
        deadline=self.clock()+seconds
        while True:
            if cancel and self.stop.is_set(): raise ValueError('CP36_RESOURCE_CANCELLED')
            if predicate(): return True
            if self.clock()>=deadline: return False
            self.sleep(min(1,max(0,deadline-self.clock())))

    def _close(self):
        b=self.backend
        if not b.present(): return False
        b.effective()  # check UUID, name, disk, boot and no NIC before every mutation
        graceful=False
        if b.state()=='running':
            try:
                b.shutdown(); graceful=self.wait(lambda:not b.present(),45,cancel=False)
            except (OSError,ValueError,subprocess.TimeoutExpired): pass
        if b.present():
            b.effective(); b.destroy()
            need(self.wait(lambda:not b.present(),15,cancel=False),'STILL_PRESENT')
        return graceful

    def recover(self):
        """Exclusive reconciliation, never starts/resumes a VM."""
        from ardrec.coordination.cp36_session import session_lock
        fd=session_lock(self.log.root.parent)
        try: return self._recover()
        finally: os.close(fd)

    def _recover(self):
        """Never starts/resumes a VM. A failed cleanup remains UNCERTAIN."""
        rows=self.log.rows(); need(bool(rows),'NO_INTENT'); phase=rows[-1]['phase']
        b=self.backend
        if phase in ('RETIRED','ABSENT'):
            need(not b.present(),'TERMINAL_DOMAIN_PRESENT'); b.protected(); return rows[-1]
        try:
            if phase=='CLOSED':
                need(not b.present(),'CLOSED_DOMAIN_PRESENT'); b.protected()
                return self.log.append('RETIRED',{'baseline_content_preserved':True,'clone_retained':True,'clone_sha256':b.image_hash(self.log.spec.overlay),'graceful':rows[-1]['detail']['graceful']})
            if b.present():
                graceful=self._close()
                self.log.append('CLOSED',{'graceful':graceful,'recovered':True})
                b.protected()
                return self.log.append('RETIRED',{'baseline_content_preserved':True,'clone_retained':True,'clone_sha256':b.image_hash(self.log.spec.overlay),'graceful':graceful})
            if phase in ('INTENT','UNCERTAIN'):
                b.protected()
                return self.log.append('ABSENT',{'no_retry':True,'clone_retained':True,'clone_sha256':b.image_hash(self.log.spec.overlay)})
            # Absence after a recorded start cannot be called graceful closure.
            self.log.append('CLOSED',{'graceful':False,'recovered':True}); b.protected()
            return self.log.append('RETIRED',{'baseline_content_preserved':True,'clone_retained':True,'clone_sha256':b.image_hash(self.log.spec.overlay),'graceful':False})
        except Exception:
            current=self.log.rows()[-1]['phase']
            if 'UNCERTAIN' in EVENTS[current]: self.log.append('UNCERTAIN',{'cleanup_verified':False})
            raise

    def run(self,xml):
        """One offline boot, not a service attempt. No implicit retry."""
        from ardrec.coordination.cp36_session import session_lock
        fd=session_lock(self.log.root.parent)
        try: return self._run(xml)
        finally: os.close(fd)

    def _run(self,xml):
        need(not self.log.rows(),'EXISTING_INTENT_RECONCILE_ONLY')
        need(not self.stop.is_set(),'CANCELLED')
        validate_xml(read_private(xml,2*1024*1024),self.log.spec,source=True)
        b=self.backend; b.preflight()
        self.log.append('INTENT',{'xml_sha256':self.log.spec.xml_sha256,'scope':'OFFLINE_NO_NIC'})
        try:
            b.create(xml); need(b.present() and b.state()=='paused','NOT_PAUSED')
            self.log.append('PAUSED',{'effective_xml_sha256':b.effective()})
            need(not self.stop.is_set(),'CANCELLED'); b.resume()
            need(b.state()=='running','NOT_RUNNING'); self.log.append('RUNNING',{})
            need(self.wait(b.ping,120),'QGA_TIMEOUT'); self.log.append('QGA_READY',{'protocol_observation':False})
        finally:
            result=self._recover()
        need(result['phase']=='RETIRED' and result['detail']['graceful'] is True,'NOT_GRACEFUL')
        return result


def bind_retained_offline(*, role, session, runtime_uuid, overlay_pin, generation_raw,
                          generation_pin, topology_raw, topology_pin, baseline_raw,
                          source_xml):
    """Build an offline clone contract from the exact retained 0078/0079 bytes.

    Pins must come from the existing genesis and custody, not the bytes under
    review. This transformation neither provisions a layer nor permits a NIC.
    """
    need(sha(generation_raw)==pin(generation_pin) and sha(topology_raw)==pin(topology_pin),'RETAINED_PINS')
    # Retained JSON may include a final newline; do not rewrite historical bytes.
    from ardrec.experiments.r382_profile_replay import parse
    g=parse(generation_raw); t=parse(topology_raw)
    need(g['status']=='FRESH_PROSPECTIVE_GENERATION_PREPARED_NOT_BOOTED' and g['session']=='4992f66530fb' and
         g['run_rc']==0 and g['operational_authority'] is False and t['session']==g['session'] and
         t['status']=='NATIVE_CASES_BOUND_QUARANTINE_CONTRACTS_INACTIVE' and t['generation_receipt_sha256']==generation_pin and
         t['operational_authority'] is False and t['dispatch_allowed'] is False,'RETAINED_BOUNDARY')
    need(sha(baseline_raw)==g['baseline_after_sha256'],'RETAINED_BASELINE_PIN')
    baseline=parse(baseline_raw)['protected_files']; row=g['roles'][role]
    links=[p['domains'][role] for p in t['pairs'] if role in p['domains']]
    need(bool(links) and all(x['uuid']==row['uuid'] and x['name']==row['name'] and
         x['overlay_path']==row['path'] and x['overlay_sha256']==row['sha256'] and
         x['source_xml_sha256']==row['xml_sha256'] for x in links),'RETAINED_IDENTITY')
    need(str(UUID(runtime_uuid))==runtime_uuid and runtime_uuid not in {x['uuid'] for x in g['roles'].values()},'RUNTIME_UUID')
    need(sha(source_xml)==row['xml_sha256'] and row['nic_count']==0 and row['xml_schema']=='PASS','RETAINED_XML')
    original=xml_tree(source_xml)
    need(original.findtext('name')==row['name'] and original.findtext('uuid')==row['uuid'] and
         not original.findall('.//interface') and original.find('devices/disk/source').get('file')==row['path'],'RETAINED_DOMAIN')
    name=f'ardrec-cp36-runtime-{session}-{role}'
    overlay=IMAGE_ROOT/('cp36-dev-runtime-'+session)/(role+'.qcow2')
    original.find('name').text=name;original.find('uuid').text=runtime_uuid
    original.find('devices/disk/source').set('file',str(overlay))
    raw=ET.tostring(original,encoding='utf-8',xml_declaration=True)+b'\n'
    spec=DomainContract(role=role,session=session,name=name,uuid=runtime_uuid,overlay=overlay,
        overlay_before_sha256=overlay_pin,baseline=Path(row['path']),baseline_sha256=row['sha256'],
        backing_pins=tuple((Path(p),baseline[p]['sha256']) for p in row['backing_chain']),
        kernel=Path(row['kernel']),kernel_sha256=row['boot_assets']['kernel']['sha256'],
        initrd=Path(row['initrd']),initrd_sha256=row['boot_assets']['initrd']['sha256'],
        xml_sha256=sha(raw),disk_target=row['disk_target'],disk_bus=row['disk_bus'],cmdline=original.findtext('os/cmdline'))
    validate_xml(raw,spec,source=True)
    return spec,raw

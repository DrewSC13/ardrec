"""MODEL tests: native disk replay and local lifecycle failures, no VM starts."""
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event
from unittest.mock import patch
from uuid import UUID
import unittest
import xml.etree.ElementTree as ET

from ardrec.coordination import cp36_resource_lifecycle as r
from ardrec.coordination import cp36_genesis_readback as g
from ardrec.coordination import cp36_session as cp
from ardrec.coordination import d05c_native_gate
from ardrec.persistence import DurableStore, codec
from ardrec.analytics.exact_preview import canonical
import test_cii_d05c_native_gate as gate_fixture


class Backend:
    def __init__(self,spec): self.spec=spec;self.live=False;self.phase=None;self.calls=[];self.fail_create=False;self.bad_identity=False;self.clean=True
    def preflight(self): self.calls.append('preflight')
    def create(self,path):
        self.calls.append('create'); self.live=True; self.phase='paused'
        if self.fail_create: raise ValueError('AMBIGUOUS_CREATE')
    def present(self): return self.live
    def state(self): return self.phase
    def effective(self):
        self.calls.append('effective')
        if self.bad_identity: raise ValueError('WRONG_IDENTITY')
        return 'a'*64
    def resume(self): self.calls.append('resume');self.phase='running'
    def ping(self): self.calls.append('ping');return True
    def shutdown(self):
        self.calls.append('shutdown')
        if self.clean: self.live=False
    def destroy(self): self.calls.append('destroy');self.live=False
    def protected(self): self.calls.append('protected')
    def image_hash(self,path): return 'b'*64


class ResourceLifecycleTests(unittest.TestCase):
    def setUp(self):
        self.tmp=TemporaryDirectory();self.addCleanup(self.tmp.cleanup); self.parent=Path(self.tmp.name).resolve()
        self.root=self.parent/'resource';self.root.mkdir(mode=0o700)
        session='abcdef012345'; role='ssh'; name='ardrec-cp36-runtime-'+session+'-'+role
        image=r.IMAGE_ROOT/('cp36-dev-runtime-'+session)/'ssh.qcow2'
        baseline=r.IMAGE_ROOT/'cp36-dev-prospective-0078-4992f66530fb'/'ssh.qcow2'
        boot=r.IMAGE_ROOT/'cp36-dev-boot-0078-4992f66530fb'
        uid=str(UUID(int=100));kernel=boot/'ssh-kernel';initrd=boot/'ssh-initrd'
        self.raw=(f'<domain type="kvm"><name>{name}</name><uuid>{uid}</uuid><os><kernel>{kernel}</kernel><initrd>{initrd}</initrd><cmdline>test</cmdline></os>'
            f'<on_poweroff>destroy</on_poweroff><on_reboot>destroy</on_reboot><on_crash>destroy</on_crash><devices><disk type="file" device="disk"><source file="{image}"/><target dev="vda" bus="virtio"/></disk>'
            '<channel type="unix"><target name="org.qemu.guest_agent.0"/></channel></devices></domain>').encode()
        self.spec=r.DomainContract(role=role,session=session,name=name,uuid=uid,overlay=image,overlay_before_sha256='1'*64,
            baseline=baseline,baseline_sha256='2'*64,backing_pins=((r.IMAGE_ROOT/'d04b-3dcb81e4a2'/'ssh.qcow2','3'*64),),
            kernel=kernel,kernel_sha256='4'*64,initrd=initrd,initrd_sha256='5'*64,xml_sha256=r.sha(self.raw),disk_target='vda',disk_bus='virtio',cmdline='test')
        self.path=self.root/'candidate.xml';self.path.write_bytes(self.raw);self.path.chmod(0o600)
        self.log=r.ResourceJournal(self.root,self.spec,'9'*64);self.b=Backend(self.spec)
        self.t=0
        def sleep(n): self.t+=n
        self.life=r.OfflineLifecycle(self.log,self.b,clock=lambda:self.t,sleep=sleep)

    def test_normal_sequence(self):
        result=self.life.run(self.path)
        self.assertEqual(result['phase'],'RETIRED');self.assertTrue(result['detail']['graceful'])
        self.assertEqual([x['phase'] for x in self.log.rows()],['INTENT','PAUSED','RUNNING','QGA_READY','CLOSED','RETIRED'])
        self.assertFalse(self.b.live);self.assertEqual(self.b.calls.count('create'),1)

    def test_no_restart_after_success(self):
        self.life.run(self.path)
        with self.assertRaisesRegex(ValueError,'EXISTING_INTENT'): self.life.run(self.path)
        self.life.recover();self.assertEqual(self.b.calls.count('create'),1)

    def test_ambiguous_create_cleanup(self):
        self.b.fail_create=True
        with self.assertRaisesRegex(ValueError,'AMBIGUOUS_CREATE'): self.life.run(self.path)
        self.assertEqual(self.log.rows()[-1]['phase'],'RETIRED');self.assertFalse(self.b.live)
        self.assertNotIn('resume',self.b.calls);self.assertIn('destroy',self.b.calls)

    def test_recover_absent_without_retry(self):
        self.log.append('INTENT',{'xml_sha256':self.spec.xml_sha256,'scope':'OFFLINE_NO_NIC'})
        self.assertEqual(self.life.recover()['phase'],'ABSENT');self.assertNotIn('create',self.b.calls)

    def test_wrong_identity_never_destroyed(self):
        self.log.append('INTENT',{'xml_sha256':self.spec.xml_sha256,'scope':'OFFLINE_NO_NIC'})
        self.b.live=True;self.b.bad_identity=True;self.b.phase='paused'
        with self.assertRaisesRegex(ValueError,'WRONG_IDENTITY'): self.life.recover()
        self.assertEqual(self.log.rows()[-1]['phase'],'UNCERTAIN');self.assertNotIn('destroy',self.b.calls)

    def test_cancel_before_start(self):
        self.life.stop.set()
        with self.assertRaisesRegex(ValueError,'CANCELLED'): self.life.run(self.path)
        self.assertEqual(self.log.rows(),[]);self.assertEqual(self.b.calls,[])

    def test_forced_close_not_success(self):
        self.b.clean=False
        with self.assertRaisesRegex(ValueError,'NOT_GRACEFUL'): self.life.run(self.path)
        self.assertFalse(self.log.rows()[-1]['detail']['graceful']);self.assertIn('destroy',self.b.calls)

    def test_network_rejected(self):
        tree=ET.fromstring(self.raw);ET.SubElement(tree.find('devices'),'interface',{'type':'network'});raw=ET.tostring(tree)
        with self.assertRaisesRegex(ValueError,'XML_NIC'): r.validate_xml(raw,replace(self.spec,xml_sha256=r.sha(raw)),source=True)

    def test_other_disk_rejected(self):
        tree=ET.fromstring(self.raw);tree.find('devices/disk/source').set('file','/tmp/wrong');raw=ET.tostring(tree)
        with self.assertRaisesRegex(ValueError,'XML_DISK_BINDING'): r.validate_xml(raw,self.spec,source=False)

    def test_journal_tamper_rejected(self):
        self.life.run(self.path);p=self.root/'resource-0002.json';p.write_bytes(p.read_bytes().replace(b'PAUSED',b'CLOSED'))
        with self.assertRaises(ValueError): self.log.rows()

    def test_exclusive_lab_lock(self):
        import os
        fd=cp.session_lock(self.parent)
        try:
            with self.assertRaises(BlockingIOError): self.life.run(self.path)
            self.assertEqual(self.b.calls,[])
        finally: os.close(fd)

    def test_retained_transform_preserves_boot(self):
        original=ET.fromstring(self.raw);old_name='ardrec-cp36-dev-4992f66530fb-ssh';old_uuid=str(UUID(int=20))
        original.find('name').text=old_name;original.find('uuid').text=old_uuid
        original.find('devices/disk/source').set('file',str(self.spec.baseline))
        xml=ET.tostring(original)
        row={'name':old_name,'uuid':old_uuid,'path':str(self.spec.baseline),'sha256':self.spec.baseline_sha256,
             'xml_sha256':r.sha(xml),'nic_count':0,'xml_schema':'PASS','kernel':str(self.spec.kernel),'initrd':str(self.spec.initrd),
             'boot_assets':{'kernel':{'sha256':self.spec.kernel_sha256},'initrd':{'sha256':self.spec.initrd_sha256}},
             'backing_chain':[str(p) for p,h in self.spec.backing_pins],'disk_target':'vda','disk_bus':'virtio'}
        baseline=canonical({'protected_files':{str(p):{'sha256':h} for p,h in self.spec.backing_pins}})
        gen=canonical({'status':'FRESH_PROSPECTIVE_GENERATION_PREPARED_NOT_BOOTED','session':'4992f66530fb','run_rc':0,
                       'operational_authority':False,'baseline_after_sha256':r.sha(baseline),'roles':{'ssh':row}})
        topo=canonical({'status':'NATIVE_CASES_BOUND_QUARANTINE_CONTRACTS_INACTIVE','session':'4992f66530fb',
             'generation_receipt_sha256':r.sha(gen),'operational_authority':False,'dispatch_allowed':False,
             'pairs':[{'domains':{'ssh':{'uuid':old_uuid,'name':old_name,'overlay_path':row['path'],
                    'overlay_sha256':row['sha256'],'source_xml_sha256':row['xml_sha256']}}}]})
        spec,raw=r.bind_retained_offline(role='ssh',session=self.spec.session,runtime_uuid=self.spec.uuid,
                   overlay_pin=self.spec.overlay_before_sha256,generation_raw=gen,generation_pin=r.sha(gen),
                   topology_raw=topo,topology_pin=r.sha(topo),baseline_raw=baseline,source_xml=xml)
        self.assertEqual(spec.baseline,self.spec.baseline);self.assertEqual(spec.kernel,self.spec.kernel)
        self.assertEqual(spec.uuid,self.spec.uuid);self.assertEqual(spec.cmdline,'test')
        self.assertEqual(r.validate_xml(raw,spec,source=True).find('devices/disk/source').get('file'),str(spec.overlay))

    def test_invalid_overlay_path(self):
        with self.assertRaisesRegex(ValueError,'OVERLAY_PATH'): replace(self.spec,overlay=self.spec.baseline)


class GenesisReadbackTests(unittest.TestCase):
    def setUp(self):
        self.tmp=TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.parent=Path(self.tmp.name).resolve()
        model=gate_fixture.D05CNativeGateTests();model.setUp();self.view=model.args['view'];self.gate=d05c_native_gate.review(**model.args)
        self.state=codec.unpack(model.args['state_doc']);self.pins={k:self.view[k] for k in cp.PINS}
        self.root=self.parent/('CII-DEV-0087-PREPARED-'+self.view['configuration_sha256']);self.root.mkdir(mode=0o700)
        cp.write(self.root,'prepared.json',self.view);cp.write(self.root,'native-gate.json',self.gate)
        with DurableStore.create_prepared(self.root/'store',self.state,expected_state_sha256=self.view['state_preview_sha256']) as store: self.head=store.head_sha256
        self.report={'schema':'ardrec-cp36-prepared-genesis-v1','scope':'STRUCTURAL_GENESIS_NOT_OPERATIONAL','view_sha256':self.view['sha256'],
            'gate_sha256':self.gate['sha256'],'state_preview_sha256':self.view['state_preview_sha256'],'source_pins':{'topology_raw':'a'*64},
            'native_head_sha256':self.head,'generation':0,'authority':'FALSO','recovery_action':'AWAITING_AUTHORITY',**cp.boundary()}
        self.pin=cp.write(self.root,'genesis.json',self.report)
        for name,value in [('VIEW',self.view['sha256']),('GATE',self.gate['sha256']),('PINS',self.pins)]:
            x=patch.object(cp,name,value);x.start();self.addCleanup(x.stop)
    def test_native_reopen_preserves_head(self):
        old=(self.root/'store'/'HEAD').read_bytes()
        _,_,result=g.readback(self.root,self.pin,self.head)
        self.assertEqual(result['native_head_sha256'],self.head);self.assertEqual(result['native_attempts'],0)
        self.assertEqual(result['recovery_action'],'AWAITING_AUTHORITY');self.assertEqual(old,(self.root/'store'/'HEAD').read_bytes())
    def test_independent_report_pin_rejected(self):
        with self.assertRaisesRegex(ValueError,'REPORT_PIN'):g.readback(self.root,'f'*64,self.head)
    def test_independent_head_pin_rejected(self):
        with self.assertRaisesRegex(ValueError,'SCOPE'):g.readback(self.root,self.pin,'f'*64)
    def test_monitor_projects_native_head(self):
        view,gate,result=g.readback(self.root,self.pin,self.head)
        m=g.GenesisMonitor(self.root,view,gate,result,{},sampler=lambda _: {'roles':dict.fromkeys(cp.ROLES,'NOT_LISTED')})
        m.start();m.close();m.refresh()
        self.assertIn('HEAD='+self.head,m.detail_lines(8,'ssh','algoritmo'))
        self.assertIn('A9 operacional: NOT_PUBLISHED',m.detail_lines(8,'ssh','algoritmo'))
        self.assertEqual(m.summary(),'AWAITING_AUTHORITY')
    def test_cli_reopen_does_not_materialize(self):
        with patch.object(cp.os,'geteuid',return_value=1000),patch.object(cp,'session_lock',return_value=None),\
             patch.object(g,'readback',return_value=(self.view,self.gate,{'x':1})) as reader,\
             patch.object(cp,'materialize_prepared_store',side_effect=AssertionError('recreated')):
            self.assertEqual(cp.main(['reabrir-almacen','--root',str(self.root),'--genesis-raw-sha256',self.pin,'--native-head-sha256',self.head,'--texto']),0)
        reader.assert_called_once_with(self.root,self.pin,self.head)

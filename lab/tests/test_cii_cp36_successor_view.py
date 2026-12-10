"""Retained successor view tests; no libvirt or operational permission."""
import json
from copy import deepcopy
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from uuid import UUID
from ardrec.coordination import cp36_session as cp
from ardrec.coordination import cp36_successor_view as sv
from ardrec.coordination.native_dev_event_journal import sha


class SuccessorViewTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve(); self.prior = self.root/'prior'; self.report = self.root/'report'
        for p in (self.prior,self.report): p.mkdir(mode=0o700)
        self.tag = '123456789abc'; self.config = 'a'*64
        self.storage = self.root/('dev-successor-0087-g-'+self.tag)
        self.boot = self.root/('dev-successor-boot-0087-g-'+self.tag)
        self.old = {r: {'name': 'old-'+r, 'uuid':str(UUID(int=i+10))} for i,r in enumerate(sv.ROLES)}
        self.native = {'authority':'FALSO','native_attempts':0,'generation':0,'head_bytes_unchanged':True,
                       'configuration_sha256':self.config,'native_head_sha256':'b'*64}
        self.gate = {'dispatch_allowed':False,'operational_authority':False,'granted_observations':0,
                     'services':[{'protocol':r,'identity':{'configuration_sha256':self.config,'service_scenario_id':r}} for r in cp.AGENDA]}
        self.rows={}
        for i,r in enumerate(sv.ROLES):
            name='ardrec-dev-successor-'+self.tag+'-'+r; uid=str(UUID(int=i+1)); path=str(self.storage/(r+'.qcow2'))
            kernel=str(self.boot/(r+'-kernel')); initrd=str(self.boot/(r+'-initrd'))
            xml=f'<domain><name>{name}</name><uuid>{uid}</uuid><os><kernel>{kernel}</kernel><initrd>{initrd}</initrd></os><devices><disk><source file="{path}"/></disk></devices></domain>'.encode()
            self.put(self.prior/(r+'-offline.xml'),xml)
            self.rows[r]={'name':name,'uuid':uid,'path':path,'kernel':kernel,'initrd':initrd,'xml_file':r+'-offline.xml',
                          'xml_sha256':sha(xml),'sha256':'c'*64,'nic_count':0,'defined':False,'booted':False,
                          'qcow2_check':'PASS','virtual_content_equal_parent':True}
        self.doc={**{k:v for k,v in cp.boundary().items() if k!='remote_writes'},'dev_closure':'NOT_ACCEPTED','successor_vm_isolation':'NOT_ACCREDITED',
                  'schema':sv.RESOURCE_SCHEMA,'status':sv.RESOURCE_STATUS,'run_rc':0,'storage_mode':'0700','native_binding':'PENDING',
                  'isolation':'NOT_ACCREDITED','generation_id':self.tag,'source_generation_sha256':'d'*64,'r02_report_sha256':'e'*64,
                  'backing_files_rehashed':17,'xml_artifact_root':str(self.prior),'storage_dir':str(self.storage),'boot_assets_dir':str(self.boot),'roles':self.rows}
        self.seal()

    def put(self,p,raw): p.write_bytes(raw); p.chmod(0o600)
    def manifest(self,p): self.put(p/'SHA256SUMS',''.join(f'{sha(x.read_bytes())}  {x.name}\n' for x in sorted(p.iterdir()) if x.name!='SHA256SUMS').encode())
    def seal(self):
        d={k:deepcopy(self.doc[k]) for k in ('generation_id','source_generation_sha256','roles','storage_dir','boot_assets_dir')}
        d.update(schema='ardrec-0087-g-successor-resources-v1',status='INCOMPLETE',error='RuntimeError: CONTROLS_OR_INVENTORY_DRIFT')
        self.put(self.prior/'report.json',json.dumps(d).encode()); self.manifest(self.prior)
        self.doc.update(previous_report_sha256=sha((self.prior/'report.json').read_bytes()),previous_manifest_sha256=sha((self.prior/'SHA256SUMS').read_bytes()))
        self.put(self.report/'report.json',json.dumps(self.doc).encode());self.manifest(self.report)
        self.pin=sha((self.report/'report.json').read_bytes())
    def bind(self): return sv.bind(self.report,self.pin,self.old,self.native,self.gate)
    def test_projection_is_not_authority(self):
        roles,p=self.bind();self.assertEqual(set(roles),set(sv.ROLES));self.assertFalse(p['dispatch_allowed']);self.assertFalse(p['storage_rehashed_now']);self.assertEqual(p['native_binding'],'PENDING'); self.assertEqual([r['protocol'] for r in p['agenda']],list(cp.AGENDA))
    def test_report_pin(self):
        self.pin='f'*64
        with self.assertRaisesRegex(ValueError,'REPORT_PIN'): self.bind()
    def test_report_boundary(self):
        self.doc['dispatch_allowed']=True;self.seal()
        with self.assertRaisesRegex(ValueError,'REPORT_BOUNDARY'):self.bind()
    def test_old_uuid(self):
        self.old['runner']['uuid']=self.rows['runner']['uuid']
        with self.assertRaisesRegex(ValueError,'IDENTITY'):self.bind()
    def test_xml_drift(self):
        self.put(self.prior/'runner-offline.xml',b'<domain/>')
        with self.assertRaisesRegex(ValueError,'XML_PIN'):self.bind()
    def test_nic_rejected_even_with_new_pin(self):
        path=self.prior/'runner-offline.xml';raw=path.read_bytes().replace(b'</devices>',b'<interface/></devices>');self.put(path,raw);self.rows['runner']['xml_sha256']=sha(raw);self.seal()
        with self.assertRaisesRegex(ValueError,'XML_OFFLINE_IDENTITY'):self.bind()
    def test_native_promotion_refused(self):
        self.native['authority']='VERDADERO'
        with self.assertRaisesRegex(ValueError,'NATIVE_BOUNDARY'):self.bind()
    def test_cross_case(self):
        self.gate['services'][0]['identity']['configuration_sha256']='f'*64
        with self.assertRaisesRegex(ValueError,'CASE_IDENTITY'):self.bind()
    def test_monitor_reads_successor_not_historical(self):
        roles,p=self.bind();m=sv.SuccessorMonitor(self.root,{},self.gate,self.native,roles,p)
        self.assertEqual(m.roles,roles);self.assertEqual(m.report()['successor_offline'],p);self.assertIn('SIN AUTORIDAD',m.summary())
    def test_cli_route(self):
        from ardrec.coordination import r36_product_cli as cli
        with patch.object(cp,'main',return_value=0) as main:
            self.assertEqual(cli.main(['--cp36-sesion','reabrir-sucesor']),0)
            main.assert_called_once_with(['reabrir-sucesor'])

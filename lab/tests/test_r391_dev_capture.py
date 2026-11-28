"""Fixed capture contracts; tests never launch a guest or a protocol client."""
from copy import deepcopy
from pathlib import Path
import ast
import os
import tempfile
import unittest
from ardrec.coordination import r391_dev_capture as c
from ardrec.coordination import r389_session_binding as s
from ardrec.experiments import r382_profile_replay as n
from test_r389_session_binding import fixture


class CaptureTests(unittest.TestCase):
    def setUp(self):
        self.stored=fixture()
        self.plan=s.build_plan(self.stored,self.stored['sha256'],'1'*32,['2'*32,'3'*32,'4'*32],['5'*32,'6'*32,'7'*32])

    def template(self,p):
        return ('from pathlib import Path\n'
            'PROTO='+repr(p)+'\n'
            'def '+p+'_test():\n'
            '    work = Path("/run/fixed")\n'
            '    fixture = work / "reference.txt"\n'
            '    fixture.write_text('+repr(c.TEMPLATES[p][2])+', encoding="ascii")\n'
            '    conf = work / "config"\n'
            '    proc = start_process(["fixed", conf], work / "log")\n'
            '    need(True, "READ_FAILED")\n'
            'def main():\n    '+p+'_test()\n    receipt = {\"status\": \"PASS\"}\n'
            'if __name__ == "__main__":\n    main()\n')

    def guest(self,p,template=None):
        row=next(r for r in self.plan['sessions'] if r['protocol']==p)
        return c.build_guest(self.template(p) if template is None else template,p,row,self.plan)

    def test_01_template_literal_no_host_import(self):
        raw=b'raise RuntimeError("never import")\nGUEST = "fixed guest source"\n'
        self.assertEqual(c.template_literal(raw,c.sha(raw)),'fixed guest source')

    def test_02_template_pin_rejected(self):
        with self.assertRaisesRegex(ValueError,'R391_TEMPLATE_PIN'):
            c.template_literal(b'GUEST="fixed"','a'*64)

    def test_03_nonliteral_rejected(self):
        raw=b'GUEST = str("fixed")'
        with self.assertRaisesRegex(ValueError,'R391_TEMPLATE_LITERAL'):
            c.template_literal(raw,c.sha(raw))

    def test_04_three_guest_programs(self):
        for p in c.PROTOCOLS:
            raw=self.guest(p); tree=ast.parse(raw)
            compile(raw,'test','exec')
            target=next(x for x in tree.body if isinstance(x,ast.FunctionDef) and x.name==p+'_test')
            text=ast.unparse(target)
            self.assertIn('r391_before()',text)
            self.assertIn('fixture.write_text(_R391_RESOURCE',text)
            self.assertLess(text.index('r391_config(conf)'),text.index('proc = start_process'))
            self.assertLess(text.index('proc = start_process'),text.index('r391_after(conf'))
            self.assertIn(s.fixture_bytes(self.plan['sessions'][c.PROTOCOLS.index(p)]['unit_id'],self.plan['sessions'][c.PROTOCOLS.index(p)]['session_id']).decode('ascii').strip(),raw.decode())

    def test_05_changed_fixture_rejected(self):
        p='ssh'
        with self.assertRaisesRegex(ValueError,'R391_FIXTURE_ANCHOR'):
            self.guest(p,self.template(p).replace('ARDREC R381D SSH','CHANGED'))

    def test_06_missing_start_anchor_rejected(self):
        p='ftp'
        with self.assertRaisesRegex(ValueError,'R391_START_ANCHOR'):
            self.guest(p,self.template(p).replace('proc = start_process','proc = different'))

    def test_07_missing_main_guard_rejected(self):
        p='smb'
        with self.assertRaisesRegex(ValueError,'R391_MAIN_ANCHOR'):
            self.guest(p,self.template(p).replace('if __name__ == "__main__":','if False:'))

    def test_08_only_individualized_chains(self):
        rows=c.chains(Path('/private'),self.plan)
        self.assertEqual(len(c.inventory(Path('/private'),self.plan)),9)
        for p,(paths,pins) in rows.items():
            self.assertEqual(paths[0].name,'individualized.qcow2')
            self.assertEqual(len(pins),3)
            self.assertNotIn('functional',str(paths))

    def test_09_foreign_unit_rejected(self):
        plan=deepcopy(self.plan);plan['sessions'][0]['unit_id']='OTHER'
        with self.assertRaisesRegex(ValueError,'R391_UNIT'):
            c.chains(Path('/private'),plan)

    def test_10_pci_nested_network_rejected(self):
        good=[{'devices':[{'class_info':{'class':0x0604},'pci_bridge':{'devices':[{'class_info':{'class':0x0100}}]}}]}]
        self.assertTrue(c.no_nic(good)); self.assertFalse(c.no_nic([]))
        good[0]['devices'][0]['pci_bridge']['devices'].append({'class_info':{'class':0x0200}})
        self.assertFalse(c.no_nic(good))

    def test_11_orderly_shutdown(self):
        self.assertFalse(c.orderly([{'event':'SHUTDOWN','data':{'guest':False,'reason':'host-signal'}}]))
        self.assertTrue(c.orderly([{'event':'SHUTDOWN','data':{'guest':True,'reason':'guest-shutdown'}}]))

    def receipt(self,p):
        schema='ARDREC-R381E-GUEST-RECEIPT-v1' if p=='smb' else 'ARDREC-R381D-GUEST-RECEIPT-v1'
        return dict(schema=schema,protocol=p,status='PASS',failures=[],services_stopped=True,
            network_interfaces_expected=['lo'],credential_values_printed_by_runner=False,
            tests=[{'name':x,'passed':True} for x in sorted(n.REQUIRED[p])])

    def test_12_guest_receipt_required_checks(self):
        for p in c.PROTOCOLS:
            r=self.receipt(p)
            self.assertEqual(c.validate_guest(c.seal(r),p),len(n.REQUIRED[p]))
            r['tests'].pop()
            with self.assertRaisesRegex(ValueError,'R391_GUEST_REQUIRED_CHECKS'):
                c.validate_guest(c.seal(r),p)

    def test_13_failed_guest_check_rejected(self):
        r=self.receipt('ssh');r['tests'][0]['passed']=False
        with self.assertRaisesRegex(ValueError,'R391_GUEST_CHECK_FAILED'):
            c.validate_guest(c.seal(r),'ssh')

    def test_14_manifest_replay_and_alteration(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder).resolve();p=root/'file';p.write_bytes(b'x');p.chmod(0o600)
            manifest=c.make_manifest(root);m=root/'SHA256SUMS';m.write_bytes(manifest);m.chmod(0o600)
            c.verify_manifest(root,c.sha(manifest))
            p.write_bytes(b'y')
            with self.assertRaisesRegex(ValueError,'R391_MANIFEST_REPLAY'):
                c.verify_manifest(root,c.sha(manifest))

    def test_15_manifest_rejects_symlink(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder).resolve(); (root/'link').symlink_to('/etc/passwd')
            with self.assertRaisesRegex(ValueError,'R391_MANIFEST_METADATA'):
                c.make_manifest(root)

    def test_16_scope_not_operational(self):
        model={'sha256':'a'*64};rows=[c.seal(dict(protocol=p,boot_id_sha256=str(i+1)*64,dev_fixture_condition='VERDADERO',operational_guard='FALSO',a6='ND',confirmed_rf=None)) for i,p in enumerate(c.PROTOCOLS)]
        preserved=c.seal(dict(schema=c.SCHEMA+'-source-preservation',plan_sha256=self.plan['sha256'],images=9,pins_unchanged=True))
        r=c.report(self.plan,model,rows,'b'*64,preserved)
        self.assertEqual(r['native_a5_reservations'],0);self.assertEqual(r['a6'],'ND');self.assertEqual(r['p8'],'NO-GO');self.assertIsNone(r['confirmed_rf'])
        rows[0]=c.seal(dict(protocol='ssh',boot_id_sha256='1'*64,dev_fixture_condition='VERDADERO',operational_guard='VERDADERO',a6='ND',confirmed_rf=None))
        with self.assertRaisesRegex(ValueError,'R391_REVIEW_SCOPE'):
            c.report(self.plan,model,rows,'b'*64,preserved)


if __name__=='__main__': unittest.main()

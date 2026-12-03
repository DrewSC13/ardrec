"""Headless command contract. No guest, process, socket or protocol is started."""
import os
from pathlib import Path
import unittest
from ardrec.coordination import r391_dev_capture as cap
from ardrec.coordination import r393_smb_successor as successor

class HeadlessTests(unittest.TestCase):
    def args(self, protocol='ssh', folder=None, disk=None, endpoint=None):
        folder=folder or Path('/private')/protocol
        return cap.headless_arguments(folder,disk or folder/'session.qcow2',
                 {'protocol':protocol},endpoint or Path('/tmp/ardrec-r391-contract/qmp.sock'))

    def test_headless_three_protocols(self):
        for protocol in cap.PROTOCOLS:
            with self.subTest(protocol=protocol):
                args=self.args(protocol)
                self.assertEqual(args[0],'/usr/bin/qemu-system-x86_64')
                self.assertEqual(args[args.index('-display')+1],'none')
                self.assertEqual(args.count('-display'),1)
                self.assertNotIn('gtk,gl=off',args)
                self.assertEqual(args[args.index('-name')+1],'ardrec-r391-'+protocol)

    def test_isolation_and_paused_launch(self):
        args=self.args()
        for flag in ('-no-user-config','-nodefaults','-no-reboot','-S'):
            self.assertIn(flag,args)
        for flag in ('-nic','-parallel','-monitor'):
            self.assertEqual(args[args.index(flag)+1],'none')
        self.assertEqual(args[args.index('-qmp')+1],
                         'unix:/tmp/ardrec-r391-contract/qmp.sock,server=on,wait=off')
        self.assertEqual(args[args.index('-drive')+1],
                         'file=/private/ssh/session.qcow2,format=qcow2,if=virtio')
        self.assertEqual(args[args.index('-serial')+1],'file:/private/ssh/serial.log')

    def test_foreign_overlay_rejected(self):
        with self.assertRaisesRegex(ValueError,'R391_HEADLESS_PATH'):
            self.args(disk=Path('/private/ftp/session.qcow2'))

    def test_cross_protocol_rejected(self):
        with self.assertRaisesRegex(ValueError,'R391_HEADLESS_PROTOCOL'):
            self.args(folder=Path('/private/ftp'))

    def test_unsafe_endpoint_rejected(self):
        for endpoint in (Path('/tmp/other.sock'),Path('/tmp/ardrec-r391-foo/qmp.sock,server=off'),Path('qmp.sock')):
            with self.subTest(endpoint=endpoint),self.assertRaisesRegex(ValueError,'R391_HEADLESS_PATH'):
                self.args(endpoint=endpoint)

    def test_environment_does_not_inherit_display(self):
        env=cap.headless_environment()
        self.assertEqual(set(env),{'PATH','HOME','LC_ALL','LANG'})
        self.assertEqual(env['PATH'],'/usr/bin:/bin:/usr/sbin:/sbin')
        self.assertEqual(env['LC_ALL'],'C')

    def test_fresh_execution_requires_original_authorization(self):
        for auth in (None,'CANCELAR',successor.AUTH):
            with self.subTest(auth=auth),self.assertRaisesRegex(ValueError,'R391_AUTHORIZATION_SCOPE'):
                cap.execute(None,None,None,None,None,None,None,authorization=auth)

    def test_replay_cannot_accept_execution_authorization(self):
        with self.assertRaisesRegex(ValueError,'R391_AUTHORIZATION_SCOPE'):
            cap.execute(None,None,None,None,None,None,None,expected='a'*64,authorization=cap.AUTH)

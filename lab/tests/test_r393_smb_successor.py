"""R393 contracts; no QEMU, network or Rust execution in these tests."""
from copy import deepcopy
import unittest
from ardrec.coordination import r393_smb_successor as r
from ardrec.coordination import r389_session_binding as s
from test_r389_session_binding import fixture


def config():
    return b'''[global]\nserver min protocol = SMB3_00\nserver signing = mandatory\nserver smb encrypt = required\ninterfaces = 127.0.0.1\nbind interfaces only = yes\n[read-only]\nread only = yes\nguest ok = no\nserver smb encrypt = required\n'''


class SuccessorTests(unittest.TestCase):
    def setUp(self):
        self.stored=fixture();self.pin=self.stored['sha256']
        self.old=s.build_plan(self.stored,self.pin,'1'*32,['2'*32,'3'*32,'4'*32],['5'*32,'6'*32,'7'*32])
        self.new=s.build_plan(self.stored,self.pin,'8'*32,['9'*32,'a'*32,'b'*32],['c'*32,'d'*32,'e'*32])
    def test_01_fresh_plan(self):
        self.assertEqual(r.verify_successor(self.old,self.new,self.stored,self.pin),self.new)
    def test_02_reused_plan(self):
        with self.assertRaisesRegex(ValueError,'R393_REUSED_TOKEN'):r.verify_successor(self.old,self.old,self.stored,self.pin)
    def test_03_one_reused_session(self):
        other=s.build_plan(self.stored,self.pin,'8'*32,['2'*32,'a'*32,'b'*32],['c'*32,'d'*32,'e'*32])
        with self.assertRaisesRegex(ValueError,'R393_REUSED_TOKEN'):r.verify_successor(self.old,other,self.stored,self.pin)
    def test_04_resealed_identity_drift(self):
        new=deepcopy(self.new);new.pop('sha256');new['sessions'][2]['unit_id']='OTHER';new=s.seal(new)
        with self.assertRaises(ValueError):r.verify_successor(self.old,new,self.stored,self.pin)
    def test_05_correct_socket_binding(self):
        self.assertEqual(len(r.check_hook(b'import socket as _r391_socket\ndef identity():\n return _r391_socket.gethostname()\n')),64)
    def test_06_missing_socket(self):
        with self.assertRaisesRegex(ValueError,'R393_SOCKET_UNBOUND'):r.check_hook(b'import socket as _r391_socket\ndef identity():\n return socket.gethostname()\n')
    def test_07_missing_alias(self):
        with self.assertRaisesRegex(ValueError,'R393_SOCKET_ALIAS_MISSING'):r.check_hook(b'import socket\n')
    def test_08_exact_smb(self):
        result=r.smb_policy(config());self.assertEqual(result['declared_policy_guard'],'VERDADERO');self.assertEqual(len(result['checks']),8);self.assertFalse(result['runtime_policy_independently_attested'])
    def test_09_negative_smb(self):
        self.assertEqual(r.smb_policy(config().replace(b'guest ok = no',b'guest ok = yes'))['declared_policy_guard'],'FALSO')
    def test_10_duplicate_smb(self):
        self.assertEqual(r.smb_policy(config()+b'guest ok = no\n')['declared_policy_guard'],'ND')
    def test_11_include_smb(self):
        self.assertEqual(r.smb_policy(config()+b'include = /not/read\n')['declared_policy_guard'],'ND')
    def test_12_authorization_before_effects(self):
        with self.assertRaisesRegex(ValueError,'R393_EXPLICIT_NEW_AUTHORIZATION_REQUIRED'):
            r.execute(None,None,None,None,None,None,None,None,None,None,'wrong')

if __name__=='__main__':unittest.main()

import unittest, hashlib
from ardrec.experiments.r412_static_controls import inspect_main, evaluate_main

class ParserTests(unittest.TestCase):
    def test_ssh_global(self):
        x=inspect_main('SSH',b'PermitRootLogin no\nPermitEmptyPasswords no\nUsePAM yes\n')
        self.assertEqual([r['declared'] for r in x['checks']],[True,True,True])
    def test_ssh_match(self):
        x=inspect_main('SSH',b'PermitRootLogin no\nMatch User demo\n PermitRootLogin yes\n')
        self.assertTrue(x['checks'][0]['declared']);self.assertIn('CONDITIONAL_SECTION_NOT_EVALUATED',x['limitations']);self.assertFalse(x['effective_configuration_attested'])
    def test_ssh_include(self):
        x=inspect_main('SSH',b'Include /etc/ssh/sshd_config.d/*.conf\n')
        self.assertTrue(all(r['declared'] is None for r in x['checks']))
    def test_ftp_explicit(self):
        x=inspect_main('FTP',b'ssl_enable=YES\nanonymous_enable=NO\nforce_local_logins_ssl=YES\nforce_local_data_ssl=YES\n')
        self.assertTrue(all(r['declared'] is True for r in x['checks']))
    def test_duplicate(self):
        x=inspect_main('FTP',b'ssl_enable=YES\nssl_enable=NO\n')
        self.assertIsNone(x['checks'][0]['declared'])
    def test_missing(self):
        self.assertTrue(all(r['declared'] is None for r in inspect_main('FTP',b'# no declarations\n')['checks']))
    def test_ftp_space(self):
        self.assertIsNone(inspect_main('FTP',b'ssl_enable= YES\n')['checks'][0]['declared'])
    def test_smb_global(self):
        x=inspect_main('SMB',b'[global]\nserver min protocol = SMB2\nserver signing = mandatory\nmap to guest = Never\n[share]\nserver signing = disabled\n')
        self.assertTrue(all(r['declared'] is True for r in x['checks']))
    def test_smb_legacy(self):
        self.assertIs(inspect_main('SMB',b'[global]\nserver min protocol = NT1\n')['checks'][0]['declared'],False)
    def test_unknown(self):
        self.assertIsNone(inspect_main('SSH',b'PermitRootLogin nonsense\n')['checks'][0]['declared'])
    def test_scope(self):
        raw=b'[global]\ninclude = /etc/samba/other.conf\n';x=inspect_main('SMB',raw)
        self.assertEqual(x['main_file_sha256'],hashlib.sha256(raw).hexdigest());self.assertIn('EXTERNAL_OR_INHERITED_CONFIGURATION_NOT_EVALUATED',x['limitations']);self.assertFalse(x['effective_configuration_attested'])
    def test_control(self):
        with self.assertRaises(ValueError):inspect_main('FTP',b'\x00')
    def test_unparsed(self):
        self.assertIsNone(inspect_main('SSH',b'PermitRootLogin no\ninvalid\n')['checks'][0]['declared'])

class NativeTests(unittest.TestCase):
    def test_a1_nd(self):
        x=evaluate_main('FTP',b'ssl_enable=YES\n');self.assertEqual(x['a1_all_declarations'],'ND');self.assertEqual(x['a1_effective_controls'],'ND');self.assertIsNone(x['probability_ordinal'])
    def test_a1_false(self):
        x=evaluate_main('FTP',b'ssl_enable=NO\n');self.assertEqual(x['a1_all_declarations'],'FALSO')
    def test_a1_true(self):
        x=evaluate_main('SSH',b'PermitRootLogin no\nPermitEmptyPasswords no\nUsePAM yes\n');self.assertEqual(x['a1_all_declarations'],'VERDADERO');self.assertEqual(x['a1_effective_controls'],'ND')
if __name__=='__main__':unittest.main()

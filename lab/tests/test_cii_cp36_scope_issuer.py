"""MODEL only, disposable encrypted keys, genuine Ed25519 and C7/C12."""
from datetime import datetime, timedelta, timezone
from pathlib import Path
import subprocess
import tempfile
import unittest

from ardrec.coordination import cp36_scope_issuer as issuer
from ardrec.coordination import d05c_scope_contract as c
from ardrec.coordination import r146_independent_install as crypto
from ardrec.coordination import native_dev_event_journal as journal
from test_cii_d05c_scope_contract import fixture


class ScopeIssuerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp=tempfile.TemporaryDirectory();cls.addClassCleanup(cls.temp.cleanup)
        cls.keys=Path(cls.temp.name)/'keys';cls.keys.mkdir(mode=0o700)
        cls.password=b'model-only-passphrase'
        trust={'schema':c.SCHEMA+'-trust'}
        for role in ('approval','revocation'):
            key=cls.keys/(role+'.pem')
            subprocess.run(['/usr/bin/openssl','genpkey','-algorithm','ED25519','-aes-256-cbc','-pass','stdin','-out',str(key)],input=cls.password+b'\n',check=True,capture_output=True)
            key.chmod(0o600)
            public=subprocess.run(['/usr/bin/openssl','pkey','-in',str(key),'-passin','stdin','-pubout'],input=cls.password+b'\n',check=True,capture_output=True).stdout.decode('ascii')
            trust[role+'_signer']={'key_id':'model-'+role,'public_key_pem':public}
        cls.trust=trust;cls.trust_raw=crypto.canonical(trust)
        cls.contract=c.bind(**fixture())

    def setUp(self):
        self.directory=tempfile.TemporaryDirectory();self.addCleanup(self.directory.cleanup)
        self.root=Path(self.directory.name)/'scope';self.now=datetime(2026,12,9,12,0,10,tzinfo=timezone.utc)
        self.host={'head':'a'*40,'tree':'b'*40,'boot_id':'12345678-1234-1234-1234-123456789abc','operator_id':'model'}
        self.signer=issuer.EncryptedSigner(self.keys,self.trust,self.password);self.addCleanup(self.signer.close)
        self.broker=issuer.ScopeIssuer(self.contract,self.contract['sha256'],self.trust_raw,crypto.sha(self.trust_raw),self.host,self.signer,clock=lambda:self.now)

    def issue(self,protocol='ssh'):
        return self.broker.issue(self.root,protocol,self.broker.approval())

    def tick(self,seconds=10): self.now+=timedelta(seconds=seconds)

    def test_all_three_native_case_bindings(self):
        approval=self.broker.approval()
        for p in c.PROTOCOLS:
            root=self.root.parent/p
            report=self.broker.issue(root,p,approval)
            current=self.broker.current(root,p,report['head_sha256'])
            self.assertTrue(current['document_signatures_verified']);self.assertEqual(current['granted_observations'],0)
            self.assertFalse(current['dispatch_allowed']);self.assertEqual(current['decision']['combined_guard'],'FALSO')

    def test_renewal_is_native_chain_extension(self):
        first=self.issue();self.tick();second=self.broker.advance(self.root,'ssh',first['head_sha256'])
        self.assertEqual(second['prefix_sha256'],first['head_sha256']);self.assertEqual(second['entries'],2)
        self.assertTrue(self.broker.current(self.root,'ssh',second['head_sha256'])['document_revocation_verified'])

    def test_terminal_revocation(self):
        first=self.issue();self.tick();last=self.broker.advance(self.root,'ssh',first['head_sha256'],revoke=True)
        self.assertTrue(last['revoked']);self.tick()
        with self.assertRaisesRegex(ValueError,'TERMINAL'):self.broker.current(self.root,'ssh',last['head_sha256'])
        with self.assertRaisesRegex(ValueError,'TERMINAL'):self.broker.advance(self.root,'ssh',last['head_sha256'])

    def test_stale_current_is_refused(self):
        first=self.issue();self.tick(31)
        with self.assertRaisesRegex(ValueError,'REVOCATION_WINDOW'):self.broker.current(self.root,'ssh',first['head_sha256'])

    def test_expired_scope_cannot_renew(self):
        first=self.issue();self.tick(601)
        with self.assertRaisesRegex(ValueError,'SCOPE_EXPIRED'):self.broker.advance(self.root,'ssh',first['head_sha256'])

    def test_old_external_head_rejected(self):
        first=self.issue();self.tick();self.broker.advance(self.root,'ssh',first['head_sha256'])
        with self.assertRaisesRegex(ValueError,'EXTERNAL_HEAD_PIN'):self.broker.current(self.root,'ssh',first['head_sha256'])

    def test_wrong_case_rejected(self):
        first=self.issue()
        with self.assertRaisesRegex(ValueError,'CHAIN_PREFIX'):self.broker.current(self.root,'ftp',first['head_sha256'])

    def test_no_reissue(self):
        self.issue()
        with self.assertRaises(FileExistsError):self.issue()

    def test_wrong_passphrase(self):
        other=issuer.EncryptedSigner(self.keys,self.trust,b'incorrect-model');self.addCleanup(other.close)
        with self.assertRaisesRegex(ValueError,'SIGNING_FAILED'):other('approval','approval',{'a':1})

    def test_signature_role_rejected(self):
        with self.assertRaisesRegex(ValueError,'SIGN_ROLE'):self.signer('approval','revocation',{})

    def test_closed_signer_refused(self):
        self.signer.close()
        with self.assertRaisesRegex(ValueError,'SIGN_ROLE'):self.broker.approval()

    def test_tampered_snapshot_rejected(self):
        first=self.issue();file=self.root/'revocations-0001.json';obj=journal.parse(file.read_bytes());obj['receipt']['dispatch_allowed']=True;file.write_bytes(journal.canonical(obj))
        with self.assertRaisesRegex(ValueError,'CHAIN_RECEIPT'):self.broker.current(self.root,'ssh',first['head_sha256'])

    def test_clock_rollback_refused(self):
        first=self.issue();self.tick(-1)
        with self.assertRaisesRegex(ValueError,'SCOPE_EXPIRED'):self.broker.advance(self.root,'ssh',first['head_sha256'])

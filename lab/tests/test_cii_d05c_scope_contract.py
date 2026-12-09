"""MODEL only: disposable Ed25519 keys, no host authority, network or A5."""
import base64
from copy import deepcopy
from datetime import datetime, timezone
from pathlib import Path
import subprocess
import tempfile
import unittest

from ardrec.analytics.exact_preview import canonical, digest
from ardrec.coordination import d05c_scope_contract as c
from ardrec.coordination import d05c_typed_successor as typed
from ardrec.coordination import r146_independent_install as crypto
from test_cii_d05c_typed_successor import model


def seal(body):
    return {**body, 'sha256':digest(body)}


def fixture():
    kwargs,_ = model()
    docs,pins,profiles,_,_,view = typed.build(**kwargs)
    reviews = {p:seal({'identity':v['context'], 'profile_material_sha256':v['materials']['profile']['sha256'],
                       'parameters_sha256':v['materials']['parameters']['sha256'],
                       **dict.fromkeys(('operational_dispatch','authorization_verified','effective_parameters_accredited','runtime_binary_identity_verified','native_a5_reserved'),False)}) for p,v in profiles.items()}
    predecessor = canonical(seal({'operational_authority':False,'dispatch_allowed':False,'p8':'NO-GO','granted_observations':0,
             'planned_ceiling_per_service':1,'planned_total_ceiling':3,'maximum_authorization_window_seconds':600,
             'maximum_revocation_age_seconds':30,'scope':dict(c.SCOPE)}))
    return dict(view=view,catalog=docs['catalog'],profiles=profiles,reviews=reviews,predecessor_raw=predecessor,
                predecessor_pin=crypto.sha(predecessor),pins=pins,view_pin=view['sha256'])


class D05CScopeContractTests(unittest.TestCase):
    def setUp(self):
        self.kw = fixture()
        self.contract = c.bind(**self.kw)
        self.temp = tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.signers = {}
        for role in ('approval','revocation'):
            key=self.root/(role+'.pem')
            subprocess.run(['/usr/bin/openssl','genpkey','-algorithm','ED25519','-out',str(key)],check=True,capture_output=True)
            public=subprocess.check_output(['/usr/bin/openssl','pkey','-in',str(key),'-pubout']).decode('ascii')
            self.signers[role]={'key_id':'model-'+role,'public_key_pem':public}
        self.host={'head':'a'*40,'tree':'b'*40,'boot_id':'12345678-1234-1234-1234-123456789abc','operator_id':'model'}
        self.now=datetime(2026,12,9,12,0,10,tzinfo=timezone.utc)

    def sign(self, role, domain, statement):
        message=self.root/'message.bin'; message.write_bytes((c.SCHEMA+'-'+domain+'\0').encode('ascii')+crypto.canonical(statement))
        sig=subprocess.check_output(['/usr/bin/openssl','pkeyutl','-sign','-rawin','-inkey',str(self.root/(role+'.pem')),'-in',str(message)])
        return crypto.canonical({'statement':statement,'signer_key_id':self.signers[role]['key_id'],'signature_b64':base64.b64encode(sig).decode('ascii')})

    def signed(self, *, scope_changes=None, rev_changes=None, same_role=False):
        trust=crypto.canonical({'schema':c.SCHEMA+'-trust','approval_signer':self.signers['approval'],
                                'revocation_signer':self.signers['approval' if same_role else 'revocation']})
        context={'contract_sha256':self.contract['sha256'],**self.host,'trust_raw_sha256':crypto.sha(trust),
                 'custody_mode':'SINGLE_HUMAN_OPERATOR','human_independence_claimed':False}
        approval=self.sign('approval','approval',{'schema':c.SCHEMA+'-approval',**context,'decision':'REVIEWED_SCOPE_ONLY'})
        claim={'schema':c.SCHEMA+'-scope',**context,'approval_raw_sha256':crypto.sha(approval),'case':self.contract['services'][0],
               'scope':dict(c.SCOPE),'valid_from':'2026-12-09T12:00:00Z','valid_until':'2026-12-09T12:05:00Z'}
        claim.update(scope_changes or {})
        scope=self.sign('approval','scope',claim)
        claim={'schema':c.SCHEMA+'-revocation',**context,'scope_raw_sha256':crypto.sha(scope),'revoked':False,
               'issued_at':'2026-12-09T12:00:05Z','valid_until':'2026-12-09T12:00:30Z'}
        claim.update(rev_changes or {})
        rev=self.sign('revocation','revocation',claim)
        args={'contract':self.contract,'expected_contract_pin':self.contract['sha256'],'protocol':'ssh','now':self.now,**self.host}
        for name, raw in [('trust',trust),('approval',approval),('scope',scope),('revocation',rev)]:
            args[name+'_raw']=raw; args[name+'_pin']=crypto.sha(raw)
        return args

    def test_native_contract(self):
        self.assertEqual(len(self.contract['services']),3)
        self.assertFalse(self.contract['dispatch_allowed'])
        self.assertEqual(self.contract['granted_observations'],0)

    def test_material_crossing(self):
        self.kw['profiles']['ssh']['materials']=deepcopy(self.kw['profiles']['ftp']['materials'])
        with self.assertRaisesRegex(ValueError,'MATERIAL'): c.bind(**self.kw)

    def test_predecessor_drift(self):
        self.kw['predecessor_raw']+=b' '
        with self.assertRaisesRegex(ValueError,'RAW_PIN'): c.bind(**self.kw)

    def test_valid_documentary_signatures(self):
        result=c.review_signed(**self.signed())
        self.assertTrue(result['document_signatures_verified'])
        self.assertEqual(result['decision']['combined_guard'],'FALSO')
        self.assertFalse(result['dispatch_allowed'])
        self.assertEqual(result['native_a5_reserved'],0)

    def test_cross_case(self):
        with self.assertRaisesRegex(ValueError,'SCOPE_BINDING'): c.review_signed(**self.signed(scope_changes={'case':self.contract['services'][1]}))

    def test_expired(self):
        args=self.signed(); args['now']=datetime(2026,12,9,12,5,0,tzinfo=timezone.utc)
        with self.assertRaisesRegex(ValueError,'WINDOW'): c.review_signed(**args)

    def test_revoked(self):
        with self.assertRaisesRegex(ValueError,'REVOKED_OR_UNBOUND'): c.review_signed(**self.signed(rev_changes={'revoked':True}))

    def test_stale_revocation(self):
        args=self.signed(); args['now']=datetime(2026,12,9,12,0,31,tzinfo=timezone.utc)
        with self.assertRaisesRegex(ValueError,'REVOCATION_WINDOW'): c.review_signed(**args)

    def test_same_role(self):
        with self.assertRaisesRegex(ValueError,'ROLE_SEPARATION'): c.review_signed(**self.signed(same_role=True))

    def test_signature_tamper(self):
        args=self.signed(); envelope=crypto.parse(args['scope_raw']); sig=bytearray(base64.b64decode(envelope['signature_b64'])); sig[0]^=1
        envelope['signature_b64']=base64.b64encode(sig).decode('ascii'); args['scope_raw']=crypto.canonical(envelope); args['scope_pin']=crypto.sha(args['scope_raw'])
        with self.assertRaisesRegex(ValueError,'INVALID_ED25519_SIGNATURE'): c.review_signed(**args)

    def test_scope_expansion(self):
        with self.assertRaisesRegex(ValueError,'SCOPE_BINDING'): c.review_signed(**self.signed(scope_changes={'scope':{**c.SCOPE,'remote_writes':True}}))

    def test_missing_input(self):
        args=self.signed(); args['approval_raw']=b''
        with self.assertRaisesRegex(ValueError,'SIGNED_RAW_PIN'): c.review_signed(**args)

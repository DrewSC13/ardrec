"""Ephemeral test keys, exact signed scope, no operational authority or service."""
from copy import deepcopy
from datetime import datetime, timedelta, timezone
import base64
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import time
import unittest

from ardrec.coordination import dev_case_scope as scope


class CaseScopeTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory(prefix='ardrec-cii-scope-fixture-')
        self.addCleanup(tmp.cleanup); self.root = Path(tmp.name)
        self.keys = []
        signers = []
        for role in ('authorization','revocation'):
            path=self.root/(role+'.pem')
            subprocess.run(('/usr/bin/openssl','genpkey','-algorithm','ED25519','-out',str(path)),
                           check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
            path.chmod(0o600)
            public=subprocess.check_output(('/usr/bin/openssl','pkey','-in',str(path),'-pubout'))
            signers.append({'key_id':scope.sha(public)[:24],'public_key_pem':public.decode('ascii')})
            self.keys.append(path)
        self.signers=signers
        self.now=datetime(2026,12,7,12,0,10,tzinfo=timezone.utc); self.mono=10_000_000_000
        self.ctx={'identity':{'record_id':'REC','execution_id':'EXEC','configuration_sha256':'1'*64,
             'service_scenario_id':'S01','derived_case_id':'SSH-T06-S01-01','condition_id':'COND-S01','attempt_id':'ATT-1'},
             'source_head':'a'*40,'source_tree':'b'*40,'native_head_sha256':'c'*64,
             'operator_id':'fixture-operator','operator_uid':1000,'boot_id':'12345678-1234-1234-1234-123456789abc',
             'supervisor_pid':101,'supervisor_start_ticks':100,'profile_id':'SSH-T06-BASE',
             'request_sha256':'2'*64,'profile_material_sha256':'3'*64,'parameters_sha256':'4'*64,'executable_sha256':'5'*64,
             'material_references':{name:scope.sha(name.encode()) for name in
                 ('authorization_ref','target_ref','session_ref','resource_ref','fixture_digest_ref')}}
        self.set_documents()

    def sign(self,role,statement,schema):
        message=self.root/'fixture-message';message.write_bytes((schema+'\x00').encode('ascii')+scope.canonical(statement))
        sig=subprocess.check_output(('/usr/bin/openssl','pkeyutl','-sign','-inkey',str(self.keys[role]),'-rawin','-in',str(message)))
        return scope.canonical({'statement':statement,'signer_key_id':self.signers[role]['key_id'],
                                'signature_b64':base64.b64encode(sig).decode('ascii')})

    def stamp(self,value):
        return value.strftime('%Y-%m-%dT%H:%M:%SZ')

    def set_documents(self):
        ctx=self.ctx;now=self.now
        self.trust={'schema':scope.TRUST,'scope':scope.SCOPE,'operator_id':ctx['operator_id'],
            'operator_uid':ctx['operator_uid'],'human_operators':1,'independent_authority':False,
            'authorization_signer':self.signers[0],'revocation_signer':self.signers[1]}
        self.trust_raw=scope.canonical(self.trust)
        self.auth={'schema':scope.AUTHORIZATION,'scope':scope.SCOPE,'trust_sha256':scope.sha(self.trust_raw),
            'authorization_id':'a'*32,'context':deepcopy(ctx),'valid_from':self.stamp(now-timedelta(seconds=5)),
            'valid_until':self.stamp(now+timedelta(seconds=35)),'issued_ns':self.mono-5_000_000_000,
            'expires_ns':self.mono+35_000_000_000,'maximum_attempts':1,'read_only':True,'dispatch_allowed':False,'p8':'NO-GO'}
        self.refresh_auth()

    def refresh_auth(self):
        self.auth_raw=self.sign(0,self.auth,scope.AUTHORIZATION)
        self.rev_raws=[];self.append_rev()

    def append_rev(self,*,revoked=False,changes=None):
        stmt={'schema':scope.REVOCATION,'scope':scope.SCOPE,'trust_sha256':scope.sha(self.trust_raw),
            'authorization_sha256':scope.sha(self.auth_raw),'sequence':len(self.rev_raws)+1,
            'previous_sha256':scope.sha(self.rev_raws[-1]) if self.rev_raws else None,
            'issued_at':self.stamp(self.now),'valid_until':self.stamp(self.now+timedelta(seconds=20)),
            'revoked':revoked}
        stmt.update(changes or {})
        self.rev_raws.append(self.sign(1,stmt,scope.REVOCATION))

    def inputs(self):
        return dict(trust_raw=self.trust_raw,authorization_raw=self.auth_raw,revocation_raws=list(self.rev_raws),
            expected_trust_sha256=scope.sha(self.trust_raw),expected_authorization_sha256=scope.sha(self.auth_raw),
            expected_revocation_sha256=scope.sha(self.rev_raws[-1]))

    def review(self,**overrides):
        return scope.review(**(self.inputs()|dict(context=self.ctx,now=self.now,monotonic_ns=self.mono)|overrides))

    def test_exact_signed_scope(self):
        self.append_rev();r=self.review()
        self.assertTrue(r['signed_scope_matches']); self.assertEqual(r['revocation_sequence'],2)
        self.assertEqual(r['sha256'],scope.sha(scope.canonical({k:v for k,v in r.items() if k!='sha256'})))
        for flag in ('trust_root_accredited','current_revocation_source_accredited','operational_authorization_verified',
                     'actual_case_execution_accredited','technical_truth_accredited','operational_dispatch'):
            self.assertFalse(r[flag])
        self.assertIsNone(r['confirmed_rf'])

    def test_crossed_native_and_material_context(self):
        for name,value in [('request_sha256','0'*64),('native_head_sha256','0'*64),('parameters_sha256','0'*64),
                           ('supervisor_pid',102),('source_tree','0'*40)]:
            with self.subTest(name=name),self.assertRaisesRegex(ValueError,'AUTHORIZATION_SCOPE'):
                self.review(context=self.ctx|{name:value})
        ctx=deepcopy(self.ctx);ctx['material_references']['target_ref']='0'*64
        with self.assertRaisesRegex(ValueError,'AUTHORIZATION_SCOPE'):self.review(context=ctx)

    def test_scope_escalation_and_other_contract(self):
        old=deepcopy(self.auth)
        for changes in ({'dispatch_allowed':True},{'maximum_attempts':2},{'read_only':False},
                        {'scope':'STAGE_B4_B9_SOURCE_CANDIDATES'},{'p8':'GO'}):
            self.auth=old|changes;self.refresh_auth()
            with self.subTest(changes=changes),self.assertRaisesRegex(ValueError,'AUTHORIZATION_SCOPE'):self.review()

    def test_wrong_pin_and_signature(self):
        with self.assertRaisesRegex(ValueError,'DOCUMENT_PIN'):self.review(expected_trust_sha256='0'*64)
        import json
        doc=json.loads(self.auth_raw);doc['signature_b64']=base64.b64encode(b'\x00'*64).decode()
        raw=scope.canonical(doc)
        with self.assertRaisesRegex(ValueError,'INVALID_ED25519_SIGNATURE'):
            self.review(authorization_raw=raw,expected_authorization_sha256=scope.sha(raw))

    def test_revocation_chain_rollback_and_terminal(self):
        self.append_rev();head=scope.sha(self.rev_raws[-1])
        with self.assertRaisesRegex(ValueError,'REVOCATION_HEAD'):
            self.review(revocation_raws=self.rev_raws[:1],expected_revocation_sha256=head)
        self.append_rev(revoked=True)
        with self.assertRaisesRegex(ValueError,'REVOKED'):self.review()
        self.append_rev()
        with self.assertRaisesRegex(ValueError,'REVOCATION_LINK'):self.review()

    def test_revocation_chain_gap_and_stale(self):
        with self.assertRaisesRegex(ValueError,'REVOCATION_STALE'):
            self.review(now=self.now+timedelta(seconds=21))
        self.append_rev(changes={'previous_sha256':'0'*64})
        with self.assertRaisesRegex(ValueError,'REVOCATION_LINK'):self.review()

    def test_utc_monotonic_and_signer_separation(self):
        with self.assertRaisesRegex(ValueError,'AUTHORIZATION_WINDOW'):
            self.review(now=self.now+timedelta(seconds=36))
        with self.assertRaisesRegex(ValueError,'MONOTONIC_WINDOW'):
            self.review(monotonic_ns=self.auth['expires_ns'])
        trust=scope.canonical(self.trust|{'revocation_signer':self.signers[0]})
        with self.assertRaisesRegex(ValueError,'SIGNER_SEPARATION'):
            self.review(trust_raw=trust,expected_trust_sha256=scope.sha(trust))

"""Actual Ed25519 verification of DEV source envelopes, without authority."""
from copy import deepcopy
from datetime import datetime, timezone
from hashlib import sha256
import unittest
from unittest.mock import patch
from ardrec.analytics.exact_preview import digest
from ardrec.coordination import native_admission as a, native_risk_integration as risk
from ardrec.coordination import r189_single_operator_authority as keys
import test_al06_candidate_contract as fixtures


class AttestedCandidateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.private, pub = keys.generate_keypair()
        cls.rev_private, rev_pub = keys.generate_keypair()
        cls.signers = [dict(key_id=sha256(p).hexdigest()[:24],public_key_pem=p.decode('ascii'))
                       for p in (pub,rev_pub)]

    def setUp(self):
        fixture = fixtures.CandidateContractTests(); fixture.setUp()
        self.review, self.assessment = fixture.review, fixture.source
        self.trust = {'schema':a.ATTESTED_TRUST,'scope':a.ATTESTED_SCOPE,
            'assessment_signer':deepcopy(self.signers[0]),'revocation_signer':deepcopy(self.signers[1]),
            'max_age_seconds':60,'max_revocation_age_seconds':30}
        self.now = datetime(2026,12,6,12,0,10,tzinfo=timezone.utc)
        self.statement = {'schema':a.ATTESTED_SOURCE,'scope':a.ATTESTED_SCOPE,
            'trust_sha256':digest(self.trust),'assessment':self.assessment,
            'assessment_sha256':digest(self.assessment),'observed_at':'2026-12-06T12:00:00Z',
            'valid_until':'2026-12-06T12:01:00Z'}
        self.seal()

    def seal(self):
        self.statement['trust_sha256']=digest(self.trust)
        self.statement['assessment_sha256']=digest(self.assessment)
        self.source=keys.sign(self.private,(a.ATTESTED_SOURCE+'\x00').encode(),self.statement)
        self.rev_statement={'schema':a.ATTESTED_REVOCATION,'scope':a.ATTESTED_SCOPE,
            'trust_sha256':digest(self.trust),'source_sha256':digest(self.source),
            'issued_at':'2026-12-06T12:00:05Z','valid_until':'2026-12-06T12:00:35Z','revoked':False}
        self.seal_rev()

    def seal_rev(self):
        self.revocation=keys.sign(self.rev_private,(a.ATTESTED_REVOCATION+'\x00').encode(),self.rev_statement)

    def args(self):
        return dict(lifecycle_kwargs={},expected_lifecycle_sha256='f'*64,
            expected_review_sha256=self.review['sha256'],trust=self.trust,expected_trust_sha256=digest(self.trust),
            source=self.source,expected_source_sha256=digest(self.source),revocation=self.revocation,
            expected_revocation_sha256=digest(self.revocation),now=self.now)

    def evaluate(self):
        with patch.object(risk,'build',return_value=self.review):
            return a.evaluate_attested_candidate('fixture',**self.args())

    def test_signed_source_exact_model_and_no_authority(self):
        r=self.evaluate()
        self.assertTrue(r['signatures_verified']); self.assertTrue(r['dev_clock_window_verified'])
        self.assertEqual(r['candidate']['services'][0]['model']['analysis']['accumulated_evidence'],'3/4')
        for key in ('trust_root_accredited','physical_origin_accredited','physical_freshness_accredited',
                    'technical_truth_accredited','operational_dispatch'):
            self.assertIs(r[key],False)
        self.assertIsNone(r['confirmed_rf']); self.assertIsNone(r['published_generation'])

    def test_tampered_signature_even_rehashed(self):
        s=self.source['signature_b64'];self.source['signature_b64']=('A' if s[0]!='A' else 'B')+s[1:]
        with self.assertRaisesRegex(ValueError,'SIGNATURE'):self.evaluate()

    def test_expired_source(self):
        self.now=datetime(2026,12,6,12,1,tzinfo=timezone.utc)
        with self.assertRaisesRegex(ValueError,'SOURCE_NOT_CURRENT'):self.evaluate()

    def test_expired_revocation(self):
        self.now=datetime(2026,12,6,12,0,35,tzinfo=timezone.utc)
        with self.assertRaisesRegex(ValueError,'REVOCATION_NOT_CURRENT'):self.evaluate()

    def test_revoked_or_wrong_source(self):
        for field,value in (('revoked',True),('source_sha256','0'*64)):
            with self.subTest(field=field):
                self.seal();self.rev_statement[field]=value;self.seal_rev()
                with self.assertRaisesRegex(ValueError,'REVOCATION_SCOPE_OR_REVOKED'):self.evaluate()

    def test_trust_and_source_scope_never_promoted(self):
        self.trust['scope']='AL07';self.seal()
        with self.assertRaisesRegex(ValueError,'TRUST_SCOPE'):self.evaluate()
        self.trust['scope']=a.ATTESTED_SCOPE;self.statement['scope']='AL07';self.seal()
        with self.assertRaisesRegex(ValueError,'SOURCE_SCOPE'):self.evaluate()

    def test_wrong_context_even_signed(self):
        self.assessment['generation']=3;self.seal()
        with self.assertRaisesRegex(ValueError,'CANDIDATE_CONTEXT'):self.evaluate()

    def test_wrong_external_pin(self):
        args=self.args();args['expected_source_sha256']='0'*64
        with self.assertRaisesRegex(ValueError,'ATTESTED_PIN'):
            a.evaluate_attested_candidate('fixture',**args)

    def test_key_separation_and_clock(self):
        self.trust['revocation_signer']=deepcopy(self.trust['assessment_signer']);self.seal()
        with self.assertRaisesRegex(ValueError,'KEY_SEPARATION'):self.evaluate()
        self.trust['revocation_signer']=deepcopy(self.signers[1]);self.seal();self.now=self.now.replace(tzinfo=None)
        with self.assertRaisesRegex(ValueError,'CLOCK'):self.evaluate()

    def test_replay_rejects_promotion(self):
        r=self.evaluate()
        with patch.object(risk,'build',return_value=self.review):
            self.assertTrue(a.verify_attested_candidate(r,r['sha256'],'fixture',**self.args()))
            r['confirmed_rf']='1';r.pop('sha256');r['sha256']=digest(r)
            with self.assertRaisesRegex(ValueError,'ATTESTED_REPLAY'):
                a.verify_attested_candidate(r,r['sha256'],'fixture',**self.args())

    def test_signed_source_native_receipt_replay(self):
        from test_al06_read_lifecycle import ReadLifecycleTests
        from ardrec.evidence import native_evidence_lifecycle as lifecycle
        fixture=ReadLifecycleTests(); self.addCleanup(fixture.doCleanups)
        f,_,kw=fixture.prepare(); before=f.tree()
        life=lifecycle.build(f.path,**kw)
        native_args=dict(lifecycle_kwargs=kw,expected_lifecycle_sha256=life['sha256'])
        self.review=risk.build(f.path,**native_args)
        unit=next(u for u in self.review['services'] if u['service_scenario_id']=='S01')
        selected=[c for c in unit['documentary_conditions'] if c['decision']=='DOCUMENTARY_SELECTED']
        self.assertEqual(len(selected),1)
        self.assessment=fixtures.assessment(self.review,[fixtures.observation('S01',selected[0])])
        self.statement['assessment']=self.assessment; self.seal()
        args=self.args(); args.update(native_args)
        result=a.evaluate_attested_candidate(f.path,**args)
        service=next(u for u in result['candidate']['services'] if u['service_scenario_id']=='S01')
        self.assertEqual(service['conditions'][0]['model_contribution'],'3/4')
        self.assertIsNone(result['confirmed_rf']); self.assertEqual(f.tree(),before)

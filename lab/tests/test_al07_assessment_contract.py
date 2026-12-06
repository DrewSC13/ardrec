"""AL-07 contract producer: local retained fixture material only, never dispatch."""
from copy import deepcopy
import unittest
from unittest.mock import patch
from datetime import datetime, timezone
from hashlib import sha256

from ardrec.analytics.exact_preview import digest
from ardrec.coordination import al07_assessment_contract as producer
from ardrec.coordination import native_admission as admission, native_risk_integration as risk
from ardrec.coordination import native_family_material as reads
from ardrec.coordination import r189_single_operator_authority as keys
from ardrec.evidence import native_evidence_provenance as provenance
import test_al06_candidate_contract as fixtures


def policy_for(review, source, catalog, *, dimensions=None):
    entries = []
    by = {r['attempt_id']: r for r in source['attempts']}
    _, bindings = provenance.validate_catalog(catalog, digest(catalog))
    for u in review['services']:
        for c in u['documentary_conditions']:
            if c['decision'] != 'DOCUMENTARY_SELECTED':
                continue
            r = next(r for r in c['revisions'] if r['revision_sha256'] == c['active_documentary_revision'])
            if 'read_sufficiency' not in r:
                continue
            read = r['read_sufficiency']; sid = u['service_scenario_id']; case = r['derived_case_id']
            b = bindings[(sid, case)]
            entries.append({'service_scenario_id':sid, 'condition_id':c['condition_id'],
                'derived_case_id':case, 'family_id':r['family_id'],
                'reference_sha256':read['observed_content_sha256'], 'reference_byte_count':read['observed_byte_count'],
                'profile_reference':b['profile_reference'], 'declared_parameters_reference':b['parameters_reference'],
                'effective_parameters_reference':by[r['attempt_id']]['effective_parameters_reference'],
                'positive_dimensions':[3,3,4,4] if dimensions is None else dimensions})
    return {'schema':producer.POLICY, 'scope':producer.SCOPE,
        **{k:review[k] for k in producer.CONTEXT}, 'catalog_sha256':digest(catalog), 'entries':entries}


class AssessmentContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.private, public = keys.generate_keypair()
        cls.rev_private, rev_public = keys.generate_keypair()
        cls.signers = [{'key_id':sha256(p).hexdigest()[:24], 'public_key_pem':p.decode('ascii')}
                       for p in (public, rev_public)]

    def setUp(self):
        f = fixtures.CandidateContractTests(); f.setUp()
        self.review, self.condition = f.review, f.condition
        self.review['p8'] = 'NO-GO'
        self.r = self.condition['revisions'][0]
        self.catalog = {'schema':provenance.CATALOG_SCHEMA, **{k:self.review[k] for k in
            ('record_id','execution_id','configuration_sha256')}, 'bindings':[{'service_scenario_id':'S01',
            'derived_case_id':'SSH-T06-CASE', 'condition_id':'C1','profile_reference':'PROFILE',
            'parameters_reference':'sha256:'+'a'*64}]}
        self.b = self.catalog['bindings'][0]
        self.r.update(derived_case_id=self.b['derived_case_id'], family_id='SSH-T06', condition_id='C1')
        self.read = {**{k:self.r[k] for k in ('attempt_id','request_sha256','derived_case_id','condition_id',
                 'family_id','report_sha256','incorporation_generation')}, 'protocol':'ssh',
                 'technical_sufficient':False,'physical_vigencia':'ND','a9_numeric_publication':'DENIED',
                 'content_sufficiency':'CORROBORATED_DOCUMENTARY_CONTENT','reference_comparison':'MATCH',
                 'digest_record_comparison':'CONSISTENT','transfer_record_comparison':'NOT_APPLICABLE',
                 'content_and_parameter_material_complete':True,'parameter_pair_bytes_verified':True,
                 'observed_content_sha256':'b'*64,'observed_byte_count':12,'read_reference':'sha256:'+'b'*64,
                 'parameter_comparison':'BYTE_DIFFERENT'}
        self.r['read_sufficiency'] = self.read
        self.original = {**{k:self.r[k] for k in ('attempt_id','derived_case_id','request_sha256','report_sha256',
            'condition_id','incorporation_generation')},'service_scenario_id':'S01','protocol':'ssh',
            'declared_support_references':[self.read['read_reference']],
            'effective_parameters_reference':'sha256:'+'c'*64,'documentary_link_verified':True}
        self.source = {**{k:self.review[k] for k in ('record_id','execution_id','configuration_sha256',
                       'generation','head_sha256')}, 'catalog_sha256':digest(self.catalog),
                       'technical_truth_accredited':False,'attempts':[self.original]}
        self.policy = policy_for(self.review,self.source,self.catalog)
        self.seal()

    def seal(self):
        for doc in (self.review,self.source):
            doc.pop('sha256',None); doc['sha256']=digest(doc)

    def produce(self):
        self.seal()
        return producer._from_replayed_sources(self.review,self.source,self.catalog,digest(self.catalog),
                                                self.policy,digest(self.policy))

    def test_derived_point_and_no_authority(self):
        r=self.produce(); self.assertEqual(r['decisions'][0]['decision'],'CALIBRATED_DOCUMENTARY_MATCH')
        self.assertEqual(r['candidate']['services'][0]['model']['analysis']['accumulated_evidence'],'3/4')
        self.assertIsNone(r['confirmed_rf']); self.assertFalse(r['technical_truth_accredited'])
        self.assertEqual(r['assessment']['observations'][0]['classification'],'POSITIVO_VALIDO')

    def test_all_three_family_boundaries(self):
        for fid,proto in reads.READ_FAMILIES.items():
            with self.subTest(family=fid):
                case=fid+'-CASE'
                self.b['derived_case_id']=case; self.r.update(derived_case_id=case,family_id=fid)
                self.read.update(derived_case_id=case,family_id=fid,protocol=proto,
                    transfer_record_comparison='CONSISTENT' if proto=='ftp' else 'NOT_APPLICABLE')
                self.original.update(derived_case_id=case,protocol=proto)
                self.source['catalog_sha256']=digest(self.catalog)
                self.policy=policy_for(self.review,self.source,self.catalog)
                self.assertEqual(len(self.produce()['assessment']['observations']),1)
                self.read['transfer_record_comparison']='CONTRADICTORY'
                self.assertEqual(self.produce()['assessment']['observations'],[])

    def test_frozen_content_and_parameters_mismatch_stays_nd(self):
        for key,val in (('reference_sha256','d'*64),('reference_byte_count',13),
                        ('effective_parameters_reference','sha256:'+'e'*64)):
            with self.subTest(key=key):
                row=self.policy['entries'][0]; old=row[key]; row[key]=val
                r=self.produce(); self.assertEqual(r['decisions'][0]['decision'],'FROZEN_MATERIAL_MISMATCH')
                self.assertIsNone(r['candidate']['services'][0]['rf_counterfactual']);row[key]=old

    def test_incomplete_contradictory_and_expired_not_negative(self):
        for status in ('INCOMPLETE_DOCUMENTARY_CONTENT','CONTRADICTORY_DOCUMENTARY_CONTENT'):
            self.read['content_sufficiency']=status
            self.assertEqual(self.produce()['assessment']['observations'],[])
        self.read['content_sufficiency']='CORROBORATED_DOCUMENTARY_CONTENT'
        self.r['documentary_age_status']='EXPIRED'
        self.assertEqual(self.produce()['assessment']['observations'],[])
        self.r['documentary_age_status']='WITHIN_POLICY';self.condition['decision']='CONFLICT'
        self.assertEqual(self.produce()['assessment']['observations'],[])

    def test_policy_absence_and_unsupported_classification(self):
        self.policy['entries']=[]
        self.assertIsNone(self.produce()['candidate']['services'][0]['rf_counterfactual'])
        self.policy=policy_for(self.review,self.source,self.catalog)
        self.policy['entries'][0]['classification']='NEGATIVO_VALIDO'
        with self.assertRaisesRegex(ValueError,'POLICY_ENTRY'):self.produce()

    def test_policy_invalid_dimensions_duplicates_and_crossed_case(self):
        original=deepcopy(self.policy)
        for dims in ([0,0,4,4],[3,3,0,4],[True,3,4,4]):
            self.policy=deepcopy(original);self.policy['entries'][0]['positive_dimensions']=dims
            with self.assertRaisesRegex(ValueError,'POLICY_DIMENSIONS'):self.produce()
        self.policy=deepcopy(original);self.policy['entries']*=2
        with self.assertRaisesRegex(ValueError,'POLICY_INVENTORY|POLICY_CASE'):self.produce()
        self.policy=deepcopy(original);self.policy['entries'][0]['condition_id']='FOREIGN'
        with self.assertRaisesRegex(ValueError,'POLICY_CASE_BINDING'):self.produce()

    def test_crossed_receipt_and_source_rejected(self):
        self.original['report_sha256']='0'*64
        with self.assertRaisesRegex(ValueError,'SELECTED_RECEIPT_BINDING'):self.produce()
        self.original['report_sha256']=self.r['report_sha256'];self.read['attempt_id']='ATT-OTHER'
        with self.assertRaisesRegex(ValueError,'READ_RECEIPT_BINDING'):self.produce()
        self.read['attempt_id']=self.r['attempt_id'];self.source['generation']=True
        with self.assertRaisesRegex(ValueError,'SOURCE_CONTEXT'):self.produce()

    def test_signed_vector_must_equal_derived_producer(self):
        produced=self.produce(); assessment=deepcopy(produced['assessment'])
        trust={'schema':admission.ATTESTED_TRUST,'scope':admission.ATTESTED_SCOPE,
             'assessment_signer':self.signers[0],'revocation_signer':self.signers[1],
             'max_age_seconds':60,'max_revocation_age_seconds':30}
        now=datetime(2026,12,6,12,0,10,tzinfo=timezone.utc)
        def arguments():
            statement={'schema':admission.ATTESTED_PRODUCER_SOURCE,'scope':admission.ATTESTED_SCOPE,
                'producer_sha256':produced['sha256'], 'calibration_sha256':produced['calibration_sha256'],
                'trust_sha256':digest(trust),'assessment':assessment,'assessment_sha256':digest(assessment),
                'observed_at':'2026-12-06T12:00:00Z','valid_until':'2026-12-06T12:01:00Z'}
            source=keys.sign(self.private,(admission.ATTESTED_PRODUCER_SOURCE+'\x00').encode(),statement)
            rev=keys.sign(self.rev_private,(admission.ATTESTED_PRODUCER_REVOCATION+'\x00').encode(),
                {'schema':admission.ATTESTED_PRODUCER_REVOCATION,'scope':admission.ATTESTED_SCOPE,
                 'trust_sha256':digest(trust),'source_sha256':digest(source),'issued_at':'2026-12-06T12:00:05Z',
                 'valid_until':'2026-12-06T12:00:35Z','revoked':False})
            return dict(trust=trust,expected_trust_sha256=digest(trust),source=source,expected_source_sha256=digest(source),
                        revocation=rev,expected_revocation_sha256=digest(rev),now=now,
                        expected_producer_sha256=produced['sha256'],
                        expected_calibration_sha256=produced['calibration_sha256'])
        with patch.object(producer,'produce',return_value=produced):
            args=arguments(); report=producer.evaluate_signed('fixture',**args)
            self.assertTrue(producer.verify_signed(report,report['sha256'],'fixture',**args))
            self.assertFalse(report['trust_root_accredited'])
            # New producer envelopes are not accepted by the historical path.
            with self.assertRaises(ValueError):
                admission._attested_assessment(args['trust'], args['expected_trust_sha256'],
                    args['source'], args['expected_source_sha256'], args['revocation'],
                    args['expected_revocation_sha256'], args['now'])
            with self.assertRaisesRegex(ValueError,'ATTESTED_SOURCE_SCOPE'):
                producer.evaluate_signed('fixture',**(args|{'expected_calibration_sha256':'0'*64}))
            with self.assertRaisesRegex(ValueError,'ATTESTED_SOURCE_SCOPE'):
                producer.evaluate_signed('fixture',**(args|{'expected_producer_sha256':'0'*64}))
            report['confirmed_rf']='1';report.pop('sha256');report['sha256']=digest(report)
            with self.assertRaisesRegex(ValueError,'SIGNED_PRODUCER_REPLAY'):
                producer.verify_signed(report,report['sha256'],'fixture',**args)
            assessment['observations'][0]['dimensions']=[4,4,4,4]
            with self.assertRaisesRegex(ValueError,'SIGNED_ASSESSMENT_NOT_DERIVED'):
                producer.evaluate_signed('fixture',**arguments())

    def check_native(self, family, *, reconciled=False):
        from test_al06_read_lifecycle import ReadLifecycleTests
        from ardrec.evidence import native_evidence_lifecycle as lifecycle
        fixture=ReadLifecycleTests();self.addCleanup(fixture.doCleanups)
        f,n,kw=fixture.prepare(family, reconciled=reconciled);before=f.tree()
        # Calibration is known from the fixture design, not from an observed digest.
        b=next(b for b in n['catalog']['bindings'] if b['service_scenario_id']=='S01')
        raw=b'ARDREC-DEV-MODEL\x00\xff'
        policy={'schema':producer.POLICY,'scope':producer.SCOPE,
            **{k:n['catalog'][k] for k in ('record_id','execution_id','configuration_sha256')},
            'source_sha256':n['expected_semantic_source_sha256'], 'catalog_sha256':n['expected_catalog_sha256'],
            'entries':[{'service_scenario_id':'S01','condition_id':b['condition_id'],
                'derived_case_id':b['derived_case_id'],'family_id':family,'reference_sha256':sha256(raw).hexdigest(),
                'reference_byte_count':len(raw),'profile_reference':b['profile_reference'],
                'declared_parameters_reference':b['parameters_reference'],
                'effective_parameters_reference':'sha256:'+sha256(b'effective fixture').hexdigest(),
                'positive_dimensions':[3,3,4,4]}]}
        policy_pin=digest(policy)
        life=lifecycle.build(f.path,**kw)
        args=dict(lifecycle_kwargs=kw,expected_lifecycle_sha256=life['sha256'])
        review=risk.build(f.path,**args)
        report=producer.produce(f.path,**args,expected_review_sha256=review['sha256'],
                                calibration=policy,expected_calibration_sha256=policy_pin)
        self.assertEqual(len(report['assessment']['observations']),1)
        self.assertIsNone(report['confirmed_rf']);self.assertEqual(before,f.tree())
        if family == 'SSH-T06':
            trust={'schema':admission.ATTESTED_TRUST,'scope':admission.ATTESTED_SCOPE,
                   'assessment_signer':self.signers[0],'revocation_signer':self.signers[1],
                   'max_age_seconds':60,'max_revocation_age_seconds':30}
            statement={'schema':admission.ATTESTED_PRODUCER_SOURCE,'scope':admission.ATTESTED_SCOPE,
                'trust_sha256':digest(trust),'assessment':report['assessment'],
                'assessment_sha256':report['assessment_sha256'],'producer_sha256':report['sha256'],
                'calibration_sha256':policy_pin,'observed_at':'2026-12-06T12:00:00Z',
                'valid_until':'2026-12-06T12:01:00Z'}
            signed=keys.sign(self.private,(admission.ATTESTED_PRODUCER_SOURCE+'\x00').encode(),statement)
            rev=keys.sign(self.rev_private,(admission.ATTESTED_PRODUCER_REVOCATION+'\x00').encode(),
                {'schema':admission.ATTESTED_PRODUCER_REVOCATION,'scope':admission.ATTESTED_SCOPE,
                 'trust_sha256':digest(trust),'source_sha256':digest(signed),'issued_at':'2026-12-06T12:00:05Z',
                 'valid_until':'2026-12-06T12:00:35Z','revoked':False})
            result=producer.evaluate_signed(f.path,**args,expected_review_sha256=review['sha256'],
                calibration=policy,expected_calibration_sha256=policy_pin,expected_producer_sha256=report['sha256'],
                trust=trust,expected_trust_sha256=digest(trust),source=signed,expected_source_sha256=digest(signed),
                revocation=rev,expected_revocation_sha256=digest(rev),
                now=datetime(2026,12,6,12,0,10,tzinfo=timezone.utc))
            self.assertEqual(result['producer'],report);self.assertIsNone(result['confirmed_rf'])
            self.assertEqual(before,f.tree())

    def test_native_ssh_material_producer(self):
        self.check_native('SSH-T06')

    def test_native_ftp_material_producer(self):
        self.check_native('FTP-T06')

    def test_native_smb_reconciled_material_producer(self):
        self.check_native('SMB-T07', reconciled=True)

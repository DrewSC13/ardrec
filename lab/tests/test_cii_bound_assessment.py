"""Native documentary A6/A7 with a real local reconciliation of fixture results.
No service execution, no physical provenance, no operational publication.
"""
from copy import deepcopy
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import time
import unittest
from ardrec import clock_archive, frozen_reconciliation as frozen
from ardrec.live_peer import canonical as wire, digest as byte_digest
from ardrec.analytics.exact_preview import digest
from ardrec.coordination import al07_assessment_contract as engine
from ardrec.coordination import frozen_case_material as typed_material
from ardrec.coordination import native_admission as admission, native_risk_integration as risk
from ardrec.coordination import r189_single_operator_profile as f1, r189_single_operator_authority as keys
from ardrec.evidence import native_evidence_lifecycle as lifecycle, native_evidence_provenance as provenance
from ardrec.supervised_reconciliation import reconcile_bound
import test_al06_read_lifecycle as read_fixture
from test_al07_supervised_reconciliation import probe, WORKER


class BoundAssessmentTests(unittest.TestCase):
    def typed_parameters(self,f,request,fid):
        # Declared synthetic fixture bytes only, never a physical client receipt.
        pid=fid+'-BASE'; slots,contracts=typed_material.catalogue()
        slot,contract=slots[pid],contracts[pid]
        ctx={k:request[k] for k in ('record_id','execution_id','service_scenario_id','derived_case_id','attempt_id')}
        ctx.update(configuration_sha256=f.bundle['catalog']['configuration_sha256'],condition_id='COND-S01')
        self.typed_blobs={}
        def put(raw):
            pin=byte_digest(raw);self.typed_blobs[pin]=raw
            return {'sha256':pin,'byte_count':len(raw)}
        refs={name:put(('explicit benign fixture '+name).encode('ascii'))
              for name in slot['required_material_parameter_slots']}
        declared=wire({'schema':typed_material.PARAMETERS,'scope':typed_material.SCOPE,
                       'identity':ctx,'profile_id':pid,'material_references':refs})
        exe=put(self.scoped_executable.read_bytes() if getattr(self,'scoped',False) else b'DEV FIXTURE CLIENT BYTES ONLY')
        version=put(wire({'schema':typed_material.VERSION,'scope':typed_material.SCOPE,
                         'absolute_path':contract['candidate_binary'],'executable_sha256':exe['sha256'],
                         'version_text':'DECLARED FIXTURE NOT A LIVE VERSION'}))
        self.typed_profile=wire({'schema':typed_material.PROFILE,'scope':typed_material.SCOPE,
            'identity':ctx,'profile_id':pid,'source_profile_sha256':typed_material.PROFILE_SHA256,
            'source_contract_sha256':typed_material.CONTRACT_SHA256,
            'semantic_operation_id':contract['semantic_operation_id'],
            'required_control_atoms':contract['argument_contract']['required_control_atoms'],
            'declared_parameters_sha256':byte_digest(declared),
            'executable':{**exe,'absolute_path':contract['candidate_binary'],'version_record':version}})
        return declared,declared

    def local_reply(self,s,q,request,result,declared):
        tmp=TemporaryDirectory(prefix='ardrec-cii-bound-assessment-');self.addCleanup(tmp.cleanup)
        root=Path(tmp.name).resolve();rust=root/'rust';material=root/'material';material.mkdir(mode=0o700)
        probe(rust,'create');probe(rust,'register',request)
        result['payload']['snapshot']['journal_reference']=probe(rust,'inspect')['snapshot']['journal_reference']
        probe(rust,'report',result)
        ctx=frozen.context(s,q); ident=frozen.local_identity(); now=time.monotonic_ns()
        op=f1.canonical(f1.build_profile(head='a'*40,tree='b'*40,operator_uid=ident['uid'],operator_id='local-test'))
        rows={}
        profile=self.typed_profile if self.typed else b'fixture profile only'
        if self.typed:
            for pin,raw in self.typed_blobs.items():
                p=material/(pin+'.bin');p.write_bytes(raw);p.chmod(0o600)
        for role,ref,raw in [('profile',ctx['profile_reference'],profile),
                             ('parameters',ctx['parameters_reference'],declared)]:
            pin=byte_digest(raw);p=material/(pin+'.bin');p.write_bytes(raw);p.chmod(0o600)
            rows[role]={'reference':ref,'sha256':pin,'byte_count':len(raw)}
        worker=byte_digest(WORKER.read_bytes()); technical=byte_digest((rust/'HEAD').read_bytes())
        policy={'schema':frozen.MATERIAL_SCHEMA,'scope':'RECONCILIATION_ONLY',**ident,**ctx,
            'issued_ns':now,'expires_ns':now+frozen.MAX_NS,'source_head':'a'*40,'source_tree':'b'*40,
            'operator_id':'local-test','operator_profile_sha256':byte_digest(op),
            'worker_sha256':worker,'technical_head':technical,'materials':rows}
        raw=wire(policy);pin=byte_digest(raw)
        guard=frozen.FrozenReconciliation(raw,expected_sha256=pin,operator_profile=op,material_root=material)
        clock=root/'clock'
        with clock_archive.ClockArchive.create(clock) as archive:
            answer=reconcile_bound(s,binding=guard,worker_path=WORKER,expected_worker_sha256=worker,
                journal_path=rust,expected_head=s.head_sha256,expected_journal_head_sha256=technical,
                timeout=20,timing_archive=archive)
            self.assertEqual(answer.timing_archive_status,'PERSISTED')
            self.assertEqual(answer.decision.action,'READY_FOR_VALIDATION')
            self.assertFalse(answer.decision.new_execution_authorized)
            doc=archive.recover(answer.timing_archive_reference)
            self.assertEqual(doc['classification']['status'],'REVIEWED')
        self.clock,self.material=clock,material
        self.entry={'attempt_id':request['attempt_id'],'receipt_sha256':answer.timing_archive_reference,'policy_sha256':pin}
        if self.scoped:
            self.capture_scoped(request,result,doc)

    def capture_scoped(self,request,result,doc):
        # Actual local reconciliation, plus a separately observed benign process.
        # The latter is not the process that produced the declared fixture outcome.
        from ardrec.coordination import scoped_case_receipt as scoped
        from test_cii_live_client_identity import LiveClientIdentityTests
        from test_cii_dev_case_scope import CaseScopeTests
        from test_cii_scope_custody import custody
        child=LiveClientIdentityTests();self.addCleanup(child.doCleanups)
        proc,client_args=child.child();binding=child.bind(client_args)
        clock=doc['material_binding'];policy=clock['policy']
        row={**{k:request[k] for k in ('service_scenario_id','derived_case_id','attempt_id')},
             'condition_id':'COND-S01','protocol':request['payload']['protocol'],
             'request_sha256':policy['request_sha256'],'report_sha256':clock['response_sha256'],
             'effective_parameters_reference':result['payload']['outcome']['effective_parameters_reference']}
        profile=typed_material.review(self.material,policy=policy,native_row=row,native_context=policy)
        args=dict(policy=policy,native_row=row,native_context=policy,expected_review_sha256=profile['sha256'])
        signing=CaseScopeTests();signing.setUp();self.addCleanup(signing.doCleanups)
        signing.ctx=typed_material.case_scope_context(self.material,**args)
        signing.now=datetime.now(timezone.utc).replace(microsecond=0);signing.mono=time.monotonic_ns();signing.set_documents()
        custody_root,pins=custody(signing,self.clock.parent)
        with clock_archive.ClockArchive(self.clock) as archive:
            ref=archive.record_scoped_case(clock_reference=self.entry['receipt_sha256'],policy_sha256=self.entry['policy_sha256'],
                material_root=self.material,native_row=row,native_context=policy,expected_review_sha256=profile['sha256'],
                binding=binding,custody_root=custody_root,**pins)
            doc=archive.recover_scoped_case(ref)
            self.assertFalse(doc['actual_case_execution_accredited'])
            self.assertEqual(doc['context'],signing.ctx)
            # Exit before the later replay, proving historical replay needs no live PID.
            proc.terminate();proc.wait(timeout=5)
            self.assertEqual(archive.recover_scoped_case(ref),doc)
        self.entry['scope_receipt_sha256']=ref

    def prepare(self, *, typed=False, scoped=False, family_id='SSH-T06'):
        self.assertIn(family_id, ('SSH-T06','FTP-T06','SMB-T07'))
        self.typed=typed;self.scoped=scoped
        if scoped:
            from unittest.mock import patch
            self.assertTrue(typed)
            self.scoped_executable=Path('/usr/bin/sleep').resolve(strict=True)
            slots,contracts=typed_material.catalogue();contracts=deepcopy(contracts)
            contracts[family_id+'-BASE']['candidate_binary']=str(self.scoped_executable)
            patcher=patch.object(typed_material,'catalogue',return_value=(slots,contracts))
            patcher.start();self.addCleanup(patcher.stop)
        fixture=read_fixture.ReadLifecycleTests();self.addCleanup(fixture.doCleanups)
        f,n,kw=fixture.prepare(family_id,reconciled=True,reconcile_fixture=self.local_reply,
                               parameter_factory=self.typed_parameters if typed else None)
        life=lifecycle.build(f.path,**kw);args=dict(lifecycle_kwargs=kw,expected_lifecycle_sha256=life['sha256'])
        review=risk.build(f.path,**args); source=provenance.build(f.path,**n)
        b=next(b for b in n['catalog']['bindings'] if b['service_scenario_id']=='S01')
        raw=b'ARDREC-DEV-MODEL\x00\xff'
        policy={'schema':engine.POLICY,'scope':engine.SCOPE,
            **{k:n['catalog'][k] for k in ('record_id','execution_id','configuration_sha256')},
            'source_sha256':n['expected_semantic_source_sha256'],'catalog_sha256':n['expected_catalog_sha256'],
            'entries':[{'service_scenario_id':'S01','condition_id':b['condition_id'],
                'derived_case_id':b['derived_case_id'],'family_id':family_id,
                'reference_sha256':sha256(raw).hexdigest(),'reference_byte_count':len(raw),
                'profile_reference':b['profile_reference'],'declared_parameters_reference':b['parameters_reference'],
                'effective_parameters_reference':next(r['effective_parameters_reference'] for r in source['attempts']
                                                        if r['documentary_link_verified']),
                'positive_dimensions':[3,3,4,4]}]}
        pp=digest(policy)
        receipt_set={'schema':engine.SCOPED_RECEIPT_SET if scoped else engine.TYPED_RECEIPT_SET if typed else engine.RECEIPT_SET,'scope':engine.RECEIPT_SCOPE,
            'review_sha256':review['sha256'],'provenance_sha256':source['sha256'],'calibration_sha256':pp,
            'entries':[deepcopy(self.entry)]}
        args.update(expected_review_sha256=review['sha256'],calibration=policy,expected_calibration_sha256=pp,
                    receipt_set=receipt_set,expected_receipt_set_sha256=digest(receipt_set),
                    receipt_archive_path=self.clock,material_root=self.material)
        return f,args,f.tree()

    def reseal(self,args):
        args['expected_receipt_set_sha256']=digest(args['receipt_set'])

    def sign_args(self,args,report):
        # Local DEV fixture keys only, no root trust or operational accreditation.
        priv,pub=keys.generate_keypair();rev_priv,rev_pub=keys.generate_keypair()
        signers=[{'key_id':sha256(p).hexdigest()[:24],'public_key_pem':p.decode('ascii')} for p in (pub,rev_pub)]
        trust={'schema':admission.ATTESTED_TRUST,'scope':admission.ATTESTED_SCOPE,
               'assessment_signer':signers[0],'revocation_signer':signers[1],
               'max_age_seconds':60,'max_revocation_age_seconds':30}
        stmt={'schema':admission.ATTESTED_PRODUCER_SOURCE,'scope':admission.ATTESTED_SCOPE,
              'trust_sha256':digest(trust),'assessment':report['assessment'],'assessment_sha256':report['assessment_sha256'],
              'producer_sha256':report['sha256'],'calibration_sha256':report['calibration_sha256'],
              'observed_at':'2026-12-06T12:00:00Z','valid_until':'2026-12-06T12:01:00Z'}
        source=keys.sign(priv,(admission.ATTESTED_PRODUCER_SOURCE+'\x00').encode(),stmt)
        rev=keys.sign(rev_priv,(admission.ATTESTED_PRODUCER_REVOCATION+'\x00').encode(),{
              'schema':admission.ATTESTED_PRODUCER_REVOCATION,'scope':admission.ATTESTED_SCOPE,
              'trust_sha256':digest(trust),'source_sha256':digest(source),'issued_at':'2026-12-06T12:00:05Z',
              'valid_until':'2026-12-06T12:00:35Z','revoked':False})
        signed_args=dict(args,trust=trust,expected_trust_sha256=digest(trust),source=source,expected_source_sha256=digest(source),
                         revocation=rev,expected_revocation_sha256=digest(rev),now=datetime(2026,12,6,12,0,10,tzinfo=timezone.utc),
                         expected_producer_sha256=report['sha256'])
        return signed_args

    def test_native_bound_producer_and_signed_numeric(self):
        f,args,before=self.prepare();report=engine.produce(f.path,**args)
        self.assertEqual(report['schema'],engine.BOUND_REPORT)
        self.assertEqual(report['decisions'][0]['decision'],'CALIBRATED_BOUND_DOCUMENTARY_MATCH')
        self.assertEqual(len(report['assessment']['observations']),1)
        self.assertEqual(len(report['bound_reconciliation_reviews']),1)
        self.assertIsNone(report['confirmed_rf']);self.assertFalse(report['technical_truth_accredited'])
        signed_args=self.sign_args(args,report)
        signed=engine.evaluate_signed(f.path,**signed_args)
        plan=engine.prepare_numeric_transition(f.path,expected_signed_sha256=signed['sha256'],**signed_args)
        self.assertEqual(plan['model_complete_services'],['S01'])
        self.assertFalse(plan['numeric_publication_allowed']);self.assertIsNone(plan['published_generation'])
        self.assertEqual(f.tree(),before)

    def test_empty_receipt_set_abstains(self):
        f,args,before=self.prepare();args['receipt_set']['entries']=[];self.reseal(args)
        report=engine.produce(f.path,**args)
        self.assertEqual(report['decisions'][0]['decision'],'BOUND_RECONCILIATION_REQUIRED')
        self.assertEqual(report['assessment']['observations'],[])
        self.assertIsNone(report['confirmed_rf']);self.assertEqual(f.tree(),before)

    def test_rejected_clock_abstains(self):
        f,args,before=self.prepare()
        with clock_archive.ClockArchive(self.clock) as archive:
            doc=archive.recover(self.entry['receipt_sha256'])
            pin=archive.record(b'not a clock frame',context=doc['context'],capture='COMPLETE',material_binding=doc['material_binding'])
        args['receipt_set']['entries'][0]['receipt_sha256']=pin;self.reseal(args)
        report=engine.produce(f.path,**args)
        self.assertEqual(report['decisions'][0]['decision'],'BOUND_RECONCILIATION_CLOCK_REVIEW_REQUIRED')
        self.assertEqual(report['assessment']['observations'],[]);self.assertEqual(f.tree(),before)

    def test_foreign_or_unpinned_receipt_set_denied(self):
        f,args,before=self.prepare();args['receipt_set']['entries'][0]['attempt_id']='ATT-OTHER'
        with self.assertRaisesRegex(ValueError,'RECEIPT_SET_PIN'):engine.produce(f.path,**args)
        self.reseal(args)
        with self.assertRaisesRegex(ValueError,'RECEIPT_SET_DUPLICATE_OR_FOREIGN'):engine.produce(f.path,**args)
        self.assertEqual(f.tree(),before)

    def test_wrong_policy_denied(self):
        f,args,before=self.prepare();args['receipt_set']['entries'][0]['policy_sha256']='0'*64;self.reseal(args)
        with self.assertRaisesRegex(ValueError,'BOUND_RECONCILIATION_POLICY'):engine.produce(f.path,**args)
        self.assertEqual(f.tree(),before)

    def test_partial_receipt_arguments_denied_before_io(self):
        with self.assertRaisesRegex(ValueError,'RECEIPT_SET_ARGUMENTS'):
            engine.produce('not a store',lifecycle_kwargs={},expected_lifecycle_sha256='0'*64,
                           expected_review_sha256='0'*64,calibration={},expected_calibration_sha256='0'*64,receipt_set={})

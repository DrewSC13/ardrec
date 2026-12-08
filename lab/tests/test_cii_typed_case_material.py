"""Typed case material: actual private bytes, declared synthetic process results."""
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from ardrec import clock_archive
from ardrec.analytics.exact_preview import canonical, digest
from ardrec.coordination import al07_assessment_contract as engine
from ardrec.coordination import frozen_case_material as typed
from ardrec.evidence.native_support_integrity import open_private_root, read_support, MAX_SUPPORT_BYTES
import test_cii_bound_assessment as fixture_module


class TypedCaseMaterialTests(unittest.TestCase):
    def local(self, family='SSH-T06'):
        # Reuse the declared fixture material builder, but no journal for pure checks.
        from types import SimpleNamespace
        fixture=fixture_module.BoundAssessmentTests()
        ctx={'record_id':'REC','execution_id':'EXEC','configuration_sha256':'1'*64,
             'service_scenario_id':'S01','derived_case_id':family+'-S01-01',
             'condition_id':'COND-S01','attempt_id':'ATT-1'}
        f=SimpleNamespace(bundle={'catalog':{'configuration_sha256':ctx['configuration_sha256']}})
        declared,effective=fixture.typed_parameters(f,ctx,family)
        tmp=TemporaryDirectory(prefix='ardrec-typed-profile-');self.addCleanup(tmp.cleanup)
        root=Path(tmp.name).resolve();root.chmod(0o700)
        def put(raw):
            h=typed.sha(raw);p=root/(h+'.bin')
            if not p.exists():p.write_bytes(raw);p.chmod(0o600)
            return {'sha256':h,'byte_count':len(raw)}
        for raw in fixture.typed_blobs.values():put(raw)
        profile=put(fixture.typed_profile);params=put(declared)
        policy={k:ctx[k] for k in ('record_id','execution_id','configuration_sha256')}
        policy.update(request_sha256='2'*64,profile_reference='PROFILE-FIXTURE',parameters_reference='sha256:'+params['sha256'],
                      materials={'profile':{**profile,'reference':'PROFILE-FIXTURE'},
                                 'parameters':{**params,'reference':'sha256:'+params['sha256']}})
        row={**ctx,'protocol':family.split('-')[0].lower(),'request_sha256':'2'*64,
             'report_sha256':'3'*64,'effective_parameters_reference':'sha256:'+typed.sha(effective)}
        return root,policy,row,ctx,put

    def review(self,data):
        root,policy,row,ctx,_=data
        return typed.review(root,policy=policy,native_row=row,native_context=ctx)

    def change(self,data,role,mutate):
        root,policy,row,ctx,put=data
        prior=policy['materials'][role]
        doc=typed.parse((root/(prior['sha256']+'.bin')).read_bytes());mutate(doc)
        policy['materials'][role]={**put(canonical(doc)),'reference':prior['reference']}

    def test_exact_three_read_families_and_catalogue(self):
        slots,contracts=typed.catalogue();self.assertEqual(len(slots),29);self.assertEqual(set(slots),set(contracts))
        for family in ('SSH-T06','FTP-T06','SMB-T07'):
            with self.subTest(family=family):
                data=self.local(family);out=self.review(data)
                self.assertTrue(out['profile_semantics_verified']);self.assertTrue(out['retained_executable_bytes_verified'])
                self.assertFalse(out['runtime_binary_identity_verified']);self.assertFalse(out['authorization_verified'])
                self.assertFalse(out['physical_origin_accredited']);self.assertIsNone(out['confirmed_rf'])
                self.assertEqual(out['sha256'],digest({k:v for k,v in out.items() if k!='sha256'}))

    def test_crossed_context_family_and_semantics(self):
        for mutate,reason in ((lambda d:d['identity'].update(attempt_id='ATT-OTHER'),'PROFILE_CONTEXT'),
                              (lambda d:d.update(semantic_operation_id='OTHER'),'PROFILE_SEMANTICS'),
                              (lambda d:d.update(required_control_atoms=[]),'PROFILE_SEMANTICS'),
                              (lambda d:d['executable'].update(absolute_path='/bin/sh'),'EXECUTABLE_PATH')):
            data=self.local();self.change(data,'profile',mutate)
            with self.assertRaisesRegex(ValueError,reason):self.review(data)

    def test_parameter_substitution_and_missing_slot(self):
        data=self.local();data[2]['effective_parameters_reference']='sha256:'+'0'*64
        with self.assertRaisesRegex(ValueError,'PARAMETER_SUBSTITUTION'):self.review(data)
        data=self.local();root,policy,row,ctx,put=data
        self.change(data,'parameters',lambda d:d['material_references'].pop('session_ref'))
        p=policy['materials']['parameters'];p['reference']=policy['parameters_reference']='sha256:'+p['sha256']
        row['effective_parameters_reference']=p['reference']
        self.change(data,'profile',lambda d:d.update(declared_parameters_sha256=p['sha256']))
        with self.assertRaisesRegex(ValueError,'PARAMETER_SLOTS'):self.review(data)

    def test_missing_or_tampered_referenced_bytes(self):
        data=self.local();root,policy,*_=data
        params=typed.parse((root/(policy['materials']['parameters']['sha256']+'.bin')).read_bytes())
        p=root/(params['material_references']['session_ref']['sha256']+'.bin');p.unlink()
        with self.assertRaises((OSError,ValueError)):self.review(data)
        data=self.local();root,policy,*_=data
        profile=typed.parse((root/(policy['materials']['profile']['sha256']+'.bin')).read_bytes())
        p=root/(profile['executable']['sha256']+'.bin');raw=p.read_bytes();p.write_bytes(b'X'+raw[1:])
        with self.assertRaisesRegex(ValueError,'SUPPORT_HASH_MISMATCH'):self.review(data)

    def test_frozen_artifact_streaming_preserves_support_cap(self):
        data=self.local();root,_,_,_,put=data;row=put(b'x'*(MAX_SUPPORT_BYTES+1))
        with open_private_root(root) as fd:
            with self.assertRaisesRegex(ValueError,'SUPPORT_SIZE_DOMAIN_INVALID'):
                read_support(fd,row['sha256'],row['byte_count'])
            with self.assertRaisesRegex(ValueError,'SUPPORT_ARTIFACT_MODE_INVALID'):
                read_support(fd,row['sha256'],row['byte_count'],return_bytes=True,frozen_artifact=True)
            self.assertEqual(read_support(fd,row['sha256'],row['byte_count'],frozen_artifact=True),row['byte_count'])

    def test_legacy_bytes_cannot_satisfy_typed_receipt_set(self):
        f=fixture_module.BoundAssessmentTests();self.addCleanup(f.doCleanups)
        native,args,before=f.prepare();args['receipt_set']['schema']=engine.TYPED_RECEIPT_SET;f.reseal(args)
        with self.assertRaisesRegex(ValueError,'AL07_TYPED_INVALID_JSON'):
            engine.produce(native.path,**args)
        self.assertEqual(native.tree(),before)

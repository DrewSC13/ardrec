"""Declared DEV configuration fixtures; no physical evidence or dispatch."""
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase, mock
from ardrec.analytics.exact_preview import digest
from ardrec.coordination import native_dev_configuration as cfg, frozen_case_material as typed
from ardrec.coordination import r389_session_binding as session
from ardrec.coordination import native_analytical_contract as semantic
from ardrec.state import Truth
from test_r389_session_binding import fixture


class NativeConfigurationTests(TestCase):
    def setUp(self):
        self.stored=fixture(); self.sp=self.stored['sha256']
        self.plan=session.build_plan(self.stored,self.sp,'1'*32,['2'*32,'3'*32,'4'*32],['5'*32,'6'*32,'7'*32])
        self.pp=self.plan['sha256']; slots,contracts=typed.catalogue()
        self.executables={p:('synthetic test only '+p).encode() for p in cfg.PKG}
        rows=[]
        for row in self.plan['sessions']:
            p=row['protocol']; fid=cfg.binding.FAMILIES[p]; contract=contracts[fid+'-BASE']; path=contract['candidate_binary']
            h=typed.sha(self.executables[p]); contract['candidate_binary_sha256']=h
            rows.append({'protocol':p,'attempt_id':row['attempt_id'],'family_id':fid,
                'catalogue_client_path':path,'catalogue_file_present':True,'catalogue_historical_sha256_match':True,
                'catalogue_historical_sha256':h,'runtime_identity':'ND','effective_parameters':'ND',
                'profile_materialized':False,'native_a5_reserved':False,
                'offline_files':{path:{'resolved_path':path,'sha256':h,'byte_count':len(self.executables[p])}},
                'installed_packages':[{'package':cfg.PKG[p],'version':'1.0-test','architecture':'amd64'}]})
        patch=mock.patch.object(typed,'catalogue',return_value=(slots,contracts)); patch.start(); self.addCleanup(patch.stop)
        self.offline={'schema':cfg.OFFLINE_SCHEMA,'scope':'READ_ONLY_IMAGE_AND_STATIC_SOURCE_NOT_RUNTIME_ATTESTATION',
             'plan_sha256':self.pp,'original_image_pins_verified_before':9,'original_image_metadata_unchanged_after':True,
             'native_a5_reserved':False,'target_guest_boots':0,'protocol_attempts_started':0,
             'technical_a6':'ND','confirmed_rf':None,'p8':'NO-GO','pilot':0,'exp':0,'rows':rows}
        self.offline['sha256']=digest(self.offline); self.op=self.offline['sha256']
        self.inputs=cfg.input_template(self.plan,self.pp,self.stored,self.sp,self.offline,self.op)
        self.retained={}
        for row in self.inputs['rows']:
            for k,r in row['ratings'].items():
                raw=('test only rating '+row['protocol']+' '+k).encode(); h=typed.sha(raw);self.retained[h]=raw
                r.update(ordinal=1 if k=='exposure' else 3,justification='Explicit test fixture value, not an observation.',support_sha256=h)
            for k in row['specific_material_sha256']:
                raw=('test only declared slot '+row['protocol']+' '+k).encode(); h=typed.sha(raw);self.retained[h]=raw
                row['specific_material_sha256'][k]=h

    def build(self,**overrides):
        return cfg.build(**(dict(plan=self.plan,plan_pin=self.pp,stored=self.stored,stored_pin=self.sp,
            offline=self.offline,offline_pin=self.op,declarations=self.inputs,retained=self.retained,executables=self.executables)|overrides))

    def test_three_protocols_native_sources_and_typed_bytes(self):
        result=self.build(); state=result['state']; preview=result['preview']
        self.assertEqual(state.authority,Truth.FALSO);self.assertEqual(state.attempts,());self.assertFalse(preview.operational_dispatch_allowed)
        self.assertEqual(len(preview.units),3);self.assertEqual(len(result['typed_profiles']),3)
        self.assertEqual({x['initial_risk'] for x in result['calculated'].values()},{'1/3'})
        self.assertEqual({x['normalized_criticality'] for x in result['calculated'].values()},{'1/2'})
        with self.assertRaisesRegex(ValueError,'AL06_NATIVE_STATE'):
            semantic.build_candidate(state,**result['sources'])
        with TemporaryDirectory() as folder:
            root=Path(folder)
            for h,raw in result['typed_objects'].items():
                p=root/(h+'.bin');p.write_bytes(raw);p.chmod(0o600)
            for p,profile in result['typed_profiles'].items():
                report=typed.review_prepared(root,identity_context=profile['context'],protocol=p,materials=profile['materials'])
                self.assertFalse(report['native_a5_reserved']);self.assertFalse(report['effective_parameters_accredited'])
        self.assertEqual(result['configuration_sha256'],self.build()['configuration_sha256'])

    def test_unresolved_ratings_and_boolean_refused(self):
        for bad in (None,True,0,6):
            declarations=deepcopy(self.inputs); declarations['rows'][0]['ratings']['impact']['ordinal']=bad
            with self.subTest(bad=bad),self.assertRaisesRegex(ValueError,'RATING_UNRESOLVED'):
                self.build(declarations=declarations)

    def test_crossed_plan_and_exposure_refused(self):
        declarations=deepcopy(self.inputs); declarations['rows'][0]['attempt_id']=declarations['rows'][1]['attempt_id']
        with self.assertRaisesRegex(ValueError,'INPUT_ROW'):self.build(declarations=declarations)
        declarations=deepcopy(self.inputs); declarations['rows'][0]['ratings']['exposure']['ordinal']=2
        with self.assertRaisesRegex(ValueError,'DECLARED_LOOPBACK_EXPOSURE'):self.build(declarations=declarations)

    def test_wrong_support_or_binary_refused(self):
        retained=dict(self.retained); key=next(iter(retained));retained[key]=b'wrong'
        with self.assertRaisesRegex(ValueError,'SUPPORT_PIN'):self.build(retained=retained)
        with self.assertRaisesRegex(ValueError,'EXECUTABLE_PIN'):self.build(executables=self.executables|{'ssh':b'wrong'})
        with self.assertRaisesRegex(ValueError,'UNREFERENCED_SUPPORT'):self.build(retained=self.retained|{typed.sha(b'extra'):b'extra'})

    def test_resealed_runtime_claim_refused(self):
        offline=deepcopy(self.offline); offline['rows'][0]['runtime_identity']='PASS'; offline.pop('sha256'); offline['sha256']=digest(offline)
        with self.assertRaisesRegex(ValueError,'OFFLINE_ROW'):
            self.build(offline=offline,offline_pin=offline['sha256'])

    def test_specific_slot_missing_refused(self):
        declarations=deepcopy(self.inputs); declarations['rows'][1]['specific_material_sha256']={}
        with self.assertRaisesRegex(ValueError,'SPECIFIC_MATERIAL'):self.build(declarations=declarations)

    def test_private_initialization_delivery(self):
        result=self.build()
        with TemporaryDirectory() as tmp:
            root=Path(tmp)/'preparation'
            import os
            before=os.umask(0o077)
            try:
                out=cfg.write_preparation(root,result,self.inputs,self.retained)
            finally:
                os.umask(before)
            self.assertFalse(out['native_head_created']);self.assertFalse(out['native_a5_reserved'])
            self.assertTrue((root/'integrated.json').is_file());self.assertFalse((root/'HEAD').exists())
            for line in (root/'SHA256SUMS').read_text().splitlines():
                pin,name=line.split('  ',1)
                self.assertEqual(typed.sha((root/name).read_bytes()),pin)
            with self.assertRaisesRegex(ValueError,'OUTPUT_PATH'):
                cfg.write_preparation(root,result,self.inputs,self.retained)

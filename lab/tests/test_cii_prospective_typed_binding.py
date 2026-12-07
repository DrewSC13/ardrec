"""Synthetic DEV fixtures only; no case dispatch or observation accreditation."""
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from ardrec.analytics.exact_preview import canonical, digest
from ardrec.coordination import frozen_case_material as typed, native_dev_binding as binding
from ardrec.coordination import r389_session_binding as session
from ardrec.messages import encode_message
from test_r389_session_binding import fixture


class ProspectiveTypedTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory(prefix='ardrec-prepared-material-')
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
        self.stored = fixture()
        self.sp = self.stored['sha256']
        self.plan = session.build_plan(self.stored,self.sp,'1'*32,
                                       ['2'*32,'3'*32,'4'*32],['5'*32,'6'*32,'7'*32])
        self.pp = self.plan['sha256']
        self.bound = binding.prepare(self.plan,self.pp,self.stored,self.sp)

    def put(self, raw):
        pin = typed.sha(raw); target = self.root/(pin+'.bin')
        if not target.exists():
            target.write_bytes(raw); target.chmod(0o600)
        return {'sha256':pin,'byte_count':len(raw)}

    def prepare(self, protocol, *, crossed_slot=None):
        row = next(r for r in self.plan['sessions'] if r['protocol']==protocol)
        planned = next(r for r in self.bound['bindings'] if r['protocol']==protocol)
        fid = planned['family_id']; pid=fid+'-BASE'
        ctx={'record_id':'REG-DEV-TEST','execution_id':'EXEC-DEV-TEST','configuration_sha256':'a'*64,
             'service_scenario_id':planned['native_service_id'],'derived_case_id':fid+'-DEV-01',
             'condition_id':'COND-'+protocol.upper(),'attempt_id':row['attempt_id']}
        slots, _ = typed.catalogue()
        common=binding.prepared_slot_bytes(row,self.plan)
        extra={name:b'DEV_MODEL_TEST_PROTOCOL_SPECIFIC_SLOT:'+name.encode()
               for name in slots[pid]['required_material_parameter_slots'] if name not in common}
        descriptors,objects=binding.build_typed_preparation(plan=self.plan,plan_pin=self.pp,stored=self.stored,
            stored_pin=self.sp,protocol=protocol,identity_context=ctx,
            executable_bytes=b'DEV_MODEL_TEST_BINARY_NOT_EXECUTED',
            version_text='DEV MODEL fixture, not a runtime version',protocol_material=extra)
        for raw in objects.values(): self.put(raw)
        if crossed_slot:
            params=typed.parse(objects[descriptors['parameters']['sha256']])
            params['material_references'][crossed_slot]=self.put(b'crossed fixture declaration')
            new=self.put(canonical(params))
            prof=typed.parse(objects[descriptors['profile']['sha256']]);prof['declared_parameters_sha256']=new['sha256']
            desc=self.put(canonical(prof))
            descriptors={'profile':{**desc,'reference':'sha256:'+desc['sha256']},
                         'parameters':{**new,'reference':'sha256:'+new['sha256']}}
        request={'schema_version':'2.0','message_type':'execution_request','message_id':'REQ-DEV-TEST',
                 'created_at':'2026-01-01T00:00:00Z','producer':'analitico','record_id':ctx['record_id'],
                 'execution_id':ctx['execution_id'],'correlation_id':'COR-DEV-TEST','decision_index':0,
                 'scope':'attempt','service_scenario_id':ctx['service_scenario_id'],'derived_case_id':ctx['derived_case_id'],
                 'attempt_id':ctx['attempt_id'],'versions':{'reference':'VERS-TEST','sha256':ctx['configuration_sha256']},
                 'simulation':False,'payload':{'host_reference':'HOST-DEV-TEST','authorization_reference':'AUTH-DEV-TEST',
                 'scope_reference':planned['scope_reference'],'profile_reference':descriptors['profile']['reference'],
                 'parameters_reference':descriptors['parameters']['reference'],'authentication':{'mode':'none'},
                 'protocol':protocol,'port':{'ssh':22,'ftp':21,'smb':445}[protocol],
                 'limits':{'timeout_seconds':10,'stdout_max_bytes':1024,'stderr_max_bytes':1024,
                           'artifact_max_bytes':1024,'max_supports':8}}}
        return ctx, descriptors, request

    def check(self, data):
        ctx, materials, request=data
        return binding.check_request(request,typed.sha(encode_message(request)),self.bound,self.bound['sha256'],
                   plan=self.plan,plan_pin=self.pp,stored=self.stored,stored_pin=self.sp,
                   protocol=request['payload']['protocol'],typed_material={'material_root':self.root,'materials':materials},
                   native_case=ctx)

    def test_preparation_three_protocols_no_result(self):
        for protocol in binding.FAMILIES:
            with self.subTest(protocol=protocol):
                ctx, material, request=self.prepare(protocol)
                result=typed.review_prepared(self.root,identity_context=ctx,protocol=protocol,materials=material)
                self.assertEqual(result['schema'],typed.PREPARED_REPORT)
                self.assertNotIn('report_sha256',result);self.assertNotIn('request_sha256',result)
                self.assertFalse(result['native_a5_reserved']);self.assertFalse(result['effective_parameters_accredited'])
                self.assertEqual(self.check((ctx,material,request))['typed_preparation_sha256'],result['sha256'])

    def test_crossed_plan_slots_rejected(self):
        for name in binding.prepared_slot_bytes(self.plan['sessions'][0],self.plan):
            with self.subTest(name=name),self.assertRaisesRegex(ValueError,'TYPED_PLAN_SLOT:'+name):
                self.check(self.prepare('ssh',crossed_slot=name))

    def test_wrong_request_profile_parameters_and_configuration(self):
        for field in ('profile_reference','parameters_reference'):
            data=self.prepare('ftp');data[2]['payload'][field]='sha256:'+'0'*64
            with self.assertRaisesRegex(ValueError,'TYPED_REQUEST_REFERENCES'):self.check(data)
        data=self.prepare('smb');data[0]['configuration_sha256']='b'*64
        with self.assertRaisesRegex(ValueError,'TYPED_REQUEST_CONTEXT'):self.check(data)

    def test_preparation_does_not_accept_symbolic_or_effective_substitution(self):
        ctx,materials,request=self.prepare('ssh')
        wrong=deepcopy(materials);wrong['profile']['reference']='SYMBOLIC-PROFILE'
        with self.assertRaisesRegex(ValueError,'PREPARED_CONTENT_REFERENCE'):
            typed.review_prepared(self.root,identity_context=ctx,protocol='ssh',materials=wrong)
        policy={k:ctx[k] for k in ('record_id','execution_id','configuration_sha256')}
        policy.update(materials=materials,profile_reference=materials['profile']['reference'],
                      parameters_reference=materials['parameters']['reference'],request_sha256='1'*64)
        row={**ctx,'protocol':'ssh','request_sha256':'1'*64,'report_sha256':'2'*64,
             'effective_parameters_reference':'sha256:'+'0'*64}
        with self.assertRaisesRegex(ValueError,'PARAMETER_SUBSTITUTION_NOT_REVIEWED'):
            typed.review(self.root,policy=policy,native_row=row,native_context=ctx)
        row['effective_parameters_reference']=materials['parameters']['reference']
        result=typed.review(self.root,policy=policy,native_row=row,native_context=ctx)
        self.assertEqual(result['schema'],typed.REPORT);self.assertEqual(result['report_sha256'],'2'*64)
        self.assertFalse(result['technical_truth_accredited'])

    def test_legacy_declaration_cannot_substitute_typed_material(self):
        ctx,materials,request=self.prepare('ssh')
        planned=next(x for x in self.bound['bindings'] if x['protocol']=='ssh')
        request['payload']['parameters_reference']=planned['parameters_reference']
        with self.assertRaisesRegex(ValueError,'TYPED_REQUEST_REFERENCES'):self.check((ctx,materials,request))
        original=binding.check_request(request,typed.sha(encode_message(request)),self.bound,self.bound['sha256'],
                      plan=self.plan,plan_pin=self.pp,stored=self.stored,stored_pin=self.sp,protocol='ssh')
        self.assertEqual(original,planned)

    def test_builder_requires_explicit_protocol_material(self):
        ctx,_,_=self.prepare('ftp')
        args=dict(plan=self.plan,plan_pin=self.pp,stored=self.stored,stored_pin=self.sp,
                  protocol='ftp',identity_context=ctx,executable_bytes=b'fixture',version_text='fixture only')
        with self.assertRaisesRegex(ValueError,'TYPED_PROTOCOL_MATERIAL'):
            binding.build_typed_preparation(**args,protocol_material={})
        with self.assertRaisesRegex(ValueError,'TYPED_PROTOCOL_MATERIAL'):
            binding.build_typed_preparation(**args,protocol_material={'data_channel_ref':b'x','unexpected':b'x'})
        bad={**ctx,'attempt_id':'0'*32}
        with self.assertRaisesRegex(ValueError,'TYPED_PLAN_CONTEXT'):
            binding.build_typed_preparation(**(args|{'identity_context':bad}),protocol_material={'data_channel_ref':b'x'})

    def test_native_store_three_services_read_only(self):
        from ardrec.initialization import rule_preflight as r, initial_preview as i
        from ardrec.initialization import dependency_preview as d, control_preview as c
        from ardrec.initialization.integrated_preview import assemble_integrated_preview
        from ardrec.coordination import native_analytical_contract as semantic
        from ardrec.coordination import e3_characterization_contract as char
        from ardrec.evidence.native_evidence_provenance import CATALOG_SCHEMA
        from ardrec.persistence import DurableStore
        from ardrec.persistence.analytical_archive import AnalyticalArchive
        from ardrec.state import ConfirmedState, GlobalState, ServiceState, ServicePhase, Truth
        data=[self.prepare(p) for p in binding.FAMILIES]
        rows=[(x[0]['service_scenario_id'],x[2]['payload']['protocol']) for x in data]
        rules=r.preflight_rule_configuration({'format':r.FORMAT,'fields':{},'services':[
            {'id':sid,'initial_state':'PREPARADO','rules':[{'id':'DENY','condicion':
             {'op':'CONSTANTE','tipo':'LOGICO','valor':'FALSO'}}]} for sid,_ in rows]})
        initial=i.prepare_initial_preview(rules,{'format':i.FORMAT,'rule_source_sha256':rules.sha256,'services':[
            {'id':sid,'initial_risk':'1/2','normalized_criticality':'1/2','cases':[{'id':'C_READ','max_repetitions':1}]}
            for sid,_ in rows]})
        deps=d.prepare_dependency_preview(rules,initial,{'format':d.FORMAT,'rule_source_sha256':rules.sha256,
             'initial_snapshot_sha256':initial.sha256,'services':[{'id':sid,'protocol':proto.upper(),
             'cases':[{'id':'C_READ','requires':[]}]} for sid,proto in rows]})
        controls=c.prepare_control_preview(rules,initial,deps,{'format':c.FORMAT,'rule_source_sha256':rules.sha256,
            'initial_snapshot_sha256':initial.sha256,'dependency_snapshot_sha256':deps.sha256,'services':[
            {'id':sid,'controls':[{'id':'C_GUARD','guard_rule_id':'DENY','target_case_id':'C_READ','precedence':10,'requires':[]}]}
            for sid,_ in rows]})
        shared={k:data[0][0][k] for k in ('record_id','execution_id','configuration_sha256')}
        catalog={'schema':CATALOG_SCHEMA,**shared,'bindings':[
            {**{k:ctx[k] for k in ('service_scenario_id','derived_case_id','condition_id')},
             **{k:request['payload'][k] for k in ('profile_reference','parameters_reference')}}
            for ctx,_,request in data]}
        bind={'schema':char.BINDING_SCHEMA,'configuration_sha256':shared['configuration_sha256'],
              'integrated_sha256':assemble_integrated_preview(rules,initial,deps,controls).sha256,
              'catalog_sha256':digest(catalog),'characterizations':[{'service_scenario_id':sid,
                 **{key:3 for key in char.ORDINAL_FIELDS}} for sid,_ in rows],
              'case_bindings':[{'service_scenario_id':ctx['service_scenario_id'],'declarative_case_id':'C_READ',
                                'derived_case_id':ctx['derived_case_id']} for ctx,_,_ in data]}
        sources=dict(rules=rules,initial=initial,dependencies=deps,controls=controls,binding=bind,
                     expected_binding_sha256=digest(bind),catalog=catalog,expected_catalog_sha256=digest(catalog))
        services=tuple(ServiceState(sid,ServicePhase.PREPARADO) for sid,_ in rows)
        state=GlobalState(ConfirmedState(shared['record_id'],0,'GEN-0',shared['configuration_sha256'],
                          'VERS-TEST',services),shared['execution_id'],services,authority=Truth.VERDADERO)
        candidate=semantic.build_candidate(state,**sources)
        with AnalyticalArchive(self.root/'native-archive',create=True) as archive:
            snap=archive.store(candidate.projections,candidate.manifest,
                       expected_manifest_sha256=semantic.digest(candidate.manifest),load_object=dict(candidate.objects).__getitem__)
            with DurableStore.create(self.root/'native-store',state,analytical_archive=archive,snapshot_sha256=snap,
                    semantic_sources=sources,expected_semantic_source_sha256=candidate.source_sha256) as store:
                head=store.head_sha256
                for ctx,materials,request in data:
                    args=dict(request=request,request_pin=typed.sha(encode_message(request)),binding=self.bound,
                         binding_pin=self.bound['sha256'],plan=self.plan,plan_pin=self.pp,stored=self.stored,stored_pin=self.sp,
                         protocol=request['payload']['protocol'],catalog=catalog,catalog_pin=digest(catalog),expected_head=head,
                         expected_snapshot=snap,expected_source=candidate.source_sha256,
                         typed_material={'material_root':self.root,'materials':materials})
                    out=binding.review_before_reservation(store,**args)
                    self.assertIn('typed_preparation_sha256',out)
                    self.assertIn('TYPED_RUNTIME_PARAMETERS_UNACCREDITED',out['structural_blockers'])
                    self.assertFalse(out['native_a5_reserved']); self.assertEqual(out['guard'],'FALSO')
                    self.assertEqual(store.head_sha256,head);self.assertEqual(store.state.pending_attempts,())
                    self.assertEqual(len(store.analytical_snapshot.references.object_bytes),21)
